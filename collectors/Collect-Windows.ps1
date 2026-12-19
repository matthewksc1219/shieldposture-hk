<#
.SYNOPSIS
  ShieldPosture HK — Windows read-only collector （守網安檢唯讀收集器）
.DESCRIPTION
  READ-ONLY: collects OS version, update status hints, Defender/firewall/
  BitLocker status, listening ports and installed-software count, then writes
  a JSON file you can import into the ShieldPosture HK web app.
  It changes NOTHING, uploads NOTHING, and needs no admin rights for most
  checks (some items may report "unknown" without admin — that is honest).
  只可喺你擁有或已獲授權嘅電腦運行。請先睇完呢個檔案內容先運行。
.EXAMPLE
  powershell -ExecutionPolicy Bypass -File .\Collect-Windows.ps1
  # Quick scan (opt-in, authorised private subnets only, gentle rate, read-only):
  # powershell -ExecutionPolicy Bypass -File .\Collect-Windows.ps1 -Quick -Subnets 192.168.1.0/24 -Rate 10 -Concurrency 8
  # Optional: -OutFile C:\Temp\my-pc.json -NetworkLabel net-lan-staff
  # NetworkLabel only says which institution network this collector belongs to; never enter a WiFi password.
#>
param([string]$OutFile = "shieldposture-windows.json", [string]$NetworkLabel = $env:SHIELDPOSTURE_NETWORK,
      [switch]$Quick, [string[]]$Subnets = @(), [int]$Concurrency = 8,
      [int]$Rate = 10, [int]$TimeoutMs = 600)
$ErrorActionPreference = "SilentlyContinue"

function BoolOrNull($v) { if ($null -eq $v) { return $null } return [bool]$v }

$os = Get-CimInstance Win32_OperatingSystem
$caption = $os.Caption; $build = $os.BuildNumber; $version = $os.Version
$eol = $false
# Windows 10 support ended 2025-10-14; flag builds < 22000 (Win11) on Win10 caption.
if ($caption -match "Windows 10") { $eol = $true }

# Last hotfix date as an updates hint (not a guarantee of patch level).
$lastHotfix = Get-HotFix | Sort-Object InstalledOn -Descending | Select-Object -First 1
$updates = $null
if ($lastHotfix -and $lastHotfix.InstalledOn) {
  $days = (New-TimeSpan -Start $lastHotfix.InstalledOn -End (Get-Date)).Days
  if ($days -le 45) { $updates = "ok" } elseif ($days -le 90) { $updates = "pending" } else { $updates = "overdue" }
}
$pendingReboot = Test-Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending"

# Defender / antivirus + endpoint protection (read-only)
$av = $null
$mp = Get-MpComputerStatus
if ($mp) { $av = [bool]($mp.AntivirusEnabled -and $mp.RealTimeProtectionEnabled) }
# Windows Security Center: third-party AV/EDR products registered locally
$endpointProducts = @()
try {
  $endpointProducts = @(Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntiVirusProduct |
    Select-Object -ExpandProperty displayName)
} catch { }
$knownEdr = @('CrowdStrike','SentinelOne','Sophos','ESET','Kaspersky','Trend Micro','Bitdefender','Norton','McAfee','Trellix','Avast','AVG','Malwarebytes','WithSecure','FortiClient','Cortex','Cylance','Carbon Black','Defender for Endpoint')
$endpointProduct = $endpointProducts | Select-Object -First 1
if (-not $endpointProduct -and $mp) { $endpointProduct = 'Microsoft Defender' }
$endpointEdr = [bool]($knownEdr | Where-Object { $endpointProduct -match [regex]::Escape($_) })
$definitionsDate = $null
if ($mp -and $mp.AntivirusSignatureLastUpdated) { $definitionsDate = $mp.AntivirusSignatureLastUpdated.ToString('yyyy-MM-dd') }
# Patch history: KB + install dates (read-only)
$patchHistory = @(Get-HotFix | Sort-Object InstalledOn -Descending | Select-Object -First 20 | ForEach-Object {
  [ordered]@{ id = $_.HotFixID; title = $_.Description; date = $(if ($_.InstalledOn) { $_.InstalledOn.ToString('yyyy-MM-dd') } else { '' }) }
})
$lastPatchDate = $(if ($patchHistory.Count -gt 0) { $patchHistory[0].date } else { '' })
# Device health (read-only): disk / memory / CPU / battery / uptime
$sysDrive = Get-CimInstance Win32_LogicalDisk -Filter "DeviceID='$env:SystemDrive'"
$diskFreePct = $(if ($sysDrive -and $sysDrive.Size -gt 0) { [math]::Round($sysDrive.FreeSpace / $sysDrive.Size * 100) } else { $null })
$memoryPct = $(if ($os.TotalVisibleMemorySize -gt 0) { [math]::Round((1 - $os.FreePhysicalMemory / $os.TotalVisibleMemorySize) * 100) } else { $null })
$cpuPct = (Get-CimInstance Win32_Processor | Measure-Object -Property LoadPercentage -Average).Average
$battery = Get-CimInstance Win32_Battery | Select-Object -First 1
$batteryHealthPct = $null  # design vs full-charge capacity needs vendor tool; declare manually
$uptimeDays = $(if ($os.LastBootUpTime) { [math]::Floor((Get-Date - $os.LastBootUpTime).TotalDays) } else { $null })

# Firewall: all profiles enabled?
$fw = $null
$profiles = Get-NetFirewallProfile
if ($profiles) { $fw = -not ($profiles | Where-Object { -not $_.Enabled }) }

# BitLocker on system drive
$enc = $null
$bl = Get-BitLockerVolume -MountPoint $env:SystemDrive
if ($bl) { $enc = ($bl.ProtectionStatus -eq "On") }

# Listening TCP ports (local only, no scanning of other machines)
$ports = @()
try {
  $ports = Get-NetTCPConnection -State Listen | Select-Object -ExpandProperty LocalPort -Unique | Sort-Object
} catch {
  $ports = netstat -ano -p TCP | Select-String "LISTENING" | ForEach-Object {
    if ($_ -match ":(\d+)\s") { [int]$Matches[1] }
  } | Sort-Object -Unique
}

# Installed software count (names stay on this machine; only the count is exported by default)
$software = @()
foreach ($path in @("HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*",
                    "HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*")) {
  $software += Get-ItemProperty $path | Where-Object { $_.DisplayName }
}

# --- WiFi (read-only): netsh wlan show networks mode=bssid
# Parse SSID/Authentication/BSSID/Channel into wifi.aps[] for import.
# NEVER collect WiFi passwords; only check your own/authorised networks.
function Get-WifiAps {
  $raw = netsh wlan show networks mode=bssid 2>$null
  $aps = @(); $cur = $null
  foreach ($line in $raw) {
    if ($line -match '^\s*SSID\s+\d+\s*:\s*(.+)$') { $cur = @{ ssid = $Matches[1].Trim(); known = $null }; $aps += $cur }
    elseif ($cur -and $line -match 'Authentication\s*:\s*(.+)$') {
      $a = $Matches[1]
      $cur.encryption = if ($a -match 'Open') { 'open' } elseif ($a -match 'WEP') { 'wep' } elseif ($a -match 'WPA3') { 'wpa3' } else { 'wpa2' }
    }
    elseif ($cur -and $line -match 'BSSID\s+\d+\s*:\s*([0-9a-fA-F:]+)') { $cur.bssid = $Matches[1] }
    elseif ($cur -and $line -match 'Channel\s*:\s*(\d+)') { $cur.channel = [int]$Matches[1] }
  }
  return $aps
}


# --- v2.0.0 quick scan (opt-in, authorised private subnets only, read-only) ---
# TCP connect only to common ports, rate-capped; no login, no banner grab.
function Test-PrivateIPv4([string]$ip) {
  $p = $ip.Split('.'); if ($p.Count -ne 4) { return $false }
  $a = [int]$p[0]; $b = [int]$p[1]
  return ($a -eq 10) -or ($a -eq 172 -and $b -ge 16 -and $b -le 31) -or
         ($a -eq 192 -and $b -eq 168) -or ($a -eq 169 -and $b -eq 254)
}
function ConvertTo-IPInt([string]$ip) {
  $p = $ip.Split('.'); return ([int64]$p[0] -shl 24) + ([int64]$p[1] -shl 16) +
    ([int64]$p[2] -shl 8) + [int64]$p[3]
}
function ConvertFrom-IPInt([int64]$n) {
  return "{0}.{1}.{2}.{3}" -f (($n -shr 24) -band 255), (($n -shr 16) -band 255),
    (($n -shr 8) -band 255), ($n -band 255)
}
function Invoke-QuickScan {
  param([string[]]$Subnets, [int]$Concurrency = 8, [int]$Rate = 10, [int]$TimeoutMs = 600)
  $Concurrency = [math]::Max(1, [math]::Min(32, $Concurrency))
  $Rate = [math]::Max(1, [math]::Min(50, $Rate))
  $TimeoutMs = [math]::Max(200, [math]::Min(2000, $TimeoutMs))
  $valid = @(); $rejected = @(); $hosts = @()
  foreach ($raw in $Subnets) {
    if ($raw -notmatch '^(\d+\.\d+\.\d+\.\d+)/(\d+)$') {
      $rejected += [ordered]@{ subnet = $raw; reason = 'invalid' }; continue }
    $base = $Matches[1]; $prefix = [int]$Matches[2]
    $count = [math]::Pow(2, 32 - $prefix)
    if (-not (Test-PrivateIPv4 $base)) {
      $rejected += [ordered]@{ subnet = $raw; reason = 'not_private' }; continue }
    if ($prefix -lt 22 -or $count -gt 1024) {
      $rejected += [ordered]@{ subnet = $raw; reason = 'too_large' }; continue }
    $start = ConvertTo-IPInt $base
    $valid += $raw
    for ($i = 1; $i -lt ($count - 1); $i++) { $hosts += ConvertFrom-IPInt ($start + $i) }
  }
  $started = (Get-Date).ToUniversalTime().ToString('o')
  $neighbours = @{}
  try {
    Get-NetNeighbor -AddressFamily IPv4 | Where-Object {
      $_.State -notin @('Unreachable','Incomplete') -and $_.LinkLayerAddress
    } | ForEach-Object { $neighbours[$_.IPAddress] = $_.LinkLayerAddress.Replace('-',':') }
  } catch {
    arp -a | ForEach-Object {
      if ($_ -match '(\d+\.\d+\.\d+\.\d+)\s+([0-9a-fA-F-]{17})') {
        $neighbours[$Matches[1]] = $Matches[2].Replace('-',':').ToUpper() } }
  }
  $discovery = @(80, 443, 445, 22)
  $common = @(22,23,53,80,135,139,443,445,515,554,631,3389,5000,5900,8000,8080,8443,9100)
  $responsive = @{}
  $delayMs = [int](1000 / $Rate)
  # Parallel host batches (Start-Job, works on Windows PowerShell 5.1+),
  # each probe still rate-delayed; concurrency capped above.
  for ($i = 0; $i -lt $hosts.Count; $i += $Concurrency) {
    $batch = $hosts[$i..([math]::Min($i + $Concurrency - 1, $hosts.Count - 1))]
    $jobs = @()
    foreach ($ip in $batch) {
      $jobs += Start-Job -ScriptBlock {
        param($ip, $discovery, $common, $timeout, $delayMs, $known)
        function Probe($ip, $port, $timeout) {
          Start-Sleep -Milliseconds $delayMs
          $client = New-Object System.Net.Sockets.TcpClient
          try {
            $task = $client.ConnectAsync($ip, $port)
            if (-not $task.Wait($timeout)) { return $null }
            return 'open'
          } catch {
            $inner = $_.Exception.InnerException
            if ($inner -and $inner.SocketErrorCode -eq 'ConnectionRefused') { return 'refused' }
            return $null
          } finally { $client.Close() }
        }
        $alive = $known; $open = @()
        foreach ($port in $discovery) {
          $r = Probe $ip $port $timeout
          if ($r -eq 'open') { $open += $port; $alive = $true }
          elseif ($r -eq 'refused') { $alive = $true }
        }
        if ($alive) {
          foreach ($port in $common) {
            if ($open -contains $port -or $discovery -contains $port) { continue }
            if ((Probe $ip $port $timeout) -eq 'open') { $open += $port }
          }
        }
        [pscustomobject]@{ ip = $ip; alive = $alive; open = @($open | Sort-Object -Unique) }
      } -ArgumentList $ip, $discovery, $common, $TimeoutMs, $delayMs, $neighbours.ContainsKey($ip)
    }
    $jobs | Wait-Job | Out-Null
    foreach ($job in $jobs) {
      $r = Receive-Job $job
      if ($r -and $r.alive) { $responsive[$r.ip] = @($r.open) }
      Remove-Job $job -Force
    }
  }
  $now = (Get-Date).ToUniversalTime().ToString('o')
  $rows = @()
  foreach ($ip in $responsive.Keys) {
    $rows += [ordered]@{ id = "quick-$ip"; ip = $ip
      mac = $(if ($neighbours.ContainsKey($ip)) { $neighbours[$ip] } else { '' })
      hostname = ''; openPorts = @($responsive[$ip]); online = $true
      lastSeenAt = $now; source = 'quick-probe' }
  }
  return [ordered]@{
    meta = [ordered]@{ mode = 'quick'; focusOnly = $true; readOnly = $true
      complete = $true; startedAt = $started; finishedAt = $now
      settings = [ordered]@{ concurrency = $Concurrency; probesPerSec = $Rate; timeoutMs = $TimeoutMs }
      rejected = @($rejected); observed = $rows.Count }
    neighbours = @($rows); authorizedSubnets = @($valid) }
}

$wifiAps = @(Get-WifiAps)
$computer = Get-CimInstance Win32_ComputerSystem
$result = [ordered]@{
  collector  = "ShieldPostureHK Collect-Windows.ps1 v2.0.0 (read-only)"
  collectorNetwork = $NetworkLabel
  networkId = $(if ($NetworkLabel -like "net-*") { $NetworkLabel } else { "" })
  networkName = $(if ($NetworkLabel -like "net-*") { "" } else { $NetworkLabel })
  wifi = [ordered]@{ aps = @($wifiAps) }
  collectedAt = (Get-Date).ToString("yyyy-MM-dd")
  asset = [ordered]@{
    id = "win-" + $env:COMPUTERNAME.ToLower()
    name = $env:COMPUTERNAME
    type = "windows"
    os = $caption
    version = "$version (build $build)"
    host = $env:COMPUTERNAME
    vendor = $computer.Manufacturer
    model = $computer.Model
    collectorNetwork = $NetworkLabel
    networkId = $(if ($NetworkLabel -like "net-*") { $NetworkLabel } else { "" })
    networkName = $(if ($NetworkLabel -like "net-*") { "" } else { $NetworkLabel })
    lastSeen = (Get-Date).ToString("yyyy-MM-dd")
    softwareCount = @($software).Count
    endpoint = [ordered]@{
      product = $endpointProduct; vendor = ''; realtime = BoolOrNull $av; edr = $endpointEdr
      definitionsDate = $definitionsDate; licenceUntil = ''  # declare licence expiry in the app
      source = 'collector'
    }
    patchHistory = @($patchHistory)
    lastPatchDate = $lastPatchDate
    diskFreePct = $diskFreePct; memoryPct = $memoryPct; cpuPct = $cpuPct
    batteryHealthPct = $batteryHealthPct; uptimeDays = $uptimeDays
    checks = [ordered]@{
      updates = $updates
      firewall = BoolOrNull $fw
      antivirus = BoolOrNull $av
      encryption = BoolOrNull $enc
      backup = $null          # cannot reliably detect; set manually in the app
      mfa = $null
      openPorts = @($ports)
      eol = $eol
    }
    notes = "pendingReboot=$pendingReboot; lastHotfix=$($lastHotfix.HotFixID) $($lastHotfix.InstalledOn)"
  }
}
if ($Quick) {
  if (-not $Subnets -or $Subnets.Count -eq 0) {
    Write-Host "Quick scan needs -Subnets with authorised private CIDR(s), e.g. 192.168.1.0/24. Nothing probed."
    exit 2
  }
  $quickResult = Invoke-QuickScan -Subnets $Subnets -Concurrency $Concurrency -Rate $Rate -TimeoutMs $TimeoutMs
  $result.quickScan = $quickResult.meta
  $result.neighbours = @($quickResult.neighbours)
  $result.authorizedSubnets = @($quickResult.authorizedSubnets)
  $result.asset.online = $true
  $result.asset.lastSeenAt = $quickResult.meta.finishedAt
  Write-Host "Quick scan: $($quickResult.neighbours.Count) device(s) observed, $($quickResult.meta.rejected.Count) subnet(s) rejected."
}
$result | ConvertTo-Json -Depth 6 | Out-File -Encoding utf8 $OutFile
Write-Host "Done. Wrote $OutFile (read-only collection, nothing uploaded)."
Write-Host "Import this JSON into ShieldPosture HK > Reports & import. Review the file first; it contains your hostname and open ports."

# --- Optional authenticated check credential (non-authenticated is the default) ---
# Most checks above need NO password. If your company later adds an authenticated
# check, prompt locally with masking and keep it in memory only:
#   $cred = Get-Credential -Message "Read-only assessment account (internal only)"
#   ... use $cred only inside this machine/session ...
#   $cred = $null   # clear immediately after use
# NEVER put passwords in this script, command-line arguments, or the output JSON.
# Use a dedicated read-only account with MFA; disable/rotate it after scanning.

# WiFi helper defined above. NEVER collect WiFi passwords.
