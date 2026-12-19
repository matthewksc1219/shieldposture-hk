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
  # Optional: -OutFile C:\Temp\my-pc.json
#>
param([string]$OutFile = "shieldposture-windows.json")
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

# Defender / antivirus
$av = $null
$mp = Get-MpComputerStatus
if ($mp) { $av = [bool]($mp.AntivirusEnabled -and $mp.RealTimeProtectionEnabled) }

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

$result = [ordered]@{
  collector  = "ShieldPostureHK Collect-Windows.ps1 v1.0.0 (read-only)"
  collectedAt = (Get-Date).ToString("yyyy-MM-dd")
  asset = [ordered]@{
    id = "win-" + $env:COMPUTERNAME.ToLower()
    name = $env:COMPUTERNAME
    type = "windows"
    os = $caption
    version = "$version (build $build)"
    host = $env:COMPUTERNAME
    lastSeen = (Get-Date).ToString("yyyy-MM-dd")
    softwareCount = @($software).Count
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
