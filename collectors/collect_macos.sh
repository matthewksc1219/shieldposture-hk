#!/bin/sh
# ShieldPosture HK — macOS read-only collector （守網安檢唯讀收集器）
# READ-ONLY: reads macOS version, FileVault/firewall status hints and listening
# ports, writes JSON to import into the web app. Changes nothing, uploads
# nothing. Only run on Macs you own or are authorised for. Read before running.
# Usage: sh collect_macos.sh [output.json] [network-label]
# Quick scan (opt-in): sh collect_macos.sh --quick --subnets 192.168.1.0/24 --rate 10 --concurrency 8
# Network label example: net-wifi-staff. Never enter a WiFi password.
set -eu
# --- v2.0.0 quick scan (opt-in, authorised private subnets only, read-only) ---
# TCP connect only (nc -z) to common ports, rate-delayed, capped concurrency;
# no login, no banner grab. Public/oversized subnets rejected, never probed.
QUICK=0; SUBNETS=""; CONCURRENCY=8; RATE=10; TIMEOUT_MS=600; POS=""
while [ $# -gt 0 ]; do
  case "$1" in
    --quick) QUICK=1;;
    --subnets|--subnet) shift; SUBNETS="$SUBNETS $1";;
    --subnets=*) SUBNETS="$SUBNETS ${1#--subnets=}";;
    --concurrency) shift; CONCURRENCY="$1";;
    --rate) shift; RATE="$1";;
    --timeout-ms) shift; TIMEOUT_MS="$1";;
    *) POS="$POS $1";;
  esac; shift
done
# shellcheck disable=SC2086
set -- $POS
OUT="${1:-shieldposture-macos.json}"
NETWORK_LABEL="${2:-${SHIELDPOSTURE_NETWORK:-}}"
case "$CONCURRENCY" in ''|*[!0-9]*) CONCURRENCY=8;; esac
[ "$CONCURRENCY" -gt 32 ] && CONCURRENCY=32; [ "$CONCURRENCY" -lt 1 ] && CONCURRENCY=1
case "$RATE" in ''|*[!0-9]*) RATE=10;; esac
[ "$RATE" -gt 50 ] && RATE=50; [ "$RATE" -lt 1 ] && RATE=1
case "$TIMEOUT_MS" in ''|*[!0-9]*) TIMEOUT_MS=600;; esac
[ "$TIMEOUT_MS" -gt 2000 ] && TIMEOUT_MS=2000; [ "$TIMEOUT_MS" -lt 200 ] && TIMEOUT_MS=200
QUICK_FIELDS=""
if [ "$QUICK" = 1 ]; then
  if [ -z "$(echo "$SUBNETS" | tr -d ' ,')" ]; then
    echo "Quick scan needs --subnets with authorised private CIDR(s), e.g. 192.168.1.0/24. Nothing probed." >&2
    exit 2
  fi
  STARTED=$(date -u +%Y-%m-%dT%H:%M:%SZ)
  TMPD=$(mktemp -d); trap 'rm -rf "$TMPD"' EXIT INT TERM
  # Neighbour table (read-only)
  arp -an 2>/dev/null | awk '{gsub(/[()]/,"",$2); if ($4 ~ /:/) print $2, toupper($4)}' > "$TMPD/arp.txt" || true
  : > "$TMPD/hosts.txt"; : > "$TMPD/valid.txt"; : > "$TMPD/rejected.txt"
  for cidr in $(echo "$SUBNETS" | tr ',' ' '); do
    awk -v cidr="$cidr" -v hosts="$TMPD/hosts.txt" -v valid="$TMPD/valid.txt" -v rej="$TMPD/rejected.txt" '
      BEGIN { n=split(cidr,a,"/"); if(n!=2){print cidr" invalid">>rej; exit}
        m=split(a[1],o,"."); prefix=a[2]+0;
        if(m!=4||prefix<0||prefix>32){print cidr" invalid">>rej; exit}
        priv=(o[1]==10)||(o[1]==172&&o[2]>=16&&o[2]<=31)||(o[1]==192&&o[2]==168)||(o[1]==169&&o[2]==254);
        if(!priv){print cidr" not_private">>rej; exit}
        if(prefix<22){print cidr" too_large">>rej; exit}
        print cidr>>valid;
        base=o[1]*16777216+o[2]*65536+o[3]*256+o[4];
        count=2^(32-prefix); base=int(base/count)*count;
        for(i=1;i<count-1;i++){v=base+i;
          printf "%d.%d.%d.%d\n",int(v/16777216)%256,int(v/65536)%256,int(v/256)%256,v%256>>hosts} }'
  done
  DELAY=$(awk -v c="$CONCURRENCY" -v r="$RATE" 'BEGIN{printf "%.3f", c/r}')
  TSEC=$(awk -v ms="$TIMEOUT_MS" 'BEGIN{printf "%d", (ms+999)/1000}')
  probe_host() {
    ip="$1"; alive=0; open=""
    grep -q "^$ip " "$TMPD/arp.txt" && alive=1
    for port in 80 443 445 22; do
      sleep "$DELAY"
      if nc -z -G "$TSEC" -w "$TSEC" "$ip" "$port" 2>/dev/null; then
        open="$open $port"; alive=1
      fi
    done
    if [ "$alive" = 1 ]; then
      for port in 23 53 135 139 515 554 631 3389 5000 5900 8000 8080 8443 9100; do
        sleep "$DELAY"
        if nc -z -G "$TSEC" -w "$TSEC" "$ip" "$port" 2>/dev/null; then open="$open $port"; fi
      done
      mac=$(awk -v ip="$ip" '$1==ip{print $2; exit}' "$TMPD/arp.txt")
      ports=$(echo "$open" | tr ' ' '\n' | sort -un | paste -sd, -)
      printf '%s %s %s\n' "$ip" "${mac:-}" "${ports:-}" > "$TMPD/result-$ip.txt"
    fi
  }
  COUNT=0
  while read -r ip; do
    probe_host "$ip" & COUNT=$((COUNT+1))
    if [ $((COUNT % CONCURRENCY)) -eq 0 ]; then wait; fi
  done < "$TMPD/hosts.txt"
  wait
  FINISHED=$(date -u +%Y-%m-%dT%H:%M:%SZ)
  NEIGHBOURS=$(for f in "$TMPD"/result-*.txt; do
      [ -e "$f" ] || continue
      awk -v now="$FINISHED" '{printf "%s{\"id\":\"quick-%s\",\"ip\":\"%s\",\"mac\":\"%s\",\"hostname\":\"\",\"openPorts\":[%s],\"online\":true,\"lastSeenAt\":\"%s\",\"source\":\"quick-probe\"}", (NR>1?",":""), $1,$1,$2,$3,now}' "$f"
    done | paste -sd, -)
  OBSERVED=$(ls "$TMPD"/result-*.txt 2>/dev/null | wc -l | tr -d ' ')
  VALID_JSON=$(awk '{printf "%s\"%s\"",(NR>1?",":""),$0}' "$TMPD/valid.txt")
  REJECTED_JSON=$(awk '{printf "%s{\"subnet\":\"%s\",\"reason\":\"%s\"}",(NR>1?",":""),$1,$2}' "$TMPD/rejected.txt")
  QUICK_FIELDS="\"quickScan\":{\"mode\":\"quick\",\"focusOnly\":true,\"readOnly\":true,\"complete\":true,\"startedAt\":\"$STARTED\",\"finishedAt\":\"$FINISHED\",\"settings\":{\"concurrency\":$CONCURRENCY,\"probesPerSec\":$RATE,\"timeoutMs\":$TIMEOUT_MS},\"rejected\":[$REJECTED_JSON],\"observed\":$OBSERVED},\"neighbours\":[$NEIGHBOURS],\"authorizedSubnets\":[$VALID_JSON],"
  echo "Quick scan: $OBSERVED device(s) observed."
fi
case "$NETWORK_LABEL" in net-*) NETWORK_ID="$NETWORK_LABEL"; NETWORK_NAME="";; *) NETWORK_ID=""; NETWORK_NAME="$NETWORK_LABEL";; esac
MODEL=$(sysctl -n hw.model 2>/dev/null || echo unknown)
HOST=$(hostname -s)
OSVER=$(sw_vers -productVersion 2>/dev/null || echo unknown)
TODAY=$(date +%Y-%m-%d)
FV=$(fdesetup status 2>/dev/null || echo unknown)
case "$FV" in *"FileVault is On"*) ENC=true;; *"FileVault is Off"*) ENC=false;; *) ENC=null;; esac
FW=$(/usr/libexec/ApplicationFirewall/socketfilterfw --getglobalstate 2>/dev/null || echo unknown)
case "$FW" in *enabled*|*Enabled*) FIREWALL=true;; *disabled*|*Disabled*) FIREWALL=false;; *) FIREWALL=null;; esac
# Endpoint: XProtect version + common third-party AV/EDR apps (read-only)
XPROTECT=$(defaults read /Library/Apple/System/Library/CoreServices/XProtect.bundle/Contents/Info.plist CFBundleShortVersionString 2>/dev/null || echo "")
ENDPOINT_PRODUCT="XProtect"
for app in "CrowdStrike Falcon" "SentinelOne" "Sophos" "ESET" "Jamf Protect" "Malwarebytes" "Norton" "Bitdefender"; do
  if [ -d "/Applications/$app.app" ]; then ENDPOINT_PRODUCT="$app"; break; fi
done
# Patch history: softwareupdate history (read-only)
PATCH_JSON=$(softwareupdate --history 2>/dev/null | awk 'NR>2 && NF {print}' | head -5 | sed 's/"/\\"/g' | awk '{printf "%s{\"id\":\"\",\"title\":\"%s\",\"date\":\"\"}", (NR>1?",":""), $0}')
LAST_PATCH=$(softwareupdate --history 2>/dev/null | awk 'NR>2 {print $NF}' | head -1)
# Health: disk free %, uptime days, battery cycle/health hint
DISK_FREE=$(df -P / | awk 'NR==2 {gsub("%","",$5); print 100-$5}')
UPTIME_DAYS=$(sysctl -n kern.boottime 2>/dev/null | sed 's/.*sec = \([0-9]*\).*/\1/' | awk -v now="$(date +%s)" '{print int((now-$1)/86400)}')
BATTERY_HEALTH=$(system_profiler SPPowerDataType 2>/dev/null | awk -F': ' '/Maximum Capacity/ {gsub("%","",$2); print $2}' | head -1)
[ -z "$BATTERY_HEALTH" ] && BATTERY_HEALTH=null
PORTS=$(lsof -nP -iTCP -sTCP:LISTEN 2>/dev/null | awk 'NR>1{print $9}' | sed 's/.*://' | sort -un | paste -sd, - || true)
[ -z "$PORTS" ] && PORTS=""
cat > "$OUT" <<EOF
{
  "collector": "ShieldPostureHK collect_macos.sh v2.0.0 (read-only)",
  "collectorNetwork": "$NETWORK_LABEL",
  "networkId": "$NETWORK_ID",
  "networkName": "$NETWORK_NAME",
  "wifi": {"aps": []},
  "collectedAt": "$TODAY",
  $QUICK_FIELDS
  "asset": {
    "id": "macos-$HOST",
    "name": "$HOST",
    "type": "macos",
    "os": "macOS",
    "version": "$OSVER",
    "host": "$HOST",
    "vendor": "Apple",
    "model": "$MODEL",
    "collectorNetwork": "$NETWORK_LABEL",
    "networkId": "$NETWORK_ID",
    "networkName": "$NETWORK_NAME",
    "lastSeen": "$TODAY",
    "endpoint": {"product": "$ENDPOINT_PRODUCT", "vendor": "Apple", "realtime": null, "edr": false, "definitionsDate": "", "licenceUntil": "", "source": "collector"},
    "patchHistory": [$PATCH_JSON],
    "lastPatchDate": "",
    "diskFreePct": $DISK_FREE, "memoryPct": null, "cpuPct": null,
    "batteryHealthPct": $BATTERY_HEALTH, "uptimeDays": $UPTIME_DAYS,
    "checks": {
      "updates": null,
      "firewall": $FIREWALL,
      "antivirus": null,
      "encryption": $ENC,
      "backup": null,
      "mfa": null,
      "openPorts": [$PORTS],
      "eol": false
    }
  }
}
EOF
echo "Done. Wrote $OUT (read-only collection, nothing uploaded)."
echo "Import this JSON into ShieldPosture HK > Reports & import. Review the file first."

# --- WiFi (read-only): airport -s (older macOS) / system_profiler SPAirPortDataType
# Parse SSID/BSSID/security/channel into wifi.aps[] for import.
# NEVER collect WiFi passwords; only check your own/authorised networks.
# /System/Library/PrivateFrameworks/Apple80211.framework/Versions/Current/Resources/airport -s
