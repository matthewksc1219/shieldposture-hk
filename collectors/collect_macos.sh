#!/bin/sh
# ShieldPosture HK — macOS read-only collector （守網安檢唯讀收集器）
# READ-ONLY: reads macOS version, FileVault/firewall status hints and listening
# ports, writes JSON to import into the web app. Changes nothing, uploads
# nothing. Only run on Macs you own or are authorised for. Read before running.
# Usage: sh collect_macos.sh [output.json] [network-label]
# Network label example: net-wifi-staff. Never enter a WiFi password.
set -eu
OUT="${1:-shieldposture-macos.json}"
NETWORK_LABEL="${2:-${SHIELDPOSTURE_NETWORK:-}}"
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
  "collector": "ShieldPostureHK collect_macos.sh v1.6.1 (read-only)",
  "collectorNetwork": "$NETWORK_LABEL",
  "networkId": "$NETWORK_ID",
  "networkName": "$NETWORK_NAME",
  "wifi": {"aps": []},
  "collectedAt": "$TODAY",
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
