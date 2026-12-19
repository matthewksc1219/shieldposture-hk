#!/bin/sh
# ShieldPosture HK — macOS read-only collector （守網安檢唯讀收集器）
# READ-ONLY: reads macOS version, FileVault/firewall status hints and listening
# ports, writes JSON to import into the web app. Changes nothing, uploads
# nothing. Only run on Macs you own or are authorised for. Read before running.
# Usage: sh collect_macos.sh [output.json]
set -eu
OUT="${1:-shieldposture-macos.json}"
HOST=$(hostname -s)
OSVER=$(sw_vers -productVersion 2>/dev/null || echo unknown)
TODAY=$(date +%Y-%m-%d)
FV=$(fdesetup status 2>/dev/null || echo unknown)
case "$FV" in *"FileVault is On"*) ENC=true;; *"FileVault is Off"*) ENC=false;; *) ENC=null;; esac
FW=$(/usr/libexec/ApplicationFirewall/socketfilterfw --getglobalstate 2>/dev/null || echo unknown)
case "$FW" in *enabled*|*Enabled*) FIREWALL=true;; *disabled*|*Disabled*) FIREWALL=false;; *) FIREWALL=null;; esac
PORTS=$(lsof -nP -iTCP -sTCP:LISTEN 2>/dev/null | awk 'NR>1{print $9}' | sed 's/.*://' | sort -un | paste -sd, - || true)
[ -z "$PORTS" ] && PORTS=""
cat > "$OUT" <<EOF
{
  "collector": "ShieldPostureHK collect_macos.sh v1.0.0 (read-only)",
  "collectedAt": "$TODAY",
  "asset": {
    "id": "macos-$HOST",
    "name": "$HOST",
    "type": "macos",
    "os": "macOS",
    "version": "$OSVER",
    "host": "$HOST",
    "lastSeen": "$TODAY",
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
