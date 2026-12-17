#!/usr/bin/env bash
set -euo pipefail

PKG="${1:-openwrt/feeds/kiddin9/luci-app-passwall2}"
test -d "$PKG"

UTIL_XRAY="$PKG/luasrc/passwall2/util_xray.lua"
NFT_SH="$PKG/root/usr/share/passwall2/nftables.sh"
RULE_LUA="$PKG/root/usr/share/passwall2/rule_update.lua"
APP_SH="$PKG/root/usr/share/passwall2/app.sh"

# 1. Eliminate plaintext TXT/SRV DNS leak in direct_type_dns
test -f "$UTIL_XRAY"
if ! grep -q 'patched_no_txt_leak' "$UTIL_XRAY"; then
  sed -i '/local direct_type_dns = {/,/local remote_type_dns = {/ s/action = "direct"/action = "return", rCode = 0/' "$UTIL_XRAY"
  sed -i 's/local type_dns = direct_type_dns/local type_dns = direct_type_dns -- patched_no_txt_leak/' "$UTIL_XRAY"
fi
grep -q 'patched_no_txt_leak' "$UTIL_XRAY"
grep -q 'action = "return", rCode = 0' "$UTIL_XRAY"

# 2. Hook PSW2_V6_GUARD & PSW2_QUIC_GUARD into nftables.sh
test -f "$NFT_SH"
if ! grep -q 'passwall2_v6_guard.sh' "$NFT_SH"; then
  sed -i '/^[[:space:]]*add_firewall_rule$/a \\t[ -x /etc/passwall2_v6_guard.sh ] \&\& /etc/passwall2_v6_guard.sh apply' "$NFT_SH"
fi
grep -q 'passwall2_v6_guard.sh' "$NFT_SH"

# 3. Clean /tmp/bak_v2ray after geoip/geosite rule updates
test -f "$RULE_LUA"
if ! grep -q 'rm -rf /tmp/bak_v2ray' "$RULE_LUA"; then
  sed -i '/^update_lock:close()$/i os.execute("rm -rf /tmp/bak_v2ray")' "$RULE_LUA"
fi
grep -q 'rm -rf /tmp/bak_v2ray' "$RULE_LUA"

# 4. Inject Xray Go GC & memory limit
test -f "$APP_SH"
if ! grep -q 'GOMEMLIMIT=' "$APP_SH"; then
  sed -i '/^\. \/lib\/functions\.sh$/i export GOGC=200 GOMEMLIMIT=140MiB' "$APP_SH"
fi
grep -q 'GOMEMLIMIT=140MiB' "$APP_SH"

echo "PASS: PassWall2 build-time patches applied and verified"
