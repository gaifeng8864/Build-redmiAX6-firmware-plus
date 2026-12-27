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

# 2. Hook PSW2_V6_GUARD, PSW2_QUIC_GUARD & A-4 fast paths into nftables.sh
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

# 5. Enable chinadns-ng dual-upstream failover & stale cache
if ! grep -q 'cache-stale 3600' "$APP_SH"; then
  awk '
  /^run_ipset_chinadns_ng\(\)/ { in_fn=1 }
  in_fn && /cat <<-EOF > \$config_file/ {
      print "\tlocal _up=\"${proto}://${server_dns}\""
      print "\tif [ \"${proto}\" = \"udp\" ] && [ -r /tmp/resolv.conf.d/resolv.conf.auto ]; then"
      print "\t\tlocal _n=1"
      print "\t\twhile read _k _ns; do"
      print "\t\t\tcase \"${_k}:${_ns}\" in"
      print "\t\t\t\tnameserver:[0-9]*.*.*.*)"
      print "\t\t\t\t\tif [ \"${_ns}#53\" != \"${server_dns}\" ]; then"
      print "\t\t\t\t\t\t_up=\"${_up},udp://${_ns}#53\""
      print "\t\t\t\t\t\t_n=$((_n + 1))"
      print "\t\t\t\t\t\t[ \"$_n\" -ge 2 ] && break"
      print "\t\t\t\t\tfi"
      print "\t\t\t\t\t;;"
      print "\t\t\tesac"
      print "\t\tdone < /tmp/resolv.conf.d/resolv.conf.auto"
      print "\tfi"
  }
  in_fn { gsub(/\$\{proto\}:\/\/\$\{server_dns\}/, "${_up}") }
  { print }
  in_fn && /group-ipset \$\{vps_set_names\}/ {
      print "\t\tcache 4096"
      print "\t\tcache-stale 3600"
      print "\t\tcache-refresh 20"
      print "\t\ttimeout-sec 2"
  }
  in_fn && /^}/ { in_fn=0 }
  ' "$APP_SH" > "${APP_SH}.tmp" && mv "${APP_SH}.tmp" "$APP_SH" && chmod 755 "$APP_SH"
fi
grep -q 'cache-stale 3600' "$APP_SH"
grep -q 'china-dns \${_up}' "$APP_SH"

# 6. Only launch lease2hosts.sh polling daemon when ACL is enabled
if ! grep -q 'acl_enable_lease2hosts' "$APP_SH"; then
  sed -i 's|^\([[:space:]]*\)\$APP_PATH/lease2hosts\.sh > /dev/null 2>&1 &$|\1[ "$(config_n_get @global[0] acl_enable 0)" = "1" ] \&\& { $APP_PATH/lease2hosts.sh > /dev/null 2>\&1 \& } # acl_enable_lease2hosts|' "$APP_SH"
fi
grep -qF '$APP_PATH/lease2hosts.sh > /dev/null 2>&1 & } # acl_enable_lease2hosts' "$APP_SH"
sh -n "$APP_SH"

echo "PASS: PassWall2 build-time patches applied and verified"
