#!/bin/sh
# PassWall2 方案B(ULA+NAT6) 海外IPv6字面量防泄露守卫 + 海外QUIC(<1ms拒绝) + O(1)快路径/rp_filter/外层443 raw notrack + 刷机恢复自愈脚本

_del_opt_rules() {
    local _chain="$1" _h
    for _h in $(nft -a list chain inet passwall2 "$_chain" 2>/dev/null | awk '/comment "PSW2_OPT_/ { print $NF }'); do
        nft delete rule inet passwall2 "$_chain" handle "$_h" 2>/dev/null || true
    done
}

apply_v6_guard() {
    nft list table inet passwall2 >/dev/null 2>&1 || return 0

    # 1. Restore loose rp_filter=2 on WAN interfaces (keep all/default/br-lan/lo=0 for TPROXY)
    local _iface
    for _iface in pppoe-wan wan eth0 eth1 eth2 eth3 eth4; do
        [ -w "/proc/sys/net/ipv4/conf/${_iface}/rp_filter" ] && echo 2 > "/proc/sys/net/ipv4/conf/${_iface}/rp_filter" 2>/dev/null
    done

    # 2. Original IPv6 literal guard & QUIC fast-reject guard
    nft add chain inet passwall2 PSW2_V6_GUARD '{ type filter hook forward priority filter - 1; policy accept; }' 2>/dev/null || true
    nft flush chain inet passwall2 PSW2_V6_GUARD
    nft add rule inet passwall2 PSW2_V6_GUARD meta nfproto != ipv6 accept
    nft add rule inet passwall2 PSW2_V6_GUARD ct state '{ established, related }' accept
    nft add rule inet passwall2 PSW2_V6_GUARD iifname != '"br-lan"' accept
    nft add rule inet passwall2 PSW2_V6_GUARD oifname '"br-lan"' accept
    nft add rule inet passwall2 PSW2_V6_GUARD meta l4proto ipv6-icmp accept
    nft add rule inet passwall2 PSW2_V6_GUARD ip6 daddr @psw2_direct6 accept
    nft add rule inet passwall2 PSW2_V6_GUARD ip6 daddr @psw2_rulenode_DirectFront6 accept
    nft add rule inet passwall2 PSW2_V6_GUARD ip6 daddr @psw2_rulenode_DirectGame6 accept
    nft add rule inet passwall2 PSW2_V6_GUARD ip6 daddr @psw2_rulenode_CN6 accept
    nft add rule inet passwall2 PSW2_V6_GUARD ip6 daddr @psw2_rulenode_white6 accept
    nft add rule inet passwall2 PSW2_V6_GUARD meta l4proto '{ tcp, udp }' counter reject with icmpv6 type no-route comment '"PSW2_BLOCK_OVERSEAS_V6_LITERAL"'

    nft add chain inet passwall2 PSW2_QUIC_GUARD '{ type filter hook input priority filter - 1; policy accept; }' 2>/dev/null || true
    nft flush chain inet passwall2 PSW2_QUIC_GUARD
    nft add rule inet passwall2 PSW2_QUIC_GUARD meta nfproto ipv4 meta mark 0x50005732 udp dport 443 counter reject with icmp type port-unreachable comment '"PSW2_REJECT_OVERSEAS_QUIC"'

    # 3. Clean previous PSW2_OPT_* rules for idempotency
    _del_opt_rules mangle_prerouting
    _del_opt_rules mangle_output
    _del_opt_rules PSW2_MANGLE

    local _tproxy_port
    _tproxy_port=$(nft list chain inet passwall2 PSW2_MANGLE 2>/dev/null | sed -n 's/.*tproxy ip to :\([0-9][0-9]*\).*/\1/p' | head -n 1)
    [ -n "$_tproxy_port" ] || _tproxy_port=2001

    # 4. mangle_output O(1) bypass for loopback & VPS outer tunnel
    nft insert rule inet passwall2 mangle_output ip daddr @psw2_vps counter return comment '"PSW2_OPT_VPS"'
    nft insert rule inet passwall2 mangle_output oif '"lo"' counter return comment '"PSW2_OPT_LO"'

    # 5. mangle_prerouting untracked shortcut right after PSW2_SOCKET
    local _h_sock
    _h_sock=$(nft -a list chain inet passwall2 mangle_prerouting 2>/dev/null | awk '/comment "PSW2_SOCKET"/ { print $NF; exit }')
    if [ -n "$_h_sock" ]; then
        nft add rule inet passwall2 mangle_prerouting position "$_h_sock" ct state untracked counter accept comment '"PSW2_OPT_UNTRACKED"'
    else
        nft insert rule inet passwall2 mangle_prerouting ct state untracked counter accept comment '"PSW2_OPT_UNTRACKED"'
    fi

    # 6. PSW2_MANGLE O(1) shortcuts right after dport 53 rules (reverse insert after anchor)
    local _h_dns
    _h_dns=$(nft -a list chain inet passwall2 PSW2_MANGLE 2>/dev/null | awk '/dport 53 / { h=$NF } END { print h }')
    if [ -n "$_h_dns" ]; then
        nft add rule inet passwall2 PSW2_MANGLE position "$_h_dns" meta l4proto '{ tcp, udp }' ip daddr 198.18.0.0/16 meta mark 0x50005732 counter tproxy ip to :"$_tproxy_port" accept comment '"PSW2_OPT_FAKEIP_TPROXY"'
        nft add rule inet passwall2 PSW2_MANGLE position "$_h_dns" meta l4proto '{ tcp, udp }' ip daddr 198.18.0.0/16 counter jump PSW2_RULE comment '"PSW2_OPT_FAKEIP_MARK"'
        nft add rule inet passwall2 PSW2_MANGLE position "$_h_dns" ct state '{ established, related }' ct mark 0 counter return comment '"PSW2_OPT_CT_DIRECT"'
        nft add rule inet passwall2 PSW2_MANGLE position "$_h_dns" meta l4proto '{ tcp, udp }' ct mark 0x50005732 counter meta mark set 0x50005732 tproxy ip to :"$_tproxy_port" accept comment '"PSW2_OPT_CT_TPROXY"'
    fi

    # 7. Bidirectional raw notrack for outer VPS:443 tunnel (guarded by fw4 input_wan untracked accept)
    if nft list chain inet fw4 input_wan 2>/dev/null | grep -q 'ct state untracked'; then
        nft add chain inet passwall2 PSW2_RAW_OUTPUT '{ type filter hook output priority raw - 1; policy accept; }' 2>/dev/null || true
        nft flush chain inet passwall2 PSW2_RAW_OUTPUT
        nft add rule inet passwall2 PSW2_RAW_OUTPUT ip daddr @psw2_vps tcp dport 443 counter notrack comment '"PSW2_OPT_RAW_OUT"'

        nft add chain inet passwall2 PSW2_RAW_PREROUTING '{ type filter hook prerouting priority raw - 1; policy accept; }' 2>/dev/null || true
        nft flush chain inet passwall2 PSW2_RAW_PREROUTING
        nft add rule inet passwall2 PSW2_RAW_PREROUTING ip saddr @psw2_vps tcp sport 443 socket wildcard 0 counter notrack comment '"PSW2_OPT_RAW_IN"'
    fi
}

patch_passwall2_files() {
    local changed=0
    if [ -f /usr/lib/lua/luci/passwall2/util_xray.lua ] && ! grep -q 'patched_no_txt_leak' /usr/lib/lua/luci/passwall2/util_xray.lua; then
        sed -i '/local direct_type_dns = {/,/local remote_type_dns = {/ s/action = "direct"/action = "return", rCode = 0/' /usr/lib/lua/luci/passwall2/util_xray.lua
        sed -i 's/local type_dns = direct_type_dns/local type_dns = direct_type_dns -- patched_no_txt_leak/' /usr/lib/lua/luci/passwall2/util_xray.lua
        changed=1
    fi
    if [ -f /usr/share/passwall2/nftables.sh ] && ! grep -q 'passwall2_v6_guard.sh' /usr/share/passwall2/nftables.sh; then
        sed -i '/^[[:space:]]*add_firewall_rule$/a \	[ -x /etc/passwall2_v6_guard.sh ] \&\& /etc/passwall2_v6_guard.sh apply' /usr/share/passwall2/nftables.sh
        changed=1
    fi
    if [ -f /usr/share/passwall2/rule_update.lua ] && ! grep -q 'rm -rf /tmp/bak_v2ray' /usr/share/passwall2/rule_update.lua; then
        sed -i '/^update_lock:close()$/i os.execute("rm -rf /tmp/bak_v2ray")' /usr/share/passwall2/rule_update.lua
    fi
    if [ -f /usr/share/passwall2/app.sh ] && ! grep -q 'GOMEMLIMIT=' /usr/share/passwall2/app.sh; then
        sed -i '/^\. \/lib\/functions\.sh$/i export GOGC=200 GOMEMLIMIT=140MiB' /usr/share/passwall2/app.sh
        changed=1
    fi
    if [ -f /usr/share/passwall2/app.sh ] && ! grep -q 'cache-stale 3600' /usr/share/passwall2/app.sh; then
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
        ' /usr/share/passwall2/app.sh > /tmp/app.sh.patched && mv /tmp/app.sh.patched /usr/share/passwall2/app.sh && chmod 755 /usr/share/passwall2/app.sh
        changed=1
    fi
    if [ -f /usr/share/passwall2/app.sh ] && ! grep -q 'acl_enable_lease2hosts' /usr/share/passwall2/app.sh; then
        sed -i 's|^\([[:space:]]*\)\$APP_PATH/lease2hosts\.sh > /dev/null 2>&1 &$|\1[ "$(config_n_get @global[0] acl_enable 0)" = "1" ] \&\& { $APP_PATH/lease2hosts.sh > /dev/null 2>\&1 \& } # acl_enable_lease2hosts|' /usr/share/passwall2/app.sh
        changed=1
    fi
    return $changed
}

case "${1:-apply}" in
    patch)
        patch_passwall2_files
        exit $?
        ;;
    both)
        patch_passwall2_files
        apply_v6_guard
        ;;
    *)
        apply_v6_guard
        ;;
esac
