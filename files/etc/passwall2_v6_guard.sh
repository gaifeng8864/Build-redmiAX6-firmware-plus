#!/bin/sh
# PassWall2 方案B(ULA+NAT6) 海外IPv6字面量防泄露守卫 + 海外QUIC(<1ms拒绝) + 刷机恢复自愈脚本
apply_v6_guard() {
    nft list table inet passwall2 >/dev/null 2>&1 || return 0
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
