#!/usr/bin/env bats
# 20-unbound.sh: a local recursive resolver (spec §2.2, §18).

load helpers

setup() {
    common_setup
    source "$INSTALLER_DIR/lib/20-unbound.sh"
    MAILHOST_TIER=tiny
    stub dpkg-query 0 'install ok installed'
    stub service 0
    stub systemctl 0
    export MAILHOST_UNBOUND_HELPER="$STUB_DIR/unbound-helper"
    stub unbound-helper 0
    CONF="$MAILHOST_ROOT/etc/unbound/unbound.conf.d/mailhost.conf"
    RESOLVED="$MAILHOST_ROOT/etc/systemd/resolved.conf.d/mailhost.conf"
}

@test "rendered config passes unbound-checkconf" {
    command -v unbound-checkconf >/dev/null || skip "unbound not installed"
    run module_unbound
    [ "$status" -eq 0 ]
    unbound-checkconf "$CONF"
}

@test "listens on loopback only, with the tier's caches" {
    stub unbound-checkconf 0
    run module_unbound
    [ "$status" -eq 0 ]
    ifaces=$(awk '$1 == "interface:" { print $2 }' "$CONF" | sort -u | tr '\n' ' ')
    [ "$ifaces" = "127.0.0.1 " ] || [ "$ifaces" = "127.0.0.1 ::1 " ]
    [ "$(awk '$1 == "access-control:" { print $2, $3 }' "$CONF" | tr '\n' ' ')" = "127.0.0.0/8 allow ::1/128 allow " ]
    grep -qx '    msg-cache-size: 8m' "$CONF"
    grep -qx '    rrset-cache-size: 16m' "$CONF"
    grep -qx '    num-threads: 1' "$CONF"
}

@test "resolved drop-in only with systemd" {
    stub unbound-checkconf 0
    run module_unbound
    [ ! -e "$RESOLVED" ]
    mkdir -p "$MAILHOST_SYSTEMD_DIR"
    run module_unbound
    [ "$status" -eq 0 ]
    grep -qx 'DNS=127.0.0.1' "$RESOLVED"
    grep -qx 'Domains=~.' "$RESOLVED"
    grep -q 'systemctl restart systemd-resolved' "$STUB_LOG"
}

@test "an invalid config stops before anything is installed" {
    stub unbound-checkconf 1 'syntax error'
    run module_unbound
    [ "$status" -eq 1 ]
    [ ! -e "$CONF" ]
}

@test "installs the root trust anchor data and creates root.key when it is missing" {
    stub unbound-checkconf 0
    run module_unbound
    [ "$status" -eq 0 ]
    grep -q 'dpkg-query .*dns-root-data' "$STUB_LOG"
    grep -qx 'unbound-helper root_trust_anchor_update' "$STUB_LOG"
    : >"$STUB_LOG"
    mkdir -p "$MAILHOST_ROOT/var/lib/unbound"
    echo key >"$MAILHOST_ROOT/var/lib/unbound/root.key"
    run module_unbound
    ! grep -q 'unbound-helper' "$STUB_LOG" || false
}
