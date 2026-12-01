#!/usr/bin/env bats
# 00-preflight.sh: checks before anything changes (spec §10) and the size tier (§18).

load helpers

setup() {
    common_setup
    source "$INSTALLER_DIR/lib/00-preflight.sh"
    MAIL_HOST=mail.example.com
    INSTALL_PROFILE=production
    RESOURCE_TIER=''
    MAILHOST_RETIER=0
    export MAILHOST_OS_RELEASE="$BATS_TEST_TMPDIR/os-release"
    export MAILHOST_MEMINFO="$BATS_TEST_TMPDIR/meminfo"
    TIERFILE="$MAILHOST_ROOT/etc/mailhost/tier"
    os 24.04
    mem 3880000
    stub dpkg-query 0 'install ok installed'
    stub_script dig 'case " $* " in *" -x "*) printf "%s\n" "${PTR-mail.example.com.}" ;; *) printf "%s\n" "${AREC-203.0.113.10}" ;; esac'
    stub_script ip 'case "$*" in
        *"link show wg0"*) [ -n "${NOWG-}" ] && exit 1; echo "5: wg0: <POINTOPOINT,NOARP,UP,LOWER_UP> mtu 1420 qdisc noqueue state UNKNOWN mode DEFAULT" ;;
        *addr*) echo "2: eth0    inet 203.0.113.10/24 brd 203.0.113.255 scope global eth0" ;;
    esac'
    stub timeout 0 '220 mx.google.com ESMTP'
}

os() { printf 'NAME="Ubuntu"\nID=ubuntu\nVERSION_ID="%s"\n' "$1" >"$MAILHOST_OS_RELEASE"; }
mem() { printf 'MemTotal:       %s kB\nSwapTotal:      0 kB\n' "$1" >"$MAILHOST_MEMINFO"; }

@test "os: 24.04 passes, 22.04 fails" {
    check_os
    os 22.04
    ! check_os || false
}

@test "ram: 960000 kB passes as tiny, 850000 kB fails, 3600000 kB is small" {
    mem 960000
    check_ram
    [ "$(detect_tier)" = tiny ]
    mem 850000
    ! check_ram || false
    mem 3600000
    [ "$(detect_tier)" = small ]
    mem 7400000
    [ "$(detect_tier)" = standard ]
    mem 16000000
    [ "$(detect_tier)" = large ]
}

@test "a record: local address passes, foreign address fails, no record fails" {
    check_mail_host_a
    [ "$MAILHOST_PUBLIC_IP" = 203.0.113.10 ]
    export AREC=198.51.100.1
    ! check_mail_host_a || false
    export AREC=''
    ! check_mail_host_a || false
}

@test "ptr: MAIL_HOST. passes, other name fails" {
    MAILHOST_PUBLIC_IP=203.0.113.10
    check_ptr
    export PTR=other.example.com.
    ! check_ptr || false
}

@test "outbound 25: a 220 banner passes, a timeout fails" {
    check_outbound_25
    stub timeout 124
    ! check_outbound_25 || false
}

@test "wg0: missing fails, UNKNOWN passes" {
    check_wg0
    export NOWG=1
    ! check_wg0 || false
}

@test "production: one network failure stops and lists every failure" {
    export PTR=other.example.com. NOWG=1
    run module_preflight
    [ "$status" -eq 1 ]
    [[ "$output" == *"FAIL ptr"* ]]
    [[ "$output" == *"FAIL wg0"* ]]
    [[ "$output" == *"PASS os"* ]]
    [ ! -e "$TIERFILE" ]
}

@test "test profile: network failures warn and continue" {
    export PTR=other.example.com. NOWG=1
    INSTALL_PROFILE=test
    select_tier
    run module_preflight
    [ "$status" -eq 0 ]
    [[ "$output" == *"WARN ptr"* ]]
    [[ "$output" == *"WARN wg0"* ]]
}

@test "test profile: wrong OS or too little RAM still stops" {
    INSTALL_PROFILE=test
    os 22.04
    run module_preflight
    [ "$status" -eq 1 ]
    os 24.04
    mem 850000
    run module_preflight
    [ "$status" -eq 1 ]
}

@test "preflight installs its tools" {
    stub dpkg-query 1
    stub apt-get 0
    select_tier
    run module_preflight
    grep -q '^apt-get install -y --no-install-recommends bind9-dnsutils iproute2 gettext-base$' "$STUB_LOG"
}

@test "tier: a saved tier survives bigger hardware, --retier detects again, RESOURCE_TIER wins" {
    mkdir -p "$(dirname "$TIERFILE")"
    echo tiny >"$TIERFILE"
    mem 16000000
    select_tier
    [ "$MAILHOST_TIER" = tiny ]
    MAILHOST_RETIER=1
    select_tier
    [ "$MAILHOST_TIER" = large ]
    MAILHOST_RETIER=0
    RESOURCE_TIER=small
    select_tier
    [ "$MAILHOST_TIER" = small ]
    RESOURCE_TIER=''
    echo bogus >"$TIERFILE"
    select_tier 2>/dev/null
    [ "$MAILHOST_TIER" = large ]
}

@test "the tier file is written once the checks pass, and kept on a re-run" {
    select_tier
    run module_preflight
    [ "$status" -eq 0 ]
    [ "$(cat "$TIERFILE")" = standard ]
    [[ "$output" == *"tier standard"* ]]
    run module_preflight
    [[ "$output" == *"unchanged $TIERFILE"* ]]
}
