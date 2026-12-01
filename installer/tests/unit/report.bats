#!/usr/bin/env bats
# 99-report.sh: /root/mailhost-install-report.txt with the tier, versions, service states,
# listening sockets and the DNS records to publish (spec §10, §18).

load helpers

setup() {
    common_setup
    source "$INSTALLER_DIR/lib/30-mariadb.sh"
    source "$INSTALLER_DIR/lib/99-report.sh"
    MAIL_HOST=mail.example.com
    PRIMARY_DOMAIN=example.com
    MAILHOST_TIER=small
    MAILHOST_PUBLIC_IP=203.0.113.10
    mkdir -p "$MAILHOST_ROOT/etc/mailhost"
    printf 'DB_NAME=mailhost\nDB_PASS_ADMIN=%s\nDB_PASS_MAIL_RO=%s\n' \
        "$(printf 'a%.0s' {1..48})" "$(printf 'b%.0s' {1..48})" >"$MAILHOST_ROOT/etc/mailhost/db.env"
    printf '%s\n' "$(printf 'r%.0s' {1..48})" >"$MAILHOST_ROOT/etc/mailhost/redis.pass"
    stub mysql 0 $'example.com\nexample.org'
    stub ss 0 'LISTEN 0 100 0.0.0.0:25 0.0.0.0:*'
    stub_script service 'exit 0'
    stub postconf 0 '3.8.6'
    stub dovecot 0 '2.3.21 (47349e2482)'
    stub mariadb 0 'mariadb  Ver 15.1 Distrib 10.11.8-MariaDB'
    stub redis-server 0 'Redis server v=7.0.15'
    stub unbound 0 $'Version 1.19.2\nConfigure line: x'
    stub_script nginx 'echo "nginx version: nginx/1.24.0" >&2'
    stub certbot 0 'certbot 2.9.0'
    R="$MAILHOST_ROOT/root/mailhost-install-report.txt"
}

@test "report lists MX, SPF and DMARC for each domain" {
    run module_report
    [ "$status" -eq 0 ]
    for d in example.com example.org; do
        grep -qx "$d. MX 10 mail.example.com." "$R"
        grep -qx "$d. TXT \"v=spf1 mx -all\"" "$R"
        grep -qx "_dmarc.$d. TXT \"v=DMARC1; p=quarantine; rua=mailto:dmarc-reports@example.com\"" "$R"
    done
    grep -qx 'DKIM: added in step 3' "$R"
    grep -qx '203.0.113.10 PTR mail.example.com.' "$R"
    grep -q 'SELECT name FROM v_domains' "$STUB_LOG"
}

@test "report shows versions, service states and listening sockets" {
    stub_script service '[ "$1" = nginx ] && exit 3; exit 0'
    run module_report
    [ "$status" -eq 0 ]
    grep -qx 'postfix: 3.8.6' "$R"
    grep -qx 'dovecot: 2.3.21 (47349e2482)' "$R"
    grep -qx 'unbound: Version 1.19.2' "$R"
    grep -qx 'nginx: nginx version: nginx/1.24.0' "$R"
    grep -qx 'postsrsd: active' "$R"
    grep -qx 'redis-server: active' "$R"
    grep -qx 'nginx: inactive' "$R"
    grep -qx 'LISTEN 0 100 0.0.0.0:25 0.0.0.0:\*' "$R"
}

@test "report contains no secret" {
    run module_report
    [ "$status" -eq 0 ]
    while IFS='=' read -r _ v; do
        [ -n "$v" ] && ! grep -qF "$v" "$R"
    done <"$MAILHOST_ROOT/etc/mailhost/db.env"
    ! grep -qF "$(cat "$MAILHOST_ROOT/etc/mailhost/redis.pass")" "$R" || false
    [[ "$output" != *"$(printf 'a%.0s' {1..48})"* ]]
}

@test "report is 0600" {
    run module_report
    [ "$status" -eq 0 ]
    [ "$(stat -c %a "$R")" = 600 ]
    # a second run rewrites it in place and never prints changed/reloaded/restarted (C24)
    run module_report
    [ "$(stat -c %a "$R")" = 600 ]
    ! grep -qE '^(changed|reloaded|restarted)' <<<"$output" || false
}

@test "report shows the tier, and the reduced-protection line only for tiny" {
    run module_report
    grep -qx 'Tier: small' "$R"
    ! grep -q 'Reduced protection' "$R" || false
    MAILHOST_TIER=tiny
    run module_report
    grep -qx 'Tier: tiny' "$R"
    grep -qx 'Reduced protection: no virus scanning (spec §18)' "$R"
}
