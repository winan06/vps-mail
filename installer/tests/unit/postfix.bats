#!/usr/bin/env bats
# 50-postfix.sh: Postfix with live MySQL maps, postscreen, submission and SRS (spec §6, plan
# Task 8). The postconf-backed tests skip when Postfix is not installed.

load helpers

setup() {
    command -v postconf >/dev/null || skip "postfix not installed"
    common_setup
    source "$INSTALLER_DIR/lib/30-mariadb.sh"
    source "$INSTALLER_DIR/lib/50-postfix.sh"
    MAIL_HOST=mail.example.com
    ADMIN_EMAIL=admin@example.com
    MAILHOST_TIER=tiny
    PF="$MAILHOST_ROOT/etc/postfix"
    mkdir -p "$MAILHOST_ROOT/etc/mailhost"
    printf 'DB_NAME=mailhost\nDB_PASS_MAIL_RO=%s\n' "$(printf 'c%.0s' {1..48})" >"$MAILHOST_ROOT/etc/mailhost/db.env"
    stub dpkg-query 0 'install ok installed'
    stub debconf-set-selections 0
    stub mysql 0 '25'
    stub postfix 0
    stub newaliases 0
    stub service 0
}

# chk: a copy of the installed config whose map paths point at the installed maps.
chk() {
    CHK="$BATS_TEST_TMPDIR/chk"
    rm -rf "$CHK"
    mkdir -p "$CHK"
    cp "$PF/main.cf" "$PF/master.cf" "$CHK/"
    sed -i "s#/etc/postfix/sql/#$PF/sql/#g" "$CHK/main.cf"
}
pc() { postconf -c "$CHK" "$@"; }

@test "main.cf parses without warnings" {
    run module_postfix
    [ "$status" -eq 0 ]
    chk
    [ -z "$(pc -n 2>&1 >/dev/null)" ]
}

@test "every mysql map goes through proxy:" {
    module_postfix >/dev/null
    chk
    [ -z "$(pc -n | grep -oE '(^|[ ,=])mysql:' || true)" ]
    [ "$(pc -n | grep -c 'proxy:mysql:')" -ge 7 ]
}

@test "recipient_delimiter is empty" {
    module_postfix >/dev/null
    chk
    [ -z "$(pc -h recipient_delimiter)" ]
}

@test "port 25: no SASL, relay only via reject_unauth_destination" {
    module_postfix >/dev/null
    chk
    [ "$(pc -h smtpd_sasl_auth_enable)" = no ]
    [ "$(pc -h smtpd_relay_restrictions)" = reject_unauth_destination ]
    [ "$(pc -h smtpd_tls_auth_only)" = yes ]
    [ "$(pc -P smtp/inet/smtpd_sasl_auth_enable 2>/dev/null)" = "" ]
}

@test "587 and 465 require TLS and SASL" {
    module_postfix >/dev/null
    chk
    [ "$(pc -Ph submission/inet/smtpd_tls_security_level)" = encrypt ]
    [ "$(pc -Ph submission/inet/smtpd_sasl_auth_enable)" = yes ]
    [ "$(pc -Ph smtps/inet/smtpd_tls_wrappermode)" = yes ]
    [ "$(pc -Ph smtps/inet/smtpd_sasl_auth_enable)" = yes ]
    [[ "$(pc -Ph submission/inet/smtpd_sender_restrictions)" == *reject_sender_login_mismatch* ]]
    [ "$(pc -Ph submission/inet/smtpd_relay_restrictions)" = "permit_sasl_authenticated,reject" ]
}

@test "rejected recipients are checked before unlisted recipients" {
    module_postfix >/dev/null
    chk
    r=$(pc -h smtpd_recipient_restrictions)
    [[ "$r" == *rejected_recipients.cf*reject_unlisted_recipient*quota-status* ]]
}

@test "hosted sender check matches exact domains only" {
    module_postfix >/dev/null
    chk
    [[ "$(pc -h parent_domain_matches_subdomains)" != *smtpd_access_maps* ]]
    [[ "$(pc -h smtpd_sender_restrictions)" == *hosted_sender.cf* ]]
}

@test "sql maps are 0640 and hold the mail_ro password" {
    module_postfix >/dev/null
    for m in domains mailboxes aliases sender_login rejected_recipients hosted_sender srs_skip; do
        [ "$(stat -c %a "$PF/sql/$m.cf")" = 640 ]
        grep -qx "password = $(printf 'c%.0s' {1..48})" "$PF/sql/$m.cf"
        grep -qx 'hosts = unix:/run/mysqld/mysqld.sock' "$PF/sql/$m.cf"
        grep -qx 'user = mail_ro' "$PF/sql/$m.cf"
    done
    grep -qx "query = SELECT '%s' FROM v_domains WHERE name = '%d'" "$PF/sql/srs_skip.cf"
}

@test "message size, process limit, postscreen and SRS settings" {
    stub mysql 0 '30'
    module_postfix >/dev/null
    chk
    [ "$(pc -h message_size_limit)" = 31457280 ]
    [ "$(pc -h default_process_limit)" = 20 ]
    [ "$(pc -h postscreen_dnsbl_sites)" = 'zen.spamhaus.org=127.0.0.[2..11]' ]
    [ "$(pc -h sender_canonical_maps)" = 'proxy:mysql:'"$PF"'/sql/srs_skip.cf, tcp:127.0.0.1:10001' ]
    [ "$(pc -h recipient_canonical_maps)" = tcp:127.0.0.1:10002 ]
    [[ "$(pc -h local_recipient_maps)" == *tcp:127.0.0.1:10002* ]]
    [ "$(pc -h myhostname)" = mail.example.com ]
}

@test "a local override wins without duplicate-key warnings" {
    mkdir -p "$MAILHOST_ROOT/etc/mailhost/local"
    printf 'smtpd_banner = $myhostname hello\nmessage_size_limit = 1000\n' >"$MAILHOST_ROOT/etc/mailhost/local/postfix-main.cf"
    run module_postfix
    [ "$status" -eq 0 ]
    chk
    [ -z "$(pc -n 2>&1 >/dev/null)" ]
    [ "$(pc -h smtpd_banner)" = '$myhostname hello' ]
    [ "$(pc -h message_size_limit)" = 1000 ]
}

@test "a failed postfix check restores the old files" {
    mkdir -p "$PF"
    echo 'old = 1' >"$PF/main.cf"
    stub_script postfix '[ "$1" = check ] && exit 1; exit 0'
    run module_postfix
    [ "$status" -eq 1 ]
    [ "$(cat "$PF/main.cf")" = 'old = 1' ]
}

@test "aliases send root to ADMIN_EMAIL; newaliases and restarts only on change" {
    run module_postfix
    grep -qx 'root: admin@example.com' "$MAILHOST_ROOT/etc/aliases"
    grep -qx 'SRS_DOMAIN=mail.example.com' "$MAILHOST_ROOT/etc/default/postsrsd"
    grep -q '^newaliases' "$STUB_LOG"
    : >"$STUB_LOG"
    run module_postfix
    [ "$status" -eq 0 ]
    ! grep -qE '^newaliases|restart|reload' "$STUB_LOG" || false
    ! grep -q '^changed' <<<"$output" || false
}

@test "outbound SMTP prefers IPv4 (no IPv6 PTR or SPF needed)" {
    module_postfix >/dev/null
    chk
    [ "$(pc -h smtp_address_preference)" = ipv4 ]
}
