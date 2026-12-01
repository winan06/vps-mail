#!/usr/bin/env bats
# 60-dovecot.sh: Dovecot with app-password passdbs, LMTP, SASL for Postfix, quota (Task 9),
# locked-down Pigeonhole (Task 10) and shared mailboxes (Task 11). doveconf-backed tests skip
# when Dovecot is not installed.

load helpers

setup() {
    command -v doveconf >/dev/null || skip "dovecot not installed"
    common_setup
    source "$INSTALLER_DIR/lib/05-tls-bootstrap.sh"
    source "$INSTALLER_DIR/lib/30-mariadb.sh"
    source "$INSTALLER_DIR/lib/60-dovecot.sh"
    MAIL_HOST=mail.example.com
    PRIMARY_DOMAIN=example.com
    MAILHOST_TIER=tiny
    mkdir -p "$MAILHOST_ROOT/etc/mailhost"
    printf 'DB_NAME=mailhost\nDB_PASS_MAIL_RO=%s\n' "$(printf 'c%.0s' {1..48})" >"$MAILHOST_ROOT/etc/mailhost/db.env"
    module_tls_bootstrap >/dev/null
    stub dpkg-query 0 'install ok installed'
    stub service 0
    stub_script getent '[ "$1" = passwd ] && echo "vmail:x:5000:5000::/var/vmail:/usr/sbin/nologin"; [ "$1" = group ] && echo "vmail:x:5000:"; exit 0'
    stub_script id 'echo 5000'
    DC="$MAILHOST_ROOT/etc/dovecot"
}

# dn ARGS...: doveconf on a copy of the installed config with its paths under MAILHOST_ROOT.
dn() {
    local c="$BATS_TEST_TMPDIR/dchk"
    rm -rf "$c"
    mkdir -p "$c"
    cp -r "$DC/." "$c/"
    sed -i "s#/etc/dovecot/mailhost-sql/#$c/mailhost-sql/#g; s#/etc/mailhost/#$MAILHOST_ROOT/etc/mailhost/#g" "$c/dovecot.conf"
    doveconf -c "$c/dovecot.conf" "$@"
}

# block NAME: the body of the top-level block "NAME {" in the installed dovecot.conf.
block() { awk -v n="$1 {" '$0 == n { on = 1; next } on && /^}/ { exit } on' "$DC/dovecot.conf"; }

@test "dovecot.conf passes doveconf without warnings" {
    run module_dovecot
    [ "$status" -eq 0 ]
    [ -z "$(dn -n 2>&1 >/dev/null)" ]
}

@test "no plaintext listener and TLS required" {
    module_dovecot >/dev/null
    [ "$(dn -h protocols)" = "imap lmtp" ]
    [ "$(dn -h ssl)" = required ]
    [ "$(dn -h disable_plaintext_auth)" = yes ]
    [ "$(dn -h ssl_min_protocol)" = TLSv1.2 ]
    s=$(block 'service imap-login')
    [[ "$s" == *$'inet_listener imap {\n    port = 0'* ]]
    [[ "$s" == *$'inet_listener imaps {\n    port = 993'* ]]
}

@test "ten app passdbs then v_auth; failure continues; internal failure stops" {
    module_dovecot >/dev/null
    args=$(awk '/^passdb \{/ { on = 1 } on && /args =/ { print $3 } on && /^}/ { on = 0 }' "$DC/dovecot.conf" | xargs -n1 basename | tr '\n' ' ')
    [ "$args" = "app-0.conf.ext app-1.conf.ext app-2.conf.ext app-3.conf.ext app-4.conf.ext app-5.conf.ext app-6.conf.ext app-7.conf.ext app-8.conf.ext app-9.conf.ext main.conf.ext " ]
    [ "$(grep -c '^  result_failure = continue$' "$DC/dovecot.conf")" -eq 10 ]
    [ "$(grep -c '^  result_internalfail = return-fail$' "$DC/dovecot.conf")" -eq 10 ]
}

@test "no PAM or passwd passdb" {
    module_dovecot >/dev/null
    out=$(dn -n)
    ! grep -qE 'driver = (pam|passwd|shadow)' <<<"$out" || false
}

@test "recipient_delimiter is empty" {
    module_dovecot >/dev/null
    [ -z "$(dn -h recipient_delimiter)" ]
}

@test "app sql files differ only in OFFSET 0..9" {
    module_dovecot >/dev/null
    for k in 1 2 3 4 5 6 7 8 9; do
        diff <(sed "s/OFFSET 0$/OFFSET X/; s/number 0 /number X /" "$DC/mailhost-sql/app-0.conf.ext") \
            <(sed "s/OFFSET $k$/OFFSET X/; s/number $k /number X /" "$DC/mailhost-sql/app-$k.conf.ext")
    done
    grep -q "ORDER BY app_password_id LIMIT 1 OFFSET 9$" "$DC/mailhost-sql/app-9.conf.ext"
}

@test "sql files are 0640 with the mail_ro password, ARGON2ID and the userdb queries" {
    module_dovecot >/dev/null
    for f in "$DC"/mailhost-sql/*.conf.ext; do
        [ "$(stat -c %a "$f")" = 640 ]
        grep -q "user=mail_ro password=$(printf 'c%.0s' {1..48})$" "$f"
    done
    grep -qx 'default_pass_scheme = ARGON2ID' "$DC/mailhost-sql/main.conf.ext"
    grep -qx "password_query = SELECT email AS user, password FROM v_auth WHERE email = '%u'" "$DC/mailhost-sql/main.conf.ext"
    grep -q "^user_query = SELECT CONCAT('/var/vmail/', maildir) AS home, 5000 AS uid, 5000 AS gid, CONCAT('\*:storage=', quota_mb, 'M') AS quota_rule FROM v_mailboxes WHERE email = '%u'$" "$DC/mailhost-sql/userdb.conf.ext"
    grep -qx 'iterate_query = SELECT email AS user FROM v_mailboxes' "$DC/mailhost-sql/userdb.conf.ext"
}

@test "vmail is created with uid and gid 5000, without --system, and /var/vmail is 0700" {
    stub getent 2
    stub groupadd 0
    stub useradd 0
    run module_dovecot
    [ "$status" -eq 0 ]
    grep -qx 'groupadd -g 5000 vmail' "$STUB_LOG"
    grep -qx 'useradd -u 5000 -g vmail -d /var/vmail -M -s /usr/sbin/nologin vmail' "$STUB_LOG"
    [ "$(stat -c %a "$MAILHOST_ROOT/var/vmail")" = 700 ]
}

@test "sockets for Postfix, quota-status replies and the tier's process limits" {
    module_dovecot >/dev/null
    [[ "$(block 'service lmtp')" == *"unix_listener /var/spool/postfix/private/dovecot-lmtp {"* ]]
    [[ "$(block 'service auth')" == *"unix_listener /var/spool/postfix/private/auth {"* ]]
    [[ "$(block 'service quota-status')" == *"executable = quota-status -p postfix"* ]]
    [ "$(dn -h plugin/quota_status_overquota)" = '552 5.2.2 Mailbox is full' ]
    [[ "$(block 'service auth-worker')" == *"process_limit = 3"* ]]
    [[ "$(block 'service imap')" == *"process_limit = 50"* ]]
    [ "$(dn -h auth_cache_negative_ttl)" = 0 ]
    [ "$(dn -h mail_location)" = 'maildir:~' ]
}

@test "listens on IPv6 only where the host has it" {
    module_dovecot >/dev/null
    if [ -e /proc/net/if_inet6 ]; then [ "$(dn -h listen)" = '*, ::' ]; else [ "$(dn -h listen)" = '*' ]; fi
}

@test "an invalid config stops before anything is installed" {
    stub doveconf 1 'doveconf: Fatal: syntax error'
    run module_dovecot
    [ "$status" -eq 1 ]
    [ ! -e "$DC/dovecot.conf" ]
}

@test "a second run changes nothing and reloads nothing" {
    (module_dovecot) >/dev/null
    : >"$STUB_LOG"
    run module_dovecot
    [ "$status" -eq 0 ]
    ! grep -q '^changed' <<<"$output" || false
    ! grep -qE 'reload|restart' "$STUB_LOG" || { cat "$STUB_LOG"; false; }
}

# ---- Task 10: Pigeonhole, locked down (spec §17.3, §17.4) ----

@test "sieve plugin only for lmtp" {
    module_dovecot >/dev/null
    [[ "$(block 'protocol lmtp')" == *'mail_plugins = $mail_plugins sieve'* ]]
    [[ "$(block 'protocol imap')" != *sieve* ]]
    ! grep -qE '^mail_plugins = .*sieve' "$DC/dovecot.conf" || false
}

@test "enotify disabled and redirects capped at 0" {
    module_dovecot >/dev/null
    [ "$(dn -h plugin/sieve_extensions)" = -enotify ]
    [ "$(dn -h plugin/sieve_max_redirects)" = 0 ]
}

@test "one script file per mailbox, with its own log" {
    module_dovecot >/dev/null
    [ "$(dn -h plugin/sieve)" = 'file:~/sieve/mailhost.sieve' ]
    [ "$(dn -h plugin/sieve_user_log)" = '~/sieve/mailhost.log' ]
}

@test "vacation periods 1d / 7d / 30d, sent from the recipient" {
    module_dovecot >/dev/null
    [ "$(dn -h plugin/sieve_vacation_min_period)" = 1d ]
    [ "$(dn -h plugin/sieve_vacation_default_period)" = 7d ]
    [ "$(dn -h plugin/sieve_vacation_max_period)" = 30d ]
    [ "$(dn -h plugin/sieve_vacation_send_from_recipient)" = yes ]
}

@test "managesieve not configured" {
    module_dovecot >/dev/null
    [[ "$(dn -h protocols)" != *sieve* ]]
    ! grep -vE '^[[:space:]]*#' "$DC/dovecot.conf" | grep -q managesieve || false
}

# ---- Task 11: shared mailboxes (spec §17.8) ----

@test "acl plugin for all mail" {
    module_dovecot >/dev/null
    grep -qx 'mail_plugins = quota acl' "$DC/dovecot.conf"
}

@test "shared namespace and vfile ACLs with a 30 s cache" {
    module_dovecot >/dev/null
    ns=$(block 'namespace shared')
    grep -qx '  type = shared' <<<"$ns"
    grep -qx '  separator = /' <<<"$ns"
    grep -qx '  prefix = shared/%%u/' <<<"$ns"
    grep -qx '  location = maildir:%%h:INDEXPVT=~/shared/%%u' <<<"$ns"
    grep -qx '  subscriptions = no' <<<"$ns"
    grep -qx '  list = children' <<<"$ns"
    [ "$(dn -h plugin/acl)" = vfile ]
    [ "$(dn -h plugin/acl_shared_dict)" = proxy::acl ]
    [ "$(dn -h plugin/acl_cache_secs)" = 30 ]
}

@test "acl dict is a Dovecot-owned file behind a vmail socket" {
    module_dovecot >/dev/null
    [[ "$(block dict)" == *"acl = file:/var/lib/dovecot/db/shared-mailboxes.db"* ]]
    [ ! -e "$DC/mailhost-sql/dict-acl.conf.ext" ]
    [ "$(stat -c %a "$MAILHOST_ROOT/var/lib/dovecot/db")" = 750 ]
    s=$(block 'service dict')
    [[ "$s" == *"unix_listener dict {"* && "$s" == *"user = vmail"* && "$s" == *"group = vmail"* && "$s" == *"mode = 0660"* ]]
}

@test "sync tool installed; its timer only with systemd" {
    run module_dovecot
    [ "$status" -eq 0 ]
    [ "$(stat -c %a "$MAILHOST_ROOT/usr/local/sbin/mailhost-shared-acl-sync")" = 755 ]
    [ ! -e "$MAILHOST_ROOT/etc/systemd/system/mailhost-shared-acl-sync.timer" ]
    mkdir -p "$MAILHOST_SYSTEMD_DIR"
    stub systemctl 0
    run module_dovecot
    [ "$status" -eq 0 ]
    u="$MAILHOST_ROOT/etc/systemd/system/mailhost-shared-acl-sync"
    grep -qx 'OnCalendar=minutely' "$u.timer"
    grep -qx 'ExecStart=/usr/local/sbin/mailhost-shared-acl-sync' "$u.service"
    grep -qx 'Type=oneshot' "$u.service"
    grep -qx 'systemctl daemon-reload' "$STUB_LOG"
    grep -qx 'systemctl enable --now mailhost-shared-acl-sync.timer' "$STUB_LOG"
}

# ---- final review fixes ----

@test "owners cannot hand out rights over IMAP (no imap_acl)" {
    module_dovecot >/dev/null
    ! grep -vE '^[[:space:]]*#' "$DC/dovecot.conf" | grep -q imap_acl || false
}

@test "auth workers: process_limit is one above auth_worker_max_count" {
    module_dovecot >/dev/null
    [ "$(dn -h auth_worker_max_count)" = 2 ]
    [[ "$(block 'service auth-worker')" == *"process_limit = 3"* ]]
}
