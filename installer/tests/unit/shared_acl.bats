#!/usr/bin/env bats
# mailhost-shared-acl-sync: dovecot-acl files in shared mailboxes, from v_shared_acl rows
# (spec §17.8). The tests drive the core functions with tab-separated rows.

load helpers

setup() {
    common_setup
    # shellcheck source=../../bin/mailhost-shared-acl-sync
    source "$INSTALLER_DIR/bin/mailhost-shared-acl-sync"
    V="$BATS_TEST_TMPDIR/vmail"
    S="$V/example.test/support"
    mkdir -p "$S"/{cur,new,tmp} "$S/.Sent" "$S/.Projects.2026" "$V/example.test/alice/.Sent"
    T=$'\t'
    BOTH="example.test/support/${T}carol@example.test${T}lrwstie
example.test/support/${T}alice@example.test${T}lrwstie"
}

acl_dirs() { printf '%s\n' "$S" "$S/.Sent" "$S/.Projects.2026"; }

# inode and full mtime of every acl file, to prove a run did not rewrite them
acl_stamps() { local d; for d in $(acl_dirs); do stat -c '%i %y' "$d/dovecot-acl"; done; }

@test "writes INBOX and every subfolder" {
    run acl_sync_from_rows "$V" <<<"$BOTH"
    [ "$status" -eq 0 ]
    for d in $(acl_dirs); do
        [ "$(cat "$d/dovecot-acl")" = $'user=alice@example.test lrwstie\nuser=carol@example.test lrwstie' ]
        [ "$(stat -c %a "$d/dovecot-acl")" = 600 ]
        grep -qx "changed $d/dovecot-acl" <<<"$output"
    done
    [ "$(grep -c '^changed ' <<<"$output")" -eq 3 ]
    [ ! -e "$S/cur/dovecot-acl" ]
    [ ! -e "$S/new/dovecot-acl" ]
    [ -z "$(find "$S" -name 'dovecot-acl.*')" ]
}

@test "removes a member no longer listed" {
    acl_sync_from_rows "$V" <<<"$BOTH" >/dev/null
    run acl_sync_from_rows "$V" <<<"example.test/support/${T}carol@example.test${T}lrwstie"
    [ "$status" -eq 0 ]
    for d in $(acl_dirs); do
        [ "$(cat "$d/dovecot-acl")" = 'user=carol@example.test lrwstie' ]
    done
    [ "$(grep -c '^changed ' <<<"$output")" -eq 3 ]
}

@test "leaves files outside shared maildirs alone" {
    echo keep >"$V/example.test/alice/dovecot-acl"
    echo uidlist >"$S/dovecot-uidlist"
    run acl_sync_from_rows "$V" <<<"$BOTH"
    [ "$status" -eq 0 ]
    [ "$(cat "$V/example.test/alice/dovecot-acl")" = keep ]
    [ ! -e "$V/example.test/alice/.Sent/dovecot-acl" ]
    [ "$(cat "$S/dovecot-uidlist")" = uidlist ]
}

@test "second run changes nothing" {
    acl_sync_from_rows "$V" <<<"$BOTH" >/dev/null
    before=$(acl_stamps)
    run acl_sync_from_rows "$V" <<<"$BOTH"
    [ "$status" -eq 0 ]
    [ -z "$output" ]
    [ "$(acl_stamps)" = "$before" ]
}

@test "refuses a maildir with .. or a leading /" {
    mkdir -p "$BATS_TEST_TMPDIR/etc" "$V/etc/x"
    run acl_sync_from_rows "$V" <<<"../etc/${T}alice@example.test${T}lrwstie
/etc/x/${T}alice@example.test${T}lrwstie
example.test/../${T}alice@example.test${T}lrwstie
example.test/support/${T}alice@example.test${T}lrwstie"
    [ "$status" -eq 2 ]
    [ "$(grep -c '^refusing ' <<<"$output")" -eq 3 ]
    [ ! -e "$BATS_TEST_TMPDIR/etc/dovecot-acl" ]
    [ ! -e "$V/etc/x/dovecot-acl" ]
    [ ! -e "$V/dovecot-acl" ]
    [ ! -e "$V/example.test/dovecot-acl" ]
    # the valid row is still applied
    [ "$(cat "$S/dovecot-acl")" = 'user=alice@example.test lrwstie' ]
}

@test "refuses a member or rights value that is not plain" {
    run acl_sync_from_rows "$V" <<<"example.test/support/${T}alice@example.test owner${T}lrwstie
example.test/support/${T}carol@example.test${T}lrwstie a"
    [ "$status" -eq 2 ]
    [ "$(grep -c '^refusing ' <<<"$output")" -eq 2 ]
    [ ! -e "$S/dovecot-acl" ]
}

@test "a shared mailbox with no members gets empty acl files" {
    acl_sync_from_rows "$V" <<<"$BOTH" >/dev/null
    run acl_sync_from_rows "$V" <<<"example.test/support/${T}${T}"
    [ "$status" -eq 0 ]
    for d in $(acl_dirs); do
        [ -f "$d/dovecot-acl" ]
        [ ! -s "$d/dovecot-acl" ]
    done
    [ "$(grep -c '^changed ' <<<"$output")" -eq 3 ]
}

@test "skips a shared maildir that does not exist yet" {
    run acl_sync_from_rows "$V" <<<"example.test/newbox/${T}alice@example.test${T}lrwstie"
    [ "$status" -eq 0 ]
    [ -z "$output" ]
    [ ! -e "$V/example.test/newbox" ]
}

@test "never follows a symlinked folder" {
    mkdir -p "$BATS_TEST_TMPDIR/outside"
    ln -s "$BATS_TEST_TMPDIR/outside" "$S/.Evil"
    run acl_sync_from_rows "$V" <<<"$BOTH"
    [ "$status" -eq 0 ]
    [ ! -e "$BATS_TEST_TMPDIR/outside/dovecot-acl" ]
}

@test "a symlinked dovecot-acl file is replaced, never followed" {
    mkdir -p "$BATS_TEST_TMPDIR/target"
    ln -s "$BATS_TEST_TMPDIR/target" "$S/.Sent/dovecot-acl"
    run acl_sync_from_rows "$V" <<<"$BOTH"
    [ "$status" -eq 0 ]
    [ -z "$(ls -A "$BATS_TEST_TMPDIR/target")" ]
    [ -f "$S/.Sent/dovecot-acl" ] && [ ! -L "$S/.Sent/dovecot-acl" ]
}

@test "a changed maildir drops its stale dovecot-acl-list" {
    echo stale >"$S/dovecot-acl-list"
    acl_sync_from_rows "$V" <<<"$BOTH" >/dev/null
    [ ! -e "$S/dovecot-acl-list" ]
    echo rebuilt >"$S/dovecot-acl-list"
    acl_sync_from_rows "$V" <<<"$BOTH" >/dev/null
    [ "$(cat "$S/dovecot-acl-list")" = rebuilt ]
}

# ---- the shared list: doveadm acl recalc for each shared mailbox whose files changed ----

@test "a changed maildir is queued for doveadm acl recalc" {
    st="$BATS_TEST_TMPDIR/state"
    acl_sync_from_rows "$V" "$st" <<<"$BOTH" >/dev/null
    [ -e "$st/support@example.test" ]
    rm "$st/support@example.test"
    touch "$st/.initialized"
    acl_sync_from_rows "$V" "$st" <<<"$BOTH" >/dev/null
    [ ! -e "$st/support@example.test" ]
}

@test "a fresh state dir queues every shared mailbox, changed or not" {
    acl_sync_from_rows "$V" <<<"$BOTH" >/dev/null
    st="$BATS_TEST_TMPDIR/state"
    run acl_sync_from_rows "$V" "$st" <<<"$BOTH"
    [ -z "$output" ]
    [ -e "$st/support@example.test" ]
}

@test "with state '-' the recalc queue goes to stdout" {
    run acl_sync_from_rows "$V" - <<<"$BOTH"
    [ "$status" -eq 0 ]
    grep -qx 'queue support@example.test' <<<"$output"
    ACL_QUEUE_ALL=1 run acl_sync_from_rows "$V" - <<<"$BOTH"
    ! grep -q '^changed' <<<"$output" || false
    grep -qx 'queue support@example.test' <<<"$output"
    ACL_QUEUE_ALL=0 run acl_sync_from_rows "$V" - <<<"$BOTH"
    [ -z "$output" ]
}

@test "recalc clears its marker on success and keeps it on failure" {
    st="$BATS_TEST_TMPDIR/state"
    mkdir -p "$st"
    touch "$st/support@example.test"
    stub doveadm 75
    run acl_recalc_pending "$st"
    [ "$status" -eq 1 ]
    [ -e "$st/support@example.test" ]
    grep -qx 'doveadm acl recalc -u support@example.test' "$STUB_LOG"
    [ ! -e "$st/.initialized" ]
    stub doveadm 0
    run acl_recalc_pending "$st"
    [ "$status" -eq 0 ]
    [ ! -e "$st/support@example.test" ]
    [ -e "$st/.initialized" ]
}

@test "recalc drops the marker of a user Dovecot does not know" {
    st="$BATS_TEST_TMPDIR/state"
    mkdir -p "$st"
    touch "$st/support@example.test" "$st/not an address"
    stub doveadm 67
    run acl_recalc_pending "$st"
    [ "$status" -eq 0 ]
    [ ! -e "$st/support@example.test" ]
    [[ "$output" == *support@example.test* ]]
    [ "$(grep -c '^doveadm ' "$STUB_LOG")" -eq 1 ]
}

@test "a maildir that is no longer shared loses its acl files and is queued" {
    st="$BATS_TEST_TMPDIR/state"
    acl_sync_from_rows "$V" "$st" <<<"$BOTH" >/dev/null
    acl_save_maildirs "$st" <<<"$BOTH"
    rm -f "$st/support@example.test"
    echo '../evil/' >>"$st/shared-maildirs"
    removed=$(acl_removed_maildirs "$st" <<<"")
    [ "$removed" = "example.test/support/" ]
    [ -z "$(acl_removed_maildirs "$st" <<<"$BOTH")" ]
    run acl_remove_maildirs "$V" "$st" "$removed"
    [ "$status" -eq 0 ]
    for d in $(acl_dirs); do
        [ ! -e "$d/dovecot-acl" ]
        grep -qx "removed $d/dovecot-acl" <<<"$output"
    done
    [ -e "$st/support@example.test" ]
}

@test "main writes the files as vmail and runs the recalc itself" {
    ((EUID == 0)) || skip "main needs root"
    st="$BATS_TEST_TMPDIR/state"
    mkdir -p "$MAILHOST_ROOT/etc/mailhost"
    printf 'DB_NAME=mailhost\n' >"$MAILHOST_ROOT/etc/mailhost/db.env"
    stub mysql 0 "$BOTH"
    stub getent 0 'vmail:x:5000:5000::/var/vmail:/usr/sbin/nologin'
    stub_script setpriv 'shift 4; exec "$@"'
    stub doveadm 0
    run main --vmail-root "$V" --state-dir "$st"
    [ "$status" -eq 0 ]
    grep -q '^setpriv --reuid=vmail --regid=vmail --clear-groups -- ' "$STUB_LOG"
    grep -qx "changed $S/dovecot-acl" <<<"$output"
    grep -qx 'doveadm acl recalc -u support@example.test' "$STUB_LOG"
    [ -e "$st/.initialized" ]
    grep -qx 'example.test/support/' "$st/shared-maildirs"
    [ ! -e "$st/support@example.test" ]
}

@test "a failed write is an error, not 'unchanged'" {
    stub mktemp 1
    run acl_sync_from_rows "$V" <<<"$BOTH"
    [ "$status" -ne 0 ]
}
