#!/usr/bin/env bats
# lib/common.sh and the mailhost-install runner (plan Task 1).

load helpers

setup() {
    common_setup
    T="$BATS_TEST_TMPDIR/tpl"
    OUT="$BATS_TEST_TMPDIR/out"
    DEST="$MAILHOST_ROOT/etc/x.conf"
}

# ---- load_config -------------------------------------------------------------------

@test "load_config accepts the example file once its token file exists" {
    install -m 0600 /dev/null "$BATS_TEST_TMPDIR/cf.ini"
    sed "s|^CF_API_TOKEN_FILE=.*|CF_API_TOKEN_FILE=$BATS_TEST_TMPDIR/cf.ini|" "$INSTALLER_DIR/install.conf.example" >"$CONF"
    run load_config "$CONF"
    [ "$status" -eq 0 ]
}

@test "the example config is the production profile, so an unedited copy fails" {
    grep -qx 'INSTALL_PROFILE=production' "$INSTALLER_DIR/install.conf.example"
    run load_config "$INSTALLER_DIR/install.conf.example"
    [ "$status" -eq 1 ]
    [[ "$output" == *CF_API_TOKEN_FILE* ]]
}

@test "load_config rejects an unknown key" {
    printf 'FOO=1\n' >>"$CONF"
    run load_config "$CONF"
    [ "$status" -eq 1 ]
    [[ "$output" == *"unknown key FOO"* ]]
}

@test "load_config rejects a duplicate key" {
    printf 'MAIL_HOST=mail.example.org\n' >>"$CONF"
    run load_config "$CONF"
    [ "$status" -eq 1 ]
    [[ "$output" == *"duplicate key MAIL_HOST"* ]]
}

@test "load_config never executes a value" {
    sed -i 's/^MAIL_HOST=.*/MAIL_HOST=$(touch '"${BATS_TEST_TMPDIR//\//\\/}"'\/pwned)mail.example.com/' "$CONF"
    run load_config "$CONF"
    [ "$status" -eq 1 ]
    [ ! -e "$BATS_TEST_TMPDIR/pwned" ]
}

@test "load_config: MAIL_HOST must be a lowercase FQDN" {
    for bad in mail Mail.example.com mail.example.com. -mail.example.com; do
        write_conf
        sed -i "s/^MAIL_HOST=.*/MAIL_HOST=$bad/" "$CONF"
        run load_config "$CONF"
        [ "$status" -eq 1 ]
    done
}

@test "load_config: ADMIN_EMAIL must be an address" {
    sed -i 's/^ADMIN_EMAIL=.*/ADMIN_EMAIL=admin/' "$CONF"
    run load_config "$CONF"
    [ "$status" -eq 1 ]
}

@test "load_config: CF_API_TOKEN_FILE required in production, not in test" {
    run load_config "$CONF"
    [ "$status" -eq 0 ]
    sed -i 's/^INSTALL_PROFILE=.*/INSTALL_PROFILE=production/' "$CONF"
    run load_config "$CONF"
    [ "$status" -eq 1 ]
    install -m 0644 /dev/null "$BATS_TEST_TMPDIR/cf.ini"
    echo "CF_API_TOKEN_FILE=$BATS_TEST_TMPDIR/cf.ini" >>"$CONF"
    run load_config "$CONF"
    [ "$status" -eq 1 ]
    [[ "$output" == *0600* ]]
    chmod 0600 "$BATS_TEST_TMPDIR/cf.ini"
    run load_config "$CONF"
    [ "$status" -eq 0 ]
}

@test "load_config: RESOURCE_TIER must be a known tier" {
    echo 'RESOURCE_TIER=huge' >>"$CONF"
    run load_config "$CONF"
    [ "$status" -eq 1 ]
    sed -i 's/^RESOURCE_TIER=.*/RESOURCE_TIER=small/' "$CONF"
    run load_config "$CONF"
    [ "$status" -eq 0 ]
}

@test "is_test_profile follows INSTALL_PROFILE" {
    INSTALL_PROFILE=test is_test_profile
    ! INSTALL_PROFILE=production is_test_profile || false
}

# ---- render_template ---------------------------------------------------------------

@test "render_template substitutes only the listed variables" {
    printf 'a=${MAIL_HOST} b=$myhostname c=%%u d=${OTHER} e=%%%%h\n' >"$T"
    MAIL_HOST=mail.example.com OTHER=x render_template "$T" "$OUT" MAIL_HOST
    [ "$(cat "$OUT")" = 'a=mail.example.com b=$myhostname c=%u d=${OTHER} e=%%h' ]
}

@test "render_template dies on an empty listed variable" {
    printf 'a=${EMPTYVAR}\n' >"$T"
    EMPTYVAR='' run render_template "$T" "$OUT" EMPTYVAR
    [ "$status" -eq 1 ]
}

@test "render_template never puts a value on a command line" {
    printf 'p=${SECRETVAL}\n' >"$T"
    stub_script envsubst 'exec /usr/bin/envsubst "$@"'
    SECRETVAL=topsecret123 render_template "$T" "$OUT" SECRETVAL
    [ "$(cat "$OUT")" = 'p=topsecret123' ]
    ! grep -q topsecret123 "$STUB_LOG" || false
}

# ---- install_file ------------------------------------------------------------------

@test "install_file: identical content is unchanged and makes no backup" {
    mkdir -p "$(dirname "$DEST")"
    echo same >"$DEST"
    chmod 0644 "$DEST"
    echo same >"$OUT"
    run install_file "$OUT" "$DEST" 0644 root:root
    [ "$status" -eq 0 ]
    [ "$output" = "unchanged $DEST" ]
    [ ! -e "$MAILHOST_BACKUP_ROOT" ]
}

@test "install_file: changed content is backed up, swapped, and recorded" {
    mkdir -p "$(dirname "$DEST")"
    echo old >"$DEST"
    echo new >"$OUT"
    install_file "$OUT" "$DEST" 0640 root:root >"$BATS_TEST_TMPDIR/o"
    [ "$(cat "$BATS_TEST_TMPDIR/o")" = "changed $DEST" ]
    [ "$(cat "$DEST")" = new ]
    [ "$(stat -c %a "$DEST")" = 640 ]
    [ "$(cat "$MAILHOST_BACKUP_ROOT/$RUN_ID$DEST")" = old ]
    file_changed "$DEST"
    [ -z "$(find "$(dirname "$DEST")" -name '.mailhost.*')" ]
}

@test "install_file: a new file is created with its mode, and a wrong mode alone is a change" {
    echo x >"$OUT"
    install_file "$OUT" "$DEST" 0600 root:root >/dev/null
    [ "$(stat -c %a "$DEST")" = 600 ]
    [ ! -e "$MAILHOST_BACKUP_ROOT" ]
    chmod 0644 "$DEST"
    run install_file "$OUT" "$DEST" 0600 root:root
    [ "$output" = "changed $DEST" ]
}

@test "restore_backup puts the old file back, or removes a new one" {
    mkdir -p "$(dirname "$DEST")"
    echo old >"$DEST"
    echo new >"$OUT"
    install_file "$OUT" "$DEST" 0644 root:root >/dev/null
    restore_backup "$DEST"
    [ "$(cat "$DEST")" = old ]
    install_file "$OUT" "$DEST.new" 0644 root:root >/dev/null
    restore_backup "$DEST.new"
    [ ! -e "$DEST.new" ]
}

# ---- secrets, packages, services ---------------------------------------------------

@test "ensure_secret keeps an existing secret" {
    f="$MAILHOST_ROOT/etc/mailhost/s.pass"
    ensure_secret "$f" >/dev/null
    [ "$(stat -c %a "$f")" = 600 ]
    [[ "$(secret_value "$f")" =~ ^[0-9a-f]{48}$ ]]
    before=$(sha256sum "$f")
    run ensure_secret "$f"
    [ -z "$output" ]
    [ "$(sha256sum "$f")" = "$before" ]
}

@test "pkg_install calls apt-get only for missing packages" {
    stub dpkg-query 0 'install ok installed'
    stub apt-get 0
    pkg_install postfix dovecot-core
    ! grep -q '^apt-get' "$STUB_LOG" || false
    stub dpkg-query 1
    pkg_install postfix >/dev/null
    grep -q '^apt-get install -y --no-install-recommends postfix$' "$STUB_LOG"
}

@test "svc_reload falls back to service without systemd" {
    stub service 0
    run svc_reload postfix
    [ "$output" = "reloaded postfix" ]
    grep -qx 'service postfix reload' "$STUB_LOG"
    mkdir -p "$MAILHOST_SYSTEMD_DIR"
    stub systemctl 0
    svc_reload postfix >/dev/null
    grep -qx 'systemctl reload postfix' "$STUB_LOG"
}

@test "svc_apply starts a stopped service, reloads only on change" {
    stub_script service '[ "$2" = status ] && exit 3; exit 0'
    run svc_apply postfix "$DEST"
    [ "$output" = "started postfix" ]
    stub service 0
    : >"$STUB_LOG"
    run svc_apply postfix "$DEST"
    [ -z "$output" ]
    ! grep -q reload "$STUB_LOG" || false
    MAILHOST_CHANGED=("$DEST")
    run svc_apply postfix "$DEST"
    [ "$output" = "reloaded postfix" ]
}

# ---- tiers and staging -------------------------------------------------------------

@test "tiers.conf has five columns and exactly the step 2 keys" {
    run awk '!/^[[:space:]]*(#|$)/ && NF != 5' "$INSTALLER_DIR/tiers.conf"
    [ -z "$output" ]
    keys=$(awk '!/^[[:space:]]*(#|$)/ { print $1 }' "$INSTALLER_DIR/tiers.conf" | sort | tr '\n' ' ')
    [ "$keys" = "dovecot_auth_workers dovecot_imap_process_limit mariadb_innodb_buffer_pool mariadb_max_connections postfix_process_limit redis_maxmemory swap_min_mb unbound_msg_cache unbound_rrset_cache unbound_threads " ]
}

@test "tier_value reads the column of the selected tier" {
    MAILHOST_TIER=tiny
    [ "$(tier_value swap_min_mb)" = 2048 ]
    [ "$(tier_value redis_maxmemory)" = 64mb ]
    MAILHOST_TIER=large
    [ "$(tier_value mariadb_innodb_buffer_pool)" = 1G ]
    run tier_value no_such_key
    [ "$status" -eq 1 ]
}

@test "staging_dir makes a 0700 dir inside the stage root" {
    d=$(staging_dir)
    [ -d "$d" ]
    [ "$(dirname "$d")" = "$MAILHOST_STAGE_ROOT" ]
    [ "$(stat -c %a "$d")" = 700 ]
}

# ---- runner ------------------------------------------------------------------------

@test "mailhost-install requires --config" {
    run "$INSTALLER_DIR/mailhost-install"
    [ "$status" -eq 1 ]
    [[ "$output" == *"--config"* ]]
}

@test "the runner keeps stage dirs in one 0700 root and removes it on exit" {
    ((EUID == 0)) || skip "the runner needs root"
    fake="$BATS_TEST_TMPDIR/fake"
    mkdir -p "$fake/lib" "$BATS_TEST_TMPDIR/tmp"
    cp "$INSTALLER_DIR/mailhost-install" "$INSTALLER_DIR/tiers.conf" "$fake/"
    cp "$INSTALLER_DIR/lib/common.sh" "$fake/lib/"
    cat >"$fake/lib/50-fake.sh" <<'MOD'
module_fake() {
    local s
    s=$(staging_dir)
    echo secret >"$s/x"
    echo "ROOTMODE=$(stat -c %a "$(dirname "$s")")"
}
MOD
    unset MAILHOST_STAGE_ROOT
    TMPDIR="$BATS_TEST_TMPDIR/tmp" run "$fake/mailhost-install" --config "$CONF" --only fake
    [ "$status" -eq 0 ]
    [[ "$output" == *"ROOTMODE=700"* ]]
    [ -z "$(ls -A "$BATS_TEST_TMPDIR/tmp")" ]
}

@test "the runner refuses an unknown module name" {
    ((EUID == 0)) || skip "the runner needs root"
    run "$INSTALLER_DIR/mailhost-install" --config "$CONF" --only nosuchmodule
    [ "$status" -eq 1 ]
    [[ "$output" == *"no module named nosuchmodule"* ]]
}

@test "with systemd, postfix is checked through postfix@- (postfix.service is a oneshot)" {
    mkdir -p "$MAILHOST_SYSTEMD_DIR"
    stub_script systemctl '[ "$1" = is-active ] && [ "$3" = postfix ] && exit 0; [ "$1" = is-active ] && exit 3; exit 0'
    ! svc_is_active postfix || false
    grep -qx 'systemctl is-active --quiet postfix@-' "$STUB_LOG"
}
