#!/usr/bin/env bats
# 30-mariadb.sh: MariaDB, the app CLI, migrations and the five DB accounts (spec §4, §17.15).

load helpers

setup() {
    common_setup
    source "$INSTALLER_DIR/lib/30-mariadb.sh"
    MAILHOST_TIER=tiny
    export MAILHOST_APP_SRC="$BATS_TEST_TMPDIR/appsrc"
    mkdir -p "$MAILHOST_APP_SRC/bin"
    stub dpkg-query 0 'install ok installed'
    stub service 0
    stub mysql 0 '0'
    stub php 0 'Nothing to migrate.'
    stub rsync 0
    stub composer 0
    ENV="$MAILHOST_ROOT/etc/mailhost/db.env"
    CNF="$MAILHOST_ROOT/etc/mysql/mariadb.conf.d/90-mailhost.cnf"
}

@test "db.env is created once and kept on re-run" {
    run module_mariadb
    [ "$status" -eq 0 ]
    before=$(sha256sum "$ENV")
    run module_mariadb
    [ "$status" -eq 0 ]
    [ "$(sha256sum "$ENV")" = "$before" ]
}

@test "db.env holds DB_NAME and five passwords of 48 hex characters, mode 0600" {
    run module_mariadb
    [ "$(stat -c %a "$ENV")" = 600 ]
    grep -qx 'DB_NAME=mailhost' "$ENV"
    for u in MAIL_RO MAIL_POLICY MAIL_APP MAIL_PORTAL MAILCTL; do
        grep -qE "^DB_PASS_$u=[0-9a-f]{48}$" "$ENV"
    done
    [ "$(db_env_value DB_NAME)" = mailhost ]
}

@test "a missing password is added without touching the others" {
    mkdir -p "$(dirname "$ENV")"
    printf 'DB_NAME=mailhost\nDB_PASS_MAIL_RO=%s\n' "$(printf 'a%.0s' {1..48})" >"$ENV"
    chmod 0600 "$ENV"
    run module_mariadb
    grep -qx "DB_PASS_MAIL_RO=$(printf 'a%.0s' {1..48})" "$ENV"
    grep -qE '^DB_PASS_MAILCTL=[0-9a-f]{48}$' "$ENV"
}

@test "cnf binds to 127.0.0.1, sets UTC and the tier's sizes" {
    run module_mariadb
    grep -qx 'bind-address = 127.0.0.1' "$CNF"
    grep -qx 'skip-name-resolve' "$CNF"
    grep -qx "default-time-zone = '+00:00'" "$CNF"
    grep -qx 'innodb_buffer_pool_size = 64M' "$CNF"
    grep -qx 'max_connections = 40' "$CNF"
}

@test "migrate runs before db:users, both with the db.env" {
    run module_mariadb
    m=$(grep -n 'mailhostctl migrate$' "$STUB_LOG" | cut -d: -f1)
    u=$(grep -n 'mailhostctl db:users$' "$STUB_LOG" | cut -d: -f1)
    [ -n "$m" ] && [ -n "$u" ] && [ "$m" -lt "$u" ]
}

@test "the app is copied without tests and vendor, and autoload is rebuilt only on change" {
    run module_mariadb
    grep -q -- "^rsync .*--omit-dir-times.*--exclude tests/ --exclude vendor/ --exclude phpunit.xml $MAILHOST_APP_SRC/ $MAILHOST_ROOT/opt/mailhost/app/$" "$STUB_LOG"
    grep -q -- '--chown=root:root' "$STUB_LOG"
    [ "$(grep -c '^composer dump-autoload' "$STUB_LOG")" -eq 1 ]
    mkdir -p "$MAILHOST_ROOT/opt/mailhost/app/vendor"
    touch "$MAILHOST_ROOT/opt/mailhost/app/vendor/autoload.php"
    : >"$STUB_LOG"
    run module_mariadb
    ! grep -q '^composer' "$STUB_LOG" || false
    stub rsync 0 '>f.st...... src/Db/Connection.php'
    run module_mariadb
    grep -q '^composer dump-autoload --no-dev --classmap-authoritative' "$STUB_LOG"
}

@test "anonymous users and the test database are removed only when present" {
    run module_mariadb
    ! grep -q 'DROP DATABASE' "$STUB_LOG" || false
    stub mysql 0 '1'
    run module_mariadb
    grep -q "DELETE FROM mysql.global_priv WHERE User = ''" "$STUB_LOG"
    grep -q 'DROP DATABASE IF EXISTS test' "$STUB_LOG"
}
