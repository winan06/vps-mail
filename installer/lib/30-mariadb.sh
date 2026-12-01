# shellcheck shell=bash
# shellcheck disable=SC2034 # template variables are read by render_template through ${!name}
# 30-mariadb: MariaDB on localhost, the app CLI in /opt/mailhost/app, every migration and the
# five database accounts (spec §4, §17.15). Root keeps Ubuntu's unix_socket login.

MAILHOST_DB_ENV=${MAILHOST_DB_ENV:-$MAILHOST_ROOT/etc/mailhost/db.env}
MAILHOST_APP_SRC=${MAILHOST_APP_SRC:-$(cd "$MAILHOST_INSTALLER_DIR/.." && pwd)/app}
MAILHOST_APP_DIR=${MAILHOST_APP_DIR:-$MAILHOST_ROOT/opt/mailhost/app}
MAILHOST_DB_USERS=(MAIL_RO MAIL_POLICY MAIL_APP MAIL_PORTAL MAILCTL)

# db_env_value KEY: one value from db.env.
db_env_value() { sed -n "s/^$1=//p" "$MAILHOST_DB_ENV" | head -n1; }

# _ensure_db_env: DB_NAME plus one password per account; a value that exists is never changed.
_ensure_db_env() {
    local f=$MAILHOST_DB_ENV tmp u added=0
    mkdir -p "$(dirname "$f")"
    tmp=$(mktemp "$f.XXXXXX")
    if [[ -f $f ]]; then cat "$f" >"$tmp"; fi
    if ! grep -q '^DB_NAME=' "$tmp"; then
        echo 'DB_NAME=mailhost' >>"$tmp"
        added=1
    fi
    for u in "${MAILHOST_DB_USERS[@]}"; do
        if ! grep -q "^DB_PASS_$u=" "$tmp"; then
            echo "DB_PASS_$u=$(openssl rand -hex 24)" >>"$tmp"
            added=1
        fi
    done
    if ((added)) || [[ $(stat -c %a "$f" 2>/dev/null) != 600 ]]; then
        chmod 0600 "$tmp"
        if _can_chown; then chown root:root "$tmp"; fi
        mv -fT "$tmp" "$f"
        say "created secrets in $f"
    else
        rm -f "$tmp"
    fi
}

_mysql_root() { mysql --protocol=socket -NB "$@"; }

module_mariadb() {
    pkg_install mariadb-server php8.3-cli php8.3-mysql composer rsync

    local cnf="$MAILHOST_ROOT/etc/mysql/mariadb.conf.d/90-mailhost.cnf" stage
    stage=$(staging_dir)
    MARIADB_BUFFER_POOL=$(tier_value mariadb_innodb_buffer_pool)
    MARIADB_MAX_CONNECTIONS=$(tier_value mariadb_max_connections)
    render_template "$MAILHOST_INSTALLER_DIR/templates/mariadb/90-mailhost.cnf" "$stage/90-mailhost.cnf" \
        MARIADB_BUFFER_POOL MARIADB_MAX_CONNECTIONS
    install_file "$stage/90-mailhost.cnf" "$cnf" 0644 root:root
    svc_apply_restart mariadb "$cnf"

    if [[ $(_mysql_root -e "SELECT COUNT(*) FROM mysql.global_priv WHERE User = ''" 2>/dev/null) != 0 ]]; then
        _mysql_root -e "DELETE FROM mysql.global_priv WHERE User = ''; DROP DATABASE IF EXISTS test; FLUSH PRIVILEGES;" \
            || die "could not remove anonymous MariaDB users"
        say "removed anonymous MariaDB users and the test database"
    fi

    # The app: copied without tests and vendor, owned by root. --omit-dir-times keeps a re-run
    # quiet (directory times differ between checkouts).
    local changes
    mkdir -p "$MAILHOST_APP_DIR"
    changes=$(rsync -a --delete --checksum --itemize-changes --omit-dir-times --chown=root:root --chmod=D755,F644 \
        --exclude tests/ --exclude vendor/ --exclude phpunit.xml "$MAILHOST_APP_SRC/" "$MAILHOST_APP_DIR/") \
        || die "could not copy the app to $MAILHOST_APP_DIR"
    if [[ -n $changes || ! -e $MAILHOST_APP_DIR/vendor/autoload.php ]]; then
        COMPOSER_ALLOW_SUPERUSER=1 composer dump-autoload --no-dev --classmap-authoritative -q -d "$MAILHOST_APP_DIR" \
            || die "composer dump-autoload failed in $MAILHOST_APP_DIR"
        say "changed $MAILHOST_APP_DIR"
    fi

    _ensure_db_env
    local out
    out=$(MAILHOST_DB_ENV=$MAILHOST_DB_ENV php "$MAILHOST_APP_DIR/bin/mailhostctl" migrate 2>&1) \
        || die "mailhostctl migrate failed: $out"
    _log INFO "migrate: $out"
    [[ $out == *"Nothing to migrate"* ]] || say "migrated: $(grep -c '^Applied' <<<"$out") migrations"
    out=$(MAILHOST_DB_ENV=$MAILHOST_DB_ENV php "$MAILHOST_APP_DIR/bin/mailhostctl" db:users 2>&1) \
        || die "mailhostctl db:users failed: $out"
    _log INFO "db:users: $out"
}
