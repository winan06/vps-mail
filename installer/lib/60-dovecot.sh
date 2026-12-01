# shellcheck shell=bash
# shellcheck disable=SC2034 # template variables are read by render_template through ${!name}
# 60-dovecot: Dovecot with app-password passdbs, LMTP and SASL for Postfix, quota (plan Task 9),
# locked-down Pigeonhole (Task 10) and shared mailboxes (Task 11). The staged tree is checked
# with doveconf before anything is replaced; a warning counts as a failure.

# _ensure_vmail_user: vmail (uid and gid 5000) owns the mail store. Not --system: useradd
# warns for a system uid above SYS_UID_MAX.
_ensure_vmail_user() {
    getent group vmail >/dev/null || groupadd -g 5000 vmail || die "could not create group vmail"
    getent passwd vmail >/dev/null || useradd -u 5000 -g vmail -d /var/vmail -M -s /usr/sbin/nologin vmail \
        || die "could not create user vmail"
    [[ $(id -u vmail) == 5000 ]] || die "user vmail exists with a uid other than 5000"
    mkdir -p "$MAILHOST_ROOT/var/vmail"
    chmod 0700 "$MAILHOST_ROOT/var/vmail"
    if _can_chown; then chown vmail:vmail "$MAILHOST_ROOT/var/vmail"; fi
}

# _dovecot_check STAGE: doveconf -n on a copy of the staged tree whose paths point at the
# staged SQL files (and at MAILHOST_ROOT for the certificate and local includes).
_dovecot_check() {
    local stage=$1 check out
    check=$(staging_dir)
    cp -r "$stage/." "$check/"
    sed -i "s#/etc/dovecot/mailhost-sql/#$check/mailhost-sql/#g; s#/etc/mailhost/#$MAILHOST_ROOT/etc/mailhost/#g" \
        "$check/dovecot.conf"
    out=$(doveconf -c "$check/dovecot.conf" -n 2>&1 >/dev/null) || die "the new Dovecot config does not validate: $out"
    [[ -z $out ]] || die "the new Dovecot config gives warnings: $out"
}

module_dovecot() {
    pkg_install dovecot-core dovecot-imapd dovecot-lmtpd dovecot-mysql dovecot-sieve
    _ensure_vmail_user

    local dc="$MAILHOST_ROOT/etc/dovecot" tpl="$MAILHOST_INSTALLER_DIR/templates/dovecot" stage k f
    stage=$(staging_dir)
    mkdir -p "$stage/mailhost-sql"
    DB_PASS_MAIL_RO=$(db_env_value DB_PASS_MAIL_RO)
    [[ -n $DB_PASS_MAIL_RO ]] || die "no DB_PASS_MAIL_RO in $MAILHOST_DB_ENV (run the mariadb module first)"
    if [[ -e /proc/net/if_inet6 ]]; then DOVECOT_LISTEN='*, ::'; else DOVECOT_LISTEN='*'; fi
    DOVECOT_AUTH_WORKERS=$(tier_value dovecot_auth_workers)
    DOVECOT_AUTH_WORKER_LIMIT=$((DOVECOT_AUTH_WORKERS + 1))
    DOVECOT_IMAP_PROCESS_LIMIT=$(tier_value dovecot_imap_process_limit)

    render_template "$tpl/dovecot.conf" "$stage/dovecot.conf" \
        PRIMARY_DOMAIN DOVECOT_LISTEN DOVECOT_AUTH_WORKERS DOVECOT_AUTH_WORKER_LIMIT DOVECOT_IMAP_PROCESS_LIMIT
    for k in 0 1 2 3 4 5 6 7 8 9; do
        APP_OFFSET=$k
        render_template "$tpl/sql/app.conf.ext" "$stage/mailhost-sql/app-$k.conf.ext" DB_PASS_MAIL_RO APP_OFFSET
    done
    render_template "$tpl/sql/main.conf.ext" "$stage/mailhost-sql/main.conf.ext" DB_PASS_MAIL_RO
    render_template "$tpl/sql/userdb.conf.ext" "$stage/mailhost-sql/userdb.conf.ext" DB_PASS_MAIL_RO
    DB_PASS_MAIL_RO=''
    _dovecot_check "$stage"

    local -a files=("$dc/dovecot.conf")
    install_file "$stage/dovecot.conf" "$dc/dovecot.conf" 0644 root:root
    for f in "$stage"/mailhost-sql/*.conf.ext; do
        install_file "$f" "$dc/mailhost-sql/$(basename "$f")" 0640 root:dovecot
        files+=("$dc/mailhost-sql/$(basename "$f")")
    done
    # The acl dict (shared mailbox list) is written by the dict service, which runs as dovecot.
    local dictdir="$MAILHOST_ROOT/var/lib/dovecot/db"
    mkdir -p "$dictdir"
    chmod 0750 "$dictdir"
    if _can_chown; then chown dovecot:dovecot "$dictdir"; fi
    svc_apply dovecot "${files[@]}"
    _install_shared_acl_sync
}

# The shared-mailbox ACL sync (spec §17.8) and, with systemd, its every-minute timer. Without
# systemd, whoever changes shared access runs /usr/local/sbin/mailhost-shared-acl-sync.
_install_shared_acl_sync() {
    install_file "$MAILHOST_INSTALLER_DIR/bin/mailhost-shared-acl-sync" \
        "$MAILHOST_ROOT/usr/local/sbin/mailhost-shared-acl-sync" 0755 root:root
    _has_systemd || return 0
    local unit units="$MAILHOST_ROOT/etc/systemd/system"
    for unit in mailhost-shared-acl-sync.service mailhost-shared-acl-sync.timer; do
        install_file "$MAILHOST_INSTALLER_DIR/templates/systemd/$unit" "$units/$unit" 0644 root:root
    done
    if any_changed "$units/mailhost-shared-acl-sync.service" "$units/mailhost-shared-acl-sync.timer"; then
        systemctl daemon-reload
    fi
    systemctl enable --now mailhost-shared-acl-sync.timer >/dev/null 2>&1 \
        || die "could not start mailhost-shared-acl-sync.timer"
}
