# shellcheck shell=bash
# shellcheck disable=SC2034 # template variables are read by render_template through ${!name}
# 50-postfix: Postfix with live MySQL maps (mail_ro), postscreen, submission on 587 and 465,
# and SRS through postsrsd (spec §6, plan Task 8). The staged main.cf is validated with
# postconf before anything is replaced; after the swap "postfix check" must pass or every
# changed file is put back.

POSTFIX_SQL_MAPS=(domains mailboxes aliases sender_login rejected_recipients hosted_sender srs_skip)

# _max_message_mb: settings.max_message_mb (seeded at 25).
_max_message_mb() {
    local v
    v=$(mysql --protocol=socket -NB -D "$(db_env_value DB_NAME)" \
        -e "SELECT value FROM settings WHERE \`key\` = 'max_message_mb'" 2>/dev/null | head -n1)
    [[ $v =~ ^[0-9]+$ ]] || v=25
    echo "$v"
}

# _postfix_local_override MAIN_CF: appends /etc/mailhost/local/postfix-main.cf after dropping
# the generated settings it sets again (so postconf has no "overriding earlier entry" warning).
_postfix_local_override() {
    local main=$1 override="$MAILHOST_ROOT/etc/mailhost/local/postfix-main.cf" keys
    [[ -f $override ]] || return 0
    keys=$(sed -nE 's/^([a-z0-9_]+)[[:space:]]*=.*/\1/p' "$override" | sort -u | tr '\n' ' ')
    awk -v keys=" $keys" '
        /^[a-z0-9_]+[[:space:]]*=/ { k = $0; sub(/[[:space:]]*=.*/, "", k); skip = index(keys, " " k " ") > 0 }
        /^[^[:space:]#]/ && !/^[a-z0-9_]+[[:space:]]*=/ { skip = 0 }
        /^#/ { skip = 0 }
        !skip' "$main" >"$main.tmp"
    { echo; echo "# ---- /etc/mailhost/local/postfix-main.cf"; cat "$override"; } >>"$main.tmp"
    mv -f "$main.tmp" "$main"
}

# _postfix_validate STAGE: postconf -n on the staged main.cf and master.cf, with the map paths
# pointed at the staged maps, must print no warning.
_postfix_validate() {
    local stage=$1 check err
    check=$(staging_dir)
    cp "$stage/main.cf" "$stage/master.cf" "$check/"
    sed -i "s#/etc/postfix/sql/#$stage/sql/#g" "$check/main.cf"
    err=$(postconf -c "$check" -n 2>&1 >/dev/null) || true
    [[ -z $err ]] || die "the new Postfix config does not validate: $err"
}

module_postfix() {
    # Ubuntu's postinst asks how to configure Postfix; "No configuration" leaves main.cf to us.
    echo "postfix postfix/main_mailer_type select No configuration" | debconf-set-selections
    pkg_install postfix postfix-mysql postsrsd

    local pf="$MAILHOST_ROOT/etc/postfix" tpl="$MAILHOST_INSTALLER_DIR/templates/postfix" stage m
    stage=$(staging_dir)
    mkdir -p "$stage/sql"
    DB_PASS_MAIL_RO=$(db_env_value DB_PASS_MAIL_RO)
    [[ -n $DB_PASS_MAIL_RO ]] || die "no DB_PASS_MAIL_RO in $MAILHOST_DB_ENV (run the mariadb module first)"
    MESSAGE_SIZE_BYTES=$(($(_max_message_mb) * 1048576))
    POSTFIX_PROCESS_LIMIT=$(tier_value postfix_process_limit)
    if [[ -e /proc/net/if_inet6 ]]; then POSTFIX_INET_PROTOCOLS=all; else POSTFIX_INET_PROTOCOLS=ipv4; fi

    render_template "$tpl/main.cf" "$stage/main.cf" MAIL_HOST MESSAGE_SIZE_BYTES POSTFIX_PROCESS_LIMIT POSTFIX_INET_PROTOCOLS
    _postfix_local_override "$stage/main.cf"
    cp "$tpl/master.cf" "$stage/master.cf"
    render_template "$tpl/aliases" "$stage/aliases" ADMIN_EMAIL
    for m in "${POSTFIX_SQL_MAPS[@]}"; do
        render_template "$tpl/sql/$m.cf" "$stage/sql/$m.cf" DB_PASS_MAIL_RO
    done
    DB_PASS_MAIL_RO=''
    render_template "$MAILHOST_INSTALLER_DIR/templates/postsrsd/default" "$stage/postsrsd" MAIL_HOST
    _postfix_validate "$stage"

    local -a files=()
    install_file "$stage/main.cf" "$pf/main.cf" 0644 root:root
    install_file "$stage/master.cf" "$pf/master.cf" 0644 root:root
    files+=("$pf/main.cf" "$pf/master.cf")
    for m in "${POSTFIX_SQL_MAPS[@]}"; do
        install_file "$stage/sql/$m.cf" "$pf/sql/$m.cf" 0640 root:postfix
        files+=("$pf/sql/$m.cf")
    done
    local aliases="$MAILHOST_ROOT/etc/aliases" srs="$MAILHOST_ROOT/etc/default/postsrsd" f
    install_file "$stage/aliases" "$aliases" 0644 root:root
    install_file "$stage/postsrsd" "$srs" 0644 root:root

    if ! postfix check >/dev/null 2>&1; then
        for f in "${files[@]}" "$aliases"; do restore_backup "$f"; done
        die "postfix check failed with the new config; the previous files are back"
    fi
    if file_changed "$aliases"; then newaliases || die "newaliases failed"; fi
    svc_apply_restart postsrsd "$srs"
    svc_apply postfix "${files[@]}" "$aliases"
}
