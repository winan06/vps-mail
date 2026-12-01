# shellcheck shell=bash
# 99-report: /root/mailhost-install-report.txt (0600) with the tier, versions, service states,
# listening sockets and the DNS records to publish (spec §10, §18). It holds no secret: nothing
# from db.env or redis.pass is read here. It is rewritten every run, without a backup, so it
# never shows up as "changed" in a re-run.

_report_version() {
    local name=$1
    shift
    if command -v "$1" >/dev/null 2>&1; then
        echo "$name: $("$@" 2>&1 | head -n1)"
    else
        echo "$name: not installed"
    fi
}

_report_body() {
    local s d ip domains
    echo "Mailhost install report ($RUN_ID)"
    echo "Mail host: $MAIL_HOST"
    echo
    echo "Tier: $MAILHOST_TIER"
    if [[ $MAILHOST_TIER == tiny ]]; then echo 'Reduced protection: no virus scanning (spec §18)'; fi
    echo
    echo '== Versions'
    _report_version postfix postconf -h mail_version
    _report_version dovecot dovecot --version
    _report_version mariadb mariadb --version
    _report_version redis redis-server --version
    _report_version unbound unbound -V
    _report_version nginx nginx -v
    _report_version certbot certbot --version
    echo
    echo '== Services'
    for s in postfix postsrsd dovecot mariadb redis-server unbound nginx; do
        if svc_is_active "$s"; then echo "$s: active"; else echo "$s: inactive"; fi
    done
    echo
    echo '== Listening TCP sockets'
    ss -ltnH 2>&1 || true
    echo
    echo '== DNS records to publish'
    domains=$(mysql --protocol=socket -NB -D "$(db_env_value DB_NAME)" -e 'SELECT name FROM v_domains ORDER BY name' 2>/dev/null || true)
    if [[ -z $domains ]]; then echo '(no domains yet)'; fi
    for d in $domains; do
        echo "$d. MX 10 $MAIL_HOST."
        echo "$d. TXT \"v=spf1 mx -all\""
        echo "_dmarc.$d. TXT \"v=DMARC1; p=quarantine; rua=mailto:dmarc-reports@$PRIMARY_DOMAIN\""
    done
    echo 'DKIM: added in step 3'
    ip=${MAILHOST_PUBLIC_IP:-}
    if [[ -z $ip ]] && declare -F _local_ipv4s >/dev/null; then ip=$(_local_ipv4s | head -n1); fi
    echo "${ip:-<server IPv4>} PTR $MAIL_HOST."
}

module_report() {
    local out="$MAILHOST_ROOT/root/mailhost-install-report.txt" tmp
    mkdir -p "$(dirname "$out")"
    tmp=$(mktemp "$out.XXXXXX")
    chmod 0600 "$tmp"
    _report_body >"$tmp"
    mv -fT "$tmp" "$out"
    say "report written to /root/mailhost-install-report.txt"
}
