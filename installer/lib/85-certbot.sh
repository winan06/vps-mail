# shellcheck shell=bash
# 85-certbot: Let's Encrypt certificates in production (spec §3): MAIL_HOST over HTTP-01
# (Nginx webroot) and ADMIN_HOST over DNS-01 (Cloudflare). The test profile keeps the
# self-signed pair from 05-tls-bootstrap. The deploy hook is installed first and passed to
# certonly, so a renewal during a re-run reloads the services too.

module_certbot() {
    if is_test_profile; then
        say "certificates: self-signed (test profile)"
        return 0
    fi
    pkg_install certbot python3-certbot-dns-cloudflare
    local hook="$MAILHOST_ROOT/etc/letsencrypt/renewal-hooks/deploy/mailhost-reload"
    install_file "$MAILHOST_INSTALLER_DIR/templates/certbot/mailhost-reload" "$hook" 0755 root:root

    local -a common=(--non-interactive --agree-tos -m "$ADMIN_EMAIL" --keep-until-expiring --deploy-hook "$hook")
    certbot certonly --webroot -w "$MAILHOST_ROOT/var/www/acme" -d "$MAIL_HOST" "${common[@]}" >>"$MAILHOST_LOG" 2>&1 \
        || die "certbot failed for $MAIL_HOST (see $MAILHOST_LOG)"
    certbot certonly --dns-cloudflare --dns-cloudflare-credentials "$CF_API_TOKEN_FILE" -d "$ADMIN_HOST" "${common[@]}" \
        >>"$MAILHOST_LOG" 2>&1 || die "certbot failed for $ADMIN_HOST (see $MAILHOST_LOG)"

    local dir="$MAILHOST_ROOT/etc/mailhost/tls" live="$MAILHOST_ROOT/etc/letsencrypt/live/$MAIL_HOST" f relinked=0
    for f in fullchain privkey; do
        if [[ $(readlink "$dir/$f.pem" 2>/dev/null) != "$live/$f.pem" ]]; then
            ln -sfn "$live/$f.pem" "$dir/$f.pem"
            say "changed $dir/$f.pem -> Let's Encrypt"
            relinked=1
        fi
    done
    if ((relinked)); then
        local s
        for s in postfix dovecot nginx; do
            if svc_is_active "$s"; then svc_reload "$s"; fi
        done
    fi
}
