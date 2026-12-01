#!/usr/bin/env bats
# 05-tls-bootstrap, 80-nginx, 85-certbot: one certificate for MAIL_HOST (spec §3).

load helpers

setup() {
    common_setup
    source "$INSTALLER_DIR/lib/05-tls-bootstrap.sh"
    source "$INSTALLER_DIR/lib/80-nginx.sh"
    source "$INSTALLER_DIR/lib/85-certbot.sh"
    MAIL_HOST=mail.example.com
    ADMIN_HOST=mailadmin.example.com
    ADMIN_EMAIL=admin@example.com
    INSTALL_PROFILE=test
    TLS="$MAILHOST_ROOT/etc/mailhost/tls"
    SITE="$MAILHOST_ROOT/etc/nginx/sites-available/mailhost-acme"
    ENABLED="$MAILHOST_ROOT/etc/nginx/sites-enabled/mailhost-acme"
    DEFAULT="$MAILHOST_ROOT/etc/nginx/sites-enabled/default"
    HOOK="$MAILHOST_ROOT/etc/letsencrypt/renewal-hooks/deploy/mailhost-reload"
    stub dpkg-query 0 'install ok installed'
    stub service 0
    stub systemctl 0
}

@test "bootstrap creates a self-signed pair once, with MAIL_HOST in the SAN" {
    stub_script openssl 'exec /usr/bin/openssl "$@"'
    run module_tls_bootstrap
    [ "$status" -eq 0 ]
    [ "$(stat -c %a "$TLS/selfsigned/privkey.pem")" = 600 ]
    /usr/bin/openssl x509 -in "$TLS/fullchain.pem" -noout -ext subjectAltName | grep -q 'DNS:mail.example.com'
    [ "$(readlink "$TLS/privkey.pem")" = selfsigned/privkey.pem ]
    run module_tls_bootstrap
    [ -z "$output" ]
    [ "$(grep -c '^openssl req' "$STUB_LOG")" -eq 1 ]
}

@test "bootstrap never replaces a symlink that already points elsewhere" {
    mkdir -p "$TLS"
    ln -s /etc/letsencrypt/live/mail.example.com/fullchain.pem "$TLS/fullchain.pem"
    run module_tls_bootstrap
    [ "$(readlink "$TLS/fullchain.pem")" = /etc/letsencrypt/live/mail.example.com/fullchain.pem ]
}

@test "nginx: the ACME site replaces the default site" {
    stub nginx 0
    mkdir -p "$(dirname "$DEFAULT")"
    ln -s ../sites-available/default "$DEFAULT"
    run module_nginx
    [ "$status" -eq 0 ]
    grep -q 'server_name mail.example.com;' "$SITE"
    grep -q 'location ^~ /.well-known/acme-challenge/' "$SITE"
    grep -q 'return 301 https://$host$request_uri;' "$SITE"
    [ "$(readlink "$ENABLED")" = ../sites-available/mailhost-acme ]
    [ ! -e "$DEFAULT" ] && [ ! -L "$DEFAULT" ]
    [ -d "$MAILHOST_ROOT/var/www/acme/.well-known/acme-challenge" ]
}

@test "nginx failure restores the previous site" {
    mkdir -p "$(dirname "$SITE")"
    echo old >"$SITE"
    stub nginx 1
    run module_nginx
    [ "$status" -eq 1 ]
    [ "$(cat "$SITE")" = old ]
}

@test "a failed nginx -t on a first install puts the default site back" {
    mkdir -p "$(dirname "$DEFAULT")"
    ln -s ../sites-available/default "$DEFAULT"
    stub nginx 1
    run module_nginx
    [ "$status" -eq 1 ]
    [ "$(readlink "$DEFAULT")" = ../sites-available/default ]
    [ ! -L "$ENABLED" ]
    [ ! -e "$SITE" ]
}

@test "certbot is not called in the test profile" {
    stub certbot 0
    run module_certbot
    [ "$status" -eq 0 ]
    ! grep -q '^certbot' "$STUB_LOG" || false
}

@test "certbot uses webroot /var/www/acme and --keep-until-expiring, then repoints the links" {
    INSTALL_PROFILE=production
    CF_API_TOKEN_FILE="$BATS_TEST_TMPDIR/cf.ini"
    install -m 0600 /dev/null "$CF_API_TOKEN_FILE"
    stub certbot 0
    (module_tls_bootstrap) >/dev/null
    run module_certbot
    [ "$status" -eq 0 ]
    grep -q "^certbot certonly --webroot -w $MAILHOST_ROOT/var/www/acme -d mail.example.com .*--keep-until-expiring" "$STUB_LOG"
    grep -q "^certbot certonly --dns-cloudflare --dns-cloudflare-credentials $CF_API_TOKEN_FILE -d mailadmin.example.com .*--keep-until-expiring" "$STUB_LOG"
    [ "$(readlink "$TLS/fullchain.pem")" = "$MAILHOST_ROOT/etc/letsencrypt/live/mail.example.com/fullchain.pem" ]
    [ -x "$HOOK" ]
}

@test "certbot runs the reload hook when it renews during a re-run, and the hook exists first" {
    INSTALL_PROFILE=production
    CF_API_TOKEN_FILE="$BATS_TEST_TMPDIR/cf.ini"
    install -m 0600 /dev/null "$CF_API_TOKEN_FILE"
    export HOOK
    stub_script certbot '[ -x "$HOOK" ] || exit 9; exit 0'
    (module_tls_bootstrap) >/dev/null
    run module_certbot
    [ "$status" -eq 0 ]
    [ "$(grep -c "^certbot certonly .*--deploy-hook $HOOK" "$STUB_LOG")" -eq 2 ]
}

@test "deploy hook reloads only active services" {
    stub_script systemctl '[ "$1" = is-active ] && [ "$3" = nginx ] && exit 3; exit 0'
    run sh "$INSTALLER_DIR/templates/certbot/mailhost-reload"
    [ "$status" -eq 0 ]
    grep -qx 'systemctl reload postfix' "$STUB_LOG"
    grep -qx 'systemctl reload dovecot' "$STUB_LOG"
    ! grep -qx 'systemctl reload nginx' "$STUB_LOG" || false
}
