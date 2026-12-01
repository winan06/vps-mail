# shellcheck shell=bash
# shellcheck disable=SC2034 # template variables are read by render_template through ${!name}
# 80-nginx: port 80 for ACME HTTP-01 and redirects to HTTPS (spec §3). The default site is
# removed. If nginx -t fails, the site, its link and the default site are put back.

module_nginx() {
    pkg_install nginx
    local etc="$MAILHOST_ROOT/etc/nginx" stage created=0 removed=''
    local site="$etc/sites-available/mailhost-acme" enabled="$etc/sites-enabled/mailhost-acme" default="$etc/sites-enabled/default"
    mkdir -p "$MAILHOST_ROOT/var/www/acme/.well-known/acme-challenge" "$etc/sites-enabled"
    stage=$(staging_dir)
    if [[ -e /proc/net/if_inet6 ]]; then
        NGINX_LISTEN6='listen [::]:80 default_server;'
    else
        NGINX_LISTEN6='# no IPv6 on this host'
    fi
    render_template "$MAILHOST_INSTALLER_DIR/templates/nginx/mailhost-acme.conf" "$stage/mailhost-acme" MAIL_HOST NGINX_LISTEN6
    install_file "$stage/mailhost-acme" "$site" 0644 root:root
    if [[ ! -L $enabled ]]; then
        ln -s ../sites-available/mailhost-acme "$enabled"
        created=1
        MAILHOST_CHANGED+=("$enabled")
        say "changed $enabled"
    fi
    if [[ -e $default || -L $default ]]; then
        removed=$(readlink "$default" || echo ../sites-available/default)
        rm -f "$default"
        MAILHOST_CHANGED+=("$default")
        say "removed $default"
    fi
    if ! nginx -t >/dev/null 2>&1; then
        restore_backup "$site"
        if ((created)); then rm -f "$enabled"; fi
        if [[ -n $removed ]]; then ln -s "$removed" "$default"; fi
        die "nginx -t failed with the new site; the previous sites are back"
    fi
    svc_apply nginx "$site" "$enabled" "$default"
}
