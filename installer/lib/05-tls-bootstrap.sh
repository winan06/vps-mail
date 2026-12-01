# shellcheck shell=bash
# 05-tls-bootstrap: a self-signed pair for MAIL_HOST so Postfix, Dovecot and Nginx can start
# before Let's Encrypt (spec §3). /etc/mailhost/tls/{fullchain,privkey}.pem are symlinks that
# 85-certbot repoints later; existing links are never replaced here.

module_tls_bootstrap() {
    local dir="$MAILHOST_ROOT/etc/mailhost/tls" f
    local ss="$dir/selfsigned"
    if [[ ! -s $ss/fullchain.pem || ! -s $ss/privkey.pem ]]; then
        mkdir -p "$ss"
        (
            umask 077
            openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 825 \
                -subj "/CN=$MAIL_HOST" -addext "subjectAltName=DNS:$MAIL_HOST" \
                -keyout "$ss/privkey.pem" -out "$ss/fullchain.pem"
        ) >/dev/null 2>&1 || die "could not create the self-signed certificate"
        chmod 0644 "$ss/fullchain.pem"
        chmod 0600 "$ss/privkey.pem"
        say "created self-signed certificate for $MAIL_HOST"
    fi
    for f in fullchain privkey; do
        if [[ ! -e $dir/$f.pem && ! -L $dir/$f.pem ]]; then
            ln -s "selfsigned/$f.pem" "$dir/$f.pem"
            say "changed $dir/$f.pem -> self-signed"
        fi
    done
}
