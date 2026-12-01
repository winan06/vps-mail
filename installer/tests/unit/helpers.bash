# shellcheck shell=bash
# Shared setup for the installer's bats tests. Every system path is under $MAILHOST_ROOT, and
# system commands are replaced by stubs first on PATH that log their arguments to $STUB_LOG.

INSTALLER_DIR="$(cd "$BATS_TEST_DIRNAME/../.." && pwd)"

common_setup() {
    export MAILHOST_ROOT="$BATS_TEST_TMPDIR/root"
    export MAILHOST_LOG="$BATS_TEST_TMPDIR/install.log"
    export MAILHOST_BACKUP_ROOT="$MAILHOST_ROOT/var/lib/mailhost/install-backups"
    export MAILHOST_STAGE_ROOT="$BATS_TEST_TMPDIR/stage"
    export MAILHOST_SYSTEMD_DIR="$BATS_TEST_TMPDIR/systemd-absent"
    export MAILHOST_NO_CHOWN=1
    export MAILHOST_SKIP_APT_UPDATE=1
    export RUN_ID=20261201T000000Z
    export STUB_DIR="$BATS_TEST_TMPDIR/stubs"
    export STUB_LOG="$BATS_TEST_TMPDIR/stub.log"
    mkdir -p "$MAILHOST_ROOT" "$STUB_DIR"
    mkdir -m 0700 -p "$MAILHOST_STAGE_ROOT"
    : >"$STUB_LOG"
    export PATH="$STUB_DIR:$PATH"
    # shellcheck source=../../lib/common.sh
    source "$INSTALLER_DIR/lib/common.sh"
    write_conf
}

# stub CMD EXIT [STDOUT]: a fake CMD that logs "CMD args" to $STUB_LOG, prints STDOUT and exits.
stub() {
    local cmd=$1 code=$2 out=${3-}
    printf '%s' "$out" >"$STUB_DIR/$cmd.out"
    cat >"$STUB_DIR/$cmd" <<EOF
#!/usr/bin/env bash
echo "$cmd \$*" >>"$STUB_LOG"
if [ -s "$STUB_DIR/$cmd.out" ]; then cat "$STUB_DIR/$cmd.out"; echo; fi
exit $code
EOF
    chmod +x "$STUB_DIR/$cmd"
}

# stub_script CMD BODY: a fake CMD whose body is BODY (it sees its arguments as "$@");
# every call is still logged to $STUB_LOG.
stub_script() {
    local cmd=$1 body=$2
    cat >"$STUB_DIR/$cmd" <<EOF
#!/usr/bin/env bash
echo "$cmd \$*" >>"$STUB_LOG"
$body
EOF
    chmod +x "$STUB_DIR/$cmd"
}

# write_conf: a valid test-profile config in $CONF.
write_conf() {
    CONF="$BATS_TEST_TMPDIR/install.conf"
    cat >"$CONF" <<'EOF'
# test config
MAIL_HOST=mail.example.com
ADMIN_HOST=mailadmin.example.com
PRIMARY_DOMAIN=example.com
ADMIN_EMAIL=admin@example.com
INSTALL_PROFILE="test"
EOF
    export CONF
}
