# shellcheck shell=bash
# common.sh: the functions every mailhost-install module uses (plan Task 1).
#
# Testing hooks: MAILHOST_ROOT prefixes system paths in modules, MAILHOST_NO_CHOWN=1 skips
# chown, MAILHOST_SYSTEMD_DIR decides between systemctl and service, MAILHOST_SKIP_APT_UPDATE
# skips apt-get update.

MAILHOST_ROOT=${MAILHOST_ROOT:-}
MAILHOST_LOG=${MAILHOST_LOG:-/var/log/mailhost-install.log}
MAILHOST_BACKUP_ROOT=${MAILHOST_BACKUP_ROOT:-$MAILHOST_ROOT/var/lib/mailhost/install-backups}
MAILHOST_SYSTEMD_DIR=${MAILHOST_SYSTEMD_DIR:-/run/systemd/system}
MAILHOST_INSTALLER_DIR=${MAILHOST_INSTALLER_DIR:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)}
RUN_ID=${RUN_ID:-$(date -u +%Y%m%dT%H%M%SZ)}
MAILHOST_CHANGED=()
MAILHOST_APT_UPDATED=0

# ---- logging ----------------------------------------------------------------------

_log() {
    local level=$1
    shift
    printf '%s %s %s\n' "$(date -u +%FT%TZ)" "$level" "$*" >>"$MAILHOST_LOG" 2>/dev/null || true
}
# say MSG: a result line on stdout (changed/unchanged/reloaded ...), also logged.
say() {
    printf '%s\n' "$*"
    _log INFO "$*"
}
log_info() {
    printf 'INFO %s\n' "$*" >&2
    _log INFO "$*"
}
log_warn() {
    printf 'WARN %s\n' "$*" >&2
    _log WARN "$*"
}
die() {
    printf 'ERROR %s\n' "$*" >&2
    _log ERROR "$*"
    exit 1
}

# ---- config -----------------------------------------------------------------------

MAILHOST_CONFIG_KEYS=(MAIL_HOST ADMIN_HOST PRIMARY_DOMAIN ADMIN_EMAIL CF_API_TOKEN_FILE INSTALL_PROFILE RESOURCE_TIER)
_MAILHOST_DOMAIN_RE='^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$'

_is_domain() { [[ $1 =~ $_MAILHOST_DOMAIN_RE ]] && ((${#1} <= 253)); }
_is_address() {
    [[ $1 == *@* ]] || return 1
    local local_part=${1%@*} domain=${1##*@}
    [[ $local_part =~ ^[a-z0-9_+-]+(\.[a-z0-9_+-]+)*$ ]] && _is_domain "$domain"
}
_is_tier() { [[ $1 == tiny || $1 == small || $1 == standard || $1 == large ]]; }

# load_config FILE: reads KEY=value lines without sourcing the file, validates every value and
# exports the keys read-only. Unknown or repeated keys stop the install.
load_config() {
    local file=$1 line key value n=0 k
    [[ -r $file ]] || die "cannot read config $file"
    local -A values=()
    while IFS= read -r line || [[ -n $line ]]; do
        n=$((n + 1))
        line=${line%$'\r'}
        [[ $line =~ ^[[:space:]]*(#|$) ]] && continue
        [[ $line =~ ^([A-Z_]+)=(.*)$ ]] || die "$file:$n: expected KEY=value"
        key=${BASH_REMATCH[1]}
        value=${BASH_REMATCH[2]}
        if [[ $value =~ ^\"(.*)\"$ ]]; then value=${BASH_REMATCH[1]}; fi
        local known=0
        for k in "${MAILHOST_CONFIG_KEYS[@]}"; do [[ $k == "$key" ]] && known=1; done
        ((known)) || die "$file:$n: unknown key $key"
        [[ -z ${values[$key]+set} ]] || die "$file:$n: duplicate key $key"
        values[$key]=$value
    done <"$file"

    for key in MAIL_HOST ADMIN_HOST PRIMARY_DOMAIN; do
        _is_domain "${values[$key]:-}" || die "$key must be a lowercase domain name, got '${values[$key]:-}'"
    done
    _is_address "${values[ADMIN_EMAIL]:-}" || die "ADMIN_EMAIL must be an address, got '${values[ADMIN_EMAIL]:-}'"
    local profile=${values[INSTALL_PROFILE]:-production}
    [[ $profile == production || $profile == test ]] || die "INSTALL_PROFILE must be production or test, got '$profile'"
    if [[ -n ${values[RESOURCE_TIER]:-} ]] && ! _is_tier "${values[RESOURCE_TIER]}"; then
        die "RESOURCE_TIER must be tiny, small, standard or large, got '${values[RESOURCE_TIER]}'"
    fi
    if [[ $profile == production ]]; then
        local token=${values[CF_API_TOKEN_FILE]:-} mode
        [[ -n $token ]] || die "CF_API_TOKEN_FILE is required in production (Cloudflare DNS-01 for ADMIN_HOST)"
        [[ -f $token ]] || die "CF_API_TOKEN_FILE does not exist: $token"
        mode=$(stat -c %a "$token")
        if ((8#$mode & 8#077)); then die "CF_API_TOKEN_FILE must be mode 0600 or stricter (is $mode): $token"; fi
    fi

    declare -grx MAIL_HOST="${values[MAIL_HOST]}" ADMIN_HOST="${values[ADMIN_HOST]}" \
        PRIMARY_DOMAIN="${values[PRIMARY_DOMAIN]}" ADMIN_EMAIL="${values[ADMIN_EMAIL]}" \
        CF_API_TOKEN_FILE="${values[CF_API_TOKEN_FILE]:-}" INSTALL_PROFILE="$profile" \
        RESOURCE_TIER="${values[RESOURCE_TIER]:-}"
}

is_test_profile() { [[ ${INSTALL_PROFILE:-production} == test ]]; }

# tier_value KEY: KEY's value for $MAILHOST_TIER from tiers.conf (spec §18).
tier_value() {
    local col
    case ${MAILHOST_TIER:-} in
        tiny) col=2 ;;
        small) col=3 ;;
        standard) col=4 ;;
        large) col=5 ;;
        *) die "no size tier selected" ;;
    esac
    awk -v k="$1" -v c="$col" '!/^[[:space:]]*(#|$)/ && $1 == k { print $c; found = 1 } END { exit !found }' \
        "$MAILHOST_INSTALLER_DIR/tiers.conf" || die "tiers.conf has no value for $1"
}

# ---- files ------------------------------------------------------------------------

# render_template TEMPLATE OUT VAR...: envsubst with only the listed variables. Values reach
# envsubst through its environment, never its command line.
render_template() {
    local tpl=$1 out=$2 fmt='' v
    shift 2
    for v in "$@"; do
        [[ -n ${!v:-} ]] || die "render_template: $v is empty ($tpl)"
        fmt+="\${$v} "
    done
    (
        for v in "$@"; do export "${v?}"; done
        envsubst "$fmt"
    ) <"$tpl" >"$out"
}

_can_chown() { [[ ${MAILHOST_NO_CHOWN:-0} != 1 ]]; }

_meta_ok() {
    local f=$1 mode=$2 owner=$3
    (($(stat -c '0%a' "$f") == 8#${mode#0})) || return 1
    ! _can_chown || [[ $(stat -c '%U:%G' "$f") == "$owner" ]]
}

# install_file SRC DEST MODE OWNER:GROUP: puts SRC at DEST unless DEST already holds the same
# bytes, mode and owner. The old file is backed up under this run's backup dir first, and the
# new one is moved into place from DEST's own directory. Prints "changed DEST" or
# "unchanged DEST".
install_file() {
    local src=$1 dest=$2 mode=$3 owner=$4 dir tmp backup
    if [[ -f $dest && ! -L $dest ]] && cmp -s "$src" "$dest" && _meta_ok "$dest" "$mode" "$owner"; then
        say "unchanged $dest"
        return 0
    fi
    dir=$(dirname "$dest")
    mkdir -p "$dir"
    if [[ -e $dest || -L $dest ]]; then
        backup="$MAILHOST_BACKUP_ROOT/$RUN_ID$dest"
        mkdir -p "$(dirname "$backup")"
        cp -a "$dest" "$backup"
    fi
    tmp=$(mktemp "$dir/.mailhost.XXXXXX")
    cat "$src" >"$tmp"
    chmod "$mode" "$tmp"
    if _can_chown; then chown "$owner" "$tmp"; fi
    mv -fT "$tmp" "$dest"
    MAILHOST_CHANGED+=("$dest")
    say "changed $dest"
}

file_changed() {
    local f
    for f in "${MAILHOST_CHANGED[@]}"; do [[ $f == "$1" ]] && return 0; done
    return 1
}

any_changed() {
    local f
    for f in "$@"; do file_changed "$f" && return 0; done
    return 1
}

# restore_backup DEST: undoes this run's install_file of DEST.
restore_backup() {
    local dest=$1 backup="$MAILHOST_BACKUP_ROOT/$RUN_ID$1"
    file_changed "$dest" || return 0
    if [[ -e $backup || -L $backup ]]; then
        cp -a "$backup" "$dest.mailhost-restore"
        mv -fT "$dest.mailhost-restore" "$dest"
    else
        rm -f "$dest"
    fi
    log_warn "restored $dest"
}

# staging_dir: a fresh 0700 directory inside $MAILHOST_STAGE_ROOT, the run's one 0700 stage
# root that the runner removes on exit (staging_dir runs in $(...), so it cannot keep a list).
# Staged files hold secrets, so nothing here may be readable by other users.
staging_dir() {
    [[ -n ${MAILHOST_STAGE_ROOT:-} && -d $MAILHOST_STAGE_ROOT ]] || die "no stage root (run through mailhost-install)"
    mktemp -d "$MAILHOST_STAGE_ROOT/XXXXXX"
}

# ---- secrets ----------------------------------------------------------------------

# ensure_secret FILE [MODE OWNER:GROUP]: creates FILE with 48 random hex characters only if it
# does not exist yet.
ensure_secret() {
    local f=$1 mode=${2:-0600} owner=${3:-root:root} tmp
    if [[ ! -s $f ]]; then
        mkdir -p "$(dirname "$f")"
        tmp=$(mktemp "$f.XXXXXX")
        openssl rand -hex 24 >"$tmp"
        chmod "$mode" "$tmp"
        if _can_chown; then chown "$owner" "$tmp"; fi
        mv -fT "$tmp" "$f"
        say "created secret $f"
    fi
}

secret_value() { head -n1 "$1" | tr -d '\r\n'; }

# ---- packages ---------------------------------------------------------------------

# pkg_install PKG...: installs the packages that are not installed yet; no apt call at all
# when every package is already there.
pkg_install() {
    local -a missing=()
    local p
    for p in "$@"; do
        [[ $(dpkg-query -W -f='${Status}' "$p" 2>/dev/null || true) == "install ok installed" ]] || missing+=("$p")
    done
    ((${#missing[@]})) || return 0
    if ((MAILHOST_APT_UPDATED == 0)) && [[ -z ${MAILHOST_SKIP_APT_UPDATE:-} ]]; then
        DEBIAN_FRONTEND=noninteractive apt-get update -q >/dev/null || die "apt-get update failed"
        MAILHOST_APT_UPDATED=1
    fi
    DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends "${missing[@]}" >>"$MAILHOST_LOG" 2>&1 \
        || die "apt-get install failed: ${missing[*]} (see $MAILHOST_LOG)"
    say "installed ${missing[*]}"
}

# ---- services ---------------------------------------------------------------------

_has_systemd() { [[ -d $MAILHOST_SYSTEMD_DIR ]]; }

svc_enable_now() {
    if _has_systemd; then
        systemctl enable --now "$1" >/dev/null 2>&1 || die "could not start $1"
    else
        service "$1" start >/dev/null 2>&1 || die "could not start $1"
    fi
    say "started $1"
}

svc_reload() {
    if _has_systemd; then
        systemctl reload "$1" >/dev/null 2>&1 || die "could not reload $1"
    else
        service "$1" reload >/dev/null 2>&1 || die "could not reload $1"
    fi
    say "reloaded $1"
}

svc_restart() {
    if _has_systemd; then
        systemctl restart "$1" >/dev/null 2>&1 || die "could not restart $1"
    else
        service "$1" restart >/dev/null 2>&1 || die "could not restart $1"
    fi
    say "restarted $1"
}

# With systemd, Ubuntu's postfix.service is a oneshot that always looks active; the real
# daemon is postfix@-.
svc_is_active() {
    if _has_systemd; then
        if [[ $1 == postfix ]]; then systemctl is-active --quiet postfix@-; return; fi
        systemctl is-active --quiet "$1"
    else
        service "$1" status >/dev/null 2>&1
    fi
}

# svc_apply NAME FILE...: start NAME if it is not running, else reload it if a FILE changed.
svc_apply() {
    local name=$1
    shift
    if ! svc_is_active "$name"; then
        svc_enable_now "$name"
    elif any_changed "$@"; then
        svc_reload "$name"
    fi
}

# svc_apply_restart NAME FILE...: like svc_apply, but restarts (for services without reload).
svc_apply_restart() {
    local name=$1
    shift
    if ! svc_is_active "$name"; then
        svc_enable_now "$name"
    elif any_changed "$@"; then
        svc_restart "$name"
    fi
}
