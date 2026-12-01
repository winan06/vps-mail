# shellcheck shell=bash
# 00-preflight: checks before anything changes (spec §10), and the size tier (spec §18).
# OS and RAM always stop the install. In production any network failure stops it too, after
# every check has run; in the test profile network failures are warnings.

MAILHOST_OS_RELEASE=${MAILHOST_OS_RELEASE:-/etc/os-release}
MAILHOST_MEMINFO=${MAILHOST_MEMINFO:-/proc/meminfo}
MAILHOST_TIER_FILE=${MAILHOST_TIER_FILE:-$MAILHOST_ROOT/etc/mailhost/tier}
MAILHOST_MIN_RAM_KB=900000
MAILHOST_PUBLIC_IP=${MAILHOST_PUBLIC_IP:-}

_meminfo_kb() { awk -v k="$1:" '$1 == k { print $2 }' "$MAILHOST_MEMINFO"; }

check_os() {
    local id ver
    id=$(sed -n 's/^ID=//p' "$MAILHOST_OS_RELEASE" | tr -d '"')
    ver=$(sed -n 's/^VERSION_ID=//p' "$MAILHOST_OS_RELEASE" | tr -d '"')
    [[ $id == ubuntu && $ver == 24.04 ]] || { echo "Ubuntu 24.04 is needed, found ${id:-?} ${ver:-?}"; return 1; }
}

check_ram() {
    local kb
    kb=$(_meminfo_kb MemTotal)
    ((${kb:-0} >= MAILHOST_MIN_RAM_KB)) || { echo "at least 1 GB RAM is needed (MemTotal ${kb:-?} kB < $MAILHOST_MIN_RAM_KB kB)"; return 1; }
}

_local_ipv4s() { ip -4 -o addr show scope global 2>/dev/null | awk '{ split($4, a, "/"); print a[1] }'; }

# check_mail_host_a: the A record of MAIL_HOST is one of this server's addresses; that address
# is kept in MAILHOST_PUBLIC_IP for the PTR check and the report.
check_mail_host_a() {
    local a ip
    a=$(dig +short A "$MAIL_HOST" 2>/dev/null | grep -E '^[0-9.]+$' || true)
    [[ -n $a ]] || { echo "no A record for $MAIL_HOST"; return 1; }
    for ip in $(_local_ipv4s); do
        if grep -qxF "$ip" <<<"$a"; then
            MAILHOST_PUBLIC_IP=$ip
            return 0
        fi
    done
    echo "the A record of $MAIL_HOST ($(echo "$a" | tr '\n' ' ' | sed 's/ $//')) is not an address of this server"
    return 1
}

check_ptr() {
    [[ -n $MAILHOST_PUBLIC_IP ]] || { echo "no address to check (the A-record check failed)"; return 1; }
    local p
    p=$(dig +short -x "$MAILHOST_PUBLIC_IP" 2>/dev/null | head -n1)
    [[ $p == "$MAIL_HOST." ]] || { echo "the PTR of $MAILHOST_PUBLIC_IP is '${p:-none}', not $MAIL_HOST."; return 1; }
}

check_outbound_25() {
    local line
    line=$(timeout 10 bash -c 'exec 3<>/dev/tcp/gmail-smtp-in.l.google.com/25 && head -n1 <&3' 2>/dev/null || true)
    [[ $line == 220* ]] || { echo "no SMTP banner from gmail-smtp-in.l.google.com:25 (is outbound port 25 blocked?)"; return 1; }
}

check_wg0() {
    local l
    l=$(ip -o link show wg0 2>/dev/null) || { echo "there is no wg0 interface"; return 1; }
    [[ $l == *"state UP"* || $l == *"state UNKNOWN"* ]] || { echo "wg0 is not up"; return 1; }
}

detect_tier() {
    local kb
    kb=$(_meminfo_kb MemTotal)
    if ((kb < 1800000)); then echo tiny
    elif ((kb < 3700000)); then echo small
    elif ((kb < 7500000)); then echo standard
    else echo large; fi
}

# select_tier: RESOURCE_TIER from the config, else the saved tier (unless --retier), else the
# tier detected from the RAM. Sets MAILHOST_TIER and MAILHOST_TIER_SOURCE.
select_tier() {
    local saved
    if [[ -n ${RESOURCE_TIER:-} ]]; then
        MAILHOST_TIER=$RESOURCE_TIER
        MAILHOST_TIER_SOURCE=config
    elif [[ ${MAILHOST_RETIER:-0} != 1 && -r $MAILHOST_TIER_FILE ]]; then
        saved=$(tr -d '[:space:]' <"$MAILHOST_TIER_FILE")
        if _is_tier "$saved"; then
            MAILHOST_TIER=$saved
            MAILHOST_TIER_SOURCE=saved
        else
            log_warn "ignoring invalid tier '$saved' in $MAILHOST_TIER_FILE"
            MAILHOST_TIER=$(detect_tier)
            MAILHOST_TIER_SOURCE=detected
        fi
    else
        MAILHOST_TIER=$(detect_tier)
        MAILHOST_TIER_SOURCE=detected
    fi
    export MAILHOST_TIER MAILHOST_TIER_SOURCE
}

# _preflight_run NAME FUNC: runs one check in this shell (so it can set variables) and prints
# PASS; on failure it prints nothing and leaves the reason in $_preflight_reason.
_preflight_run() {
    local out
    out=$(mktemp)
    if "$2" >"$out" 2>&1; then
        say "PASS $1"
        rm -f "$out"
        return 0
    fi
    _preflight_reason=$(tr '\n' ' ' <"$out" | sed 's/ $//')
    rm -f "$out"
    return 1
}

module_preflight() {
    pkg_install bind9-dnsutils iproute2 gettext-base
    local -a fatal=() network=()
    local name
    for name in os ram; do
        _preflight_run "$name" "check_$name" || {
            say "FAIL $name: $_preflight_reason"
            fatal+=("$name")
        }
    done
    for name in mail_host_a ptr outbound_25 wg0; do
        _preflight_run "${name/mail_host_a/a_record}" "check_$name" && continue
        if is_test_profile; then
            log_warn "${name/mail_host_a/a_record}: $_preflight_reason (test profile: continuing)"
        else
            say "FAIL ${name/mail_host_a/a_record}: $_preflight_reason"
        fi
        network+=("${name/mail_host_a/a_record}")
    done
    ((${#fatal[@]} == 0)) || die "pre-flight failed: ${fatal[*]}"
    if ((${#network[@]})) && ! is_test_profile; then
        die "pre-flight failed: ${network[*]}"
    fi

    [[ -n ${MAILHOST_TIER:-} ]] || select_tier
    local tmp
    tmp=$(mktemp)
    echo "$MAILHOST_TIER" >"$tmp"
    install_file "$tmp" "$MAILHOST_TIER_FILE" 0644 root:root
    rm -f "$tmp"
    say "tier $MAILHOST_TIER (${MAILHOST_TIER_SOURCE:-detected}, MemTotal $(_meminfo_kb MemTotal) kB)"
}
