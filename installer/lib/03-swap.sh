# shellcheck shell=bash
# 03-swap: swap for the tiny and small tiers (spec §18, tier key swap_min_mb). An existing
# /swapfile that is off is turned on first; if the swap is still short, a second file
# ($MAILHOST_SWAPFILE-mailhost) covers the gap. The fstab line is added only after swapon works.

MAILHOST_SWAPFILE=${MAILHOST_SWAPFILE:-/swapfile}
MAILHOST_FSTAB=${MAILHOST_FSTAB:-/etc/fstab}
MAILHOST_SYSCTL_FILE=${MAILHOST_SYSCTL_FILE:-/etc/sysctl.d/90-mailhost.conf}

_swap_kb() { awk '$1 == "SwapTotal:" { print $2 }' "${MAILHOST_MEMINFO:-/proc/meminfo}"; }
_swap_active() { swapon --show=NAME --noheadings 2>/dev/null | grep -qxF "$1"; }

# _swap_on FILE: swapon, then the fstab line once. Returns 1 when the test profile may not turn
# swap on (a container); dies in production.
_swap_on() {
    local f=$1
    if ! swapon "$f" 2>/dev/null; then
        if is_test_profile; then
            log_warn "swapon $f is not permitted here (container?); skipping swap"
            return 1
        fi
        die "swapon $f failed"
    fi
    if ! awk -v f="$f" '$1 == f { found = 1 } END { exit !found }' "$MAILHOST_FSTAB"; then
        echo "$f none swap sw 0 0" >>"$MAILHOST_FSTAB"
        say "changed $MAILHOST_FSTAB"
    fi
    say "swap on ($f)"
}

_swap_create() {
    local f=$1 mb=$2 avail
    avail=$(df --output=avail -m / | tail -n1 | tr -d ' ')
    ((avail >= mb + 1024)) || die "not enough free disk for a ${mb} MB swap file (${avail} MB free, $((mb + 1024)) MB needed)"
    fallocate -l "${mb}M" "$f"
    chmod 0600 "$f"
    mkswap "$f" >/dev/null
    say "created $f (${mb} MB)"
}

module_swap() {
    local want_mb need_kb have_kb gap f tmp
    want_mb=$(tier_value swap_min_mb)
    ((want_mb > 0)) || { say "swap not needed for tier $MAILHOST_TIER"; return 0; }

    tmp=$(mktemp)
    echo 'vm.swappiness = 10' >"$tmp"
    install_file "$tmp" "$MAILHOST_SYSCTL_FILE" 0644 root:root
    rm -f "$tmp"
    if file_changed "$MAILHOST_SYSCTL_FILE"; then
        sysctl -q -p "$MAILHOST_SYSCTL_FILE" >/dev/null 2>&1 || log_warn "could not apply $MAILHOST_SYSCTL_FILE now; it applies at boot"
    fi

    # A swap file of N MB shows a few kB less than N * 1024, so allow 5 %.
    need_kb=$((want_mb * 1024 * 95 / 100))
    have_kb=$(_swap_kb)
    if ((have_kb >= need_kb)); then
        say "swap ok (${have_kb} kB)"
        return 0
    fi
    if [[ -e $MAILHOST_SWAPFILE ]] && ! _swap_active "$MAILHOST_SWAPFILE"; then
        _swap_on "$MAILHOST_SWAPFILE" || return 0
        have_kb=$(_swap_kb)
        ((have_kb < need_kb)) || return 0
    fi
    f=$MAILHOST_SWAPFILE
    [[ ! -e $f ]] || f="$MAILHOST_SWAPFILE-mailhost"
    gap=$((want_mb - (have_kb + 512) / 1024))
    [[ -e $f ]] || _swap_create "$f" "$gap"
    _swap_active "$f" || _swap_on "$f" || return 0
}
