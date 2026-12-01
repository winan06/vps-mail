#!/usr/bin/env bats
# 03-swap.sh: a swap file on the tiny and small tiers (spec §18).

load helpers

setup() {
    common_setup
    source "$INSTALLER_DIR/lib/03-swap.sh"
    INSTALL_PROFILE=production
    MAILHOST_TIER=tiny
    export MAILHOST_MEMINFO="$BATS_TEST_TMPDIR/meminfo"
    export MAILHOST_SWAPFILE="$BATS_TEST_TMPDIR/swapfile"
    export MAILHOST_FSTAB="$BATS_TEST_TMPDIR/fstab"
    export MAILHOST_SYSCTL_FILE="$BATS_TEST_TMPDIR/sysctl.d/90-mailhost.conf"
    printf 'UUID=abc / ext4 defaults 0 1\n' >"$MAILHOST_FSTAB"
    swap 0
    stub_script fallocate 'touch "${@: -1}"'
    stub mkswap 0
    stub swapon 0
    stub sysctl 0
    stub_script df 'printf "Avail\n50000\n"'
}

swap() { printf 'MemTotal:  960000 kB\nSwapTotal: %s kB\n' "$1" >"$MAILHOST_MEMINFO"; }

@test "creates swap when below swap_min_mb, fstab line added once" {
    run module_swap
    [ "$status" -eq 0 ]
    grep -q "^fallocate -l 2048M $MAILHOST_SWAPFILE$" "$STUB_LOG"
    grep -q "^swapon $MAILHOST_SWAPFILE$" "$STUB_LOG"
    [ "$(stat -c %a "$MAILHOST_SWAPFILE")" = 600 ]
    [ "$(grep -c "^$MAILHOST_SWAPFILE none swap sw 0 0$" "$MAILHOST_FSTAB")" -eq 1 ]
    grep -q '^vm.swappiness = 10$' "$MAILHOST_SYSCTL_FILE"

    swap 2097148
    run module_swap
    [ "$status" -eq 0 ]
    [ "$(grep -c "^$MAILHOST_SWAPFILE none swap sw 0 0$" "$MAILHOST_FSTAB")" -eq 1 ]
    [ "$(grep -c '^fallocate' "$STUB_LOG")" -eq 1 ]
}

@test "does nothing when SwapTotal is enough or swap_min_mb is 0" {
    swap 4194300
    run module_swap
    ! grep -q '^fallocate' "$STUB_LOG" || false

    rm -f "$MAILHOST_SYSCTL_FILE"
    swap 0
    MAILHOST_TIER=standard
    run module_swap
    [ "$status" -eq 0 ]
    ! grep -q '^fallocate' "$STUB_LOG" || false
    [ ! -e "$MAILHOST_SYSCTL_FILE" ]
}

@test "refuses when the disk is too small" {
    stub_script df 'printf "Avail\n2500\n"'
    run module_swap
    [ "$status" -eq 1 ]
    [[ "$output" == *"disk"* ]]
    ! grep -q '^fallocate' "$STUB_LOG" || false
}

@test "swapon failure warns in test, dies in production" {
    stub swapon 1
    run module_swap
    [ "$status" -eq 1 ]
    ! grep -q swapfile "$MAILHOST_FSTAB" || false

    INSTALL_PROFILE=test
    rm -f "$MAILHOST_SWAPFILE"
    run module_swap
    [ "$status" -eq 0 ]
    [[ "$output" == *"WARN"* ]]
    ! grep -q swapfile "$MAILHOST_FSTAB" || false
}

@test "an active swap file that is too small gets a second file for the gap" {
    touch "$MAILHOST_SWAPFILE"
    swap 1048572
    stub_script swapon '[ "$1" = --show=NAME ] && { echo "'"$MAILHOST_SWAPFILE"'"; exit 0; }; [ "$1" = "'"$MAILHOST_SWAPFILE"'" ] && exit 1; exit 0'
    run module_swap
    [ "$status" -eq 0 ]
    extra="$MAILHOST_SWAPFILE-mailhost"
    grep -q "^fallocate -l 1024M $extra$" "$STUB_LOG"
    grep -q "^swapon $extra$" "$STUB_LOG"
    ! grep -q "^swapon $MAILHOST_SWAPFILE$" "$STUB_LOG" || false
    [ "$(grep -c "^$extra none swap sw 0 0$" "$MAILHOST_FSTAB")" -eq 1 ]
}

@test "an existing inactive swap file is turned on and topped up in the same run" {
    touch "$MAILHOST_SWAPFILE"
    stub_script swapon '[ "$1" = --show=NAME ] && exit 0; [ "$1" = "'"$MAILHOST_SWAPFILE"'" ] && printf "MemTotal:  960000 kB\nSwapTotal: 524284 kB\n" >"'"$MAILHOST_MEMINFO"'"; exit 0'
    run module_swap
    [ "$status" -eq 0 ]
    grep -q "^swapon $MAILHOST_SWAPFILE$" "$STUB_LOG"
    grep -q "^fallocate -l 1536M $MAILHOST_SWAPFILE-mailhost$" "$STUB_LOG"
}
