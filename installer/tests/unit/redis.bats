#!/usr/bin/env bats
# 40-redis.sh: Redis on localhost with a password (spec §4, plan decision 6).

load helpers

setup() {
    common_setup
    source "$INSTALLER_DIR/lib/40-redis.sh"
    MAILHOST_TIER=tiny
    stub dpkg-query 0 'install ok installed'
    stub service 0
    CONF="$MAILHOST_ROOT/etc/redis/redis.conf"
    PASS="$MAILHOST_ROOT/etc/mailhost/redis.pass"
}

@test "binds loopback only with protected mode" {
    run module_redis
    [ "$status" -eq 0 ]
    grep -qx 'bind 127.0.0.1 -::1' "$CONF"
    grep -qx 'protected-mode yes' "$CONF"
    [ "$(grep -c '^bind ' "$CONF")" -eq 1 ]
}

@test "requirepass equals the secret file, both 0640" {
    run module_redis
    grep -qx "requirepass $(cat "$PASS")" "$CONF"
    [ "$(stat -c %a "$CONF")" = 640 ]
    [ "$(stat -c %a "$PASS")" = 640 ]
    [[ "$output" != *"$(cat "$PASS")"* ]]
}

@test "secret kept on re-run, nothing restarted" {
    run module_redis
    before=$(sha256sum "$PASS")
    : >"$STUB_LOG"
    run module_redis
    [ "$(sha256sum "$PASS")" = "$before" ]
    [[ "$output" == *"unchanged $CONF"* ]]
    ! grep -q 'restart' "$STUB_LOG" || false
}

@test "maxmemory from the tier" {
    run module_redis
    grep -qx 'maxmemory 64mb' "$CONF"
    grep -qx 'maxmemory-policy volatile-lru' "$CONF"
}
