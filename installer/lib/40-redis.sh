# shellcheck shell=bash
# shellcheck disable=SC2034 # template variables are read by render_template through ${!name}
# 40-redis: Redis on localhost with a generated password (plan decision 6); maxmemory from the
# tier (spec §18).

module_redis() {
    pkg_install redis-server
    local pass="$MAILHOST_ROOT/etc/mailhost/redis.pass" conf="$MAILHOST_ROOT/etc/redis/redis.conf" stage
    ensure_secret "$pass" 0640 root:redis
    stage=$(staging_dir)
    REDIS_PASSWORD=$(secret_value "$pass")
    REDIS_MAXMEMORY=$(tier_value redis_maxmemory)
    render_template "$MAILHOST_INSTALLER_DIR/templates/redis/redis.conf" "$stage/redis.conf" REDIS_PASSWORD REDIS_MAXMEMORY
    REDIS_PASSWORD=''
    install_file "$stage/redis.conf" "$conf" 0640 root:redis
    svc_apply_restart redis-server "$conf"
}
