# shellcheck shell=bash
# shellcheck disable=SC2034 # template variables are read by render_template through ${!name}
# 20-unbound: local recursive DNS on loopback (spec §2.2), cache sizes from the tier (§18).

MAILHOST_UNBOUND_HELPER=${MAILHOST_UNBOUND_HELPER:-/usr/libexec/unbound-helper}

module_unbound() {
    # dns-root-data is only a Recommends of unbound, and pkg_install skips those.
    pkg_install unbound dns-root-data
    # Unbound will not start without its trust anchor. The systemd unit creates it; without
    # systemd nothing does.
    if [[ ! -s $MAILHOST_ROOT/var/lib/unbound/root.key ]]; then
        "$MAILHOST_UNBOUND_HELPER" root_trust_anchor_update >/dev/null 2>&1 \
            || log_warn "could not create /var/lib/unbound/root.key"
    fi

    local conf="$MAILHOST_ROOT/etc/unbound/unbound.conf.d/mailhost.conf" stage
    stage=$(staging_dir)
    UNBOUND_THREADS=$(tier_value unbound_threads)
    UNBOUND_MSG_CACHE=$(tier_value unbound_msg_cache)
    UNBOUND_RRSET_CACHE=$(tier_value unbound_rrset_cache)
    render_template "$MAILHOST_INSTALLER_DIR/templates/unbound/mailhost.conf" "$stage/mailhost.conf" \
        UNBOUND_THREADS UNBOUND_MSG_CACHE UNBOUND_RRSET_CACHE
    # Listen on ::1 only where the host has it (some containers have no IPv6 loopback).
    if ip -6 addr show dev lo 2>/dev/null | grep -q 'inet6 ::1/'; then
        printf '    interface: ::1\n' >>"$stage/mailhost.conf"
    fi
    unbound-checkconf "$stage/mailhost.conf" >/dev/null 2>&1 \
        || die "unbound config does not validate: $(unbound-checkconf "$stage/mailhost.conf" 2>&1 | head -n1)"
    install_file "$stage/mailhost.conf" "$conf" 0644 root:root

    if _has_systemd; then
        local resolved="$MAILHOST_ROOT/etc/systemd/resolved.conf.d/mailhost.conf"
        install_file "$MAILHOST_INSTALLER_DIR/templates/systemd/resolved-mailhost.conf" "$resolved" 0644 root:root
        if file_changed "$resolved"; then svc_restart systemd-resolved; fi
    fi

    svc_apply_restart unbound "$conf"
}
