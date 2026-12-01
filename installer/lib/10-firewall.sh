# shellcheck shell=bash
# 10-firewall: ufw with the public mail and web ports (spec §3). SSH (on the ports sshd really
# uses) is allowed before any deny policy, and existing rules are never reset or deleted, so a
# re-run can't lock you out. The closed ports (110, 143, 3306, 6379, 11332-11334) are closed by
# "deny incoming".

MAILHOST_PUBLIC_PORTS=(25 465 587 993 80 443)

# _ssh_ports: every TCP port SSH may be reached on, one "<port>/tcp" per line, from all the
# places that can say so: sshd -T (Port and ListenAddress), ssh.socket (socket-activated sshd on
# 24.04), sshd listeners, and the local port of the SSH sessions open right now (so the session
# running the installer is never cut off).
_ssh_ports() {
    {
        sshd -T 2>/dev/null | awk '
            $1 == "port" { print $2 }
            $1 == "listenaddress" { n = split($2, p, ":"); if (n > 1) print p[n] }'
        if _has_systemd; then
            systemctl show -p Listen ssh.socket 2>/dev/null | grep -oE ':[0-9]+ \(Stream\)' | grep -oE '[0-9]+'
        fi
        ss -ltnpH 2>/dev/null | awk '/"sshd"/ { n = split($4, p, ":"); print p[n] }'
        ss -tnpH 2>/dev/null | awk '$1 == "ESTAB" && /"sshd"/ { n = split($4, p, ":"); print p[n] }'
    } | grep -E '^[0-9]{1,5}$' | sort -un | sed 's#$#/tcp#'
}

# _ssh_allow_rules: the SSH ports found, else ufw's OpenSSH profile, else 22/tcp.
_ssh_allow_rules() {
    local ports
    ports=$(_ssh_ports)
    if [[ -n $ports ]]; then
        echo "$ports"
    elif ufw app info OpenSSH >/dev/null 2>&1; then
        echo OpenSSH
    else
        echo 22/tcp
    fi
}

module_firewall() {
    pkg_install ufw
    local status
    if ! status=$(ufw status verbose 2>&1); then
        is_test_profile || die "ufw cannot run here: $status"
        log_warn "ufw cannot run here (no netfilter, a container?); skipping the firewall"
        return 0
    fi

    # Allow first, then the default policy: SSH is open before anything denies it. An active
    # firewall that already denies incoming keeps its SSH rules as they are, so SSH moved to
    # wg0 (spec §3) or limited to some addresses stays that way on a re-run.
    local rule port ssh
    if [[ $status != *"Status: active"* || $status != *"Default: deny (incoming)"* ]]; then
        ssh=$(_ssh_allow_rules)
        for rule in $ssh; do
            ufw allow "$rule" >/dev/null
        done
        say "SSH allowed on: $(echo "$ssh" | tr '\n' ' ' | sed 's/ $//')"
    fi
    for port in "${MAILHOST_PUBLIC_PORTS[@]}"; do
        ufw allow "$port/tcp" >/dev/null
    done
    # "ufw default" restarts an active firewall even when nothing changes, so set it only when
    # it differs.
    if [[ $status != *"Default: deny (incoming), allow (outgoing)"* ]]; then
        ufw default deny incoming >/dev/null
        ufw default allow outgoing >/dev/null
    fi

    if [[ $status == *"Status: active"* ]]; then
        say "firewall active (rules checked)"
    elif ufw --force enable >/dev/null 2>&1; then
        say "firewall enabled"
    elif is_test_profile; then
        log_warn "ufw could not be enabled here (no netfilter?); skipping the firewall"
    else
        die "ufw could not be enabled"
    fi
}
