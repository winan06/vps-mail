#!/usr/bin/env bats
# 10-firewall.sh: ufw with the public mail and web ports, never locking out SSH (spec §3).

load helpers

setup() {
    common_setup
    source "$INSTALLER_DIR/lib/10-firewall.sh"
    INSTALL_PROFILE=production
    stub dpkg-query 0 'install ok installed'
    # A working ufw that is still inactive, no sshd -T and no sockets (a host without sshd).
    stub_script ufw '[ "$1" = status ] && echo "Status: inactive"; exit 0'
    stub sshd 1
    stub ss 0
}

line_of() { grep -n -- "$1" "$STUB_LOG" | head -n1 | cut -d: -f1; }

@test "allows OpenSSH before enabling" {
    run module_firewall
    [ "$status" -eq 0 ]
    [ "$(line_of '^ufw allow OpenSSH$')" -lt "$(line_of '^ufw --force enable$')" ]
}

@test "opens exactly 25 465 587 993 80 443 and OpenSSH" {
    run module_firewall
    allows=$(sed -n 's/^ufw allow //p' "$STUB_LOG" | sort | tr '\n' ' ')
    [ "$allows" = "25/tcp 443/tcp 465/tcp 587/tcp 80/tcp 993/tcp OpenSSH " ]
}

@test "never resets or deletes rules" {
    run module_firewall
    ! grep -qE '^ufw (reset|delete)' "$STUB_LOG" || false
}

@test "no netfilter: warns in test, dies in production" {
    stub_script ufw '[ "$1" = status ] && { echo "ERROR: problem running iptables" >&2; exit 1; }; exit 0'
    run module_firewall
    [ "$status" -eq 1 ]
    INSTALL_PROFILE=test
    run module_firewall
    [ "$status" -eq 0 ]
    [[ "$output" == *WARN* ]]
    ! grep -q '^ufw allow' "$STUB_LOG" || false
}

@test "an active firewall is not enabled again" {
    stub_script ufw '[ "$1" = status ] && printf "Status: active\nDefault: deny (incoming), allow (outgoing), disabled (routed)\n"; exit 0'
    run module_firewall
    [ "$status" -eq 0 ]
    ! grep -q -- '--force enable' "$STUB_LOG" || false
}

@test "SSH and the public ports are allowed before the default policy is set" {
    run module_firewall
    last_allow=$(grep -n '^ufw allow ' "$STUB_LOG" | tail -n1 | cut -d: -f1)
    [ "$last_allow" -lt "$(line_of '^ufw default deny incoming$')" ]
}

@test "an active firewall that already has the defaults is not restarted by ufw default" {
    stub_script ufw '[ "$1" = status ] && printf "Status: active\nDefault: deny (incoming), allow (outgoing), disabled (routed)\n"; exit 0'
    run module_firewall
    ! grep -q '^ufw default' "$STUB_LOG" || false
}

@test "allows every port sshd really listens on, before enabling" {
    stub sshd 0 $'port 2222\nport 22\naddressfamily any'
    run module_firewall
    [ "$status" -eq 0 ]
    allows=$(sed -n 's/^ufw allow //p' "$STUB_LOG" | sort | tr '\n' ' ')
    [ "$allows" = "22/tcp 2222/tcp 25/tcp 443/tcp 465/tcp 587/tcp 80/tcp 993/tcp " ]
    [ "$(line_of '^ufw allow 2222/tcp$')" -lt "$(line_of '^ufw --force enable$')" ]
}

@test "allows the port from an sshd ListenAddress" {
    stub sshd 0 $'port 22\nlistenaddress 0.0.0.0:2022\nlistenaddress [::]:2022'
    run module_firewall
    grep -qx 'ufw allow 2022/tcp' "$STUB_LOG"
    grep -qx 'ufw allow 22/tcp' "$STUB_LOG"
}

@test "allows the ports of ssh.socket (socket-activated sshd)" {
    mkdir -p "$MAILHOST_SYSTEMD_DIR"
    stub_script systemctl '[ "$1" = show ] && printf "Listen=[::]:2222 (Stream)\n"; exit 0'
    run module_firewall
    [ "$status" -eq 0 ]
    grep -qx 'ufw allow 2222/tcp' "$STUB_LOG"
}

@test "allows the port of the SSH session that runs the installer" {
    stub ss 0 'ESTAB 0 0 203.0.113.5:2200 198.51.100.7:51234 users:(("sshd",pid=812,fd=4))'
    run module_firewall
    [ "$status" -eq 0 ]
    grep -qx 'ufw allow 2200/tcp' "$STUB_LOG"
    [[ "$output" == *"SSH allowed on: 2200/tcp"* ]]
}

@test "no sshd -T and no OpenSSH profile: allows 22/tcp" {
    stub_script ufw '[ "$1" = status ] && echo "Status: inactive"; [ "$1" = app ] && exit 1; exit 0'
    run module_firewall
    [ "$status" -eq 0 ]
    grep -qx 'ufw allow 22/tcp' "$STUB_LOG"
    ! grep -qx 'ufw allow OpenSSH' "$STUB_LOG" || false
}

@test "a re-run on an active firewall adds no SSH rules (SSH may have moved to wg0)" {
    stub sshd 0 'port 22'
    stub_script ufw '[ "$1" = status ] && printf "Status: active\nDefault: deny (incoming), allow (outgoing), disabled (routed)\n"; exit 0'
    run module_firewall
    [ "$status" -eq 0 ]
    ! grep -qE '^ufw allow (22/tcp|OpenSSH)$' "$STUB_LOG" || false
    grep -qx 'ufw allow 25/tcp' "$STUB_LOG"
}
