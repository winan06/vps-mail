#!/usr/bin/env bash
# fixture.sh up|down|forward on|off|small-quota on|off: the acceptance test data (plan
# "Testing layers"), loaded as root over the MariaDB socket. step2-acceptance.sh sources this
# file for its functions.
#
# Domains example.test and other.test; example.net stands in for the outside world.
# Mailboxes: alice, bob (suspended), carol, dave (app passwords only), support (shared, no password: alice
# reads and sends, carol only reads) at example.test, and erin@other.test.
# Passwords are random per run and written to $FIXTURE_ENV (0600); `down` removes them.
#   forward on|off:     alice forwards to x@example.net and keeps a copy (only for C16)
#   small-quota on|off: carol's quota is 1 MB (only for C15)

FIXTURE_ENV=${FIXTURE_ENV:-/root/.mailhost-fixture.env}
FIXTURE_VMAIL=${FIXTURE_VMAIL:-/var/vmail}

sql() { mysql --protocol=socket -NB -D "$(sed -n 's/^DB_NAME=//p' /etc/mailhost/db.env)" -e "$1"; }

# hash PASSWORD: Argon2id from PHP's password_hash; the password reaches PHP on stdin.
hash() { printf '%s' "$1" | php -r 'echo password_hash(stream_get_contents(STDIN), PASSWORD_ARGON2ID);'; }

mailbox_id() { sql "SELECT m.id FROM mailboxes m JOIN domains d ON d.id = m.domain_id WHERE CONCAT(m.local_part, '@', d.name) = '$1'"; }

down() {
    sql "DELETE FROM domains WHERE name IN ('example.test', 'other.test')"
    rm -rf "$FIXTURE_VMAIL/example.test" "$FIXTURE_VMAIL/other.test"
    rm -f "$FIXTURE_ENV"
}

up() {
    down
    local alice bob carol dave erin alice_app dave_app d1 d2 v
    for v in alice bob carol dave erin alice_app dave_app; do
        printf -v "$v" '%s' "$(openssl rand -hex 12)"
    done
    sql "INSERT INTO domains (name) VALUES ('example.test'), ('other.test')"
    d1=$(sql "SELECT id FROM domains WHERE name = 'example.test'")
    d2=$(sql "SELECT id FROM domains WHERE name = 'other.test'")
    sql "INSERT INTO mailboxes (domain_id, local_part, password_hash, status, suspended_at, kind, require_app_passwords) VALUES
        ($d1, 'alice', '$(hash "$alice")', 'active', NULL, 'personal', 0),
        ($d1, 'bob', '$(hash "$bob")', 'suspended', UTC_TIMESTAMP(), 'personal', 0),
        ($d1, 'carol', '$(hash "$carol")', 'active', NULL, 'personal', 0),
        ($d1, 'dave', '$(hash "$dave")', 'active', NULL, 'personal', 1),
        ($d1, 'support', NULL, 'active', NULL, 'shared', 0),
        ($d2, 'erin', '$(hash "$erin")', 'active', NULL, 'personal', 0)"
    sql "INSERT INTO shared_access (shared_mailbox_id, member_mailbox_id, can_read, can_send) VALUES
        ($(mailbox_id support@example.test), $(mailbox_id alice@example.test), 1, 1),
        ($(mailbox_id support@example.test), $(mailbox_id carol@example.test), 1, 0)"
    sql "INSERT INTO app_passwords (mailbox_id, name, password_hash) VALUES
        ($(mailbox_id alice@example.test), 'Phone', '$(hash "$alice_app")'),
        ($(mailbox_id dave@example.test), 'Laptop', '$(hash "$dave_app")')"
    (
        umask 077
        printf 'ALICE=%s\nBOB=%s\nCAROL=%s\nDAVE=%s\nERIN=%s\nALICE_APP=%s\nDAVE_APP=%s\n' \
            "$alice" "$bob" "$carol" "$dave" "$erin" "$alice_app" "$dave_app" >"$FIXTURE_ENV"
    )
    echo "fixture up (passwords in $FIXTURE_ENV)"
}

forward() {
    local alice
    alice=$(mailbox_id alice@example.test)
    case ${1:-} in
        on) sql "INSERT INTO forwarding_rules (mailbox_id, destination, keep_copy, created_by_type, created_by_id)
                 VALUES ($alice, 'x@example.net', 1, 'admin', 0) ON DUPLICATE KEY UPDATE active = 1, keep_copy = 1" ;;
        off) sql "DELETE FROM forwarding_rules WHERE mailbox_id = $alice" ;;
        *) return 2 ;;
    esac
}

small_quota() {
    case ${1:-} in
        on) sql "UPDATE mailboxes SET quota_mb = 1 WHERE id = $(mailbox_id carol@example.test)" ;;
        off) sql "UPDATE mailboxes SET quota_mb = DEFAULT(quota_mb) WHERE id = $(mailbox_id carol@example.test)" ;;
        *) return 2 ;;
    esac
    doveadm auth cache flush carol@example.test >/dev/null
}

if [[ ${BASH_SOURCE[0]} == "$0" ]]; then
    set -Eeuo pipefail
    case ${1:-} in
        up) up ;;
        down) down && echo "fixture down" ;;
        forward) forward "${2:-}" ;;
        small-quota) small_quota "${2:-}" ;;
        *) echo "usage: $0 up|down|forward on|off|small-quota on|off" >&2; exit 2 ;;
    esac
fi
