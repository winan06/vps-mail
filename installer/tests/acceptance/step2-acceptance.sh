#!/usr/bin/env bash
# shellcheck source-path=SCRIPTDIR
# step2-acceptance.sh: acceptance checks C1-C24 for step 2 (plan Task 12), run as root on the
# server after `mailhost-install --config FILE` in the test profile.
#
# Usage: step2-acceptance.sh [--config /etc/mailhost/install.conf] [--keep]
#
# Each check prints "PASS C<n>", "FAIL C<n>: <detail>" or "SKIP C<n>: <reason>"; the exit status
# is 1 when any check failed. The fixture (fixture.sh) is loaded first and removed at the end
# (--keep leaves it). While the checks run, outbound SMTP is held with defer_transports so mail
# for example.net stays queued where the checks can read it; the test mail is deleted and the
# setting removed before C24 and on exit. Logs: /var/tmp/mailhost-acceptance-<time>/.
set -uo pipefail

HERE="$(cd "$(dirname "$(readlink -f "${BASH_SOURCE[0]}")")" && pwd)"
INSTALLER="$HERE/../../mailhost-install"
CONF=/etc/mailhost/install.conf
KEEP=0
while (($#)); do
    case $1 in
        --config) CONF=${2:?--config needs a file}; shift 2 ;;
        --keep) KEEP=1; shift ;;
        *) echo "usage: $0 [--config FILE] [--keep]" >&2; exit 2 ;;
    esac
done
[[ $EUID -eq 0 ]] || { echo "run as root" >&2; exit 2; }

MAIL_HOST=$(sed -n 's/^MAIL_HOST=//p' "$CONF" | tr -d "\"'")
[[ -n $MAIL_HOST ]] || { echo "no MAIL_HOST in $CONF" >&2; exit 2; }
SERVER=127.0.0.1
VMAIL=/var/vmail
BACKUPS=/var/lib/mailhost/install-backups
RUN=$(date -u +%Y%m%dT%H%M%SZ)
LOGDIR=/var/tmp/mailhost-acceptance-$RUN
mkdir -p "$LOGDIR"
chmod 0700 "$LOGDIR"
export FIXTURE_ENV=${FIXTURE_ENV:-/root/.mailhost-fixture.env}
# shellcheck source=fixture.sh
source "$HERE/fixture.sh"

FAILS=0
pass() { echo "PASS $1"; }
fail() {
    echo "FAIL $1: $2"
    FAILS=$((FAILS + 1))
}
skip() { echo "SKIP $1: $2"; }
# verdict ID PROBLEM...: PASS when no problem was collected.
verdict() {
    local id=$1
    shift
    if (($# == 0)); then pass "$id"; else fail "$id" "$(IFS=';'; echo "$*")"; fi
}

# ---- tools ----

need_tools() {
    local missing=()
    command -v swaks >/dev/null || missing+=(swaks)
    perl -MNet::SSLeay -e1 2>/dev/null || missing+=(libnet-ssleay-perl libio-socket-ssl-perl)
    command -v python3 >/dev/null || missing+=(python3)
    command -v dig >/dev/null || missing+=(bind9-dnsutils)
    if ((${#missing[@]})); then
        apt-get install -y -q "${missing[@]}" >"$LOGDIR/apt.log" 2>&1 || { echo "could not install ${missing[*]}" >&2; exit 2; }
    fi
}

# Python for what swaks cannot do: IMAP sessions, AUTH before STARTTLS, reading the queue.
read -r -d '' PROBE_PY <<'PY'
import imaplib, json, os, smtplib, ssl, subprocess, sys
cmd = sys.argv[1]
if cmd in ('imap-login', 'imap-shared'):
    host, user = sys.argv[2], sys.argv[3]
    ctx = ssl.create_default_context()
    ctx.check_hostname = False          # the test profile uses a self-signed certificate
    ctx.verify_mode = ssl.CERT_NONE
    try:
        m = imaplib.IMAP4_SSL(host, 993, ssl_context=ctx)
        m.login(user, os.environ['PROBE_PASS'])
    except Exception as e:
        print('LOGIN NO', e)
        sys.exit(0)
    print('LOGIN OK')
    if cmd == 'imap-shared':
        typ, data = m.list('""', '"shared/*"')
        print('LIST', ' '.join(d.decode() for d in data if d))
        typ, data = m.select('"shared/support@example.test/INBOX"', readonly=True)
        print('SELECT', typ)
        if typ == 'OK':
            typ, data = m.fetch('1', '(FLAGS)')
            print('FETCH', typ)
    m.logout()
elif cmd == 'auth-before-tls':
    s = smtplib.SMTP(sys.argv[2], 587, timeout=10)
    s.ehlo('acceptance.example.net')
    print('EHLO-AUTH', 'yes' if s.has_extn('auth') else 'no')
    code, msg = s.docmd('AUTH', 'PLAIN AHVzZXIAcGFzcw==')
    print('AUTH', code, msg.decode(errors='replace'))
    s.close()
elif cmd == 'queue':
    out = subprocess.run(['postqueue', '-j'], capture_output=True, text=True).stdout
    for line in out.splitlines():
        msg = json.loads(line)
        for r in msg.get('recipients', []):
            print('\t'.join([msg['queue_id'], msg.get('sender', ''), r['address']]))
PY
probe() { python3 -c "$PROBE_PY" "$@"; }

# smtp NAME SWAKS-ARGS...: one SMTP transaction against $SERVER, logged to $LOGDIR/NAME.log.
smtp() {
    local name=$1
    shift
    swaks --server "$SERVER" --helo acceptance.example.net "$@" >"$LOGDIR/$name.log" 2>&1
}
# smtp_as NAME USER PASSWORD SWAKS-ARGS...: like smtp, logged in with AUTH PLAIN.
smtp_as() {
    local name=$1 user=$2 pass=$3
    shift 3
    smtp "$name" --auth PLAIN --auth-user "$user" --auth-password "$pass" "$@"
}
# The first error reply in a log ("<**" in clear text, "<~*" inside TLS).
smtp_error() { grep -E '^<(\*\*|~\*) ' "$LOGDIR/$1.log" | head -n1 | sed -E 's/^<(\*\*|~\*) +//'; }
smtp_queued() { grep -q 'Ok: queued' "$LOGDIR/$1.log"; }
# reply_is CODE TEXT ERROR: Postfix puts "<address>: ... rejected:" between the code and the text.
reply_is() { [[ $3 == "$1"* && $3 == *"$2"* ]]; }

pw() { sed -n "s/^$1=//p" "$FIXTURE_ENV"; }

# wait_for_mail ADDRESS TOKEN [SECONDS]: the token shows up in a message in the mailbox.
wait_for_mail() {
    local addr=$1 token=$2 secs=${3:-10} home i
    home="$VMAIL/${addr#*@}/${addr%@*}"
    for ((i = 0; i < secs * 2; i++)); do
        grep -rlsqF -- "$token" "$home/new" "$home/cur" && return 0
        sleep 0.5
    done
    return 1
}

# queued_to ADDRESS: "queue_id<TAB>sender" for each queued message with that recipient.
queued_to() { probe queue | awk -F'\t' -v a="$1" '$3 == a { print $1 "\t" $2 }'; }
wait_queued() {
    local i
    for ((i = 0; i < ${2:-10} * 2; i++)); do
        [[ -n $(queued_to "$1") ]] && return 0
        sleep 0.5
    done
    return 1
}

# ---- outbound hold and clean-up ----

HELD=0
hold_outbound() {
    if [[ -n $(postconf -nh defer_transports 2>/dev/null) ]]; then return 0; fi
    postconf -e defer_transports=smtp && postfix reload >/dev/null 2>&1 && HELD=1
}
# Deletes queued mail from or to the test domains, and only that.
purge_test_mail() {
    local id
    for id in $(probe queue | awk -F'\t' '$2 ~ /@example\.(test|net)$|^SRS0=.*=example\.(test|net)=/ || $3 ~ /@(example\.(test|net)|other\.test)$/ { print $1 }' | sort -u); do
        postsuper -d "$id" >/dev/null 2>&1
    done
}
release_outbound() {
    purge_test_mail
    if ((HELD)); then
        postconf -X defer_transports && postfix reload >/dev/null 2>&1
        HELD=0
    fi
}
clean_up() {
    release_outbound
    if ((KEEP == 0)); then "$HERE/fixture.sh" down >/dev/null 2>&1; fi
}
trap clean_up EXIT

# ---- checks ----

c1() {
    local r
    r=$(PROBE_PASS=$(pw ALICE) probe imap-login "$SERVER" alice@example.test)
    if [[ $r == "LOGIN OK" ]]; then pass C1; else fail C1 "$r"; fi
}

c2() {
    if timeout 5 bash -c "exec 3<>/dev/tcp/$SERVER/143" 2>/dev/null; then fail C2 "port 143 accepts connections"; else pass C2; fi
}

c3() {
    smtp c3 --port 25 --quit-after EHLO
    if ! grep -qE '^<-  250[- ]STARTTLS' "$LOGDIR/c3.log"; then fail C3 "no STARTTLS on port 25"
    elif grep -qE '^<-  250[- ]AUTH' "$LOGDIR/c3.log"; then fail C3 "AUTH offered on port 25"
    else pass C3; fi
}

c4() {
    local r
    r=$(probe auth-before-tls "$SERVER" 2>&1)
    if ! grep -qx 'EHLO-AUTH no' <<<"$r"; then fail C4 "AUTH offered before STARTTLS"
    elif ! grep -qE '^AUTH (530|503) ' <<<"$r"; then fail C4 "AUTH before TLS got: $(grep '^AUTH' <<<"$r")"
    else pass C4; fi
}

c5() {
    local t="C5-$RUN"
    smtp_as c5 alice@example.test "$(pw ALICE)" --port 587 --tls --from alice@example.test --to carol@example.test --header "Subject: $t"
    if wait_for_mail carol@example.test "$t" 10; then pass C5; else fail C5 "not in carol's mailbox after 10 s ($(smtp_error c5))"; fi
}

c6() {
    local t="C6-$RUN"
    smtp_as c6 carol@example.test "$(pw CAROL)" --port 465 --tls-on-connect --from carol@example.test --to alice@example.test --header "Subject: $t"
    if wait_for_mail alice@example.test "$t" 10; then pass C6; else fail C6 "not delivered ($(smtp_error c6))"; fi
}

c7() {
    local t="C7-$RUN"
    smtp c7 --port 25 --from someone@example.net --to alice@example.test --header "Subject: $t"
    if wait_for_mail alice@example.test "$t" 10; then pass C7; else fail C7 "not delivered ($(smtp_error c7))"; fi
}

# expect_reject C<n> NAME CODE TEXT SWAKS-ARGS...: the transaction is refused with CODE ... TEXT.
expect_reject() {
    local id=$1 name=$2 code=$3 text=$4 e
    shift 4
    smtp "$name" "$@"
    e=$(smtp_error "$name")
    if reply_is "$code" "$text" "$e"; then pass "$id"; else fail "$id" "expected '$code ... $text', got '${e:-accepted}'"; fi
}

c8() { expect_reject C8 c8 '554 5.7.1' 'Relay access denied' --port 25 --from someone@example.net --to x@example.net --quit-after RCPT; }
c9() { expect_reject C9 c9 '550 5.1.1' '' --port 25 --from someone@example.net --to nobody@example.test --quit-after RCPT; }
c10() { expect_reject C10 c10 '550 5.2.1' 'Recipient unavailable (mailbox_inactive)' --port 25 --from someone@example.net --to bob@example.test --quit-after RCPT; }
c11() { expect_reject C11 c11 '554 5.7.1' 'Log in to send mail as this domain' --port 25 --from x@example.test --to alice@example.test --quit-after RCPT; }

c12() {
    smtp c12 --port 25 --from bounce@news.example.test --to alice@example.test --header "Subject: C12-$RUN"
    if smtp_queued c12; then pass C12; else fail C12 "refused: $(smtp_error c12)"; fi
}

c13() {
    local e
    smtp_as c13 alice@example.test "$(pw ALICE)" --port 587 --tls --from carol@example.test --to erin@other.test --quit-after RCPT
    e=$(smtp_error c13)
    if reply_is '553 5.7.1' 'not owned by user' "$e"; then pass C13; else fail C13 "got '${e:-accepted}'"; fi
}

# auth_ok USER PASSWORD: Dovecot accepts the login (IMAP and SMTP AUTH use the same passdbs).
auth_ok() { doveadm auth test "$1" "$2" >>"$LOGDIR/c14.log" 2>&1; }

c14() {
    local bad=() alice carol p k home
    alice=$(mailbox_id alice@example.test)
    carol=$(mailbox_id carol@example.test)
    auth_ok alice@example.test "$(pw ALICE)" || bad+=("alice main password refused")
    auth_ok alice@example.test "$(pw ALICE_APP)" || bad+=("alice app password refused")
    auth_ok dave@example.test "$(pw DAVE)" && bad+=("dave main password accepted (app passwords only)")
    auth_ok dave@example.test "$(pw DAVE_APP)" || bad+=("dave app password refused")
    auth_ok support@example.test "$(pw ALICE)" && bad+=("shared mailbox login accepted")
    [[ $(PROBE_PASS=$(pw ALICE_APP) probe imap-login "$SERVER" alice@example.test) == "LOGIN OK" ]] || bad+=("IMAP refused alice's app password")
    smtp_as c14-smtp dave@example.test "$(pw DAVE_APP)" --port 587 --tls --from dave@example.test --to carol@example.test --header "Subject: C14-$RUN"
    smtp_queued c14-smtp || bad+=("SMTP refused dave's app password: $(smtp_error c14-smtp)")
    # a new app password works at once
    p=$(openssl rand -hex 12)
    sql "INSERT INTO app_passwords (mailbox_id, name, password_hash) VALUES ($carol, 'Tablet', '$(hash "$p")')"
    auth_ok carol@example.test "$p" || bad+=("carol's new app password refused")
    # the 11th live app password (newest id) does not work (decision 1)
    for k in 2 3 4 5 6 7 8 9 10 11; do
        p=$(openssl rand -hex 12)
        sql "INSERT INTO app_passwords (mailbox_id, name, password_hash) VALUES ($alice, 'Extra $k', '$(hash "$p")')"
    done
    auth_ok alice@example.test "$p" && bad+=("an 11th live app password was accepted")
    sql "DELETE FROM app_passwords WHERE mailbox_id = $alice AND name LIKE 'Extra %'"
    # a revoked app password fails once the auth cache is flushed (Review Focus 3)
    sql "UPDATE app_passwords SET revoked_at = UTC_TIMESTAMP() WHERE mailbox_id = $alice AND name = 'Phone'"
    doveadm auth cache flush alice@example.test >/dev/null
    auth_ok alice@example.test "$(pw ALICE_APP)" && bad+=("revoked app password still accepted")
    home=$(doveadm user -f home alice@example.test 2>&1)
    [[ $home == "$VMAIL/example.test/alice/" ]] || bad+=("home is '$home'")
    [[ $(doveadm user -f uid alice@example.test 2>&1) == 5000 ]] || bad+=("uid is not 5000")
    [[ $(doveadm user -f quota_rule alice@example.test 2>&1) == '*:storage=1024M' ]] || bad+=("quota_rule is not *:storage=1024M")
    verdict C14 "${bad[@]}"
}

c15() {
    local home="$VMAIL/example.test/carol" f e
    small_quota on
    f="$home/cur/$RUN.c15.acceptance:2,S"
    mkdir -p "$home/cur"
    { printf 'From: someone@example.net\r\nSubject: C15 filler\r\n\r\n'; head -c 2097152 /dev/zero | tr '\0' 'x'; } >"$f"
    chown -R vmail:vmail "$home"
    doveadm quota recalc -u carol@example.test
    smtp c15 --port 25 --from someone@example.net --to carol@example.test --quit-after RCPT
    e=$(smtp_error c15)
    rm -f "$f"
    small_quota off
    doveadm quota recalc -u carol@example.test
    if reply_is '552 5.2.2' 'Mailbox is full' "$e"; then pass C15; else fail C15 "got '${e:-accepted}'"; fi
}

SRS_ADDR=''
c16() {
    local t="C16-$RUN" copy own
    forward on
    smtp c16-in --port 25 --from someone@example.net --to alice@example.test --header "Subject: $t"
    wait_queued x@example.net 10
    copy=$(queued_to x@example.net | cut -f2 | head -n1)
    forward off
    purge_test_mail
    smtp_as c16-own alice@example.test "$(pw ALICE)" --port 587 --tls --from alice@example.test --to x@example.net --header "Subject: $t own"
    wait_queued x@example.net 10
    own=$(queued_to x@example.net | cut -f2 | head -n1)
    purge_test_mail
    SRS_ADDR=$copy
    if [[ $copy != SRS0=*"@$MAIL_HOST" ]]; then fail C16 "forwarded copy has sender '${copy:-none queued}'"
    elif [[ $own != alice@example.test ]]; then fail C16 "alice's own mail has sender '${own:-none queued}'"
    else pass C16; fi
}

c17() {
    local e
    if [[ -z $SRS_ADDR ]]; then
        fail C17 "no SRS address from C16"
        return
    fi
    smtp c17-ok --port 25 --from '<>' --to "$SRS_ADDR" --quit-after RCPT
    e=$(smtp_error c17-ok)
    if [[ -n $e ]]; then
        fail C17 "bounce to $SRS_ADDR refused: $e"
        return
    fi
    smtp c17-forged --port 25 --from '<>' --to "SRS0=AAAA=tt=example.net=x@$MAIL_HOST" --quit-after RCPT
    e=$(smtp_error c17-forged)
    if [[ $e == 550* ]]; then pass C17; else fail C17 "forged SRS address got '${e:-accepted}'"; fi
}

# sieve_compiles SCRIPT-TEXT: sievec accepts it (with alice's settings, as vmail).
sieve_compiles() {
    local d="$VMAIL/example.test/alice/sieve-check" rc
    install -d -o vmail -g vmail -m 0700 "$d"
    printf '%s\n' "$1" >"$d/check.sieve"
    chown vmail:vmail "$d/check.sieve"
    sievec -c /etc/dovecot/dovecot.conf -u alice@example.test "$d/check.sieve" >>"$LOGDIR/c18.log" 2>&1
    rc=$?
    rm -rf "$d"
    return $rc
}

alice_script() {
    local d="$VMAIL/example.test/alice/sieve"
    install -d -o vmail -g vmail -m 0700 "$d"
    rm -f "$d/mailhost.svbin"
    if [[ -n $1 ]]; then
        printf '%s\n' "$1" >"$d/mailhost.sieve"
        chown vmail:vmail "$d/mailhost.sieve"
    else
        rm -f "$d/mailhost.sieve" "$d/mailhost.log"
    fi
}

c18() {
    local bad=() t="C18-$RUN" n
    sieve_compiles 'require "enotify";' && bad+=("enotify compiles")
    sieve_compiles 'require "vnd.dovecot.pipe";' && bad+=("vnd.dovecot.pipe compiles")
    sieve_compiles 'require ["fileinto","vacation"];' || bad+=("fileinto+vacation does not compile")
    alice_script 'redirect "x@example.net";'
    smtp c18-redirect --port 25 --from someone@example.net --to alice@example.test --header "Subject: $t redirect"
    wait_for_mail alice@example.test "$t redirect" 10 || bad+=("redirect test not in alice's INBOX")
    sleep 2
    [[ -z $(queued_to x@example.net) ]] || bad+=("redirect queued mail to x@example.net")
    alice_script "require \"vacation\";
vacation :days 7 :subject \"Away\" \"I am away.\";"
    smtp c18-vac1 --port 25 --from vacation@example.net --to alice@example.test --header "Subject: $t vac 1"
    wait_for_mail alice@example.test "$t vac 1" 10
    smtp c18-vac2 --port 25 --from vacation@example.net --to alice@example.test --header "Subject: $t vac 2"
    wait_for_mail alice@example.test "$t vac 2" 10
    sleep 2
    n=$(queued_to vacation@example.net | awk -F'\t' '$2 == "alice@example.test"' | wc -l)
    ((n == 1)) || bad+=("$n vacation replies queued (expected 1)")
    alice_script ''
    purge_test_mail
    verdict C18 "${bad[@]}"
}

c19() {
    local bad=() r u e
    smtp c19-in --port 25 --from someone@example.net --to support@example.test --header "Subject: C19-$RUN"
    wait_for_mail support@example.test "C19-$RUN" 10 || bad+=("no mail delivered to support")
    /usr/local/sbin/mailhost-shared-acl-sync >"$LOGDIR/c19-sync.log" 2>&1 || bad+=("acl sync failed")
    # delivery still works once the acl files exist
    smtp c19-after --port 25 --from someone@example.net --to support@example.test --header "Subject: C19-after-$RUN"
    wait_for_mail support@example.test "C19-after-$RUN" 10 || bad+=("no delivery to support after the acl sync")
    for u in alice carol; do
        r=$(PROBE_PASS=$(pw "${u^^}") probe imap-shared "$SERVER" "$u@example.test")
        grep -q '^LIST .*shared/support@example.test' <<<"$r" || bad+=("$u does not see shared/support@example.test")
        grep -qx 'SELECT OK' <<<"$r" || bad+=("$u cannot select it")
        grep -qx 'FETCH OK' <<<"$r" || bad+=("$u cannot fetch from it")
    done
    r=$(PROBE_PASS=$(pw ERIN) probe imap-shared "$SERVER" erin@other.test)
    grep -qx 'SELECT NO' <<<"$r" || bad+=("erin can select support's mailbox")
    smtp_as c19-sendas-alice alice@example.test "$(pw ALICE)" --port 587 --tls --from support@example.test --to erin@other.test --header "From: support@example.test" --header "Subject: C19 send-as"
    smtp_queued c19-sendas-alice || bad+=("alice cannot send as support: $(smtp_error c19-sendas-alice)")
    smtp_as c19-sendas-carol carol@example.test "$(pw CAROL)" --port 587 --tls --from support@example.test --to erin@other.test --header "From: support@example.test" --quit-after RCPT
    e=$(smtp_error c19-sendas-carol)
    reply_is '553 5.7.1' 'not owned by user' "$e" || bad+=("carol send-as got '${e:-accepted}'")
    sql "DELETE FROM shared_access WHERE member_mailbox_id = $(mailbox_id alice@example.test)"
    /usr/local/sbin/mailhost-shared-acl-sync >>"$LOGDIR/c19-sync.log" 2>&1 || bad+=("acl sync failed after revoke")
    sleep 35
    r=$(PROBE_PASS=$(pw ALICE) probe imap-shared "$SERVER" alice@example.test)
    grep -qx 'SELECT NO' <<<"$r" || bad+=("alice still selects support's mailbox 35 s after revoke")
    verdict C19 "${bad[@]}"
}

c20() {
    local bad=() port san
    for port in 993 465 587; do
        if [[ $port == 587 ]]; then
            san=$(openssl s_client -connect "$SERVER:$port" -starttls smtp -servername "$MAIL_HOST" </dev/null 2>/dev/null | openssl x509 -noout -ext subjectAltName 2>/dev/null)
        else
            san=$(openssl s_client -connect "$SERVER:$port" -servername "$MAIL_HOST" </dev/null 2>/dev/null | openssl x509 -noout -ext subjectAltName 2>/dev/null)
        fi
        grep -qF "DNS:$MAIL_HOST" <<<"$san" || bad+=("$port: no DNS:$MAIL_HOST")
    done
    verdict C20 "${bad[@]}"
}

c21() {
    local bad=() addr port
    while read -r addr; do
        port=${addr##*:}
        case $port in
            110 | 143 | 4190 | 11332 | 11333 | 11334) bad+=("listening on $addr") ;;
            3306 | 6379) [[ $addr == 127.0.0.1:* || $addr == "[::1]:"* ]] || bad+=("$addr is not loopback") ;;
        esac
    done < <(ss -ltnH | awk '{ print $4 }')
    verdict C21 "${bad[@]}"
}

c22() {
    local r
    if [[ -z $(dig +short +time=3 +tries=1 @127.0.0.1 . NS 2>/dev/null) ]]; then
        skip C22 "the root DNS servers cannot be reached from here; run on the VM"
        return
    fi
    r=$(dig +short @127.0.0.1 2.0.0.127.zen.spamhaus.org | tr '\n' ' ')
    if [[ $r == *127.255.255.* ]]; then fail C22 "Spamhaus refused the resolver: $r"
    elif [[ $r == *127.0.0.* ]]; then pass C22
    else fail C22 "unexpected answer: '${r:-none}'"; fi
}

c23() {
    skip C23 "run from the hub (another machine): swaks --server $MAIL_HOST --from someone@example.net --to x@example.net --quit-after RCPT  # expect 554 5.7.1 Relay access denied"
}

c24() {
    local bad=() before after sums_before sums_after s
    local secrets=(/etc/mailhost/db.env /etc/mailhost/redis.pass)
    s=/etc/mailhost/tls/selfsigned/privkey.pem
    if [[ -e $s ]]; then secrets+=("$s"); fi
    before=$(find "$BACKUPS" -mindepth 1 -maxdepth 1 -type d 2>/dev/null | sort)
    sums_before=$(sha256sum "${secrets[@]}")
    "$INSTALLER" --config "$CONF" >"$LOGDIR/c24.log" 2>&1 || bad+=("installer exited $?")
    after=$(find "$BACKUPS" -mindepth 1 -maxdepth 1 -type d 2>/dev/null | sort)
    sums_after=$(sha256sum "${secrets[@]}")
    s=$(grep -E '^(changed|reloaded|restarted|started|created|removed|restored|installed) ' "$LOGDIR/c24.log" | tr '\n' ';')
    [[ -z $s ]] || bad+=("re-run printed: $s")
    [[ $before == "$after" ]] || bad+=("new backup directory: $(comm -13 <(echo "$before") <(echo "$after") | tr '\n' ' ')")
    [[ $sums_before == "$sums_after" ]] || bad+=("a secret changed")
    verdict C24 "${bad[@]}"
}

# ---- run ----

need_tools
"$HERE/fixture.sh" up >"$LOGDIR/fixture.log" 2>&1 || { echo "fixture up failed (see $LOGDIR/fixture.log)" >&2; exit 2; }
hold_outbound
for n in $(seq 1 23); do "c$n"; done
release_outbound
c24
echo "logs: $LOGDIR"
((FAILS == 0))
