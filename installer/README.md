# mailhost-install

Sets up the mail server described in `docs/superpowers/specs/2026-10-31-mailhost-design.md` on a fresh **Ubuntu 24.04** server. It can be run again safely: a second run with the same config changes nothing.

## Run it

```bash
sudo install -d -m 0755 /etc/mailhost
sudo cp installer/install.conf.example /etc/mailhost/install.conf   # then edit it
sudo installer/mailhost-install --config /etc/mailhost/install.conf
```

- `--only MODULE` runs one module, for example `--only postfix`.
- `--retier` detects the size tier again, for example after a VPS upgrade.
- Each file is reported as `changed` or `unchanged`. The full log is `/var/log/mailhost-install.log`, and the summary is `/root/mailhost-install-report.txt`.
- Old versions of changed files are kept in `/var/lib/mailhost/install-backups/<run id>/`.
- Your own changes go in `/etc/mailhost/local/`, which the installer never touches:
  - `postfix-main.cf` is appended to Postfix's `main.cf`;
  - `dovecot/*.conf` is included last by Dovecot.

## Profiles

- **`production` (default):** every pre-flight check must pass (A record, PTR, outbound port 25, `wg0`), and certificates come from Let's Encrypt. `CF_API_TOKEN_FILE` is required. The example config is production, so an unedited copy stops with an error.
- **`test`:** for a local VM or a container. The network checks only warn, and certificates stay self-signed. Everything else is the same. A server behind NAT fails the A-record check in production, because the A record has to match one of its own addresses.

## Size tiers (spec §18)

The first run reads the RAM and saves a tier in `/etc/mailhost/tier`. The tier sets cache sizes, worker counts and swap; the values are in `tiers.conf`.

| Tier | RAM | Notes |
|---|---|---|
| tiny | under ~1.8 GB | 2 GB swap; no virus scanning (step 3) |
| small | under ~3.7 GB | 1 GB swap |
| standard | under ~7.5 GB | recommended |
| large | above | bigger caches, more workers |

The saved tier is kept on every re-run, even after a RAM upgrade. Run with `--retier` to detect it again, or set `RESOURCE_TIER=` in the config to force one. The minimum is 1 GB (`MemTotal` ≥ 900,000 kB).

## Tests

- **Unit tests** need no root: `bats installer/tests/unit`, and
  `shellcheck -x installer/mailhost-install installer/lib/*.sh installer/bin/* installer/tests/acceptance/*.sh`.
- **Acceptance tests** run as root, after a full install: `installer/tests/acceptance/step2-acceptance.sh`
  (`--keep` leaves the test data). They load their own test domains (`example.test`, `other.test`),
  hold outbound mail while they run, and remove both afterwards. The last check (C24) runs the
  installer again and expects nothing to change.
- **In a container without systemd** (an agent workspace), services start through `service`. In the
  test profile the firewall and swap modules only warn when the container cannot run them, and C22
  prints `SKIP` when the root DNS servers cannot be reached.
- **On the VM**, every check must pass. C23 always prints `SKIP` because it must come from another
  machine: on the hub, run
  `swaks --server <MAIL_HOST> --from someone@example.net --to x@example.net --quit-after RCPT`
  and expect `554 5.7.1 ... Relay access denied`.

## Folder names

IMAP folders use `/` as the separator, and the mail store is Maildir++, which keeps every folder
as one directory named with dots. So a folder name may not contain a `.`: Dovecot refuses
`Projects/2026 Q1.v2` with "Character not allowed in mailbox name: '.'", while `Work/Boss` works.
Step 7's folder picker must refuse a `.` too.

## Shared mailboxes

Members see a shared mailbox as `shared/<address>/` in their mail app. Their rights come from
`v_shared_acl`: `/usr/local/sbin/mailhost-shared-acl-sync` writes them into the `dovecot-acl` files
of the shared mailbox (as the `vmail` user) and asks Dovecot to update its shared list
(`doveadm acl recalc`). With systemd it runs every minute (`mailhost-shared-acl-sync.timer`);
without systemd, run it after changing shared access. `--full` rebuilds Dovecot's shared list for
every shared mailbox.
