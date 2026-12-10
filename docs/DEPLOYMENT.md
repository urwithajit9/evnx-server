# Deploying evnx-server

Target for the first deployment: a 4 GB Ubuntu 22.04 VPS, serving the API at
`https://api.evnx.dev`. Blobs live in Cloudflare R2, email goes through Resend.

Everything here is portable. The stack is four containers driven by env vars, so
moving to another host later is `docker compose up` somewhere else plus a DNS
change — there is nothing provider-specific in the code or the compose file.

---

## Before you start

**Build the image in CI, not on the server.** A release build of this dependency
tree peaks near 2 GB per `rustc` process and cargo runs one per core; with
Postgres and Valkey already resident on a 4 GB box the OOM killer will take
something, possibly Postgres mid-write. Runtime is comfortable — Postgres ~500 MB,
Valkey capped at 256 MB, the server ~100 MB, Caddy ~50 MB — because the server
does **no** Argon2 work. That 64 MiB hashing is entirely client-side; the server
only verifies SRP proofs and BLAKE3 hashes.

`$SERVER_IP` below is the production server's IPv4 address (Hetzner since
2026-10-31; the address is not written here so this file never goes stale).
Set it in your shell first: `SERVER_IP=…`.

**Check the architecture** before publishing an image:

```bash
ssh you@$SERVER_IP uname -m     # expect x86_64
```

`publish-image.yml` builds `linux/amd64`. An `aarch64` host needs
`platforms: linux/arm64` added there first, or containers fail to start in a way
that reads like a corrupt image.

---

## 1. DNS

Add an **A record** in Cloudflare:

| Name | Type | Value | Proxy |
|------|------|-------|-------|
| `api` | A | the server's IPv4 (`$SERVER_IP`) | **DNS only (grey cloud)** |

⚠️ **The grey cloud matters.** Caddy gets its certificate via the HTTP-01
challenge on port 80. If Cloudflare proxies the record, Cloudflare answers that
challenge and Caddy never obtains a cert — the container then retries in a loop
and the site never comes up. You can switch to proxied later using Cloudflare's
origin certificates, but not for the first issuance.

Verify before continuing — DNS must resolve or Let's Encrypt will fail and
[rate-limit you](https://letsencrypt.org/docs/rate-limits/):

```bash
dig +short api.evnx.dev    # must print $SERVER_IP
```

---

## 2. Object storage — Cloudflare R2

`STORAGE_BACKEND=local` is **refused** when `ENVIRONMENT` is not `development`
(`src/config.rs`): a local filesystem is not shared between instances, so a
multi-instance deployment would serve blobs that exist on only one node.
Production needs a real S3 API.

R2 is S3-compatible, so the existing `s3` backend drives it with an explicit
endpoint. From the R2 dashboard you need three things:

| Value | Where |
|---|---|
| `https://<ACCOUNT_ID>.r2.cloudflarestorage.com` | Bucket → Settings → S3 API |
| Access Key ID | shown once when the R2 API token is created |
| Secret Access Key | shown once, same place |

Those go into `.env.prod` as:

```
STORAGE_BACKEND=s3
STORAGE_BUCKET=evnx-vaults
STORAGE_ENDPOINT=https://<ACCOUNT_ID>.r2.cloudflarestorage.com
STORAGE_REGION=auto
STORAGE_PATH_STYLE=true
AWS_ACCESS_KEY_ID=<access key id>
AWS_SECRET_ACCESS_KEY=<secret access key>
```

Three things that go wrong here more often than anything else:

- **`STORAGE_PATH_STYLE=true` is required.** R2's S3 endpoint only serves
  `endpoint/bucket/key`. With virtual-hosted style the client resolves
  `bucket.<account>.r2.cloudflarestorage.com`, which does not exist — and the
  failure reads like a missing bucket rather than a config error.
- **The endpoint carries no bucket name.** The client appends it.
- **The keys are the Access Key ID and Secret Access Key from the R2 token**, not
  a Cloudflare global API key and not the token string itself.

**Keep the bucket private.** The contents are AES-256-GCM blobs the server cannot
read, but blob keys are predictable from vault id and version — a public bucket
would leak which vaults exist and how often they change.

> ⚠️ **Verify a real round trip before trusting it.** S3-compatible providers
> occasionally reject checksum headers that newer clients send, and the failure
> surfaces only on the first upload — not at startup, where storage is merely
> configured. Section 7 does a genuine `evnx cloud push` for this reason; do not
> skip it.

### If you ever need to self-host storage instead

The stack carries an opt-in MinIO profile for hosts that cannot use a provider:

```bash
docker compose -f docker/docker-compose.prod.yml --env-file .env.prod \
  --profile minio up -d
```

with `STORAGE_ENDPOINT=http://minio:9000` and `STORAGE_REGION=us-east-1`. Plain
HTTP is deliberate — it never leaves the Docker bridge network, and
`storage.rs` sets `allow_http` for an `http://` endpoint automatically.

---

## 3. Email — Resend

Registration is useless without it: a user who never receives the verification
link can never reach `/vaults/*`.

1. Resend → **Domains** → add `evnx.dev`.
2. Add the SPF, DKIM and DMARC records it gives you to Cloudflare DNS. These
   **can** be proxied — they are TXT/CNAME records, not the A record above.
3. Wait for verification, then create an API key.

⚠️ Until the domain verifies, Resend rejects sends from `noreply@evnx.dev` and
registration silently produces no email — the server logs the failure and returns
201 regardless, deliberately, so response timing cannot reveal whether an address
exists. Check the logs, not the response.

---

## 4. Prepare the server

```bash
ssh root@$SERVER_IP
```

A non-root user for the stack:

```bash
adduser --disabled-password --gecos "" deploy && usermod -aG sudo deploy
mkdir -p /home/deploy/.ssh && cp ~/.ssh/authorized_keys /home/deploy/.ssh/ \
  && chown -R deploy:deploy /home/deploy/.ssh && chmod 700 /home/deploy/.ssh
```

Docker (official repository — Ubuntu's `docker.io` package lags):

```bash
curl -fsSL https://get.docker.com | sh && usermod -aG docker deploy
```

Firewall — **before** anything is listening:

```bash
ufw allow OpenSSH && ufw allow 80/tcp && ufw allow 443/tcp && ufw --force enable
```

> Postgres and Valkey are never published to the host in
> `docker-compose.prod.yml`, so they are unreachable from outside regardless.
> The firewall is the second layer, not the only one. **Do not use
> `docker/docker-compose.yml` on this box** — the development file binds 5432 and
> 6379 to `0.0.0.0`, which would put your database on the public internet.
> Note also that Docker publishes ports by writing its own iptables rules, which
> bypass ufw — so "ufw denies it" is not protection against a published port.

A little swap, as cheap insurance against a runtime spike:

```bash
fallocate -l 2G /swapfile && chmod 600 /swapfile && mkswap /swapfile && swapon /swapfile
echo '/swapfile none swap sw 0 0' >> /etc/fstab
```

---

## 5. Publish the image

In GitHub: **Actions → Publish image → Run workflow**. It builds from
`docker/Dockerfile.server` and pushes `ghcr.io/urwithajit9/evnx-server:latest`.

**The package is private by default, even for a public repository.** Either:

- make it public — *Packages → evnx-server → Package settings → Change visibility*;
  the image contains no secrets, only the compiled binary — or
- create a PAT with `read:packages` and, on the server:
  `echo "$PAT" | docker login ghcr.io -u urwithajit9 --password-stdin`

---

## 6. Deploy

⚠️ **WHAT THE RUNNING SERVER ACTUALLY LOOKS LIKE** (recorded 2026-10-06, after
two commands were handed over against a path that does not exist):

| | |
|---|---|
| User | **`ubuntu`**, not the `deploy` user created above |
| Checkout | **`/home/ubuntu/evnx-server`** |
| Every compose command | **must carry `--env-file .env.prod`** |

The `deploy` user below was the plan and was not what got used. The section is
kept because it is the right thing for a fresh build; it is **not** a description
of the production server. Run things from `/home/ubuntu/evnx-server` as `ubuntu`.

⛔ **`--env-file .env.prod` is not optional on any of them.** Compose reads `.env`
by default, which does not exist here, so without the flag `POSTGRES_PASSWORD`
and friends are unset — and the postgres service declares
`${POSTGRES_PASSWORD:?…}`, so it fails loudly rather than starting insecurely.
A command that omits it has not been run against this host.

```bash
cd /home/ubuntu/evnx-server
```

---

As `deploy`:

```bash
git clone https://github.com/urwithajit9/evnx-server && cd evnx-server
cp .env.prod.example .env.prod && chmod 600 .env.prod
```

Generate the secrets — do not invent them by hand:

```bash
printf 'JWT_SECRET=%s\nPOSTGRES_PASSWORD=%s\nVALKEY_PASSWORD=%s\nSERVER_DATA_KEY=%s\n' \
  "$(openssl rand -hex 48)" "$(openssl rand -hex 24)" "$(openssl rand -hex 24)" \
  "$(openssl rand -base64 32)"
```

Paste those into `.env.prod` along with the R2 and Resend values, then:

```bash
docker compose -f docker/docker-compose.prod.yml --env-file .env.prod up -d
```

Migrations apply automatically — `main.rs` runs `sqlx::migrate!` at startup.

### `/auth/me` and API tokens: `AUTH_ME_SESSION_ONLY`

`GET /auth/me` returns the Argon2 salt and the sealed private key. CLI versions
before the one that reads `EVNX_KEY_BUNDLE` fetch them with an API token to
unlock a vault in CI, so the setting is switchable:

* **`AUTH_ME_SESSION_ONLY=false` (the default).** A user session gets the full
  response. An API token gets 200 with `argon2_salt` and `encrypted_private_key`
  only. The first read by each token after a server start is logged at info
  level: `API token read key material from /auth/me; set AUTH_ME_SESSION_ONLY=true
  once clients use EVNX_KEY_BUNDLE`, with the token's id, never its value.
* **`AUTH_ME_SESSION_ONLY=true`.** An API token gets 403, as on the other
  account routes. Sessions are unchanged.

**When to flip it:** deploy with it `false` (or unset). After evnx 0.14.0 is out
and CI users have added `EVNX_KEY_BUNDLE`, set it to `true` in `.env.prod` and
redeploy. The deprecation log lines show which token ids still depend on the
old behaviour; once they stop appearing it is safe to flip. The value is read at
startup, so changing it needs a restart:

```bash
docker compose -f docker/docker-compose.prod.yml --env-file .env.prod up -d server
```

### Server data key

`SERVER_DATA_KEY` is 32 random bytes, base64-encoded. The server derives a
separate key for each purpose from it: the TOTP secrets stored in
`users.totp_secret_enc` are sealed under one, and the salts returned for
addresses with no account come from another.

* **Required outside development.** The server refuses to start without it and
  says so in the first log line. In development an unset key falls back to a
  fixed one that is published in the source.
* **Generate it once:** `openssl rand -base64 32`, then put it in `.env.prod`.
* **Back it up with `.env.prod`.** It is not in the database backup, by design.
  Without it every sealed TOTP secret is unreadable, and each account with
  two-factor on is locked out until that factor is removed by hand.
* **Do not change it on a running deployment.** There is no re-sealing step yet.
  Changing the key has the same effect as losing it.
* **Existing accounts keep working.** A TOTP secret stored before this key
  existed is read as it is and rewritten sealed the next time it is used, so no
  migration step is needed.
* **Rolling back** to an image that predates the key: accounts whose TOTP
  secret has already been rewritten sealed would fail every second-factor check
  on the old image, which reads the column as a bare base32 secret.

### Querying the database

Postgres is not published — only Caddy binds a port — so queries go through the
container:

```bash
cd /home/ubuntu/evnx-server && docker compose -f docker/docker-compose.prod.yml --env-file .env.prod exec postgres psql -U evnx -d evnx -c "SELECT slug, plan, subscription_status, paddle_subscription_id FROM organizations WHERE paddle_subscription_id IS NOT NULL;"
```

ⓘ `-U evnx -d evnx` are the compose defaults (`POSTGRES_USER`/`POSTGRES_DB`);
substitute if `.env.prod` overrides them.

⚠️ Prefer the CLI over SQL for anything that changes state — `evnx org delete`
runs the server's own cleanup, where a `DELETE` leaves orphaned blobs in R2.
There is no separate migrator step and no `migrate` subcommand.

---

## 7. Verify

```bash
curl -s https://api.evnx.dev/health          # {"status":"ok","version":"0.1.0"}
curl -sI https://api.evnx.dev/health | grep -i strict-transport
```

HSTS should be present — the server emits it only when `ENVIRONMENT=production`,
so its absence means the environment variable did not take.

Then the real test, from your laptop:

```bash
evnx auth register --email you@example.com     # no --server: this is the default
```

Check the inbox, click the link, then `evnx auth login` and `evnx cloud status --ping`.

---

## 8. Backups — do this on day one

**This is the single point of total data loss.** Postgres holds the *only* copy of
every wrapped vault key (`vault_members.encrypted_vault_key`). The CLI does not
cache it — it fetches and unwraps it per command. So losing this database does not
merely lose metadata: **every blob in object storage becomes cryptographically
unrecoverable, including by the owner who knows their master password.** The master
key unwraps the vault key; the wrapped vault key exists nowhere else.

Object storage does not save you here. R2 holds the ciphertext; Postgres holds the
key that opens it.

### Set it up

Create a **separate** bucket — `evnx-backups` — in the same R2 account.

> Separate, not a prefix, so it can carry its own lifecycle rules and ideally its
> own API token. The dump contains every `srp_verifier`, which is
> password-equivalent for an **offline** dictionary attack. Anyone who can read
> backups can attack master passwords at their leisure, with no rate limiting and
> no lockout. If the server's own token is ever compromised, it should not also be
> able to read or delete the backups.

Create it in the Cloudflare dashboard (R2 → Create bucket → `evnx-backups`).
An **Object** Read & Write token cannot create buckets, only use them, so the
`aws s3 mb` shortcut usually fails with `AccessDenied` — use the dashboard.

Confirm the server can reach it before going further:

```bash
docker run --rm -e AWS_ACCESS_KEY_ID -e AWS_SECRET_ACCESS_KEY -e AWS_DEFAULT_REGION=auto \
  amazon/aws-cli:latest s3 ls s3://evnx-backups/ --endpoint-url "$STORAGE_ENDPOINT"
```

Empty output is success. `NoSuchBucket` means it was not created; `InvalidAccessKeyId`
or `SignatureDoesNotMatch` means the token is wrong or lacks access to this bucket.

### Set `.env.prod`

```
BACKUP_BUCKET=evnx-backups
BACKUP_ALERT_EMAIL=you@example.com
```

`BACKUP_ALERT_EMAIL` is where failures are reported. **Leave it empty and failures
are silent**, which for a backup is indistinguishable from having none — you find
out at the moment you needed it. It reuses `RESEND_API_KEY`, so it costs nothing.

### Install the units

```bash
sudo cp scripts/evnx-backup.service scripts/evnx-backup.timer \
        scripts/evnx-backup-failure@.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now evnx-backup.timer
```

Run one immediately rather than waiting for 03:00:

```bash
sudo systemctl start evnx-backup.service; journalctl -u evnx-backup -n 40 --no-pager
```

> Note the `;`. **Not `&&`** — `systemctl start` on a `Type=oneshot` unit exits
> non-zero when the job fails, so `&&` short-circuits and swallows exactly the log
> you need to diagnose the failure.

Check the schedule with `systemctl list-timers evnx-backup`.

### Failure alerting, and what it cannot catch

`evnx-backup.service` carries `OnFailure=evnx-backup-failure@%n.service`, which
emails the last 25 journal lines through Resend. The excerpt is passed through a
redaction filter first (`re_…` keys, `evnx_tok_…`, any `*KEY=`/`*SECRET=`/`*TOKEN=`
assignment, the R2 account ID, and any 40+ character high-entropy blob), because it
leaves the machine.

Test it without breaking anything real:

```bash
sudo systemctl start evnx-backup-failure@evnx-backup.service.service
journalctl -u 'evnx-backup-failure@*' -n 20 --no-pager
```

**This only catches a backup that ran and failed.** Nothing on the box can report a
backup that never ran at all — a powered-off host, a disabled timer, a broken
systemd. Each success therefore stamps `scripts/.last-success`, and the check for
that case is staleness:

```bash
cat scripts/.last-success        # UTC timestamp of the last successful upload
systemctl list-timers evnx-backup   # confirm the timer is actually scheduled
```

Anything older than ~48 hours means backups have stopped even though nothing has
alerted. A genuinely robust setup watches for that absence from **off** the box;
until there is one, this check belongs in whatever routine you already have.

### What the script refuses to do

It will not upload a dump under 1 KiB, one that fails `gzip -t`, or one that does
not contain `CREATE TABLE public.vault_members`. An empty backup silently
replacing a good one is worse than no backup, so each of those is a hard failure.
Pruning happens only *after* a successful upload, so a failing upload cannot
quietly erode the history.

### Test the restore — an untested backup is a hypothesis

```bash
./scripts/restore.sh --list                     # what is in the bucket
./scripts/restore.sh --dry-run <file.sql.gz>    # restore into a scratch database
```

`--dry-run` restores into a throwaway database and prints the row counts, proving
the dump is genuinely restorable without touching production. **Do this monthly.**
A real restore requires typing the database name to confirm, stops the server so
nothing writes mid-restore, and starts it again afterwards.

### What is *not* backed up, and why

| | |
|---|---|
| **R2 blobs** | Already off-box and replicated by Cloudflare. Losing the server costs no ciphertext |
| **Valkey** | Sessions, rate-limit counters, SRP state — all ephemeral. Losing it signs people out, nothing more |
| **Caddy certificates** | Re-issued automatically |
| **`.env.prod`** | ⚠️ **Your responsibility, and it is not automated on purpose.** Backing it up to R2 using credentials that live *inside it* is circular: lose the box and you need the file to reach the backup of the file. Keep a copy in a password manager. Without it the stack cannot be rebuilt, and `JWT_SECRET` in particular cannot be regenerated without signing every existing session out |

---

## 8b. Monitoring — three services, three different jobs

⚠️ They are **not alternatives**. Each catches a failure the others structurally
cannot, and the evnx outages so far have been one of each.

| | Watches | Catches | Cannot catch |
|---|---|---|---|
| **UptimeRobot** | `GET /health/ready` | the API being down or degraded | a backup that never ran |
| **BetterStack** | `GET /health/ready` | the same, with incident handling and a status page | the same |
| **Healthchecks.io** | an inbound ping from `backup.sh` | a backup that never ran | the API being down |

### ⚠️ Point the HTTP monitors at `/health/ready`, not `/health`

`/health` is a static JSON literal. It answers `{"status":"ok"}` with Postgres
unreachable and Valkey gone, because nothing in it touches either — a monitor
pointed there reports a healthy service while every request that matters returns
500, which is precisely the failure the monitor exists to catch.

`/health/ready` runs `SELECT 1` and a Valkey read, and answers **503** when either
fails. It is unauthenticated (a monitor cannot sign in) and deliberately says
nothing but subsystem names and `ok`/`failed`.

`/health` stays as it is because `deploy-drift.yml` reads its `build` field, and a
transient database blip must not make deploy drift unreadable.

```
URL       https://api.evnx.dev/health/ready
Expect    HTTP 200
```

#### What the free tiers actually give you (checked 2026-09-30)

| | UptimeRobot Free | BetterStack Free | Healthchecks.io Hobbyist |
|---|---|---|---|
| Cost | $0, no card | $0 | $0 |
| Capacity | 50 monitors | 10 monitors & heartbeats, 1 status page | 20 checks |
| Interval | **5 min** | **3 min** | n/a — inbound ping |
| Alert channels | e-mail, mobile push, 25 one-off SMS credits | **Slack and e-mail only** | e-mail and integrations |
| History | — | 3 GB logs / traces, 3 days | **100 log entries per check** |
| ⚠️ Limits | **5 integrations**, no extra seats, no login seats | no phone or SMS | — |

⚠️ **Do the arithmetic before choosing an alert threshold.** UptimeRobot's 5-minute
interval with "alert after 2 consecutive failures" means **10 to 15 minutes** before
anyone is told. Far better than the previous state, where an outage was noticed by a
user, but not a number to assume rather than know.

The split that follows from those numbers:

* **UptimeRobot — alert on the first failure**, to e-mail and mobile push. Its
  interval already supplies the delay a wait-for-two rule is usually buying.
* **BetterStack — alert after two**, to **Slack**. Slower, more certain, and on a
  genuinely different channel rather than a second copy in the same inbox.

⚠️ Neither free tier gives sustained phone alerts — UptimeRobot's 25 SMS credits are
one-off. If a page at 3 a.m. matters, that is the thing to pay for, and it is the only
thing here worth paying for yet.

Two monitors pointed at the same inbox produce two identical pages for one blip, and
the usual outcome is that both get muted — leaving nothing while appearing to be two.
Different channels is the whole reason for running two.

⚠️ UptimeRobot's 5-integration cap is per account, not per monitor, and SSL and
domain-expiry monitors are worth one each: `api.evnx.dev`, `app.evnx.dev` and
`evnx.dev` all have certificates that expire.

⚠️ Healthchecks.io keeps **100 log entries per check**. At one backup a night that is
roughly three months of history — ample, but not an audit trail. The audit trail is
`audit_events`, and the dumps themselves are in R2.

### Healthchecks.io — the dead man's switch

Create a check named `evnx-backups`, period **1 day**, grace **2 hours** (the timer
fires around 03:00 with systemd's randomised delay). Copy its ping URL into
`.env.prod`:

```bash
echo 'BACKUP_HEALTHCHECK_URL=https://hc-ping.com/<your-uuid>' >> .env.prod
```

`backup.sh` then pings `/start` when it begins, the base URL only after the dump has
uploaded and passed its content check, and `/fail` on any `die`. Unset, every ping is
a no-op and the backup behaves exactly as before; a ping that fails is swallowed,
because a monitoring outage must never turn a successful backup into a failed one.

Test it by making a run fail on purpose, and confirm the alert arrives. **An untested
alarm is worth as much as an untested backup.**

```bash
BACKUP_BUCKET=definitely-not-a-bucket ./scripts/backup.sh   # fails at the preflight
sudo systemctl start evnx-backup.service                    # then clear it
```

⚠️ **Use that form, not `ENV_FILE=/nonexistent`.** The latter dies before
`.env.prod` is read, so `BACKUP_HEALTHCHECK_URL` is still empty and **no `/fail` ping
is sent** — the run exits 1 and the check stays green, which tests the exit code and
nothing else. Failing at the preflight happens after the config loads, so the ping
goes out.

⚠️ And run the second command. A failure test leaves the check **red** until a
successful run clears it, and a check that is already red cannot tell you about the
next real failure.

That the first form does not ping is not a gap, incidentally: if `.env.prod` really
became unreadable at 03:00 there would be no ping at all, and Healthchecks.io alarms
on the **absence** after the grace period. The `/fail` ping only makes the alarm
faster; the absence is what makes it certain.

⚠️ Treat the ping URL as a credential: anyone holding it can silence the alarm by
pinging it themselves.

### Why this section exists

The nightly backup failed **every night from 15 to 30 September 2026** — fifteen
nights — and nothing said so. Three independent faults, each sufficient on its own,
and the one that kept it invisible for the last nine nights produced no log output
at all. `OnFailure=` was also never installed, so even the failures that did speak
had nowhere to speak to.

A dead man's switch is the only one of these three that would have caught it on the
first night.

---

## 9. Updating

```bash
./scripts/deploy.sh <commit-sha>        # or `latest`
./scripts/deploy.sh <commit-sha> --dry-run
```

The published tags are short commit SHAs, plus `latest` on `main` — so a deploy
can name the commit it means.

⚠️ **The script exists because the three obvious commands cannot tell you
whether the deploy took.** They are still correct and still here:

```bash
docker compose -f docker/docker-compose.prod.yml --env-file .env.prod pull server
docker compose -f docker/docker-compose.prod.yml --env-file .env.prod up -d server
curl -sf https://api.evnx.dev/health
```

Two things they leave open:

* `pull server` fetches **`:latest`**, which is whatever was pushed most
  recently. A merge landing while you deploy hands you a different binary and
  nothing says so. The script pins `EVNX_IMAGE` to the tag you named — the
  compose file has always supported it
  (`image: ${EVNX_IMAGE:-…:latest}`).
* ⛔ **`curl -sf /health` proves something is serving, not that it is the new
  build.** A container that fails at startup leaves the previous one in front
  of you, and `restart: unless-stopped` keeps it there — so the health check
  passes while the deploy did not happen. The script asserts `/health`'s
  `build` field equals the commit it deployed, and fails if it does not.

ⓘ `--env-file .env.prod` is on every command for a reason worth restating:
without it Compose falls back to `.env`, which on this host is the
**development** file. Every value would be wrong, and most of them silently.

Migrations run on startup, so a schema change ships with the image. That also
means **a rollback is not always safe**: an image that predates a migration will
meet a database that has already applied it. The script diffs `migrations/`
between the running build and the target and says so, but it will not decide
for you — check before rolling back across one.

---

## 10. Housekeeping: unreferenced blobs

A re-key deletes the blobs it replaced once it has committed. If that delete
fails the object stays behind, as does a blob from a push that failed after its
upload, or a re-key that was staged and never swapped. Nothing reads them, but
they hold ciphertext, so they are worth clearing now and then.

```bash
# Lists what would be deleted. Changes nothing.
docker compose -f docker/docker-compose.prod.yml --env-file .env.prod \
  exec server evnx-server sweep-blobs

# Deletes it.
docker compose -f docker/docker-compose.prod.yml --env-file .env.prod \
  exec server evnx-server sweep-blobs --apply
```

It lists the storage bucket, then the `vault_versions` table, and offers objects
under `vaults/` that no row points to. Objects younger than 24 hours are left
alone, because a push in flight or a staged re-key looks the same as an orphan;
`--min-age-hours N` changes that. Anything under `vaults/` that is not shaped
like a blob key is counted and never touched. Running it again after `--apply`
finds nothing.

### Counts: users, plans, subscriptions

```bash
docker compose -f docker/docker-compose.prod.yml --env-file .env.prod \
  exec server evnx-server stats          # --json for scripts
```

Read only, in one snapshot, and counts only: no email address or id is printed.

```
Users           total 12  active 11  verified 9  2FA 2
  new           7 days 1  30 days 4  signed in in 30 days 6
  own plan      free 10 · team 1 · enterprise 0
  effective     free 8 · team 3 · enterprise 0  (a seat in an organisation counts)

Organizations   live 2  paying 1  paid seats 5
  plan          free 1 · team 1 · enterprise 0
  subscription  none 1 · trialing 0 · active 1 · past_due 0 · paused 0 · canceled 0

Vaults          live 7  versions 30
```

"Paid" has two answers and both are shown. `own plan` is what each account pays
for itself; `effective` is the plan that applies, a seat in a live organisation
included (the rule the quotas use). An organisation is `paying` while its
subscription is `active` or `past_due`, or `canceled` with the paid period not
yet over; `trialing` and `paused` are not. `paid seats` adds up the seats those
organisations bought (an unlimited one adds nothing). On Railway, run it from
`railway ssh` on the server service.

## 11. What the audit trail does and does not guarantee

`audit_events` is append-only through a trigger (migration 006): the
application cannot edit or delete a row. Two limits are inherent:

* **The database owner can drop the trigger**, and then edit or delete rows.
  No application change prevents that. Protect it with database privileges, and
  keep the off-box backups, which are the copy an owner cannot reach.
* **Pull events are written in the background and are not retried.** A failed
  write is logged at `warn` (`could not record a pull event`) and the pull still
  succeeds. A push event is written in the same transaction as the version, so a
  push whose audit row cannot be written fails.

## Troubleshooting

| Symptom | Cause |
|---|---|
| Caddy loops, no certificate | The A record is proxied (orange cloud), or port 80 is blocked. Cloudflare answers the ACME challenge instead of Caddy |
| Server exits immediately at boot | `Config::from_env()` hard-fails on any missing required variable and names it — read the first log line: `docker logs evnx_server` |
| `STORAGE_BACKEND=local is not shared between instances` | Expected. Set the R2 values; `local` is development-only by design |
| Registration returns 201 but no email arrives | Resend domain not verified yet. Sending is fire-and-forget so registration still succeeds — check `docker logs evnx_server` |
| `Client::open` fails on Valkey | `VALKEY_URL` must use the `redis://` scheme. There is no `valkey://` |
| Container will not start, "exec format error" | amd64 image on an ARM host — rebuild with `platforms: linux/arm64` |
