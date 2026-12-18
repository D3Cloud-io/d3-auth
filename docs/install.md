# Installing D3 Auth

D3 Auth is two containers, the server and Postgres 16, run with Docker Compose. This guide is for
running your own instance on any Linux host with Docker. [`runbooks/deploy.md`](runbooks/deploy.md)
is the same thing for the original instance, with that host's quirks.

You need:

- a host with Docker and the Compose plugin, on a disk that is backed up;
- a hostname for the issuer, such as `auth.example.com`, served over **https**. Tokens carry the
  issuer, and passkeys are bound to its hostname, so choose it once: changing it later signs everyone
  out of every app and loses every passkey;
- a way in from the internet: a Cloudflare Tunnel or a reverse proxy (below). The server never
  publishes a port of its own.

## 1. Files

```bash
mkdir -p /srv/d3auth && cd /srv/d3auth
curl -fsSLO https://raw.githubusercontent.com/D3Cloud-io/d3-auth/main/docker-compose.yml
curl -fsSLo .env https://raw.githubusercontent.com/D3Cloud-io/d3-auth/main/.env.example
chmod 600 .env
```

The image is public: `ghcr.io/d3cloud-io/d3-auth/server`. CI publishes it from `main` only, after
lint, unit, integration, OpenID conformance and end-to-end tests have passed, tagged `sha-<commit>`
and `latest`. Pin a commit; it is what makes a rollback one line.

## 2. Settings

Generate the three secrets on your own machine and keep them in a password manager **before** the
first boot:

```bash
openssl rand -base64 32   # KEK
openssl rand -base64 32   # PEPPER
openssl rand -base64 32   # COOKIE_KEYS
```

Losing `KEK` makes every TOTP secret and signing key unrecoverable, and no backup contains it: a
backup without its KEK restores nobody's second factor.

In `.env`:

| Variable | Value |
|---|---|
| `ISSUER` | `https://auth.example.com`, no trailing slash |
| `D3AUTH_TAG` | `sha-<the commit you are running>` |
| `POSTGRES_PASSWORD` | a fourth random value |
| `KEK` | wraps TOTP secrets and signing keys at rest |
| `PEPPER` | mixed into every password hash; changing it invalidates every password |
| `COOKIE_KEYS` | comma-separated, newest first; rotate by prepending and keeping the old one a while |
| `OPERATOR_DISPLAY_NAME` | who people are told to ask when they are stuck ("Trouble signing in? Ask …") |

Delete the `DATABASE_URL` line: Compose builds it from `POSTGRES_PASSWORD`. Mail and backups are
below; everything else in `.env.example` can stay as it is.

## 3. The way in

The server trusts `X-Forwarded-Proto`, `X-Forwarded-For` and `CF-Connecting-IP`, because something
in front of it terminates TLS. That is only safe if **nothing else can reach it**: put it behind
exactly one of the two below, and never publish a host port for it.

### A Cloudflare Tunnel

Create a remotely managed tunnel in Cloudflare (Zero Trust → Networks → Tunnels) with one public
hostname, `auth.example.com` → `http://server:3000`. Then:

```bash
curl -fsSLO https://raw.githubusercontent.com/D3Cloud-io/d3-auth/main/docker-compose.tunnel.yml
echo 'TUNNEL_TOKEN=<the tunnel token>' >> .env
alias d3auth='docker compose -f docker-compose.yml -f docker-compose.tunnel.yml'
```

A rate-limiting rule on `/api/interaction/`, `/oidc/auth` and `/oidc/token` (block, not challenge:
a challenge page breaks sign-in on a phone) absorbs floods; [deploy.md §5](runbooks/deploy.md) has
the one the original instance uses. The per-account throttle works without it.

### A reverse proxy

Run the proxy in the same Compose project, so it reaches `server:3000` over the project's network.
It must **overwrite** `CF-Connecting-IP` with the real client address — the server reads it first,
and a header a client could set itself would let anyone pick the address the per-IP throttle sees.

`docker-compose.proxy.yml`, beside the other two:

```yaml
services:
  caddy:
    image: caddy:2
    ports: ["80:80", "443:443"]
    volumes:
      - ./Caddyfile:/etc/caddy/Caddyfile:ro
      - caddy-data:/data
    depends_on:
      server:
        condition: service_healthy
    restart: unless-stopped
volumes:
  caddy-data:
```

`Caddyfile`:

```caddy
auth.example.com {
	reverse_proxy server:3000 {
		header_up CF-Connecting-IP {remote_host}
	}
}
```

```bash
alias d3auth='docker compose -f docker-compose.yml -f docker-compose.proxy.yml'
```

With nginx it is `proxy_set_header CF-Connecting-IP $remote_addr;` and
`proxy_set_header X-Forwarded-Proto $scheme;`, with `proxy_pass http://server:3000;`.

## 4. Mail

D3 Auth mails invites, account resets and alerts. `MAIL_DRIVER` picks how:

| Driver | Settings | For |
|---|---|---|
| `smtp` | `SMTP_URL=smtps://user:pass@smtp.example.com:465`, `MAIL_FROM` | any mail provider |
| `worker` | `MAIL_RELAY_URL`, `MAIL_RELAY_SECRET`, `MAIL_FROM` | the Cloudflare Email relay in [`workers/mail-relay`](../workers/mail-relay); setup in [deploy.md §10a](runbooks/deploy.md) |
| `log` | none | trying it out: messages go to the server log, and nobody receives them |

Once you are signed in, **Settings → Mail** in the console overrides these, keeps an SMTP password
sealed under the KEK, and has *Send a test message to me*.

## 5. Start it

```bash
d3auth pull
d3auth up -d
d3auth logs -f server     # migrations applied → provider ready → listening
```

Then, from anywhere:

```bash
curl -s https://auth.example.com/.well-known/openid-configuration | jq -r .issuer   # https://auth.example.com
curl -s -o /dev/null -w '%{http_code}\n' https://auth.example.com/readyz            # 200
```

If the issuer reads `http://` or an internal name, the tunnel or proxy is not sending
`X-Forwarded-Proto` and `Host`. Fix that before anyone signs in.

## 6. Claim it

There is no public sign-up. A new instance is claimed once, by whoever holds the setup code it
prints at boot:

```bash
d3auth logs server | grep setupCode
```

Open `https://auth.example.com/login/setup`, enter the code with your email, username, name and a
password, and you are the owner. The screen then refuses for good. Claim it as soon as the hostname
is live: until then, the code in your log is the only thing between the internet and an owner
account. Lost the code? Restart the server and read the new one.

Then, from the console:

1. **Account → Security → Add a passkey.** Signing in with it skips the password, and nobody is
   made an admin without a passkey or an authenticator code.
2. **Settings → Alerts**: who is emailed when a refresh token is reused, someone is made admin,
   sign-in failures spike, mail fails, or a backup is missed.
3. **Apps → Add an app**, then **People → Invite someone** for everyone else.

## 7. Apps, by hand or from a seed file

Apps are added in the console: one D3 Auth already knows from its address (**Apps D3 Auth knows**),
anything else from a manifest (**Your own app**). The
[consumer contract](consumer-contract.md#registering) has the manifest's shape, and the
[examples](../examples/) are three apps that sign in to it.

To let a deploy script or coding agent register apps without the console, make a
[registration key](registration-keys.md) in **Settings → Registration keys**.

If the apps an instance has are part of its configuration rather than something somebody clicks,
put them in a seed file. It is applied on every boot, creates and updates but never deletes, and a
broken one is logged rather than stopping the server.
[`d3auth.seed.example.json`](../d3auth.seed.example.json) shows the shape:

```yaml
# in docker-compose.tunnel.yml or docker-compose.proxy.yml
  server:
    environment:
      SEED_FILE: /config/d3auth.seed.json
    volumes:
      - ./d3auth.seed.json:/config/d3auth.seed.json:ro
```

## 8. Backups

The server dumps the database to its `backups` volume before every migration. For a copy off the
host, set `BACKUP_S3_BUCKET` and its credentials; it then backs up every night at `BACKUP_AT` and runs a
restore drill of that backup at `DRILL_AT` (UTC), and the console's home page shows both.
[`runbooks/backup-restore.md`](runbooks/backup-restore.md) covers the bucket, the KMS key and a real
restore. Keep the KEK somewhere the backups are not.

## Afterwards

| When | Runbook |
|---|---|
| A new release | [upgrade-rollback.md](runbooks/upgrade-rollback.md): change `D3AUTH_TAG`, `pull`, `up -d` |
| Rotating signing keys | [key-rotation.md](runbooks/key-rotation.md) |
| A second admin in an envelope, for when you are unavailable | [sealed-admin.md](runbooks/sealed-admin.md) |
| Nobody can sign in | [break-glass.md](runbooks/break-glass.md) |
