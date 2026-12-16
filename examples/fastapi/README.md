# FastAPI example

A FastAPI app that signs in with D3 Auth through [`d3auth-client`](../../packages/auth-client-python),
in one file ([`main.py`](main.py)). It does what the [consumer contract](../../docs/consumer-contract.md)
asks of every app:

- offers *Sign in with D3 Auth* only while the provider's health probe answers;
- signs in with authorization code + PKCE, `state` and `nonce`, and verifies the ID token against a
  pinned algorithm list;
- knows the person by `(iss, sub)`, never by email;
- reads roles again from `userinfo` on every token renewal (**Refresh roles**);
- ends its own session when D3 Auth sends a back-channel logout, once per `jti`;
- signs out through D3 Auth with RP-initiated logout.

The browser holds a signed cookie with Authlib's sign-in state and one random id. The tokens stay on
the server, in memory here and in a database table in a real app.

## Against the local dev stack

The dev stack's seeded client, `dev-web`, expects `http://localhost:4000`, the same address as the
Express example, so run one or the other.

```bash
pnpm dev:up                                   # from the repo root: D3 Auth on localhost:3000
cd examples/fastapi
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt
.venv/bin/uvicorn main:app --port 4000
open http://localhost:4000                    # dev@example.com / correct horse battery staple
```

Back-channel logout reaches the example at `http://host.docker.internal:4000/backchannel-logout`,
which is what the seed registers. To see it work, sign in here, then end the D3 Auth sign-in itself at
`http://localhost:3000/oidc/session/end` → **Sign out**, and reload the example: it is signed out.

## Against a deployed D3 Auth

Register the app in the console (**Apps → Add an app**, a confidential web app) with redirect URI
`<BASE_URL>/callback`, post-logout URI `<BASE_URL>/` and back-channel URI
`<BASE_URL>/backchannel-logout`. Grant yourself access, then:

```bash
cp .env.example .env      # fill in the issuer, client id and secret, BASE_URL and SESSION_SECRET
set -a && . ./.env && set +a
.venv/bin/uvicorn main:app --host 0.0.0.0 --port 4000
```

| Variable | What it is |
|---|---|
| `D3AUTH_ISSUER` | where D3 Auth is, e.g. `https://auth.d3cloud.io` |
| `D3AUTH_CLIENT_ID` | the client id you registered |
| `D3AUTH_CLIENT_SECRET` | shown once when the app was registered |
| `BASE_URL` | where this app is reachable over `https`; the redirect URI must match it exactly |
| `SESSION_SECRET` | any long random value (`openssl rand -base64 32`); signs this app's cookie |

Once `d3auth-client` is on PyPI, `requirements.txt` can name `d3auth-client[fastapi]` instead of the
path into this repository.
