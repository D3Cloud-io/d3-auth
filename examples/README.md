# Examples

Three apps that sign in with D3 Auth, each doing what the
[consumer contract](../docs/consumer-contract.md) asks of every app. Each runs against the local dev
stack (`pnpm dev:up`) with no setup beyond its own dependencies.

| Example | What it is | Shows |
|---|---|---|
| [express](express/) | Node, on [`@d3cloudio/auth-client`](../packages/auth-client) | dual login (a local account beside D3 Auth, linked explicitly), `ssoMode` off/optional/required, back-channel and RP-initiated logout. The end-to-end tests sign in to it. |
| [fastapi](fastapi/) | Python, on [`d3auth-client`](../packages/auth-client-python) | sign-in, role refresh, back-channel logout, RP-initiated logout, a session the browser holds only an id for. |
| [ios](ios/) | Swift, one file, no dependencies | a public native client: `ASWebAuthenticationSession`, PKCE, ID-token verification with CryptoKit, renewal. |

The Express and FastAPI examples both use the seeded `dev-web` client at `http://localhost:4000`,
so run one at a time.
