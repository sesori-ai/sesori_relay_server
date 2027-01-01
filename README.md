# Sesori Relay Server

WebSocket relay server for proxying encrypted traffic between the [Sesori Bridge CLI](https://github.com/sesori-ai/sesori_bridge) running on a laptop and the [Sesori mobile app](https://github.com/sesori-ai/sesori_mobile) running on a phone.

The relay routes traffic by account — connections are grouped by the `userId` extracted from a JWT token, so up to 10 bridges (computers) and up to 5 phones belonging to the same account can exchange data without the relay reading any of it. All payload data is end-to-end encrypted (XChaCha20-Poly1305) and the relay server **cannot** read any of it.

## How it works

1. Bridge CLI connects to `/ws` and sends an auth message with a signed JWT, role `"bridge"`, and its `bridgeId`
2. Phone connects to `/ws` and sends an auth message with a signed JWT, role `"phone"`, and optionally the `bridgeId` it wants to talk to
3. Relay extracts `userId` from each JWT and groups connections by account — up to 10 bridges + up to 5 phones per account. Each phone talks to its pinned bridge, or to the most recently connected bridge when it names none
4. Binary frames from phone → relay → bridge carry a 2-byte `connId` prefix so the bridge can address replies back to the correct phone
5. Control messages notify each side when the other connects or disconnects (`bridge_connected`, `bridge_disconnected`, `phone_connected`, `phone_disconnected`), and tell every phone when any of the account's bridges goes online or offline (`bridge_presence`)
6. Group is torn down when all connections close — no state is persisted

## Architecture

```
Phone ←──(encrypted)──→ Relay Server ←──(encrypted)──→ Bridge CLI → opencode serve
```

- **Account groups**: Connections are grouped by `userId` from the JWT. Each group holds up to 10 bridges (keyed by `bridgeId`; a reconnect with the same id replaces the previous connection, and the relay attempts to close it with code `4007`) + up to 5 phones.
- **Rate limiting**: Max 20 connections per resolved client IP, max 10,000 active groups globally.
- **No storage**: The relay holds no state beyond active WebSocket connections. Nothing is persisted.

## Running locally

```bash
# Build and run
make run

# Or with Docker (the image decrypts env/app/prod.env, so it needs an age key that is a recipient in .sops.yaml)
SOPS_AGE_KEY="$(grep '^AGE-SECRET-KEY-' ~/.config/sops/age/keys.txt)" docker compose up
```

The server listens on `:8080` by default.

## Configuration

| Flag | Env var | Default | Description |
|------|---------|---------|-------------|
| `--addr` | `RELAY_ADDR` | `:8080` | Listen address |
| `--log-level` | `LOG_LEVEL` | `info` | Log level (`debug`, `info`, `warn`, `error`) |
| `--relay-webhook-secret` | `RELAY_WEBHOOK_SECRET` | none | Secret shared with the auth server for calls in both directions. Without it, bridge-status reports and the `/internal/*` calls are off. |
| `--trust-cf-connecting-ip` | `RELAY_TRUST_CF_CONNECTING_IP` | `false` | Use Cloudflare's validated `CF-Connecting-IP` value for per-IP limits. Enable only when every request reaches the relay through Cloudflare and direct origin access is blocked. |

### Production environment

Every production value, secrets and plain config alike (`RELAY_WEBHOOK_SECRET`, `AUTH_BACKEND_URL`,
`RELAY_TRUST_CF_CONNECTING_IP`, `LOG_LEVEL`), lives in the SOPS-encrypted `env/app/prod.env`; see `.sops.yaml` for the
recipients. Edit them with `sops edit env/app/prod.env` (or `sops set`) and commit the file: the change ships with the
next deploy, and nothing is added in DigitalOcean.

- **Deploys:** the image carries the encrypted file and a pinned `sops`, and starts the relay under
  `sops exec-env env/app/prod.env`. DigitalOcean App Platform holds only `SOPS_AGE_KEY`: the private key of the
  "DigitalOcean relay deploy" recipient, used for nothing else. Without it the container exits at start. The encrypted
  file overrides any DigitalOcean value with the same name, so keep nothing else there.
- **Locally:** `make run` never decrypts anything.
- After adding or removing a recipient in `.sops.yaml`, run `sops updatekeys env/app/prod.env` and commit the file.

## Endpoints

| Endpoint | Description |
|----------|-------------|
| `GET /health` | Health check — returns `{"status":"ok","groups":N}` |
| `GET /ws` | WebSocket endpoint — authenticated via JWT, routed by userId |
| `POST /internal/account-signed-out` | Auth server only — ends the open connections of an account that signed out everywhere |
| `POST /internal/bridge-removed` | Auth server only — ends the open connection of one removed bridge |

### Calls from the auth server

Both `/internal/*` calls authenticate with `X-Relay-Secret: <RELAY_WEBHOOK_SECRET>`, the same shared secret the relay
sends on its bridge-status reports. Without `RELAY_WEBHOOK_SECRET` they don't exist (404). A wrong secret gets 401, a
malformed body 400, and success is 204.

**`POST /internal/account-signed-out`** with
`{ "userId": "…", "tokensIssuedUpTo": 1767200000, "tokensExpireAt": 1767200900 }` (Unix seconds on the auth server's
clock, like the tokens' `iat` and `exp`):

- closes every open connection of the account, bridges and phones, whose token has an `iat` up to `tokensIssuedUpTo`,
  with close code `4001`;
- refuses those tokens with `4001` until `tokensExpireAt`, when all of them have expired. Tokens issued later are
  accepted right away, so signing in again works at once. Repeating the call is safe.

The refusal lives in memory only. After a relay restart, a token from before the sign-out is accepted again for the rest
of its lifetime (at most 15 minutes from its issue). The restart itself closes every connection.

**`POST /internal/bridge-removed`** with `{ "userId": "…", "bridgeId": "br_…" }` closes only that bridge's connection,
with close code `4006`. Phones and the account's other bridges stay connected. The bridge-status report refuses the
removed `bridgeId` when it connects again.

Both calls act on the relay instance that receives them. Account groups live in that instance's memory too, so phones
and bridges of an account only find each other on the same instance, and one instance is what the relay is built for.

## Deployment

### Docker

```bash
docker build -t sesori-relay .
docker run -d -p 8080:8080 -e SOPS_AGE_KEY="<age private key>" sesori-relay
```

The image is a multi-stage build running as a non-root user. It starts the relay with the decrypted
`env/app/prod.env` (see [Production environment](#production-environment)).

### Production (with TLS)

See [`DEPLOY.md`](DEPLOY.md) for Fly.io and VPS (Docker + Caddy) deployment guides.

### CI

The GitHub Actions workflows run on every push and PR:
- `.github/workflows/docker.yml` — builds the Docker image, starts a container with a throwaway env file encrypted to a throwaway age key, and verifies the health endpoint
- `.github/workflows/test.yml` — runs `go vet` and `go test ./...`

## Security

- The relay **cannot decrypt** any traffic. All data between phone and bridge is encrypted with XChaCha20-Poly1305 using keys derived from an X25519 key exchange that happens directly between the two peers.
- JWT authentication is required before any data is forwarded. Tokens must be RS256-signed with valid `userId`, `tokenType`, `aud`, `iss`, `iat`, and `exp` claims. Signing out everywhere ends the account's open connections.
- Rate limiting prevents abuse: max 20 connections per resolved client IP, max groups globally, and at most 5 phones per account group.
- The server runs as a non-root user in Docker.

## Protocol

### Auth handshake

Every client sends this as the first WebSocket message (plaintext JSON):

```json
{ "type": "auth", "token": "<user access JWT>", "role": "bridge", "bridgeId": "br_..." }
```

Both roles authenticate with the user's **access token** (`tokenType:
"access"`, `aud: "mobile"`); no other token type is accepted.

The `bridgeId` field is required for `role: "bridge"` and optional for
`role: "phone"`, where it pins the bridge the phone talks to; a phone that
names no bridge follows the most recently connected one and moves (with a
`bridge_connected` notice) when that changes. A pinned phone whose bridge is
offline gets `bridge_disconnected` until that bridge connects. Its format is `^br_[A-Za-z0-9_-]{8,32}$`. The relay
does not validate the value
against any database at handshake time; it forwards it to the auth
server in the bridge-status report. If the auth server answers that
report with an explicit HTTP 404 (bridgeId unknown, revoked, or owned
by another user), the relay closes that bridge connection with close
code `4006` (bridge revoked). Transport errors, timeouts, and 5xx
responses are fail-open: the connection stays up.

Roles: `"bridge"` or `"phone"`. The relay closes the connection if auth fails.

### Control messages (JSON text frames)

| Message | Direction | Description |
|---------|-----------|-------------|
| `phone_connected` | relay → bridge | A phone joined; includes `connId` (uint16) |
| `phone_disconnected` | relay → bridge | A phone left; includes `connId` |
| `bridge_connected` | relay → phone | The phone's target bridge is online, or the phone moved to another bridge; `bridgeId` names the new target |
| `bridge_disconnected` | relay → phone | The phone has no target bridge; `bridgeId` names the bridge it lost (or its offline pinned bridge), omitted when it had none |
| `bridge_presence` | relay → phone | Sent to every phone of the account when any of its bridges connects or disconnects: `{"type":"bridge_presence","bridgeId":"br_…","online":true}`. A connection displaced by a same-id reconnect sends no offline notice; the reconnect repeats online |
| `bridge_connection_notification_policy` | bridge → relay | Advisory `normal`, `suppress`, or `conservative` connection-push policy; never changes routing |
| `bridge_connection_observed` | phone → relay | Bounded device UUID proving that exact surface restored E2E connectivity; used only to suppress its pending online push |

These two client controls are plaintext connection metadata. Relay validates and forwards them to auth with an
in-memory socket correlation ID, but never decrypts or inspects binary session traffic. A socket that earned offline
notification eligibility while normally awake retains it across later sleep suppression; a suppress-only socket stays
quiet unless a normal/full-wake update promotes it. Missing or invalid metadata falls back to normal conservative
notification behavior and cannot close or delay transport. Advisory control reports use one HTTP sender and one
latest-value pending slot per socket; a slow auth server cannot accumulate per-frame request goroutines or block binary
routing. In-flight advisory requests end with the socket context. Initial registration validation and disconnected
status reporting retain their separate existing lifecycle behavior.

### Data frames (binary)

Binary frames from phone → relay → bridge are prefixed with a 2-byte big-endian `connId`. The bridge uses this to address responses back to the correct phone. `connId == 0` is a broadcast from a bridge to all phones that talk to it; routing checks each phone's target bridge under the account lock, though a frame already in flight can arrive just after that target changes.

### Encryption protocol

- **Key exchange**: X25519 (Diffie-Hellman)
- **Key derivation**: HKDF-SHA256 with info `"sesori-relay-v1"`
- **Symmetric encryption**: XChaCha20-Poly1305 (24-byte nonce)
- **Message framing**: `[0x01 version byte][24-byte nonce][ciphertext + 16-byte auth tag]`

## Tech stack

- Go 1.27
- [`coder/websocket`](https://github.com/coder/websocket) for WebSocket handling
- No external databases or message brokers
