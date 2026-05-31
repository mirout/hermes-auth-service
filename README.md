# Hermes Auth Service

Small Go + SQLite auth service for protecting `hermes.ruzav.in` with Telegram-issued magic links.

## What it does

- Telegram `/site` command creates a one-time login link.
- Magic link expires after `LINK_TTL` — default `10m`.
- Token is single-use.
- Raw tokens and sessions are never stored; SQLite stores HMAC-SHA256 hashes.
- Browser receives an `HttpOnly`, `Secure`, `SameSite=Lax` session cookie.
- Traefik can protect every request via `ForwardAuth` using `/_auth/verify`.

## Endpoints

- `GET /healthz` — service health.
- `GET /_auth/login?token=...` — consume magic link, set cookie, redirect to `/`.
- `GET /_auth/verify` — ForwardAuth endpoint. Returns `200` if cookie is valid, otherwise `401`.
- `GET /_auth/logout` — delete session and clear cookie.
- `POST /internal/magic-link` — optional internal API for creating a link with `Authorization: Bearer $ADMIN_TOKEN`.

## Config

Required:

```bash
APP_SECRET='at-least-32-random-characters'
ALLOWED_TELEGRAM_IDS='425950263'
```

Optional:

```bash
LISTEN_ADDR=':8080'
BASE_URL='https://hermes.ruzav.in'
DB_PATH='./auth.sqlite3'
COOKIE_NAME='hermes_session'
COOKIE_DOMAIN=''              # usually leave empty; host-only cookie
LINK_TTL='10m'
SESSION_TTL='168h'            # 7 days
TELEGRAM_BOT_TOKEN=''         # if set, enables Telegram long polling
ADMIN_TOKEN=''                # if set, enables internal magic link API
```

## Run locally

```bash
export APP_SECRET="$(openssl rand -hex 32)"
export ALLOWED_TELEGRAM_IDS="425950263"
export BASE_URL="https://hermes.ruzav.in"
go run ./cmd/auth-service
```

Create a magic link via internal API:

```bash
export ADMIN_TOKEN="$(openssl rand -hex 32)"

curl -sS -X POST http://localhost:8080/internal/magic-link \
  -H "Authorization: Bearer $ADMIN_TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"telegram_user_id":425950263}'
```

## Traefik middleware

```yaml
apiVersion: traefik.io/v1alpha1
kind: Middleware
metadata:
  name: hermes-auth
  namespace: hermes-agent
spec:
  forwardAuth:
    address: http://hermes-auth-service.hermes-agent.svc.cluster.local:8080/_auth/verify
    trustForwardHeader: true
    authResponseHeaders:
      - X-Auth-User
```

Attach to the ingress together with HTTPS redirect:

```yaml
metadata:
  annotations:
    traefik.ingress.kubernetes.io/router.middlewares: hermes-agent-redirect-to-https@kubernetescrd,hermes-agent-hermes-auth@kubernetescrd
```

Important: route `/_auth/*` to this auth service, while all other paths go to Hermes/OpenClaw. Otherwise the login endpoint itself will be protected by ForwardAuth and you will not be able to log in.
