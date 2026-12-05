# gatekeeper

The shared HTTP gateway (`api.example.com`) in front of the gRPC services. It turns JSON requests into gRPC calls with a token **exchanged for the audience of each upstream**. Three kinds of callers use the same routes:

| Caller | Authenticates with | Notes |
| --- | --- | --- |
| Web apps (`dict.example.com`, `bill.example.com`, ...) | `HttpOnly` session cookie of the gateway (BFF: tokens stay in Redis, the browser never sees one) | cross origin calls: CORS for `GATEKEEPER_UI_ORIGINS`, `Origin` + `Csrf-Token` on unsafe methods; one login for all web apps |
| Mobile apps | `Authorization: Bearer <access token>` | own public client (PKCE through the system browser); the app stores and refreshes its tokens |
| Services (machine to machine) | `Authorization: Bearer <access token>` | `client_credentials` for the audience `gatekeeper` |

```
dict.example.com  --cookie, CORS-->  gatekeeper (api.example.com) --token exchange--> identity
bill.example.com  --cookie, CORS-->        |  JSON -> gRPC, Bearer (aud = upstream)
mobile / service  --Bearer-------->        +--------------------------> courier / other gRPC services
```

The cookie is set on `api.example.com` and is sent to it from `dict.` and `bill.` because they are the same site (`example.com`): the web apps must share the registrable domain, otherwise browsers block the cookie.

Module: `github.com/huponx/gatekeeper`. Shared code (`oidcclient`, `tokenexchange`, `jwtx`, `authn`, `httpx`) comes from `gocommon`. One release per environment.

How and why the gateway acts as a BFF (sessions, cookie, CORS, CSRF, logout, limits): [docs/bff.md](docs/bff.md). A request walk through: [identity/docs/api-call-flow.md](../identity/docs/api-call-flow.md).

## Endpoints

| Endpoint | |
| --- | --- |
| `GET /auth/login?return_to=https://dict.example.com/app` | Starts the login (redirect to identity). `return_to` is a path of this host or a URL on one of `GATEKEEPER_UI_ORIGINS`; anything else falls back to `GATEKEEPER_POST_LOGIN_URL` |
| `GET /auth/callback` | Identity returns here; checks `state` against the browser cookie, exchanges the code, creates the session |
| `GET /auth/me` | `sub`, `name` and `email` (when identity put them in the ID token), roles, scopes, permissions, `allowed` and the `csrf_token` of the session (never a token). `allowed` is what the user may call, so the web apps ask `can("GET /api/users")` and know no permission name: the key (`METHOD /path`, as in `routes.yaml`) of every route whose rule the user passes (anonymous routes left out), and the name of every entry of the `capabilities:` section they pass |
| `POST /auth/logout?return_to=https://dict.example.com/` | Ends the session, revokes the refresh token, returns `logout_url` (end-session of identity; it sends the browser back to `return_to`, a UI origin registered as a post logout URI of the client) |
| `POST /auth/backchannel-logout` | Called by identity: deletes the sessions of the logged-out user/session |
| routes of `routes.yaml` | JSON to gRPC, below |
| `/healthz`, `/readyz` | Probes (`readyz` checks Redis) |

### Web apps (cookie)

- CORS: for an `Origin` listed in `GATEKEEPER_UI_ORIGINS` the gateway answers with `Access-Control-Allow-Origin: <that origin>` and `Access-Control-Allow-Credentials: true` (never `*`), and answers preflights (`OPTIONS`) itself. Other origins get no CORS headers, so browsers block them. The web app calls with `fetch(url, {credentials: "include"})`.
- Unsafe methods (everything but `GET`) need the header `Origin` (one of `GATEKEEPER_UI_ORIGINS`) **and** `Csrf-Token: <csrf_token from /auth/me>`.
- Cookie: `__Host-session` (`Secure`, `HttpOnly`, `SameSite=Lax`, path `/`, no `Domain`) on the gateway host; a new session id at every login. The session is shared by all web apps: keep their CSP strict and the permissions of users minimal, since script injection in one web app can call the API as the user.
- Flow of a web app: `GET /auth/me`; on `401` navigate to `/auth/login?return_to=<own URL>`; after the redirect back call `/auth/me` again.

### Mobile apps and services (Bearer)

- Any request with an `Authorization` header is handled as Bearer: the token is verified locally (signature, issuer, `aud` = `GATEKEEPER_AUDIENCE`, expiry); a bad or missing token is a `401` with `WWW-Authenticate`, never a fallback to the cookie. The Origin and CSRF checks do not apply (there is no cookie to abuse). Permissions, token exchange and routes are the same as for web apps.
- No session on the gateway: the client refreshes its own tokens at identity. A revoked token stays valid until it expires, so keep the access token lifetime short.
- Mobile: register a public client with `--resource gatekeeper` and the app's redirect URI (custom scheme or app link), run authorization code + PKCE (S256) in the system browser (RFC 8252), keep the refresh token in Keychain/Keystore.
- Service: register a confidential client with `--grant client_credentials` and a role, add an exchange policy for the audience `gatekeeper`, request `grant_type=client_credentials&audience=gatekeeper`. For the upstream call identity exchanges the service token too (subject stays the service, `act` = gatekeeper, permissions of the service's roles on the upstream audience).

## Routes

```yaml
descriptors: /etc/gatekeeper/descriptors.binpb   # required: it also holds the permission rule of every RPC
upstreams:
  courier: {target: courier.application.svc:9090}
routes:
  - http: POST /api/notifications
    grpc: courier.v1.CourierService/SendNotification
    upstream: courier
    audience: courier                  # aud of the exchanged token (default: the upstream name)
  - {http: GET /api/me/prefs/{id}, grpc: prefs.v1.Prefs/Get, upstream: prefs}
```

- **Deny by default**: a route has no `permission` of its own. Who may call it is the `authz.v1.rule` option of its RPC in `protos` (`any_of`: at least one of the permissions, `all_of`: every one, `public`: any signed-in user, never anonymous), read from `descriptors.binpb` and checked against the `perms` of the user's token (wildcards apply). It is the rule the service enforces itself, so gateway and service cannot disagree. A route whose RPC has no rule does not load, and `permission:` / `public:` in `routes.yaml` are rejected. `anonymous: true` (the deck downloads) stays a property of the route. Anonymous callers otherwise only reach `/auth/*`. `system:status:read` (`GET /api/system/status`) is declared in `protos/system/v1/permissions.proto`.
- **Server-Sent Events** (`sse: true`, GET only, `timeout` required): the method is server-streaming and the answer is `text/event-stream`, one `data: <json>` line per reply message, flushed as it arrives (`/api/notifications/stream`, the bell). The headers go out with the first message, so an error before it is an ordinary status for `EventSource`. The stream ends at the route `timeout` (10 minutes): the browser reconnects and the session is checked again, so a signed-out user loses the stream within that time. The write deadline moves on after every message (the upstream sends a heartbeat every 25 s). Behind the ingress raise the read timeout above the heartbeat (nginx: `proxy-read-timeout` of at least 60 s, `proxy-buffering` off; the gateway already sends `X-Accel-Buffering: no`). The upstream `courier` needs an exchange policy `gatekeeper -> courier` in identity.
- **Capabilities**: for what the UI asks and no route stands for (a card of the portal, `GET /api/system/status`), the `capabilities:` section of `routes.yaml` names a rule of the same shape (`any_of`, `all_of`, `public`): `bill.invoices: {any_of: ["bill:invoice:read"]}`. The name has no space and no `/`, so it never collides with a route key. Every permission must be declared in a `permissions.proto` of the descriptor set (rebuild it with `make descriptors`), else gatekeeper does not start. `GET /api/system/status` is checked against `system.status`.
- The gRPC request is the JSON body (an object, `Content-Type: application/json`, 1 MiB max) plus the query string and the `{path}` parameters, which fill top level fields (path parameters win). Unknown fields are a `400`.
- Unary methods only. gRPC status codes map to HTTP (`NotFound` 404, `InvalidArgument` 400, `PermissionDenied` 403, `Unavailable` 503, ...); messages of 5xx are replaced by a generic text.
- `descriptors.binpb` (`make descriptors`, which runs `buf build ../protos --path ../protos/identity --path ../protos/dictionary --path ../protos/authz -o descriptors.binpb`) is the production source and is committed: the chart ships it in the ConfigMap, routes are checked at start-up and the upstreams keep reflection off (identity does not serve it, without the file the gateway fails with `Unimplemented ... ServerReflection`). After a change in `protos` run `make descriptors` and commit the file; `go test ./internal/proxy` fails when it is stale. The descriptor set is required, because the rules of the routes are read from it.
- The dictionary routes include `POST /api/dictionary/saved-words/remove-exported` (`RemoveExportedWords`, `dictionary:word:write`), so `descriptors.binpb` must be rebuilt together with a release of the dictionary protos.
- The category routes (`GET/POST /api/dictionary/categories`, `PATCH/DELETE /api/dictionary/categories/{id}`, `POST /api/dictionary/saved-words/categories`; `ListCategories`, `CreateCategory`, `RenameCategory`, `DeleteCategory`, `UpdateWordCategories`) also need the rebuilt `descriptors.binpb`.
- Every upstream call carries a token from RFC 8693 token exchange (`aud` = route audience, `sub` = the user, `act` = this client, 2 minutes, no refresh), so each service sees only a token meant for it. Identity must have an exchange policy `(client, audience)` for every audience used.

## Configuration

| Variable | Default | |
| --- | --- | --- |
| `GATEKEEPER_PUBLIC_URL` | required | `https://api.example.com`; `+/auth/callback` is the redirect URI to register |
| `GATEKEEPER_UI_ORIGINS` | the public URL | web apps allowed to call from a browser, separated by commas, spaces or new lines (`https://dict.example.com,https://bill.example.com`, or one origin per line in a YAML block scalar `|-`): CORS, `return_to` targets, accepted `Origin` of unsafe requests. Must be `https` outside `ENV=local` |
| `GATEKEEPER_IDENTITY_ISSUER` | required | issuer URL of identity |
| `GATEKEEPER_CLIENT_ID` / `GATEKEEPER_CLIENT_SECRET` | required | the confidential client of the gateway (secret from a Secret created by mm-ansible) |
| `GATEKEEPER_AUDIENCE` | required | the `resource` of that client (`gatekeeper`): `aud` of the user tokens it holds and of the Bearer tokens it accepts |
| `GATEKEEPER_SESSION_KEY` | required | `id:base64(32 bytes)`, comma separated, the first seals tokens in Redis (AES-GCM), the others only open (rotation) |
| `GATEKEEPER_ROUTES_FILE` | `/etc/gatekeeper/routes.yaml` | |
| `GATEKEEPER_ALLOWED_ORIGINS` | empty | former name of `GATEKEEPER_UI_ORIGINS`, merged with it |
| `GATEKEEPER_SESSION_IDLE_TTL` / `_ABSOLUTE_TTL` | `8h` / `168h` | sliding and hard lifetime |
| `GATEKEEPER_ACR_VALUES` | empty | for example `mfa` to require a second factor on every login |
| `GATEKEEPER_UPSTREAM_INSECURE` | `true` | plain gRPC to upstreams; `false` dials TLS and trusts `GRPC_TLS_CA_FILE` (plus the system roots); `insecure` of an upstream (chart value `routes.upstreams.<name>.insecure`) overrides it, so one upstream can move to TLS at a time |
| `GATEKEEPER_UPSTREAM_MAX_RECV_BYTES` | `16777216` | largest gRPC message accepted from an upstream (at least 1 MiB). A synchronous export of the dictionary travels in one message of up to `DICTIONARY_EXPORT_MAX_BYTES_CEILING` (10 MiB by default), so keep this above it plus a margin. Streamed downloads (below) use small chunks and are not bound by it |
| `GATEKEEPER_ARGOCD_URL`, `GATEKEEPER_ARGOCD_TOKEN` | empty | turn on `GET /api/system/status` (the status of the ArgoCD applications for the admin home page): the address of `argocd-server` (in the cluster `http://argocd-server.argocd.svc.cluster.local`) and the API token of a read-only account (mm-ansible `argocd_api_tokens`). Both or neither. Without them the route answers 404 `not_configured` |
| `GATEKEEPER_ARGOCD_PROJECT` | empty | list only the applications of this ArgoCD project |
| `GATEKEEPER_MAINTENANCE` | `off` | static maintenance mode: `off`, `announce` (banner only) or `block` (banner and 503). The Redis key `gatekeeper:maintenance` overrides it while it exists (see "Maintenance mode") |
| `GATEKEEPER_MAINTENANCE_MESSAGE` | generic text | default message of the banner and of the 503 |
| `GATEKEEPER_MAINTENANCE_RETRY_AFTER` | `300s` | `Retry-After` of a block |
| `GATEKEEPER_MAINTENANCE_BYPASS_TOKEN` | empty | from a Secret: a request with the header `X-Maintenance-Bypass: <token>` passes a block (smoke tests before reopening) |
| `GATEKEEPER_POST_LOGIN_URL` | `/` | |
| `GATEKEEPER_PORTAL_URL` | empty | the portal (https; http only with `ENV=local`): `GET /` redirects there and it is the post login fallback while `GATEKEEPER_POST_LOGIN_URL` is `/`. Without it `GET /` answers 404 |
| `REDIS_*`, `PORT` (8080), `ENV`, `LOG_*` | | gocommon blocks |

## Setup (one time per environment)

1. The gateway client (confidential, `resource` = `gatekeeper`) and its exchange policy (audience `identity`; every other upstream of `routes.yaml`, such as `dictionary`, needs its own policy `gatekeeper -> <audience>`, added in the admin app or in `SETUP_CONFIG`) are created by the identity setup Job (identity README, "Initial setup Job"): the `setup.job.container.env` `SETUP_CONFIG` of `mm-deploy` `applications/<env>/identity.yaml` lists the redirect URI `https://api.<env host>/auth/callback`, the post logout URIs of the web apps, the back-channel logout URI `http://gatekeeper.application.svc:8080/auth/backchannel-logout` and the grants `authorization_code`, `refresh_token`, `client_credentials`, `urn:ietf:params:oauth:grant-type:token-exchange`. The client secret is the Secret `gatekeeper-client` (generated by `make identity-secrets`, nothing is printed).
2. Secrets: created by `mm-ansible` (`k8s_secrets`, values in its vault, see its README, "Identity and gatekeeper secrets"): client secret (`gatekeeper-client`, also read by the identity setup Job), session key (`gatekeeper-session`, `k1:<base64 32 bytes>`, generated by `make identity-secrets`), Redis password. Then `make deploy TAGS=secrets`.
3. Routes: nothing to ship. The chart packages `routes.yaml` and `descriptors.binpb` (root of this repo, linked from `charts/gatekeeper/files/`) and renders them into the ConfigMap `gatekeeper-routes` (upstream addresses: values `routes.upstreams`). To add or change a route edit that file (and run `make descriptors` when it uses a new method), merge, release gatekeeper and merge the deployment PR of `mm-deploy`; ArgoCD applies the ConfigMap and Reloader restarts the pods. `make routes` writes `routes.local.yaml` for local runs (identity on `localhost:9090`, dictionary on `localhost:9092`).

   The `dictionary` routes (`/api/dictionary/...`, permissions `dictionary:word:read`, `dictionary:word:write`, `dictionary:settings:read` and `dictionary:settings:write`; `GET/PUT /api/dictionary/settings` is the system settings of the admin app, `GET/PUT /api/dictionary/me/settings` the preferences of the signed in user) go to the upstream `dictionary` (values `routes.upstreams.dictionary.target`). `POST /api/dictionary/export` answers with an Anki deck as base64 JSON, of up to the admin setting "max size of an export" (3 MiB by default, at most `DICTIONARY_EXPORT_MAX_BYTES_CEILING`, 10 MiB by default): raise `GATEKEEPER_UPSTREAM_MAX_RECV_BYTES` together with that ceiling.

   **Streamed downloads.** A route with `download: true, stream: true` calls a server-streaming method (the reply messages carry `filename`+`size` in the first one and `data` chunks) and writes the file to the browser as the chunks arrive: `GET /api/dictionary/export-downloads/{token}.apkg` (anonymous, many uses until the export job expires) serves the parts of an export job, up to `DICTIONARY_EXPORT_PART_MAX_BYTES_CEILING` (50 MiB by default), without holding the file in memory. The response has `Content-Length` (the size of the first chunk) and `Content-Disposition`; the write deadline moves 30 s forward after every chunk, so the 60 s `WriteTimeout` of the server does not cut a large download, only a client that stalls. An error before the first byte is the usual JSON error; after it the connection is aborted, so the browser reports a failed download instead of saving a short file. The `timeout` of the route (30 m) is the deadline of the whole stream. An ingress or CDN in front of the gateway must not buffer the response or end it earlier than that.

   `GET /api/dictionary/downloads/{token}` is the only **anonymous** route (`anonymous: true`, `download: true` in `routes.yaml`; the loader refuses `anonymous` on anything but a GET download). An Anki app imports a deck from a link without cookies, so the unguessable one-use token in the path is the authorization: gatekeeper calls `DownloadDeck` with its own service token (the exchange policy `gatekeeper -> dictionary` that already exists covers `client_credentials`) and answers with the `.apkg` as an attachment. A trailing `.apkg` of the link is dropped from the token.
4. `applications/<env>/gatekeeper.yaml` in `mm-deploy`: host `api.<env host>`, `GATEKEEPER_UI_ORIGINS` and the secrets.

### Adding a web app

Add its origin to `GATEKEEPER_UI_ORIGINS` (mm-deploy) and its URL as a post logout URI of the `gatekeeper` client. identity has no update call for clients, so add the URL to `post_logout_uris` in `SETUP_CONFIG` (put the `setup:` block of the identity Application back, sync, remove it again; the Job only adds URIs). It must share the registrable domain with the gateway.

### Adding a mobile app

Create a public client in the admin app (Clients, `resource` = `gatekeeper`, redirect URI `com.example.app:/callback`; the grants `authorization_code` and `refresh_token`). The redirect URI is a private-use scheme in reverse domain form (`com.example.app:/callback`) or an https app link.

### Adding a service that calls the gateway

Create a confidential client in the admin app (`resource` = `gatekeeper`, grant `client_credentials`), give it a role (Roles, assign to the client) and add an exchange policy `client -> gatekeeper` (Exchange policies). The role decides what the service may do: the gateway checks the route `permission` against it and identity issues the upstream token with the same permissions.

## Images and charts

One image (distroless, non-root) is built from the repository root: `make docker IMAGE_TAG=dev` gives `ghcr.io/huponx/gatekeeper:dev` (`build/gatekeeper/Dockerfile`). The chart `charts/gatekeeper` wraps the `go-application` chart (dependency alias `application`, values under `application:`). `version`, `appVersion` and `image.tag` are written at release time by the CI; the committed values only keep `helm template` working. Secret values never go in git: set `application.secrets` with `secretName`/`key` in `mm-deploy`.

## CI/CD

`.github/config/ci.yaml` is the contract and `.github/workflows/{pr,main,staging,production}.yml` call the reusable workflows of `huponx/actions` (`service-*.yml`):

| Flow | Trigger | Result |
|---|---|---|
| pr | pull request to `main` | lint, test, build, Trivy scan, `helm lint`; nothing pushed |
| main | push to `main` | image and chart pushed (`1.YYYYMMDD.<run>-main-<sha7>`), deployment PR for `dev` in `mm-deploy` |
| staging | push to `release*` | pre-release `v<YYYY>.<MM>.N-release-<sha7>`, image and chart pushed, deployment PR for `staging` |
| production | release published | no build; verifies the image and chart of the release tag exist, deployment PR for `production` |

Required secret: `BOT_TOKEN` (write access to `mm-deploy`). `staging` and `production` are `enabled: false` in `ci.yaml` until their ArgoCD and `applications/<env>` exist.

## Setup (one time, GitHub)

Commands use the [GitHub CLI](https://cli.github.com) (`gh auth login` first, with admin rights on the repositories). Do this once per repository, before the per environment setup above.

1. **`huponx/actions`** must be published: a release exists and the floating `v1` tag points to it. A private repo must share it with the other repositories of the owner:

   ```bash
   gh release list -R huponx/actions --limit 3
   gh api repos/huponx/actions/git/ref/tags/v1 --jq .object.sha
   gh api -X PUT repos/huponx/actions/actions/permissions/access -f access_level=user   # private repo only
   ```

2. **Token for `mm-deploy`** (`GITHUB_TOKEN` cannot open PRs in another repository). A fine-grained PAT (repository `huponx/mm-deploy`: Contents and Pull requests write), or a GitHub App installed on `mm-deploy` (the App wins when `DEPLOY_APP_ID` is set):

   ```bash
   gh secret set BOT_TOKEN -R huponx/gatekeeper                    # paste the token
   # or
   gh variable set DEPLOY_APP_ID -R huponx/gatekeeper --body "<app id>"
   gh secret set DEPLOY_APP_PRIVATE_KEY -R huponx/gatekeeper < app-private-key.pem
   ```

   Optional: `gh secret set SLACK_WEBHOOK_URL -R huponx/gatekeeper` (and `slack-channel` in `ci.yaml`) for deployment PR notifications.

3. **Workflow permissions** (packages and the staging pre-release need write):

   ```bash
   gh api -X PUT repos/huponx/gatekeeper/actions/permissions/workflow \
     -f default_workflow_permissions=write -F can_approve_pull_request_reviews=false
   ```

4. **GHCR packages**: after the first `main` run the packages `gatekeeper` and `charts/gatekeeper` exist. Link each to the repository (package settings, "Manage Actions access", role Write) and give the ArgoCD clusters pull access (public, or an image pull secret and an OCI repository credential in each ArgoCD). `go-application` must be readable from `oci://ghcr.io/huponx/charts`.

5. **Branch ruleset** for `main` (PR required, squash only, required checks of the `pr` flow, no force push or deletion). Merge the workflows to `main` first, while it is unprotected: status checks only show in the ruleset picker after they have run once. Save as `main-ruleset.json` (input only, do not commit):

   ```json
   {
     "name": "protect main",
     "target": "branch",
     "enforcement": "active",
     "conditions": { "ref_name": { "include": ["~DEFAULT_BRANCH"], "exclude": [] } },
     "rules": [
       { "type": "deletion" },
       { "type": "non_fast_forward" },
       { "type": "pull_request", "parameters": {
           "required_approving_review_count": 0, "dismiss_stale_reviews_on_push": false,
           "require_code_owner_review": false, "require_last_push_approval": false,
           "required_review_thread_resolution": false,
           "allowed_merge_methods": ["squash"] } },
       { "type": "required_status_checks", "parameters": {
           "strict_required_status_checks_policy": true,
           "required_status_checks": [
             { "context": "pr / contract" },
             { "context": "pr / lint-test" },
             { "context": "pr / build / build (gatekeeper)" } ] } }
     ],
     "bypass_actors": []
   }
   ```

   ```bash
   REPO=huponx/gatekeeper
   gh api repos/$REPO/rulesets --method POST --input main-ruleset.json
   gh api repos/$REPO/rulesets --jq '.[] | {id, name, enforcement}'   # verify
   ```

   Confirm the check names with `gh pr checks <pr>` after the first PR run. To change it later: `gh api repos/$REPO/rulesets/<id> --method PUT --input main-ruleset.json`. Rulesets on a private repo need a paid GitHub plan.

   Second ruleset for `release*`: a merge into it creates a staging pre-release, so it needs a PR with the same checks as `main` (the `pr` flow also runs on PRs into `release*`), and no force push or deletion. Save as `release-ruleset.json` and apply the same way:

   ```json
   {
     "name": "protect release branches",
     "target": "branch",
     "enforcement": "active",
     "conditions": { "ref_name": { "include": ["refs/heads/release*"], "exclude": [] } },
     "rules": [
       { "type": "deletion" },
       { "type": "non_fast_forward" },
       { "type": "pull_request", "parameters": {
           "required_approving_review_count": 0, "dismiss_stale_reviews_on_push": false,
           "require_code_owner_review": false, "require_last_push_approval": false,
           "required_review_thread_resolution": false,
           "allowed_merge_methods": ["merge", "squash"] } },
       { "type": "required_status_checks", "parameters": {
           "strict_required_status_checks_policy": false,
           "required_status_checks": [
             { "context": "pr / contract" },
             { "context": "pr / lint-test" },
             { "context": "pr / build / build (gatekeeper)" } ] } }
     ],
     "bypass_actors": []
   }
   ```

   ```bash
   gh api repos/$REPO/rulesets --method POST --input release-ruleset.json
   gh api repos/$REPO/rulesets --jq '.[] | {id, name}'   # id for a later PUT
   ```

   The ruleset applies to every `release*` branch, so create the first one (for example `release`) from `main` before applying it, or push it while the ruleset is not yet active.

6. **`mm-deploy`**: auto merge and the label (once for all services):

   ```bash
   gh repo edit huponx/mm-deploy --enable-auto-merge --delete-branch-on-merge
   gh label create automerge -R huponx/mm-deploy --color 0E8A16 --description "Merge automatically when checks pass" || true
   ```

   After the first publish, `applications/<env>/gatekeeper.yaml` gets `targetRevision` set to the published version; later versions come from the deployment PRs.

7. **Verify**:

   ```bash
   gh secret list -R huponx/gatekeeper && gh variable list -R huponx/gatekeeper
   gh run list -R huponx/gatekeeper --workflow main.yml --limit 1     # after a merge into main
   gh pr list -R huponx/mm-deploy --label automerge                   # the dev deployment PR
   ```

## Local development and tests

```bash
go test -race ./...                                  # routes, proxy (bufconn + reflection), sessions
GATEKEEPER_TEST_REDIS=localhost:6379 go test ./...   # also the Redis session tests
POSTGRES_PASSWORD=pw REDIS_HOST=localhost scripts/e2e.sh   # real identity: web app (CORS, cookie, CSRF, logout), mobile (PKCE + Bearer), service (client credentials + Bearer)
```

`scripts/e2e.sh` needs the `identity` repo next to this one, Postgres with the identity schema (db-migration `V1..V8`), Redis, and the sibling `identity` checkout (the script runs its `identity-setup`, which creates the admin and the clients).

Local `go.work` (git-ignored) points at `../gocommon`; after gocommon is released run `go get github.com/huponx/gocommon@latest && go mod tidy`.

## System status (`GET /api/system/status`)

Not a gRPC route (so it is not in `routes.yaml`): gatekeeper calls the ArgoCD REST API (`GET /api/v1/applications`) with the read-only token and returns only `{apps: [{name, sync, health, revision, syncedAt}], checkedAt}`, no repository URLs or resource details. The caller must be signed in and hold `system:status:read` (migration V13 adds it to the catalog; `*` has it), else 403. The answer is cached for 30 seconds, a failed call answers 502 `unavailable` and the admin app says so without breaking its home page. The token is created by mm-ansible (`argocd_api_tokens`) into the Secret `gatekeeper-argocd` and read by the chart as `GATEKEEPER_ARGOCD_TOKEN`.

## Maintenance mode

For a maintenance window (for example the database split): users see a banner, and in `block` every request gets `503` with `Retry-After` and `{"error":{"code":"maintenance","message":...}}` (an HTML page when the browser asks for `text/html`). Always let through: `/healthz`, `/readyz`, `/metrics`, `POST /auth/backchannel-logout` and `GET /api/system/maintenance`. It stops only the traffic of the users that comes through gatekeeper; background jobs and workers of the services keep running.

Switch it without a deploy through Redis (read with a 2 second cache; a Redis error never blocks):

```
SET gatekeeper:maintenance '{"mode":"announce","message":"Maintenance at 22:00","starts_at":"2026-12-05T22:00:00Z"}' EX 3600
SET gatekeeper:maintenance '{"mode":"block","message":"Back in a few minutes"}' EX 3600
SET gatekeeper:maintenance "plain text" EX 3600   # = block with that message
DEL gatekeeper:maintenance                        # open again
```

The TTL is the safety net that turns it off by itself. `GET /api/system/maintenance` (public, no session or CSRF, never blocked, `Cache-Control: no-store`) returns `{"mode":"off|announce|block","message":"...","starts_at":"RFC3339, omitted when unset","retry_after":300,"expires_at":"RFC3339, omitted when the mode has no TTL (static mode)"}` for the banner of the web apps.

**From the admin app** (no Redis access needed): `PUT /api/system/maintenance` with `{"mode":"off|announce|block","message":"optional","starts_at":"RFC3339 optional","ttl_seconds":600}` and `DELETE /api/system/maintenance`. They need a session (or a Bearer token), the Origin and `Csrf-Token` of a browser session like every other write, and the permission `system:maintenance:write` (capability `system.maintenance` in `routes.yaml`; declared in `protos/system/v1/permissions.proto`, seeded by `db-migration/migrations/identity/V2__identity_system_maintenance_permission.sql`; an admin with `*` has it). `ttl_seconds` is required for `announce` and `block` and must be 60..86400 (otherwise `400 invalid_request`), it is the TTL of the Redis key, so a forgotten block ends by itself. `mode: "off"` is the same as `DELETE` (the key is removed; the static `GATEKEEPER_MAINTENANCE` applies again, `off` by default). Both answer `200` with the same JSON as `GET`; each switch is logged (`maintenance switched`, with the actor). While the mode is `block` the middleware still lets every method of `/api/system/maintenance` and `GET /auth/me` through, so an admin can end the block from the UI; the handler is the guard (a user without the permission gets `403`). Sign in itself (`/auth/login`) is blocked: an admin whose session ended during a block uses `redis-cli DEL` or the bypass header. Metrics: `gatekeeper_maintenance` (1 while blocking) and `gatekeeper_maintenance_blocked_total`.

## Metrics

`METRICS_ADDR` (default `:9100`, empty turns it off) serves `/metrics` for Prometheus: `http_*`, `grpc_client_*` per upstream, `gatekeeper_sse_streams`, `gatekeeper_sessions_total{event}`, `gatekeeper_maintenance`, `gatekeeper_maintenance_blocked_total`. The chart sets `application.metrics.enabled: true`, so Grafana Alloy scrapes the pods and ships the series to Grafana Cloud; the alerts and dashboards are in the `mm-monitoring` repository (the generic `platform` ones cover this service; `dashboards/gatekeeper.json` has the streams and session panels). Contract and naming rule: `gocommon/README.md`, "metrics".
