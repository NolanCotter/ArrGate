# ArrGate delivery tracker

- [x] Establish CLI, typed configuration, redacted structured logging, state directory, transactions, backups, and Docker discovery.
- [x] Define the browser-versus-API security model and managed-resource boundaries.
- [x] Implement Caddy managed snippets and Authentik API adapter foundations.
- [x] Implement Sonarr/Radarr/Prowlarr XML authentication backup/update helpers.
- [x] Implement transactional Compose mutation/reconciliation for Caddy plus configured Servarr services, including staged `docker compose config`, live Caddy validation, targeted recreation, and rollback reconciliation.
- [x] Implement bind-mount discovery and transactional native External-auth staging for Sonarr, Radarr, and Prowlarr, with optional API readiness checks.
- [x] Implement plan, apply (safe managed Caddy artifacts), verify, doctor, recovery, and rollback command paths.
- [x] Add safe disabled-stack import, policy/application inspection, redacted audit logs, and support bundles.
- [x] Model managed private-network isolation and block External authentication plans with discovered published backend ports.
- [x] Enforce external-auth isolation preflight during apply and expose it as an operator-facing command.
- [x] Add config inspection, transaction history, recovery-lease extension, and shared Lidarr/Readarr Servarr adapter coverage.
- [x] Authentik outpost lifecycle: find/ensure (proxy type + exact provider set, drift refused)/delete, wired into apply with rollback ordering before providers.
- [x] Authentik group/MFA-policy lifecycle: find/ensure (create or drift-refused)/delete for access groups and expression policies; `apply` ensures every policy's groups and a fixed `ak_user_has_authenticator` MFA policy, journaled for rollback. Binding the MFA policy to a flow/application remains operator-side.
- [x] Authenticated end-to-end deployment tests against a live Authentik instance: `test/e2e-authentik.sh` boots Postgres/Redis/Authentik server+worker, seeds defaults, and runs `TestE2EAuthentikLive` (provider, application, group, expression-policy and outpost lifecycle) against real Authentik 2026.11. Live-verified repeatedly; synthetic credentials only; containers and image removed afterwards.
- [x] Add Traefik and Nginx managed adapters (dynamic config / server generation with forward-auth header stripping; Caddy remains the only validate-and-reload path).
- [x] Add Authelia adapter: managed access_control generation (policy/group mapping from ArrGate policies) plus `authelia validate-config` validation; generated YAML live-validated against the real Authelia binary (2026-12-12). Authelia has no management API, so generation+validation is the adapter shape; merging into configuration.yml and restarting Authelia stays operator-side.
- [x] Add NPM managed generation: deterministic Nginx Proxy Manager proxy-host payloads (`arrgate.npm.json`) for import via the NPM API. Certificate provisioning and access-list auth remain NPM-side (NPM has no forward-auth equivalent); a live NPM API client is a possible follow-up.
- [x] Application capability guard: `config.Validate` refuses `external_auth` for catalog apps that do not support it (`jellyfin`/`plex`/`emby`/`audiobookshelf`/`qbittorrent`/`sabnzbd`/`seerr`/`bazarr`), naming the recommended strategy and caveat.
- [x] Bounded native readiness probes for SABnzbd and Bazarr (documented API-key endpoints), wired into the apply readiness pass after Compose reconciliation, with mock-HTTP tests.
- [ ] Remaining application adapters, each with a real container-backed test. Done: qBittorrent session-login probe (Host header must match the WebUI port) and SABnzbd version probe are live-verified by `test/e2e-native.sh` against disposable containers. Remaining: Seerr/Jellyfin/Plex/Emby/Audiobookshelf probes exist with mock-HTTP tests but their images do not auto-generate an API key, so the live tests need a manual first-run setup (export `ARRGATE_E2E_<APP>_URL`/`_KEY`); their configs stay untouched by design (native auth retained).
- [x] Dashboard hardening: `r` rescans through the same discovery path, `?` expands help, failed rescans keep the last report and surface the error, with model tests; the release workflow now gates goreleaser on gofmt/vet/`go test -race`.
- [x] Bubble Tea setup wizard: guided init → import → policy → review flow (`internal/tui/wizard.go`) wired to `arrgate init --wizard`, with a non-interactive fallback, step validation, and state-machine/golden `View` tests. Import merges policies and disabled application drafts from an existing configuration.

The unchecked items intentionally remain visible: ArrGate fails safe rather than claiming unimplemented infrastructure operations succeeded.
