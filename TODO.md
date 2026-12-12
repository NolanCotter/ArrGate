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
- [ ] Authenticated end-to-end deployment tests against a live Authentik instance.
- [x] Add Traefik and Nginx managed adapters (dynamic config / server generation with forward-auth header stripping; Caddy remains the only validate-and-reload path).
- [x] Add Authelia adapter: managed access_control generation (policy/group mapping from ArrGate policies) plus `authelia validate-config` validation; generated YAML live-validated against the real Authelia binary (2026-12-12). Authelia has no management API, so generation+validation is the adapter shape; merging into configuration.yml and restarting Authelia stays operator-side.
- [x] Add NPM managed generation: deterministic Nginx Proxy Manager proxy-host payloads (`arrgate.npm.json`) for import via the NPM API. Certificate provisioning and access-list auth remain NPM-side (NPM has no forward-auth equivalent); a live NPM API client is a possible follow-up.
- [ ] Add all remaining application adapters and their real integration tests.
- [ ] Expand the Bubble Tea wizard/dashboard and release hardening.

The unchecked items intentionally remain visible: ArrGate fails safe rather than claiming unimplemented infrastructure operations succeeded.
