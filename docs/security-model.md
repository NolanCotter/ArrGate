# Security model

ArrGate treats browser and machine traffic as different trust domains. Browser routes are HTTPS reverse-proxy routes protected by identity-provider authorization. Internal application APIs remain on private Docker DNS/network paths and use the application’s native API credential; ArrGate never puts generic browser SSO in front of them by default.

`arrgate verify` sends unauthenticated requests to each configured browser hostname twice: once normally and once with forged Authentik/forwarded identity headers. Either request returning a browser-success status is a failure. Authenticated workflow and API checks require supplied credential references and are never simulated as successful.

Generated Caddy routes use `request_header` (not the response-header directive) to strip client-provided Authentik, Authelia, oauth2-proxy, and generic forwarded identity headers before the authorization request. This keeps identity headers exclusively under control of the authorization gateway and proxy.

Before External authentication is enabled for an Arr application, ArrGate requires an isolation plan: the backend may not be broadly published, and it must be reachable through the proxy network and explicitly allowed internal networks. Direct host-port, loopback, IPv6, and spoofed forwarded-header checks are represented as verification results. A 200 response alone is not successful authentication.

`arrgate plan` reports discovered container networks and published ports for every enabled application. A published port is a blocking finding for the `external_auth` strategy; ArrGate does not remove a port opportunistically because doing so requires a reviewed Compose/container recreation.

ArrGate only manages marked artifacts (`# ArrGate managed`) and state IDs. It backs up files before replacing them, writes atomically with restrictive permissions, journals each action, and attempts reverse-order rollback on an unsafe failure. Secrets are redacted from logs and prefer the operating-system keyring. Recovery is opt-in, time-bounded, and local by default; an expired lease is detected by `doctor` and disabled on the next repair.
