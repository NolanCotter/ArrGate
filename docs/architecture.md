# ArrGate architecture

ArrGate is a single Go binary organised around a declarative desired state and a journaled transaction engine. The TUI is a client of the same service layer used by non-interactive Cobra commands; it never changes Docker or configuration files directly.

```text
Cobra / Bubble Tea -> app service -> plan -> transaction -> adapters
                                        |                 |- Docker discovery
                                        |                 |- identity provider
                                        |                 |- reverse proxy
                                        |                 `- protected application
                                        `-> state, audit, backup, validation
```

`internal/config` validates configuration before planning. `internal/discovery` queries Docker through the Engine API and classifies known media applications. `internal/proxy` emits isolated, deterministic managed artifacts rather than overwriting user proxy configuration. `internal/transaction` records every created or replaced file and rolls it back in reverse order. `internal/state` holds local state, journals, backups and recovery leases below a user-owned state directory.

The first supported production path is existing Caddy plus existing Authentik and Sonarr/Radarr/Prowlarr. Other adapters must explicitly report unsupported operations until their tested lifecycle exists.
