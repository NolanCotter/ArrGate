# Contributing

Run `go fmt ./...`, `go vet ./...`, and `go test ./...` before opening a change. Adapter changes require mock-server tests and must preserve unmanaged configuration.

The authenticated Authentik lifecycle has a disposable live harness: `test/e2e-authentik.sh` boots Postgres, Redis and `ghcr.io/goauthentik/server`, runs `go test -tags e2e -run TestE2EAuthentikLive`, and removes the containers and image it created. It uses synthetic bootstrap credentials only and needs a Docker daemon; it is not part of CI.
