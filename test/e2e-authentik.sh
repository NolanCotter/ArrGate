#!/usr/bin/env bash
# Disposable live-Authentik end-to-end harness.
#
# Boots postgres, redis and ghcr.io/goauthentik/server in throwaway containers,
# waits for the bootstrap token to authenticate, runs
# TestE2EAuthentikLive, then removes the containers, network and (unless it was
# already present) the server image. Synthetic credentials only.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
image="${ARRGATE_E2E_AUTHENTIK_IMAGE:-ghcr.io/goauthentik/server:2026.11.0}"
suffix="$$-$(date +%s)"
network="arrgate-e2e-net-$suffix"
db="arrgate-e2e-db-$suffix"
cache="arrgate-e2e-redis-$suffix"
server="arrgate-e2e-server-$suffix"
worker="arrgate-e2e-worker-$suffix"
secret_key="$(head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n')"
db_password="$(head -c 16 /dev/urandom | od -An -tx1 | tr -d ' \n')"
token="arrgate-e2e-token-$suffix"
port="$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1]); s.close()')"
image_present=0

cleanup() {
  set +e
  docker rm -f "$server" "$worker" "$cache" "$db" >/dev/null 2>&1
  docker network rm "$network" >/dev/null 2>&1
  if [ "$image_present" = "0" ]; then
    docker image rm -f "$image" >/dev/null 2>&1
  fi
}
if [ "${ARRGATE_E2E_KEEP:-0}" != "1" ]; then
  trap cleanup EXIT
fi

docker info >/dev/null 2>&1 || { echo "docker is required" >&2; exit 1; }
if docker image inspect "$image" >/dev/null 2>&1; then
  image_present=1
else
  echo "pulling $image"
  docker pull "$image" >/dev/null
fi

docker network create "$network" >/dev/null
docker run -d --name "$db" --network "$network" \
  -e POSTGRES_DB=authentik -e POSTGRES_USER=authentik -e POSTGRES_PASSWORD="$db_password" \
  postgres:16-alpine >/dev/null
docker run -d --name "$cache" --network "$network" redis:7-alpine >/dev/null
docker run -d --name "$server" --network "$network" -p "127.0.0.1:${port}:9443" \
  -e AUTHENTIK_SECRET_KEY="$secret_key" \
  -e AUTHENTIK_WEB__BASE_URL="https://127.0.0.1:${port}" \
  -e AUTHENTIK_POSTGRESQL__HOST="$db" \
  -e AUTHENTIK_POSTGRESQL__NAME=authentik \
  -e AUTHENTIK_POSTGRESQL__USER=authentik \
  -e AUTHENTIK_POSTGRESQL__PASSWORD="$db_password" \
  -e AUTHENTIK_REDIS__HOST="$cache" \
  -e AUTHENTIK_BOOTSTRAP_TOKEN="$token" \
  -e AUTHENTIK_BOOTSTRAP_PASSWORD="arrgate-e2e-password" \
  -e AUTHENTIK_BOOTSTRAP_EMAIL="akadmin@arrgate-e2e.invalid" \
  -e AUTHENTIK_ERROR_REPORTING__ENABLED=false \
  -e AUTHENTIK_DISABLE_UPDATE_CHECK=true \
  "$image" server >/dev/null
# The worker is required: it applies the default blueprints that create
# flows/stages (the server alone never seeds them).
docker run -d --name "$worker" --network "$network" \
  -e AUTHENTIK_SECRET_KEY="$secret_key" \
  -e AUTHENTIK_POSTGRESQL__HOST="$db" \
  -e AUTHENTIK_POSTGRESQL__NAME=authentik \
  -e AUTHENTIK_POSTGRESQL__USER=authentik \
  -e AUTHENTIK_POSTGRESQL__PASSWORD="$db_password" \
  -e AUTHENTIK_REDIS__HOST="$cache" \
  -e AUTHENTIK_ERROR_REPORTING__ENABLED=false \
  -e AUTHENTIK_DISABLE_UPDATE_CHECK=true \
  "$image" worker >/dev/null

base_url="https://127.0.0.1:${port}"
echo "waiting for $base_url (this can take two minutes)"

for i in $(seq 1 300); do
  if curl -ksf "$base_url/-/health/live/" >/dev/null 2>&1 &&
     curl -ksf -o /dev/null -H "Authorization: Bearer $token" "$base_url/api/v3/core/users/me/"; then
    break
  fi
  if [ $((i % 15)) -eq 0 ]; then
    echo "  still waiting (${i}s); server: $(docker inspect -f '{{.State.Health.Status}}' "$server" 2>/dev/null || echo unknown)"
  fi
  sleep 2
done

if ! curl -ksf -o /dev/null -H "Authorization: Bearer $token" "$base_url/api/v3/core/users/me/"; then
  echo "authentik did not become ready; recent server logs:" >&2
  docker logs --tail 60 "$server" >&2 || true
  exit 1
fi

# The API authenticates before first-boot seeding finishes: default flows
# appear only after migrations and blueprints apply, and provider creation
# rejects placeholder flow identifiers. Poll until they exist.
echo "waiting for default flows to be seeded"
seeded=0
for i in $(seq 1 150); do
  flows_json="$(curl -ksf -H "Authorization: Bearer $token" \
    "$base_url/api/v3/flows/instances/?ordering=slug" 2>/dev/null || true)"
  if printf '%s' "$flows_json" | grep -q 'default-authentication-flow' \
     && printf '%s' "$flows_json" | grep -q 'default-provider-authorization-implicit-consent' \
     && printf '%s' "$flows_json" | grep -q 'default-invalidation-flow'; then
    seeded=1
    break
  fi
  sleep 2
done
if [ "$seeded" != "1" ]; then
  echo "default flows were not seeded in time; recent server logs:" >&2
  docker logs --tail 60 "$server" >&2 || true
  exit 1
fi

mkdir -p /tmp/opencode
# Go cache dirs are local to this host; keep them out of the repo.
export GOCACHE="${GOCACHE:-/tmp/opencode/go-build}"
export GOMODCACHE="${GOMODCACHE:-/tmp/opencode/go-mod}"
if [ "${ARRGATE_E2E_KEEP:-0}" = "1" ]; then
  echo "keep-alive: ARRGATE_AUTHENTIK_E2E_BASE_URL=$base_url ARRGATE_AUTHENTIK_E2E_TOKEN=$token"
  echo "containers: $server $worker $cache $db on $network"
  exit 0
fi
ARRGATE_AUTHENTIK_E2E_BASE_URL="$base_url" \
ARRGATE_AUTHENTIK_E2E_TOKEN="$token" \
  go test -tags e2e -count=1 -v -run TestE2EAuthentikLive "$root/internal/integrations/identity/authentik"
