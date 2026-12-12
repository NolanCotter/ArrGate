#!/usr/bin/env bash
# Disposable live coverage for the native readiness probes.
#
# Boots one throwaway container per application, runs the matching
# TestE2E*Live from internal/integrations/applications/native, and
# removes the container and (unless it was already present) the image.
# All credentials are synthetic and generated locally.
#
# Fully automated today: qbittorrent, sabnzbd.
# Others need a first-run setup or an API key that the image does not
# generate on its own; run them manually by exporting
# ARRGATE_E2E_<APP>_URL and ARRGATE_E2E_<APP>_KEY and invoking the test.
#
# Usage: test/e2e-native.sh [app...]   (default: qbittorrent sabnzbd)
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
suffix="$$-$(date +%s)"
port_base=28080
apps=("$@")
if [ ${#apps[@]} -eq 0 ]; then
  apps=(qbittorrent sabnzbd)
fi

docker info >/dev/null 2>&1 || { echo "docker is required" >&2; exit 1; }

port_for() {
  # Containers are probed at their own address:8080; the port is only
  # informational now.
  echo 8080
}
image_for() {
  case "$1" in
    qbittorrent) echo lscr.io/linuxserver/qbittorrent:latest ;;
    sabnzbd) echo lscr.io/linuxserver/sabnzbd:latest ;;
    jellyfin) echo lscr.io/linuxserver/jellyfin:latest ;;
    emby) echo lscr.io/linuxserver/emby:latest ;;
    plex) echo lscr.io/linuxserver/plex:latest ;;
    seerr) echo ghcr.io/seerr-team/seerr:latest ;;
    audiobookshelf) echo ghcr.io/advplyr/audiobookshelf:latest ;;
    bazarr) echo lscr.io/linuxserver/bazarr:latest ;;
    *) return 1 ;;
  esac
}
test_for() {
  case "$1" in
    qbittorrent) echo TestE2EQBittorrentLive ;;
    sabnzbd) echo TestE2ESABnzbdLive ;;
    jellyfin) echo TestE2EJellyfinLive ;;
    emby) echo TestE2EEmbyLive ;;
    seerr) echo TestE2ESeerrLive ;;
    plex) echo TestE2EPlexLive ;;
    audiobookshelf) echo TestE2EAudiobookshelfLive ;;
    bazarr) echo TestE2EBazarrLive ;;
    *) return 1 ;;
  esac
}

run_app() {
  local app="$1" image port container work key="" url
  image="$(image_for "$app")" || { echo "unknown app $app" >&2; return 2; }
  port="$(port_for "$app")"
  container="arrgate-e2e-$app-$suffix"
  work="$(mktemp -d "/tmp/arrgate-e2e-$app.XXXXXX")"
  local image_present=0
  docker image inspect "$image" >/dev/null 2>&1 && image_present=1

  cleanup_app() {
    docker rm -f "$container" >/dev/null 2>&1 || true
    rm -rf "$work" 2>/dev/null || docker run --rm -v "$(dirname "$work"):/host" alpine rm -rf "/host/$(basename "$work")" >/dev/null 2>&1 || true
    if [ "$image_present" = "0" ]; then docker image rm -f "$image" >/dev/null 2>&1 || true; fi
  }

  mkdir -p "$work/config"
  # Probe the container's own address:port (production shape), not a
  # host-mapped port: qBittorrent rejects Host headers whose port does
  # not match its listening port.
  docker run -d --name "$container" \
    -e PUID=1000 -e PGID=1000 -e TZ=UTC \
    -v "$work/config:/config" \
    "$image" >/dev/null

  local ip=""
  local deadline_ip=$(( $(date +%s) + 60 ))
  while [ "$(date +%s)" -lt "$deadline_ip" ]; do
    ip="$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$container" 2>/dev/null)" || true
    [ -n "$ip" ] && break
    sleep 2
  done
  if [ -z "$ip" ]; then echo "$app: container got no IP" >&2; cleanup_app; return 1; fi
  url="http://${ip}:8080"
  case "$app" in
    qbittorrent)
      # The WebUI prints a one-time temporary password; login proves it.
      local deadline=$(( $(date +%s) + 180 )) temp=""
      while [ "$(date +%s)" -lt "$deadline" ]; do
        temp="$(docker logs "$container" 2>&1 | grep -o 'temporary password is provided for this session: [A-Za-z0-9]*' | tail -1 | awk '{print $NF}')" || true
        if [ -n "$temp" ] && curl -s -o /dev/null -H 'Host: localhost:8080' -e 'http://localhost:8080/' -X POST "$url/api/v2/auth/login" --data-urlencode 'username=admin' --data-urlencode "password=$temp"; then
          break
        fi
        sleep 5
      done
      if [ -z "$temp" ]; then echo "qbittorrent: no temporary password found in logs" >&2; cleanup_app; return 1; fi
      key="admin:$temp"
      ;;
    sabnzbd)
      local deadline=$(( $(date +%s) + 180 ))
      while [ "$(date +%s)" -lt "$deadline" ]; do
        [ -f "$work/config/sabnzbd.ini" ] && grep -q '^api_key' "$work/config/sabnzbd.ini" && break
        sleep 5
      done
      key="$(grep -a '^api_key' "$work/config/sabnzbd.ini" 2>/dev/null | head -1 | sed 's/.*= *//' | tr -d '\r')" || true
      if [ -z "$key" ]; then echo "sabnzbd: no api_key in generated ini" >&2; cleanup_app; return 1; fi
      ;;
    *)
      echo "$app: automatic credential seeding is not implemented; export ARRGATE_E2E_$(echo "$app" | tr a-z A-Z)_URL/_KEY and run the test directly" >&2
      cleanup_app
      return 3
      ;;
  esac

  local result=0 upper out
  upper="$(echo "$app" | tr a-z A-Z)"
  # Container bridge IPs must bypass any environment HTTP proxy.
  local no_proxy="${NO_PROXY:-127.0.0.1,localhost,::1},${ip}"
  out="$( cd "$root" && env "ARRGATE_E2E_${upper}_URL=$url" "ARRGATE_E2E_${upper}_KEY=$key" \
      "NO_PROXY=$no_proxy" "no_proxy=$no_proxy" \
      go test -tags e2e -count=1 -v -run "^$(test_for "$app")$" ./internal/integrations/applications/native 2>&1 )" || result=$?
  echo "$out" | grep -E -- '--- (PASS|FAIL|SKIP)' || true
  # A -run that matches nothing exits 0: require an actual PASS line.
  if ! echo "$out" | grep -q -- "--- PASS: $(test_for "$app")"; then
    echo "$app: test did not actually run and pass" >&2
    result=1
  fi
  cleanup_app
  return "$result"
}

failed=0
for app in "${apps[@]}"; do
  echo "===== $app"
  if run_app "$app"; then echo "RESULT $app PASS"; else echo "RESULT $app FAIL"; failed=1; fi
done
exit "$failed"
