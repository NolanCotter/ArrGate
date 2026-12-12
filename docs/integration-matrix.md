# Integration matrix

| Component | Detection | Planned managed action | Verification | Status |
|---|---|---|---|---|
| Docker media apps | Engine API image/name/port | inventory and network plan | published-port check | implemented |
| Authentik | configured API endpoint | API connectivity, deterministic proxy-provider/application creation, outpost binding, policy access groups and MFA expression policies, transaction cleanup | bearer-authenticated mock and lifecycle tests | implemented: groups/policies are created or drift-refused; flow/application policy binding stays operator-side |
| Caddy | configured managed directory | deterministic imported snippets | `caddy validate` when available | implemented |
| Sonarr/Radarr/Prowlarr/Lidarr/Readarr | image/name/port | atomic `config.xml` auth mode update | API/browser route checks | implemented for external-auth staging; live readiness uses the native API key |
| Authelia | configured endpoint | managed `access_control` YAML generation from ArrGate policies | generated-route tests and `authelia validate-config` against the real binary | implemented generation; merging into `configuration.yml` and restart stay operator-side |
| Traefik/Nginx/NPM | configured managed directory | deterministic managed artifact generation | generated-route tests | implemented; live apply remains Caddy-only |
| SABnzbd/Bazarr | configured API URL | no config mutation; native auth retained | documented API-key status probe in `apply` | implemented |
| qBittorrent | planned | no managed config mutation | session-login API probe (not API-key based) | planned: needs a login/session adapter and live container test |
| Seerr/Jellyfin/Plex/Emby/Audiobookshelf | configured API URL | no config mutation; native auth retained | per-app key/public status probe | planned: one bounded probe per app plus a live container test |

“Planned” is not a claim of automation. Commands refuse unsupported live mutation rather than guessing.
