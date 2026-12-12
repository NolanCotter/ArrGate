# Integration matrix

| Component | Detection | Planned managed action | Verification | Status |
|---|---|---|---|---|
| Docker media apps | Engine API image/name/port | inventory and network plan | published-port check | implemented |
| Authentik | configured API endpoint | API connectivity, deterministic proxy-provider/application creation, outpost binding, policy access groups and MFA expression policies, transaction cleanup | bearer-authenticated mock and lifecycle tests | implemented: groups/policies are created or drift-refused; flow/application policy binding stays operator-side |
| Caddy | configured managed directory | deterministic imported snippets | `caddy validate` when available | implemented |
| Sonarr/Radarr/Prowlarr | image/name/port | atomic `config.xml` auth mode update | API/browser route checks | helper foundation |
| Authelia | configured endpoint | Caddy ForwardAuth artifact with `/api/authz/forward-auth` | generated-route tests | partial: managed Authelia YAML pending |
| Traefik/Nginx/NPM | planned | managed provider artifact | provider validator | planned |
| qBittorrent/SABnzbd/etc. | planned | capability-specific strategy | native API check | planned |

“Planned” is not a claim of automation. Commands refuse unsupported live mutation rather than guessing.
