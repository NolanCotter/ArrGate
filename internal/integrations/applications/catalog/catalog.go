package catalog

import "fmt"

type Capabilities struct {
	SupportsNativeOIDC      bool `json:"supports_native_oidc"`
	SupportsExternalAuth    bool `json:"supports_external_auth"`
	SupportsAPIKey          bool `json:"supports_api_key"`
	RequiresWebSockets      bool `json:"requires_websockets"`
	RequiresPublicCallbacks bool `json:"requires_public_callbacks"`
}
type Profile struct {
	ID                  string       `json:"id"`
	RecommendedStrategy string       `json:"recommended_strategy"`
	Caveat              string       `json:"caveat"`
	Capabilities        Capabilities `json:"capabilities"`
}

var profiles = map[string]Profile{
	"sonarr":         {ID: "sonarr", RecommendedStrategy: "external_auth", Caveat: "Require private backend networking and retain the API key for Prowlarr.", Capabilities: Capabilities{SupportsExternalAuth: true, SupportsAPIKey: true, RequiresWebSockets: true}},
	"radarr":         {ID: "radarr", RecommendedStrategy: "external_auth", Caveat: "Require private backend networking and retain the API key for Prowlarr.", Capabilities: Capabilities{SupportsExternalAuth: true, SupportsAPIKey: true, RequiresWebSockets: true}},
	"prowlarr":       {ID: "prowlarr", RecommendedStrategy: "external_auth", Caveat: "Keep Arr-to-Arr API traffic outside browser SSO.", Capabilities: Capabilities{SupportsExternalAuth: true, SupportsAPIKey: true, RequiresWebSockets: true}},
	"lidarr":         {ID: "lidarr", RecommendedStrategy: "external_auth", Caveat: "Require private backend networking and retain the API key for indexers and download clients.", Capabilities: Capabilities{SupportsExternalAuth: true, SupportsAPIKey: true, RequiresWebSockets: true}},
	"readarr":        {ID: "readarr", RecommendedStrategy: "external_auth", Caveat: "Require private backend networking and retain the API key for indexers and download clients.", Capabilities: Capabilities{SupportsExternalAuth: true, SupportsAPIKey: true, RequiresWebSockets: true}},
	"qbittorrent":    {ID: "qbittorrent", RecommendedStrategy: "forward_auth_plus_native", Caveat: "Retain native WebUI and API authentication for automation clients.", Capabilities: Capabilities{SupportsAPIKey: true, RequiresWebSockets: true}},
	"sabnzbd":        {ID: "sabnzbd", RecommendedStrategy: "forward_auth_plus_native", Caveat: "Preserve API and NZB keys for Arr integrations.", Capabilities: Capabilities{SupportsAPIKey: true}},
	"seerr":          {ID: "seerr", RecommendedStrategy: "forward_auth_plus_native", Caveat: "Do not put webhooks or Arr callbacks behind browser SSO.", Capabilities: Capabilities{SupportsNativeOIDC: true, SupportsAPIKey: true, RequiresPublicCallbacks: true}},
	"jellyfin":       {ID: "jellyfin", RecommendedStrategy: "native_auth", Caveat: "Generic forward auth can break television and mobile clients.", Capabilities: Capabilities{SupportsNativeOIDC: true, SupportsAPIKey: true, RequiresWebSockets: true}},
	"plex":           {ID: "plex", RecommendedStrategy: "native_auth", Caveat: "Keep playback and native client authentication routes available.", Capabilities: Capabilities{SupportsAPIKey: true, RequiresWebSockets: true}},
	"emby":           {ID: "emby", RecommendedStrategy: "native_auth", Caveat: "Keep playback and native client authentication routes available.", Capabilities: Capabilities{SupportsAPIKey: true, RequiresWebSockets: true}},
	"audiobookshelf": {ID: "audiobookshelf", RecommendedStrategy: "native_auth", Caveat: "Test mobile token refresh, streaming, and downloads.", Capabilities: Capabilities{SupportsNativeOIDC: true, SupportsAPIKey: true, RequiresWebSockets: true}},
	"bazarr":         {ID: "bazarr", RecommendedStrategy: "forward_auth_plus_native", Caveat: "Test subtitle-provider operations after changes.", Capabilities: Capabilities{SupportsAPIKey: true}},
}

func Get(id string) (Profile, error) {
	p, ok := profiles[id]
	if !ok {
		return Profile{}, fmt.Errorf("unsupported application %q", id)
	}
	return p, nil
}
