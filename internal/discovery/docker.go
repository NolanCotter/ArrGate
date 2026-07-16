package discovery

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

type Application struct {
	ID, Name, Image string
	Ports           []string
	Networks        []string
	Published       bool
	ConfigPath      string
}
type Report struct {
	DockerReady  bool          `json:"docker_ready"`
	Applications []Application `json:"applications"`
	Warnings     []string      `json:"warnings"`
}

var imageMatchers = map[string][]string{
	"sonarr": {"sonarr"}, "radarr": {"radarr"}, "prowlarr": {"prowlarr"}, "lidarr": {"lidarr"}, "readarr": {"readarr"}, "bazarr": {"bazarr"}, "seerr": {"seerr", "overseerr"}, "qbittorrent": {"qbittorrent"}, "sabnzbd": {"sabnzbd"}, "jellyfin": {"jellyfin"}, "plex": {"plex"}, "emby": {"emby"}, "audiobookshelf": {"audiobookshelf"},
}

func Scan(ctx context.Context) (Report, error) {
	client, baseURL, err := engineClient()
	if err != nil {
		return Report{}, err
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, baseURL+"/containers/json?all=1", nil)
	if err != nil {
		return Report{}, err
	}
	response, err := client.Do(request)
	if err != nil {
		return Report{}, fmt.Errorf("docker unavailable: %w", err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return Report{}, fmt.Errorf("docker engine API returned %s", response.Status)
	}
	var containers []engineContainer
	if err := json.NewDecoder(response.Body).Decode(&containers); err != nil {
		return Report{}, fmt.Errorf("decode Docker response: %w", err)
	}
	r := Report{DockerReady: true}
	for _, c := range containers {
		id := applicationID(c.Image, c.Names)
		if id == "" {
			continue
		}
		a := Application{ID: id, Image: c.Image, Name: strings.TrimPrefix(first(c.Names), "/")}
		for _, p := range c.Ports {
			endpoint := fmt.Sprintf("%d", p.PrivatePort)
			if p.PublicPort != 0 {
				endpoint = fmt.Sprintf("%s:%d->%d", p.IP, p.PublicPort, p.PrivatePort)
				a.Published = true
			}
			a.Ports = append(a.Ports, endpoint)
		}
		for network := range c.NetworkSettings.Networks {
			a.Networks = append(a.Networks, network)
		}
		a.ConfigPath = configMountPath(c.Mounts)
		sort.Strings(a.Networks)
		if a.Published {
			r.Warnings = append(r.Warnings, fmt.Sprintf("%s has published backend ports; do not enable external authentication until isolation is applied", a.Name))
		}
		r.Applications = append(r.Applications, a)
	}
	sort.Slice(r.Applications, func(i, j int) bool { return r.Applications[i].Name < r.Applications[j].Name })
	return r, nil
}

type enginePort struct {
	IP          string `json:"IP"`
	PrivatePort uint16 `json:"PrivatePort"`
	PublicPort  uint16 `json:"PublicPort"`
}
type engineContainer struct {
	Image           string       `json:"Image"`
	Names           []string     `json:"Names"`
	Ports           []enginePort `json:"Ports"`
	NetworkSettings struct {
		Networks map[string]json.RawMessage `json:"Networks"`
	} `json:"NetworkSettings"`
	Mounts []engineMount `json:"Mounts"`
}
type engineMount struct {
	Type        string `json:"Type"`
	Source      string `json:"Source"`
	Destination string `json:"Destination"`
}

func configMountPath(mounts []engineMount) string {
	for _, mount := range mounts {
		if mount.Type == "bind" && mount.Destination == "/config" && mount.Source != "" {
			return filepath.Join(mount.Source, "config.xml")
		}
	}
	return ""
}

// engineClient talks to the Docker Engine HTTP API without shelling out to Docker.
// DOCKER_HOST accepts unix:///path/to/docker.sock or tcp://host:port. Windows users
// should configure a TCP Docker Engine endpoint when a named-pipe endpoint is not exposed.
func engineClient() (*http.Client, string, error) {
	host := os.Getenv("DOCKER_HOST")
	if host == "" {
		host = "unix:///var/run/docker.sock"
	}
	u, err := url.Parse(host)
	if err != nil {
		return nil, "", fmt.Errorf("parse DOCKER_HOST: %w", err)
	}
	transport := &http.Transport{Proxy: http.ProxyFromEnvironment}
	switch u.Scheme {
	case "unix":
		path := u.Path
		if path == "" {
			return nil, "", fmt.Errorf("docker host unix socket is empty")
		}
		dialer := &net.Dialer{Timeout: 5 * time.Second}
		transport.DialContext = func(ctx context.Context, _, _ string) (net.Conn, error) { return dialer.DialContext(ctx, "unix", path) }
		return &http.Client{Transport: transport, Timeout: 15 * time.Second}, "http://docker", nil
	case "tcp", "http", "https":
		if u.Host == "" {
			return nil, "", fmt.Errorf("docker host has no host")
		}
		scheme := u.Scheme
		if scheme == "tcp" {
			scheme = "http"
		}
		return &http.Client{Transport: transport, Timeout: 15 * time.Second}, scheme + "://" + u.Host, nil
	default:
		return nil, "", fmt.Errorf("unsupported DOCKER_HOST scheme %q", u.Scheme)
	}
}
func applicationID(image string, names []string) string {
	candidate := strings.ToLower(image + " " + strings.Join(names, " "))
	for id, terms := range imageMatchers {
		for _, term := range terms {
			if strings.Contains(candidate, term) {
				return id
			}
		}
	}
	return ""
}
func first(s []string) string {
	if len(s) == 0 {
		return ""
	}
	return s[0]
}
