package compose

import (
	"fmt"
	"sort"

	"gopkg.in/yaml.v3"
)

type Mutation struct {
	ProxyService         string
	ProtectedServices    []string
	ProxyNetwork         string
	BackendNetwork       string
	RemovePublishedPorts bool
}
type Result struct {
	ChangedServices []string `json:"changed_services"`
	RemovedPorts    []string `json:"removed_ports"`
	CreatedNetworks []string `json:"created_networks"`
}

// Mutate applies minimal YAML-node edits: it never touches volumes, images, or unrelated services.
func Mutate(input []byte, m Mutation) ([]byte, Result, error) {
	var doc yaml.Node
	if err := yaml.Unmarshal(input, &doc); err != nil {
		return nil, Result{}, fmt.Errorf("parse compose YAML: %w", err)
	}
	if len(doc.Content) != 1 || doc.Content[0].Kind != yaml.MappingNode {
		return nil, Result{}, fmt.Errorf("compose document must be a mapping")
	}
	root := doc.Content[0]
	services := value(root, "services")
	if services == nil || services.Kind != yaml.MappingNode {
		return nil, Result{}, fmt.Errorf("compose services mapping is required")
	}
	result := Result{}
	for _, network := range []string{m.ProxyNetwork, m.BackendNetwork} {
		if network == "" {
			continue
		}
		if ensureTopNetwork(root, network) {
			result.CreatedNetworks = append(result.CreatedNetworks, network)
		}
	}
	seen := map[string]bool{}
	attach := func(name string, protected bool) error {
		if name == "" || seen[name] {
			return nil
		}
		seen[name] = true
		s := value(services, name)
		if s == nil || s.Kind != yaml.MappingNode {
			return fmt.Errorf("compose service %q was not found", name)
		}
		changed := ensureServiceNetwork(s, m.ProxyNetwork)
		if protected {
			changed = ensureServiceNetwork(s, m.BackendNetwork) || changed
		}
		if protected && m.RemovePublishedPorts {
			if ports := value(s, "ports"); ports != nil {
				result.RemovedPorts = append(result.RemovedPorts, name)
				removeKey(s, "ports")
				changed = true
			}
		}
		if changed {
			result.ChangedServices = append(result.ChangedServices, name)
		}
		return nil
	}
	if err := attach(m.ProxyService, false); err != nil {
		return nil, Result{}, err
	}
	for _, name := range m.ProtectedServices {
		if err := attach(name, m.RemovePublishedPorts); err != nil {
			return nil, Result{}, err
		}
	}
	sort.Strings(result.ChangedServices)
	sort.Strings(result.RemovedPorts)
	sort.Strings(result.CreatedNetworks)
	out, err := yaml.Marshal(&doc)
	return out, result, err
}
func value(n *yaml.Node, key string) *yaml.Node {
	for i := 0; i+1 < len(n.Content); i += 2 {
		if n.Content[i].Value == key {
			return n.Content[i+1]
		}
	}
	return nil
}
func removeKey(n *yaml.Node, key string) {
	for i := 0; i+1 < len(n.Content); i += 2 {
		if n.Content[i].Value == key {
			n.Content = append(n.Content[:i], n.Content[i+2:]...)
			return
		}
	}
}
func ensureTopNetwork(root *yaml.Node, name string) bool {
	networks := value(root, "networks")
	if networks == nil {
		root.Content = append(root.Content, &yaml.Node{Kind: yaml.ScalarNode, Value: "networks"}, &yaml.Node{Kind: yaml.MappingNode})
		networks = root.Content[len(root.Content)-1]
	}
	if value(networks, name) != nil {
		return false
	}
	networks.Content = append(networks.Content, &yaml.Node{Kind: yaml.ScalarNode, Value: name}, &yaml.Node{Kind: yaml.MappingNode})
	return true
}
func ensureServiceNetwork(service *yaml.Node, name string) bool {
	if name == "" {
		return false
	}
	networks := value(service, "networks")
	if networks == nil {
		service.Content = append(service.Content, &yaml.Node{Kind: yaml.ScalarNode, Value: "networks"}, &yaml.Node{Kind: yaml.SequenceNode, Content: []*yaml.Node{{Kind: yaml.ScalarNode, Value: name}}})
		return true
	}
	if networks.Kind == yaml.SequenceNode {
		for _, n := range networks.Content {
			if n.Value == name {
				return false
			}
		}
		networks.Content = append(networks.Content, &yaml.Node{Kind: yaml.ScalarNode, Value: name})
		return true
	}
	if networks.Kind == yaml.MappingNode {
		if value(networks, name) != nil {
			return false
		}
		networks.Content = append(networks.Content, &yaml.Node{Kind: yaml.ScalarNode, Value: name}, &yaml.Node{Kind: yaml.MappingNode})
		return true
	}
	return false
}
