package netutil

import (
	"encoding/json"
	"errors"

	"github.com/containerd/go-cni"
)

// Only the primary bridge installs the default route and outbound NAT. Reuse this rule on
// task restart as well as when attaching a live secondary interface.
func Endpoint(config []byte, index int, address string) (cni.Opt, error) {
	if index > 0 || address != "" {
		var list map[string]any
		if err := json.Unmarshal(config, &list); err != nil {
			return nil, err
		}
		plugins, _ := list["plugins"].([]any)
		configured := false
		for _, p := range plugins {
			plugin, _ := p.(map[string]any)
			if plugin["type"] == "bridge" {
				ipam, _ := plugin["ipam"].(map[string]any)
				if index > 0 {
					delete(ipam, "routes")
					plugin["ipMasq"] = false
				}
				if address != "" && ipam["type"] == "host-local" {
					// Pass the request only to this bridge. Container-wide
					// CNI_ARGS would apply it to every interface.
					plugin["args"] = map[string]any{"cni": map[string]any{"ips": []string{address}}}
					configured = true
				}
			}
		}
		if address != "" && !configured {
			return nil, errors.New("unsupported endpoint: static IPv4 requires host-local bridge IPAM")
		}
		b, err := json.Marshal(list)
		if err != nil {
			return nil, err
		}
		config = b
	}
	return cni.WithConfListBytesAt(config, index), nil
}

// Skip only the empty plugins in nerdctl's standard bridge chain.
// Preserve user options, runtime MAC requests and published ports.
func BridgePlugins(config []byte, ports, mac bool) []byte {
	var list map[string]any
	if json.Unmarshal(config, &list) != nil {
		return config
	}
	plugins, _ := list["plugins"].([]any)
	if len(plugins) != 4 {
		return config
	}
	for i, typ := range []string{"bridge", "portmap", "firewall", "tuning"} {
		p, _ := plugins[i].(map[string]any)
		if p["type"] != typ {
			return config
		}
	}
	pm := plugins[1].(map[string]any)
	caps, _ := pm["capabilities"].(map[string]any)
	if !mac && len(plugins[3].(map[string]any)) == 1 {
		plugins = plugins[:3]
	}
	if !ports && len(pm) == 2 && len(caps) == 1 && caps["portMappings"] == true {
		plugins = append(plugins[:1], plugins[2:]...)
	}
	list["plugins"] = plugins
	out, err := json.Marshal(list)
	if err != nil {
		return config
	}
	return out
}
