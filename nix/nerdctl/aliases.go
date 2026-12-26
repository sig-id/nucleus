package state

import (
	"encoding/json"
	"errors"
	"regexp"
)

// The OCI annotation is the durable source for both inspect and the
// createRuntime hook. A task's hosts metadata is only its live projection.
const aliasKey = "dev.nucleus.network-aliases"

type Aliases map[string][]string

// Never interpolate whitespace, comments or extra records into /etc/hosts.
// This also checks annotations supplied outside the HTTP adapter.
var aliasName = regexp.MustCompile("^[a-zA-Z0-9_-]+([.][a-zA-Z0-9_-]+)*$")

func ReadAliases(annotations map[string]string) (Aliases, error) {
	aliases := Aliases{}
	if value := annotations[aliasKey]; value != "" {
		if err := json.Unmarshal([]byte(value), &aliases); err != nil {
			return nil, err
		}
		if aliases == nil {
			return nil, errors.New("invalid network aliases")
		}
		for _, names := range aliases {
			for _, name := range names {
				if len(name) > 253 || !aliasName.MatchString(name) {
					return nil, errors.New("invalid network alias")
				}
			}
		}
	}
	return aliases, nil
}

func ChangeAliases(annotations map[string]string, network string, names []string) (Aliases, error) {
	aliases, err := ReadAliases(annotations)
	if err != nil {
		return nil, err
	}
	delete(aliases, network)
	if len(names) > 0 {
		aliases[network] = names
	}
	if len(aliases) == 0 {
		delete(annotations, aliasKey)
		return aliases, nil
	}
	data, err := json.Marshal(aliases)
	if err != nil {
		return nil, err
	}
	annotations[aliasKey] = string(data)
	return ReadAliases(annotations)
}
