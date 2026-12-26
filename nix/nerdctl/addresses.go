package state

import (
	"encoding/json"
	"errors"
	"net/netip"
)

// Requests survive task exit. Only CNI ADD owns a lease, and inspection
// obtains the current IPAddress separately from the task namespace.
const addressKey = "dev.nucleus.network-ipv4"

type Addresses map[string]string

func ReadAddresses(annotations map[string]string) (Addresses, error) {
	addresses := Addresses{}
	if value := annotations[addressKey]; value != "" {
		if err := json.Unmarshal([]byte(value), &addresses); err != nil {
			return nil, err
		}
		if addresses == nil {
			return nil, errors.New("invalid endpoint addresses")
		}
		for _, address := range addresses {
			ip, err := netip.ParseAddr(address)
			if err != nil || !ip.Is4() || !ip.IsGlobalUnicast() {
				return nil, errors.New("invalid endpoint IPv4 address")
			}
		}
	}
	return addresses, nil
}

func (addresses Addresses) IPAMConfig(name string) map[string]string {
	if address := addresses[name]; address != "" {
		return map[string]string{"IPv4Address": address}
	}
	return nil
}

// Return the previous request for compensation if disconnect fails.
func ChangeAddress(annotations map[string]string, network, address string) (string, error) {
	addresses, err := ReadAddresses(annotations)
	if err != nil {
		return "", err
	}
	old := addresses[network]
	delete(addresses, network)
	if address != "" {
		addresses[network] = address
	}
	if len(addresses) == 0 {
		delete(annotations, addressKey)
		return old, nil
	}
	data, err := json.Marshal(addresses)
	if err != nil {
		return "", err
	}
	annotations[addressKey] = string(data)
	_, err = ReadAddresses(annotations)
	return old, err
}
