package cni

// An interface can outlive a lower-numbered interface. The upstream
// WithConfListBytes infers the index from the length of the config list.
func WithConfListBytesAt(config []byte, index int) Opt {
	return func(c *libcni) error {
		if err := WithConfListBytes(config)(c); err != nil {
			return err
		}
		c.networks[len(c.networks)-1].ifName = getIfName(c.prefix, index)
		return nil
	}
}
