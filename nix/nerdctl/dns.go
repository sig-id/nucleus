package hostsstore

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"

	"github.com/containernetworking/plugins/pkg/ns"
	"github.com/vishvananda/netlink"

	"github.com/containerd/nerdctl/v2/pkg/netutil"
	"github.com/containerd/nerdctl/v2/pkg/resolvconf"
	"github.com/containerd/nerdctl/v2/pkg/rootlessutil"
)

const resolver = "127.0.0.11"
const upstream = "nucleus-upstream"

// Build the view from private endpoint metadata, never from a writable
// container hosts file. Preserve all distinct owners of a shared alias.
func publishZone(hosts string, self *Meta, peers map[string]*Meta) error {
	dir := filepath.Join(filepath.Dir(hosts), "dns")
	networks := map[string]struct{}{}
	for name := range self.Networks {
		if name != netutil.DefaultNetworkName {
			networks[name] = struct{}{}
		}
	}
	if len(networks) == 0 {
		if _, err := os.Stat(dir); errors.Is(err, os.ErrNotExist) {
			return nil
		}
	}
	var lines []string
	for _, peer := range peers {
		for name, result := range peer.Networks {
			names := createLine(name, peer, networks)
			names = slices.DeleteFunc(names, func(s string) bool {
				return s == "" || len(s) > 253 || strings.IndexFunc(s, func(r rune) bool {
					return !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_' || r == '.')
				}) >= 0
			})
			if len(names) == 0 || result == nil {
				continue
			}
			for _, cfg := range result.IPs {
				if ip := cfg.Address.IP; ip.IsGlobalUnicast() {
					lines = append(lines, ip.String()+" "+strings.Join(names, " ")+"\n")
				}
			}
		}
	}
	slices.Sort(lines)
	data := []byte(strings.Join(slices.Compact(lines), ""))
	target := filepath.Join(dir, "records")
	if old, err := os.ReadFile(target); err == nil && bytes.Equal(old, data) {
		return nil
	}
	if err := os.MkdirAll(dir, 0755); err != nil {
		return err
	}
	if err := os.Chmod(dir, 0755); err != nil {
		return err
	}
	// Rename from outside the watched directory so inotify never sees a
	// partially written record set. Only the directory is mounted read-only.
	tmp := filepath.Join(filepath.Dir(hosts), "records.new")
	if err := os.WriteFile(tmp, data, 0644); err != nil {
		return err
	}
	if err := os.Chmod(tmp, 0644); err != nil {
		return err
	}
	return os.Rename(tmp, target)
}

func unit(id string) string { return "nucleus-dns-" + id + ".service" }

func stopDNS(id, hosts string) error {
	marker := filepath.Join(filepath.Dir(hosts), "dns-active")
	if _, err := os.Stat(marker); errors.Is(err, os.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	args := []string{"stop", unit(id)}
	if rootlessutil.IsRootlessChild() {
		args = append([]string{"--user"}, args...)
	}
	cmd := exec.Command("@systemd@/bin/systemctl", args...)
	if out, err := cmd.CombinedOutput(); err != nil && cmd.ProcessState.ExitCode() != 5 {
		return fmt.Errorf("stop resolver: %w: %s", err, out)
	}
	return os.Remove(marker)
}

// The task may already have /etc/resolv.conf bind mounted. Keep its inode.
func setResolver(dir string, original []byte, enabled bool) error {
	path := filepath.Join(dir, "resolv.conf")
	if !enabled {
		return os.WriteFile(path, original, 0644)
	}
	options := resolvconf.GetOptions(original)
	if !slices.ContainsFunc(options, func(s string) bool { return strings.HasPrefix(s, "ndots:") }) {
		options = append(options, "ndots:0")
	}
	_, err := resolvconf.Build(path, []string{resolver}, resolvconf.GetSearchDomains(original), options)
	return err
}

// Keep port 53 available to applications, including wildcard listeners.
// Only local DNS traffic addressed to the embedded resolver is redirected.
// Both protocols must use the same free port for this dnsmasq instance.
type binding struct {
	Port      int
	Added     bool
	Stateless bool
}

// A nat OUTPUT chain activates conntrack for every connection in the
// task netns. DNS has a fixed one-to-one port mapping, so translate both
// directions on loopback without adding a stateful NAT hook. Leave host
// forwarding, published ports and any other connection tracking intact.
func (b *binding) redirect(install bool) error {
	table := fmt.Sprintf("nucleus_dns_%d", b.Port)
	var rules strings.Builder
	if install {
		// Exclusive creation and both protocols form one nft transaction.
		fmt.Fprintf(&rules, "create table ip %s\n", table)
		fmt.Fprintf(&rules, "add chain ip %s output { type filter hook output priority -100; }\n", table)
		for _, proto := range []string{"udp", "tcp"} {
			fmt.Fprintf(&rules, "add rule ip %s output oifname \"lo\" ip daddr %s %s dport 53 %s dport set %d\n",
				table, resolver, proto, proto, b.Port)
			fmt.Fprintf(&rules, "add rule ip %s output oifname \"lo\" ip saddr %s %s sport %d %s sport set 53\n",
				table, resolver, proto, b.Port, proto)
		}
	} else {
		fmt.Fprintf(&rules, "delete table ip %s\n", table)
	}
	cmd := exec.Command("@nft@/bin/nft", "-f", "-")
	cmd.Stdin = strings.NewReader(rules.String())
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("DNS port translation: %w: %s", err, out)
	}
	return nil
}

func (b *binding) rule(op, proto string) error {
	address := fmt.Sprintf("%s:%d", resolver, b.Port)
	out, err := exec.Command("@iptables@/bin/iptables", "-w", "5", "-t", "nat", op, "OUTPUT",
		"-p", proto, "-d", resolver, "--dport", "53", "-j", "DNAT", "--to-destination", address).CombinedOutput()
	if err != nil {
		return fmt.Errorf("DNS redirect: %w: %s", err, out)
	}
	return nil
}

func (b *binding) remove(target ns.NetNS) error {
	return target.Do(func(_ ns.NetNS) error {
		var err error
		if b.Stateless {
			err = b.redirect(false)
		} else {
			err = errors.Join(b.rule("-D", "tcp"), b.rule("-D", "udp"))
		}
		if !b.Added {
			return err
		}
		lo, e := netlink.LinkByName("lo")
		if e != nil {
			return errors.Join(err, e)
		}
		addr, e := netlink.ParseAddr(resolver + "/32")
		if e != nil {
			return errors.Join(err, e)
		}
		return errors.Join(err, netlink.AddrDel(lo, addr))
	})
}

func (b *binding) install(target ns.NetNS) error {
	return target.Do(func(_ ns.NetNS) (err error) {
		lo, err := netlink.LinkByName("lo")
		if err != nil {
			return err
		}
		addr, err := netlink.ParseAddr(resolver + "/32")
		if err != nil {
			return err
		}
		if err = netlink.AddrAdd(lo, addr); err == nil {
			b.Added = true
			defer func() {
				if err != nil {
					err = errors.Join(err, netlink.AddrDel(lo, addr))
				}
			}()
		} else if !errors.Is(err, syscall.EEXIST) {
			return err
		}
		for range 16 {
			tcp, e := net.ListenTCP("tcp4", &net.TCPAddr{IP: addr.IP})
			if e != nil {
				return e
			}
			b.Port = tcp.Addr().(*net.TCPAddr).Port
			udp, e := net.ListenUDP("udp4", &net.UDPAddr{IP: addr.IP, Port: b.Port})
			tcp.Close()
			if errors.Is(e, syscall.EADDRINUSE) {
				continue
			}
			if e != nil {
				return e
			}
			udp.Close()
			if b.redirect(true) == nil {
				b.Stateless = true
				return nil
			}
			// Older kernels and restricted namespaces keep the NAT backend.
			if e = b.rule("-A", "udp"); e != nil {
				return e
			}
			if e = b.rule("-A", "tcp"); e != nil {
				return errors.Join(e, b.rule("-D", "udp"))
			}
			return nil
		}
		return errors.New("no free port for embedded DNS")
	})
}

// SyncDNS runs under the CNI lock after publication. The server joins only
// the pinned task network namespace. Its upstream traffic follows the same
// routing and isolation as the workload. It survives an engine restart.
func SyncDNS(hs Store, meta Meta, path, dir string, starting bool) error {
	original, err := os.ReadFile(filepath.Join(dir, upstream))
	if errors.Is(err, os.ErrNotExist) {
		return nil // containers created by an older package
	}
	if err != nil {
		return err
	}
	hosts, err := hs.HostsPath(meta.ID)
	if err != nil {
		return err
	}
	if starting {
		if err := stopDNS(meta.ID, hosts); err != nil {
			return err
		}
	}
	enabled := false
	for name := range meta.Networks {
		enabled = enabled || name != netutil.DefaultNetworkName
	}
	marker := filepath.Join(filepath.Dir(hosts), "dns-active")
	data, err := os.ReadFile(marker)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	active := err == nil
	if enabled == active {
		if starting && !enabled {
			return setResolver(dir, original, false)
		}
		return nil
	}
	target, err := ns.GetNS(path)
	if err != nil {
		return err
	}
	defer target.Close()
	pinned := fmt.Sprintf("/proc/%d/fd/%d", os.Getpid(), target.Fd())
	info, err := os.Stat(pinned)
	if err != nil {
		return err
	}
	host, err := os.Stat("/proc/self/ns/net")
	if err != nil || os.SameFile(info, host) {
		return errors.New("refusing to start resolver in host network")
	}
	var b binding
	if !enabled {
		if err := json.Unmarshal(data, &b); err != nil {
			return err
		}
		if err := stopDNS(meta.ID, hosts); err != nil {
			return err
		}
		return errors.Join(b.remove(target), setResolver(dir, original, false))
	}
	if err := b.install(target); err != nil {
		return err
	}
	zone := filepath.Join(filepath.Dir(hosts), "dns")
	args := []string{"--quiet", "--collect", "--service-type=forking", "--unit=" + unit(meta.ID),
		"--property=NoNewPrivileges=yes",
		"--property=TimeoutStartSec=10", "--property=TimeoutStopSec=5"}
	if rootlessutil.IsRootlessChild() {
		// The user manager cannot join a task netns directly. Enter its
		// owning user namespace first and drop all capabilities before DNS.
		args = append(args, "--user", "@util@/bin/nsenter",
			fmt.Sprintf("--user=/proc/%d/ns/user", os.Getpid()), "--net="+pinned,
			"--preserve-credentials", "--", "@util@/bin/setpriv", "--bounding-set=-all",
			"@dnsmasq@/bin/dnsmasq", "--user=", "--group=")
	} else {
		args = append(args, "--property=NetworkNamespacePath="+pinned,
			"--property=BindReadOnlyPaths="+zone+":/run/nucleus-zone",
			"--property=DynamicUser=yes", "--property=User=ndns-"+meta.ID[:16],
			"--property=PrivateDevices=yes", "--property=CapabilityBoundingSet=",
			"--property=ProtectHome=yes", "@dnsmasq@/bin/dnsmasq")
		zone = "/run/nucleus-zone"
	}
	args = append(args, "--conf-file=", "--pid-file=", "--log-facility=-",
		"--no-hosts", "--hostsdir="+zone, "--no-resolv",
		fmt.Sprintf("--port=%d", b.Port), "--bind-interfaces", "--listen-address="+resolver, "--cache-size=0",
		"--domain-needed", "--local=//", "--local-ttl=0")
	for _, server := range resolvconf.GetNameservers(original, resolvconf.IP) {
		if ip := net.ParseIP(server); ip != nil && ip.String() != resolver {
			args = append(args, "--server="+ip.String())
		}
	}
	data, err = json.Marshal(b)
	if err != nil {
		return errors.Join(err, b.remove(target))
	}
	if err := os.WriteFile(marker, data, 0600); err != nil {
		return errors.Join(err, b.remove(target))
	}
	if out, err := exec.Command("@systemd@/bin/systemd-run", args...).CombinedOutput(); err != nil {
		return errors.Join(fmt.Errorf("start resolver: %w: %s", err, out), stopDNS(meta.ID, hosts), b.remove(target))
	}
	if err := setResolver(dir, original, true); err != nil {
		return errors.Join(err, stopDNS(meta.ID, hosts), b.remove(target), setResolver(dir, original, false))
	}
	return nil
}
