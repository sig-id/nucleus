package ocihook

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"

	containerd "github.com/containerd/containerd/v2/client"
	"github.com/containerd/errdefs"
	"github.com/containerd/go-cni"
	"github.com/containerd/typeurl/v2"

	"github.com/containerd/nerdctl/v2/pkg/api/types"
	"github.com/containerd/nerdctl/v2/pkg/clientutil"
	"github.com/containerd/nerdctl/v2/pkg/dnsutil/hostsstore"
	"github.com/containerd/nerdctl/v2/pkg/internal/filesystem"
	"github.com/containerd/nerdctl/v2/pkg/labels"
	"github.com/containerd/nerdctl/v2/pkg/netutil"
	"github.com/containerd/nerdctl/v2/pkg/netutil/nettype"
	"github.com/containerd/nerdctl/v2/pkg/ocihook/state"
)

// Called by the hooks under the same CNI lock as ChangeEndpoint.
func hookNetworks(event, dir, original string) (string, error) {
	if event == "createRuntime" {
		return original, state.ClearSlots(dir)
	}
	return state.ReadSlots(dir, original)
}

func hookAddresses(annotations map[string]string) (state.Addresses, error) {
	return state.ReadAddresses(annotations)
}

func compactSlots(slots []string) []string {
	return slices.DeleteFunc(slices.Clone(slots), func(s string) bool { return s == "" })
}

// ChangeEndpoint accepts canonical names and a full container ID from
// nucleusd. The containerd record owns the ordered list for the next task.
// The current task can have gaps after a disconnect.
func ChangeEndpoint(ctx context.Context, client *containerd.Client, opts types.GlobalCommandOptions, action, id, name, expected, address string, namesToAdd []string) error {
	lock, err := filesystem.Lock(filepath.Join(opts.CNINetConfPath, ".cni-concurrency.lock"))
	if err != nil {
		return err
	}
	defer filesystem.Unlock(lock)
	ctr, err := client.LoadContainer(ctx, id)
	if err != nil {
		return err
	}
	record, err := ctr.Info(ctx)
	if err != nil {
		return err
	}
	spec, err := ctr.Spec(ctx)
	if err != nil {
		return err
	}
	a := spec.Annotations
	dir := a[labels.StateDir]
	if dir == "" || a[labels.Namespace] != opts.Namespace || a[labels.Networks] != record.Labels[labels.Networks] {
		return errors.New("endpoint conflict: unmanaged network state")
	}
	var names []string
	if err = json.Unmarshal([]byte(a[labels.Networks]), &names); err != nil {
		return err
	}
	kind, err := nettype.Detect(names)
	if err != nil || kind != nettype.CNI || len(names) == 0 || a[labels.IPAddress] != "" || a[labels.IP6Address] != "" || a[labels.MACAddress] != "" {
		return errors.New("unsupported endpoint: requires a bridge without container-wide IP or MAC settings")
	}
	env, err := netutil.NewCNIEnv(opts.CNIPath, opts.CNINetConfPath, netutil.WithNamespace(opts.Namespace))
	if err != nil {
		return err
	}
	network, err := env.NetworkByNameOrID(name)
	if err != nil {
		return err
	}
	for _, n := range names {
		cfg, err := env.NetworkByNameOrID(n)
		if err != nil {
			return err
		}
		if n != cfg.Name {
			return errors.New("unsupported endpoint: network must be configured by name")
		}
	}
	if action != "connect" && action != "disconnect" {
		return errors.New("unknown endpoint action")
	}
	connect := action == "connect"
	if slices.Contains(names, name) == connect {
		return errors.New("endpoint conflict: already connected or not attached")
	}
	if !connect && name == names[0] {
		return errors.New("unsupported endpoint: cannot disconnect the primary network")
	}

	task, err := ctr.Task(ctx, nil)
	if err != nil && !errdefs.IsNotFound(err) {
		return err
	}
	running := false
	if err == nil {
		status, err := task.Status(ctx)
		if err != nil {
			return err
		}
		running = status.Status == containerd.Running
		if !running && status.Status != containerd.Stopped {
			return errors.New("endpoint conflict: task in transition")
		}
	}
	if running != (expected == "running") {
		return errors.New("endpoint conflict: task changed state")
	}
	slots := slices.Clone(names)
	if running {
		current, err := state.ReadSlots(dir, a[labels.Networks])
		if err != nil {
			return err
		}
		if err = json.Unmarshal([]byte(current), &slots); err != nil {
			return err
		}
		if !slices.Equal(compactSlots(slots), names) {
			return errors.New("endpoint conflict: inconsistent live state, restart container")
		}
	}
	next := slices.Clone(slots)
	idx := slices.Index(slots, name)
	if connect {
		idx = slices.Index(slots, "")
		if idx < 0 {
			idx = len(next)
			next = append(next, "")
		}
		next[idx] = name
	} else {
		next[idx] = ""
	}
	update, err := json.Marshal(compactSlots(next))
	if err != nil {
		return err
	}
	record.Labels[labels.Networks] = string(update)
	a[labels.Networks] = string(update)
	if !connect && (len(namesToAdd) > 0 || address != "") {
		return errors.New("unexpected options on disconnect")
	}
	oldAddress, err := state.ChangeAddress(a, name, address)
	if err != nil {
		return err
	}
	if !connect {
		address = oldAddress
	}
	aliases, err := state.ChangeAliases(a, name, namesToAdd)
	if err != nil {
		return err
	}
	record.Spec, err = typeurl.MarshalAny(spec)
	if err != nil {
		return err
	}
	commit := func() error {
		_, err := client.ContainerService().Update(ctx, record, "spec", "labels."+labels.Networks)
		return err
	}
	if !running {
		return commit()
	}

	store, err := clientutil.DataStore(opts.DataRoot, opts.Address)
	if err != nil {
		return err
	}
	hs, err := hostsstore.New(store, opts.Namespace)
	if err != nil {
		return err
	}
	hosts, err := hs.HostsPath(id)
	if err != nil {
		return err
	}
	b, err := os.ReadFile(filepath.Join(filepath.Dir(hosts), "meta.json"))
	if err != nil {
		return err
	}
	var old hostsstore.Meta
	if err = json.Unmarshal(b, &old); err != nil {
		return err
	}
	if old.ID != id || old.Networks == nil {
		return errors.New("endpoint conflict: missing hosts metadata")
	}
	meta := old
	meta.Aliases = aliases
	meta.Networks = maps.Clone(old.Networks)
	opt, err := netutil.Endpoint(network.Bytes, idx, address)
	if err != nil {
		return err
	}
	plugin, err := cni.New(cni.WithPluginDir([]string{opts.CNIPath}), opt)
	if err != nil {
		return err
	}

	// Pin the task namespace and confirm that the same task still owns it.
	pid := task.Pid()
	ns, err := os.Open(fmt.Sprintf("/proc/%d/ns/net", pid))
	if err != nil {
		return err
	}
	defer ns.Close()
	current, err := ctr.Task(ctx, nil)
	if err != nil {
		return err
	}
	status, err := current.Status(ctx)
	if err != nil || current.Pid() != pid || status.Status != containerd.Running {
		return errors.New("endpoint conflict: task changed state")
	}
	path := fmt.Sprintf("/proc/%d/fd/%d", os.Getpid(), ns.Fd())
	fullID := opts.Namespace + "-" + id
	args := cni.WithLabels(map[string]string{"IgnoreUnknown": "1"})
	add := func(m *hostsstore.Meta) error {
		result, err := plugin.Setup(ctx, fullID, path, args)
		if err == nil {
			m.Networks[name] = result.Raw()[0]
		}
		return err
	}
	remove := func() error { return plugin.Remove(ctx, fullID, path, args) }
	// Record cleanup responsibility before ADD. Keep it through DEL.
	if connect {
		if err = state.WriteSlots(dir, next); err != nil {
			return err
		}
		if err = add(&meta); err != nil {
			if cleanup := remove(); cleanup != nil {
				return errors.Join(err, cleanup)
			}
			return errors.Join(err, state.WriteSlots(dir, slots))
		}
	} else {
		if err = remove(); err != nil {
			return err
		}
		delete(meta.Networks, name)
	}
	if !connect {
		err = state.WriteSlots(dir, next)
	}
	if err == nil {
		err = hs.Acquire(meta)
	}
	if err == nil {
		err = hostsstore.SyncDNS(hs, meta, path, dir, false)
	}
	if err == nil {
		err = commit()
	}
	if err == nil {
		return nil
	}
	// Best-effort compensation on failure. Keep cleanup responsibility
	// for any interface whose removal could not be confirmed.
	if connect {
		if cleanup := remove(); cleanup != nil {
			return errors.Join(err, cleanup)
		}
		err = errors.Join(err, state.WriteSlots(dir, slots))
	} else {
		err = errors.Join(err, state.WriteSlots(dir, slots), add(&old))
	}
	return errors.Join(err, hs.Acquire(old), hostsstore.SyncDNS(hs, old, path, dir, false))
}

// CleanupStoppedRules is paired with nerdctl's explicit CNI DEL. Remove
// references to released addresses now. The postStop hook owns deletion
// of the chains when containerd finally deletes the task.
func CleanupStoppedRules(fullID string) error {
	return cleanupIptablesRules(fullID, nil)
}
