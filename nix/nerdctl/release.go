package container

import (
	"context"
	"errors"
	"os"
	"path/filepath"

	containerd "github.com/containerd/containerd/v2/client"
	"github.com/containerd/errdefs"
	"github.com/containerd/nerdctl/v2/pkg/api/types"
	"github.com/containerd/nerdctl/v2/pkg/clientutil"
	"github.com/containerd/nerdctl/v2/pkg/dnsutil/hostsstore"
	"github.com/containerd/nerdctl/v2/pkg/internal/filesystem"
)

// The task can remain in containerd after exit, delaying postStop until
// deletion. Never let a late waiter unpublish a subsequent live task.
// The hook lock serializes this test and removal with hosts publication.
func ReleaseExited(ctx context.Context, client *containerd.Client, opts types.GlobalCommandOptions, id string) error {
	lock, err := filesystem.Lock(filepath.Join(opts.CNINetConfPath, ".cni-concurrency.lock"))
	if err != nil {
		return err
	}
	defer filesystem.Unlock(lock)
	ctr, err := client.LoadContainer(ctx, id)
	if errdefs.IsNotFound(err) {
		return nil
	}
	if err != nil {
		return err
	}
	task, err := ctr.Task(ctx, nil)
	if err == nil {
		status, err := task.Status(ctx)
		if err != nil {
			return err
		}
		if status.Status != containerd.Stopped {
			return nil
		}
	} else if !errdefs.IsNotFound(err) {
		return err
	}
	store, err := clientutil.DataStore(opts.DataRoot, opts.Address)
	if err != nil {
		return err
	}
	hs, err := hostsstore.New(store, opts.Namespace)
	if err != nil {
		return err
	}
	path, err := hs.HostsPath(id)
	if err != nil {
		return err
	}
	if _, err = os.Stat(filepath.Join(filepath.Dir(path), "meta.json")); errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	// Every successful bridge setup publishes hosts metadata. Use it
	// as a completion marker so a delayed waiter and the restart scan
	// cannot tear down the same interface twice after stopped edits.
	if err := cleanupNetwork(ctx, ctr, opts); err != nil {
		return err
	}
	return hs.Release(id)
}
