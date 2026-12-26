// A running task keeps its original interface numbers. The immutable bundle
// used by postStop predates live changes. Save its effective cleanup list
// under nerdctl's per-container state directory, under the hook's CNI lock.
package state

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"

	"github.com/containerd/nerdctl/v2/pkg/internal/filesystem"
)

const slotsFile = "nucleus-interfaces.json"
const releasedFile = "nucleus-cni-released"

// Called only under the CNI lock. A successful DEL can precede the
// runtime's postStop by an arbitrary interval. Match the precise task
// network list, including holes left by live endpoint changes.
func RecordRelease(dir, fullID, networks string) error {
	return filesystem.WriteFileWithRename(filepath.Join(dir, releasedFile), []byte(fullID+"\n"+networks), 0600)
}

func AlreadyReleased(dir, fullID, networks string) bool {
	if dir == "" {
		return false
	}
	b, err := os.ReadFile(filepath.Join(dir, releasedFile))
	return err == nil && string(b) == fullID+"\n"+networks
}

func ReadSlots(dir string, fallback string) (string, error) {
	if dir == "" {
		return fallback, nil
	}
	b, err := os.ReadFile(filepath.Join(dir, slotsFile))
	if errors.Is(err, os.ErrNotExist) {
		return fallback, nil
	}
	return string(b), err
}

func WriteSlots(dir string, names []string) error {
	b, err := json.Marshal(names)
	if err != nil {
		return err
	}
	return filesystem.WriteFileWithRename(filepath.Join(dir, slotsFile), b, 0600)
}

func ClearSlots(dir string) error {
	// A new task can reuse the same container ID and interface names.
	// Invalidate the previous task's proof before the first ADD.
	if err := os.Remove(filepath.Join(dir, releasedFile)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	err := os.Remove(filepath.Join(dir, slotsFile))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

// Only create can establish freshness, before publishing a new container
// ID. Bind it to this boot so a crash cannot resurrect an unlinked marker
// alongside persistent host-local leases. Missing proof means normal DEL.
const freshFile = "nucleus-first-start"

func RecordFresh(dir, fullID string) error {
	boot, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil || len(boot) == 0 {
		return nil
	}
	return filesystem.WriteFileWithRename(filepath.Join(dir, freshFile), []byte(fullID+"\n"+string(boot)), 0600)
}

// Consume before ADD, even if setup later fails. Never proceed if a
// marker might survive the attempt and suppress recovery on a retry.
func ConsumeFresh(dir, fullID string) (bool, error) {
	if dir == "" {
		return false, nil
	}
	path := filepath.Join(dir, freshFile)
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err := os.Remove(path); err != nil {
		return false, err
	}
	boot, bootErr := os.ReadFile("/proc/sys/kernel/random/boot_id")
	return err == nil && bootErr == nil && len(boot) > 0 && string(data) == fullID+"\n"+string(boot), nil
}
