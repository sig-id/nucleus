// Packaged read-only adapter for nucleusd. Keep the connection, never the
// results. The namespace, data root, and socket come only from daemon flags.
package container

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"time"

	containerd "github.com/containerd/containerd/v2/client"
	"github.com/containerd/platforms"
	"github.com/spf13/cobra"

	"github.com/containerd/nerdctl/v2/cmd/nerdctl/helpers"
	"github.com/containerd/nerdctl/v2/pkg/api/types"
	"github.com/containerd/nerdctl/v2/pkg/clientutil"
	"github.com/containerd/nerdctl/v2/pkg/cmd/container"
	"github.com/containerd/nerdctl/v2/pkg/cmd/image"
	"github.com/containerd/nerdctl/v2/pkg/cmd/network"
	"github.com/containerd/nerdctl/v2/pkg/cmd/volume"
	"github.com/containerd/nerdctl/v2/pkg/platformutil"
	"github.com/containerd/nerdctl/v2/pkg/referenceutil"
)

type query struct {
	Kind string
	// Omitted for enumeration. An empty inspect argument is not a list.
	ID *string
}

type reply struct {
	Output string
	Error  string
}

func queryCommand() *cobra.Command {
	return &cobra.Command{
		Use: "nucleus-query", Hidden: true, Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			opts, err := helpers.ProcessRootCmdFlags(cmd)
			if err != nil {
				return err
			}
			platform := platformutil.IgnoreOSFeaturesMatcher(platforms.Default(), platformutil.ErofsOSFeature)
			client, ctx, cancel, err := clientutil.NewClient(cmd.Context(), opts.Namespace, opts.Address, containerd.WithDefaultPlatform(platform))
			if err != nil {
				return err
			}
			defer client.Close()
			defer cancel()
			in, out := json.NewDecoder(cmd.InOrStdin()), json.NewEncoder(cmd.OutOrStdout())
			for {
				var q query
				if err := in.Decode(&q); err != nil {
					if errors.Is(err, io.EOF) {
						return nil
					}
					return err
				}
				var buf bytes.Buffer
				limited, stop := context.WithTimeout(ctx, 10*time.Second)
				err := q.read(limited, client, opts, &buf)
				stop()
				var r reply
				if err != nil {
					r.Error = err.Error()
				} else {
					r.Output = buf.String()
				}
				if err := out.Encode(r); err != nil {
					return err
				}
			}
		},
	}
}

func (q query) read(ctx context.Context, client *containerd.Client, opts types.GlobalCommandOptions, dst io.Writer) error {
	if q.ID == nil {
		switch q.Kind {
		case "container":
			items, err := container.List(ctx, client, types.ContainerListOptions{GOptions: opts, All: true, LastN: -1})
			if err != nil {
				return err
			}
			for _, item := range items {
				fmt.Fprintln(dst, item.ID)
			}
			return nil
		case "image":
			return image.ListCommandHandler(ctx, client, &types.ImageListOptions{GOptions: opts, Stdout: dst, Names: true, Format: "{{.Name}}"})
		case "volume":
			return volume.List(types.VolumeListOptions{GOptions: opts, Stdout: dst, Quiet: true})
		case "network":
			return network.List(ctx, types.NetworkListOptions{GOptions: opts, Stdout: dst, Format: "{{.Name}}"})
		default:
			return errors.New("invalid list kind")
		}
	}
	ids := []string{*q.ID}
	var entries []any
	var err error
	switch q.Kind {
	case "image-exists":
		// Create only needs a positive local tag lookup. Leave digests,
		// short IDs, misses and errors to the normal inspect path.
		ref, parseErr := referenceutil.Parse(*q.ID)
		if parseErr == nil && ref.Protocol == "" && ref.Digest == "" && ref.Tag != "" {
			if _, err := client.GetImage(ctx, ref.String()); err == nil {
				_, err = io.WriteString(dst, "present")
				return err
			}
		}
		return nil
	case "container":
		entries, err = container.Inspect(ctx, client, ids, types.ContainerInspectOptions{GOptions: opts, Stdout: dst, Mode: "dockercompat"})
	case "image":
		entries, err = image.Inspect(ctx, client, ids, types.ImageInspectOptions{GOptions: opts, Stdout: dst, Mode: "dockercompat"})
	case "network":
		return network.Inspect(ctx, client, types.NetworkInspectOptions{GOptions: opts, Stdout: dst, Mode: "dockercompat", Networks: ids})
	case "volume":
		return volume.Inspect(ctx, ids, types.VolumeInspectOptions{GOptions: opts, Stdout: dst})
	default:
		return errors.New("invalid inspect kind")
	}
	if err != nil {
		return err
	}
	return json.NewEncoder(dst).Encode(entries)
}
