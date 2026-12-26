// Private, sequential operations on a single connection. This command
// never accepts another command name, root flags or a different namespace.
package container

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"regexp"
	"strings"
	"time"

	containerd "github.com/containerd/containerd/v2/client"
	"github.com/spf13/cobra"

	"github.com/containerd/nerdctl/v2/cmd/nerdctl/helpers"
	"github.com/containerd/nerdctl/v2/pkg/api/types"
	"github.com/containerd/nerdctl/v2/pkg/clientutil"
	"github.com/containerd/nerdctl/v2/pkg/cmd/container"
	"github.com/containerd/nerdctl/v2/pkg/config"
	"github.com/containerd/nerdctl/v2/pkg/containerutil"
	"github.com/containerd/nerdctl/v2/pkg/healthcheck"
	"github.com/containerd/nerdctl/v2/pkg/ocihook"
)

type lifecycleRequest struct {
	Action         string
	ID             string
	Args           []string
	Force, Volumes bool
	Seconds        *uint
}

func lifecycleCommand() *cobra.Command {
	return &cobra.Command{
		Use: "nucleus-lifecycle", Hidden: true, Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			opts, err := helpers.ProcessRootCmdFlags(cmd)
			if err != nil {
				return err
			}
			client, ctx, cancel, err := clientutil.NewClient(cmd.Context(), opts.Namespace, opts.Address)
			if err != nil {
				return err
			}
			defer client.Close()
			defer cancel()
			in, out := json.NewDecoder(cmd.InOrStdin()), json.NewEncoder(cmd.OutOrStdout())
			in.DisallowUnknownFields()
			for {
				var op lifecycleRequest
				if err := in.Decode(&op); err != nil {
					if errors.Is(err, io.EOF) {
						return nil
					}
					return err
				}
				// End per-task waits and other request-local work when
				// the operation returns, just like exiting the CLI.
				local, stop := context.WithCancel(ctx)
				id, err := op.apply(local, cmd, client, opts)
				stop()
				r := reply{Output: id}
				if err != nil {
					r.Error = err.Error()
				}
				if err := out.Encode(r); err != nil {
					return err
				}
			}
		},
	}
}

var fullContainerID = regexp.MustCompile("^[a-f0-9]{64}$")

func (op lifecycleRequest) apply(ctx context.Context, cmd *cobra.Command, client *containerd.Client, opts types.GlobalCommandOptions) (string, error) {
	if op.Action == "create" {
		return createLocal(ctx, cmd, client, opts, op.Args)
	}
	if !fullContainerID.MatchString(op.ID) {
		return "", errors.New("expected full container ID")
	}
	if op.Action == "release" {
		return op.ID, container.ReleaseExited(ctx, client, opts, op.ID)
	}
	// The daemon has already resolved the name or prefix. Avoid scanning
	// all containers again, and never reinterpret the ID as another name.
	target, err := client.LoadContainer(ctx, op.ID)
	if err != nil {
		return "", err
	}
	switch op.Action {
	case "start":
		path, flags := helpers.GlobalFlags(cmd)
		return op.ID, containerutil.Start(ctx, target, false, false, client, "", "", (*config.Config)(&opts), path, flags)
	case "stop":
		if op.Seconds == nil || *op.Seconds > 60 {
			return "", errors.New("expected bounded stop timeout")
		}
		// Mirror the single-target stop sequence. In particular, leave
		// forwarding intact while the service handles its stop signal.
		grace := time.Duration(*op.Seconds) * time.Second
		if err := healthcheck.RemoveTransientHealthCheckFiles(ctx, target); err != nil {
			return "", err
		}
		if err := containerutil.Stop(ctx, target, &grace, ""); err != nil {
			return "", err
		}
		if err := container.ReleaseExited(ctx, client, opts, op.ID); err != nil {
			return "", err
		}
		return op.ID, ocihook.CleanupPortReserverProcess(opts.Namespace, op.ID)
	case "remove":
		// The CLI's bulk --force command logs and swallows failures.
		// The engine must only delete metadata after successful removal.
		return op.ID, container.RemoveContainer(ctx, target, opts, op.Force, op.Volumes, client)
	}
	return "", errors.New("invalid lifecycle action")
}

func createLocal(ctx context.Context, parent *cobra.Command, client *containerd.Client, opts types.GlobalCommandOptions, args []string) (string, error) {
	// Each call gets a fresh flag set. Parsing before adding the parent
	// flags keeps the daemon's connection and data paths immutable.
	cmd := &cobra.Command{Use: "nucleus-create"}
	cmd.SetOut(io.Discard)
	cmd.SetErr(parent.ErrOrStderr())
	cmd.SetContext(ctx)
	setCreateFlags(cmd)
	for _, arg := range args {
		if strings.IndexByte(arg, 0) >= 0 {
			return "", errors.New("invalid NUL in create argument")
		}
	}
	if err := cmd.Flags().Parse(args); err != nil {
		return "", err
	}
	if cmd.Flags().ArgsLenAtDash() != 0 || cmd.Flags().NArg() == 0 {
		return "", errors.New("expected image after --")
	}
	cmd.Flags().AddFlagSet(parent.InheritedFlags())
	options, err := createOptions(cmd)
	if err != nil {
		return "", err
	}
	if options.Pull != "never" || options.Platform != "" {
		return "", errors.New("expected local image")
	}
	options.GOptions = opts
	options.NerdctlCmd, options.NerdctlArgs = helpers.GlobalFlags(parent)
	flags, err := loadNetworkFlags(cmd, opts)
	if err != nil {
		return "", err
	}
	network, err := containerutil.NewNetworkingOptionsManager(opts, flags, client)
	if err != nil {
		return "", err
	}
	c, gc, err := container.Create(ctx, client, cmd.Flags().Args(), network, options)
	if err != nil {
		if gc != nil {
			gc()
		}
		return "", err
	}
	return c.ID(), nil
}
