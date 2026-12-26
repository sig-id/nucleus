package network

import (
	"github.com/containerd/nerdctl/v2/cmd/nerdctl/helpers"
	"github.com/containerd/nerdctl/v2/pkg/clientutil"
	"github.com/containerd/nerdctl/v2/pkg/cmd/container"
	"github.com/containerd/nerdctl/v2/pkg/ocihook"
	"github.com/spf13/cobra"
)

func endpointCommand() *cobra.Command {
	return &cobra.Command{
		Use: "nucleus-endpoint ACTION ID NETWORK STATE IPV4 [ALIAS...]", Hidden: true, Args: cobra.MinimumNArgs(5),
		RunE: func(cmd *cobra.Command, args []string) error {
			opts, err := helpers.ProcessRootCmdFlags(cmd)
			if err != nil {
				return err
			}
			client, ctx, cancel, err := clientutil.NewClient(cmd.Context(), opts.Namespace, opts.Address)
			if err != nil {
				return err
			}
			defer cancel()
			return ocihook.ChangeEndpoint(ctx, client, opts, args[0], args[1], args[2], args[3], args[4], args[5:])
		},
	}
}

func releaseCommand() *cobra.Command {
	return &cobra.Command{
		Use: "nucleus-release ID", Hidden: true, Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			opts, err := helpers.ProcessRootCmdFlags(cmd)
			if err != nil {
				return err
			}
			client, ctx, cancel, err := clientutil.NewClient(cmd.Context(), opts.Namespace, opts.Address)
			if err != nil {
				return err
			}
			defer cancel()
			return container.ReleaseExited(ctx, client, opts, args[0])
		},
	}
}
