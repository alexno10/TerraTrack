package cli

import (
	"fmt"

	"github.com/spf13/cobra"
)

func newVersionCmd(deps Deps) *cobra.Command {
	return &cobra.Command{
		Use:   "version",
		Short: "Print TerraTrack CLI version",
		Args:  exactArgs(0),
		RunE: func(_ *cobra.Command, _ []string) error {
			_, err := fmt.Fprintf(deps.Out, "terratrack %s\n", deps.Version)
			return err
		},
	}
}
