package cli

import (
	"fmt"
	"strings"

	"github.com/spf13/cobra"
)

func newVersionCmd(deps Deps) *cobra.Command {
	return &cobra.Command{
		Use:   "version",
		Short: "Print TerraTrack CLI version",
		Args:  exactArgs(0),
		RunE: func(_ *cobra.Command, _ []string) error {
			commit := strings.TrimSpace(BuildCommit)
			date := strings.TrimSpace(BuildDate)
			if commit == "" && date == "" {
				_, err := fmt.Fprintf(deps.Out, "terratrack %s\n", deps.Version)
				return err
			}
			_, err := fmt.Fprintf(deps.Out, "terratrack %s (commit=%s, built=%s)\n", deps.Version, commit, date)
			return err
		},
	}
}
