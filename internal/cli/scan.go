package cli

import (
	"github.com/spf13/cobra"

	"github.com/alexno10/TerraTrack/internal/engine"
	"github.com/alexno10/TerraTrack/internal/ingest/tfplan"
	"github.com/alexno10/TerraTrack/internal/model"
)

func newScanCmd(deps Deps) *cobra.Command {
	var (
		failOnRaw    string
		outputFormat string
		compact      bool
		noColor      bool
		noTimestamp  bool
	)

	cmd := &cobra.Command{
		Use:   "scan <plan.json>",
		Short: "Offline static scan of a Terraform plan JSON (zero AWS network calls)",
		Args:  exactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			failOn, err := parseFailOn(failOnRaw)
			if err != nil {
				return err
			}
			outFormat, err := parseOutputFormat(outputFormat)
			if err != nil {
				return err
			}

			planBundle, err := tfplan.ParseFile(args[0])
			if err != nil {
				return &ExitError{Code: model.ExitInvalidInput, Err: err}
			}

			rep, exitCode, err := engine.Run(engine.RunOptions{
				Mode:        engine.ModeScan,
				PlanPath:    args[0],
				Plan:        planBundle,
				FailOn:      failOn,
				ToolVersion: deps.Version,
			})
			if err != nil {
				return &ExitError{Code: exitCode, Err: err}
			}

			if err := renderReport(deps.Out, rep, outFormat, compact, noColor, noTimestamp); err != nil {
				return &ExitError{Code: model.ExitOperationalError, Err: err}
			}
			if exitCode != model.ExitClean {
				return &ExitError{Code: exitCode}
			}
			return nil
		},
	}

	flags := cmd.Flags()
	flags.StringVar(&failOnRaw, "fail-on", "medium", "Exit 1 on findings >= severity (critical, high, medium, low, info, none)")
	flags.StringVarP(&outputFormat, "output", "o", "text", "Output format: text or json")
	flags.BoolVar(&compact, "compact", false, "Compact single-line-per-finding terminal output")
	flags.BoolVar(&noColor, "no-color", false, "Disable ANSI colors")
	flags.BoolVar(&noTimestamp, "no-timestamp", false, "Omit timestamp from JSON output")
	return cmd
}
