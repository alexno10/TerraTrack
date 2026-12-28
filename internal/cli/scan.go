package cli

import (
	"errors"
	"fmt"

	"github.com/spf13/cobra"

	"github.com/alexno10/TerraTrack/internal/engine"
	"github.com/alexno10/TerraTrack/internal/ingest/tfplan"
	"github.com/alexno10/TerraTrack/internal/model"
)

func newScanCmd(deps Deps) *cobra.Command {
	var (
		configPath   string
		noConfig     bool
		failOnRaw    string
		outputFormat string
		formatFlag   string
		compact      bool
		noColor      bool
		noTimestamp  bool
	)

	cmd := &cobra.Command{
		Use:   "scan <plan.json>",
		Short: "Offline static scan of a Terraform plan JSON (zero AWS network calls)",
		Args:  exactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			outFormat, err := resolveOutputFormat(cmd, outputFormat, formatFlag)
			if err != nil {
				return err
			}
			if cmd.Flags().Changed("config") && noConfig {
				return &ExitError{
					Code: model.ExitInvalidInput,
					Err:  errors.New("--config and --no-config are mutually exclusive"),
				}
			}
			cfg, resolvedConfigPath, err := loadConfig(configPath, noConfig)
			if err != nil {
				return err
			}
			failOn, err := resolveFailOn(cmd, failOnRaw, cfg)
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
				ConfigPath:  resolvedConfigPath,
				Config:      cfg,
				Plan:        planBundle,
				FailOn:      failOn,
				ToolVersion: deps.Version,
			})
			if err != nil {
				return &ExitError{Code: exitCode, Err: err}
			}

			for _, w := range rep.Warnings {
				_, _ = fmt.Fprintf(deps.Err, "warning: %s\n", w)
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
	flags.StringVar(&configPath, "config", "", "Path to .terratrack.yaml configuration file")
	flags.BoolVar(&noConfig, "no-config", false, "Disable automatic .terratrack.yaml config discovery")
	flags.StringVar(&failOnRaw, "fail-on", "medium", "Exit 1 on findings >= severity (critical, high, medium, low, info, none)")
	flags.StringVarP(&outputFormat, "output", "o", "text", "Output format: text, json, or sarif")
	flags.StringVar(&formatFlag, "format", "", "Format output: text, json, or sarif (alias for --output)")
	flags.BoolVar(&compact, "compact", false, "Compact single-line-per-finding terminal output")
	flags.BoolVar(&noColor, "no-color", false, "Disable ANSI colors")
	flags.BoolVar(&noTimestamp, "no-timestamp", false, "Omit timestamp from JSON or SARIF output")
	return cmd
}
