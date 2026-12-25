package cli

import (
	"errors"

	"github.com/spf13/cobra"

	"github.com/alexno10/TerraTrack/internal/engine"
	"github.com/alexno10/TerraTrack/internal/model"
)

func newAnalyzeCmd(deps Deps) *cobra.Command {
	req := assuranceRequest{
		mode:             engine.ModeAnalyze,
		scopeFromInputs:  false,
		runtimeWindow:    "7d",
		runtimeMinWindow: "7d",
		cwTimeout:        "60s",
		failOn:           "medium",
		outputFormat:     "text",
	}

	cmd := &cobra.Command{
		Use:   "analyze",
		Short: "Analyze live AWS network posture and runtime assurance (optionally correlated with Plan/State)",
		Args:  exactArgs(0),
		RunE: func(cmd *cobra.Command, _ []string) error {
			if !req.live {
				return &ExitError{
					Code: model.ExitInvalidInput,
					Err:  errors.New("--live is required for analyze"),
				}
			}
			return runAssurance(cmd.Context(), deps, req)
		},
	}

	flags := cmd.Flags()
	flags.BoolVar(&req.live, "live", false, "Enable read-only Live AWS inspection (required)")
	flags.StringVar(&req.planPath, "plan", "", "Optional Terraform plan JSON for cross-layer correlation")
	flags.StringVar(&req.statePath, "state", "", "Path to local terraform.tfstate v4 JSON file")
	flags.StringVar(&req.region, "region", "", "AWS region override")
	flags.StringVar(&req.profile, "profile", "", "AWS shared config profile")
	flags.StringSliceVar(&req.vpcIDs, "vpc-id", nil, "Restrict live AWS inspection to specific VPC ID(s)")
	flags.StringVar(&req.runtimeEvidence, "runtime-evidence", "", "Path to normalized runtime Flow Logs JSON file")
	flags.StringVar(&req.cwLogGroup, "runtime-cw-log-group", "", "CloudWatch Logs group name for VPC Flow Logs Insights query")
	flags.StringVar(&req.runtimeWindow, "runtime-window", req.runtimeWindow, "Lookback window for CloudWatch Flow Log queries")
	flags.StringVar(&req.runtimeMinWindow, "runtime-min-window", req.runtimeMinWindow, "Minimum continuous Flow Log window to confirm TT-NET-004")
	flags.StringVar(&req.cwTimeout, "runtime-cw-timeout", req.cwTimeout, "Maximum wait time for CloudWatch Logs Insights query completion")
	flags.StringVar(&req.failOn, "fail-on", req.failOn, "Exit 1 on findings >= severity (critical, high, medium, low, info, none)")
	flags.StringVarP(&req.outputFormat, "output", "o", req.outputFormat, "Output format: text or json")
	flags.BoolVar(&req.compact, "compact", false, "Compact single-line-per-finding terminal output")
	flags.BoolVar(&req.noColor, "no-color", false, "Disable ANSI colors")
	flags.BoolVar(&req.noTimestamp, "no-timestamp", false, "Omit timestamp from JSON output")
	return cmd
}
