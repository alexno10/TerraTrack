package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/alexno10/TerraTrack/internal/config"
	"github.com/alexno10/TerraTrack/internal/engine"
	"github.com/alexno10/TerraTrack/internal/ingest/aws"
	"github.com/alexno10/TerraTrack/internal/ingest/runtime"
	"github.com/alexno10/TerraTrack/internal/ingest/tfplan"
	"github.com/alexno10/TerraTrack/internal/ingest/tfstate"
	"github.com/alexno10/TerraTrack/internal/model"
	"github.com/alexno10/TerraTrack/internal/report"
)

var (
	DefaultVersion = "0.2.0"
	BuildCommit    = ""
	BuildDate      = ""
)

// Deps supplies injectable streams, AWS client creation, and version metadata for CLI tests.
type Deps struct {
	Out           io.Writer
	Err           io.Writer
	NewAWSClients func(ctx context.Context, region, profile string) (*aws.Clients, error)
	Version       string
}

// ExitError carries an explicit CLI exit code without calling os.Exit inside command handlers.
// A nil Err indicates the command already rendered output and should exit silently with Code.
type ExitError struct {
	Code int
	Err  error
}

func (e *ExitError) Error() string {
	if e == nil || e.Err == nil {
		return ""
	}
	return e.Err.Error()
}

func (e *ExitError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Err
}

// ExitCode maps a returned command error to TerraTrack's exit code contract.
func ExitCode(err error) int {
	if err == nil {
		return model.ExitClean
	}
	var ee *ExitError
	if errors.As(err, &ee) {
		return ee.Code
	}
	msg := err.Error()
	for _, prefix := range []string{
		"unknown command ",
		"unknown flag: ",
		"unknown shorthand flag: ",
		"flag needs an argument: ",
		"invalid argument ",
		"required flag(s) ",
		"accepts ",
		"requires at least ",
		"expected ",
	} {
		if strings.HasPrefix(msg, prefix) {
			return model.ExitInvalidInput
		}
	}
	return model.ExitOperationalError
}

func NewRootCmd(deps Deps) *cobra.Command {
	if deps.Out == nil {
		deps.Out = os.Stdout
	}
	if deps.Err == nil {
		deps.Err = os.Stderr
	}
	if deps.NewAWSClients == nil {
		deps.NewAWSClients = aws.NewLiveClients
	}
	if strings.TrimSpace(deps.Version) == "" {
		deps.Version = DefaultVersion
	}

	root := &cobra.Command{
		Use:           "terratrack",
		Short:         "Network exposure, drift, and runtime assurance for AWS Terraform",
		SilenceUsage:  true,
		SilenceErrors: true,
	}
	root.SetOut(deps.Out)
	root.SetErr(deps.Err)
	root.SetFlagErrorFunc(func(_ *cobra.Command, err error) error {
		return &ExitError{Code: model.ExitInvalidInput, Err: err}
	})

	root.AddCommand(
		newScanCmd(deps),
		newCompareCmd(deps),
		newAnalyzeCmd(deps),
		newDoctorCmd(deps),
		newVersionCmd(deps),
	)
	return root
}

func Execute() int {
	cmd := NewRootCmd(Deps{})
	if err := cmd.Execute(); err != nil {
		if msg := strings.TrimSpace(err.Error()); msg != "" {
			_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "error: %s\n", msg)
		}
		return ExitCode(err)
	}
	return model.ExitClean
}

func exactArgs(n int) cobra.PositionalArgs {
	return func(cmd *cobra.Command, args []string) error {
		if err := cobra.ExactArgs(n)(cmd, args); err != nil {
			return &ExitError{Code: model.ExitInvalidInput, Err: err}
		}
		return nil
	}
}

func parseFailOn(raw string) (model.Severity, error) {
	sev, err := model.ParseSeverity(raw)
	if err != nil {
		return "", &ExitError{Code: model.ExitInvalidInput, Err: err}
	}
	return sev, nil
}

func parseOutputFormat(raw string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "text":
		return "text", nil
	case "json":
		return "json", nil
	case "sarif":
		return "sarif", nil
	default:
		return "", &ExitError{
			Code: model.ExitInvalidInput,
			Err:  fmt.Errorf("invalid output format %q (expected text, json, or sarif)", raw),
		}
	}
}

func resolveOutputFormat(cmd *cobra.Command, outputFlag, formatFlag string) (string, error) {
	outputChanged := cmd != nil && cmd.Flags().Changed("output")
	formatChanged := cmd != nil && cmd.Flags().Changed("format")

	if outputChanged && formatChanged {
		outNorm, err := parseOutputFormat(outputFlag)
		if err != nil {
			return "", err
		}
		fmtNorm, err := parseOutputFormat(formatFlag)
		if err != nil {
			return "", err
		}
		if outNorm != fmtNorm {
			return "", &ExitError{
				Code: model.ExitInvalidInput,
				Err:  fmt.Errorf("conflicting output format flags: --output=%q and --format=%q", outNorm, fmtNorm),
			}
		}
		return outNorm, nil
	}
	if formatChanged {
		return parseOutputFormat(formatFlag)
	}
	return parseOutputFormat(outputFlag)
}

func loadConfig(configPath string, noConfig bool) (*config.Config, string, error) {
	trimmed := strings.TrimSpace(configPath)
	if trimmed != "" && noConfig {
		return nil, "", &ExitError{
			Code: model.ExitInvalidInput,
			Err:  errors.New("--config and --no-config are mutually exclusive"),
		}
	}
	if noConfig {
		return nil, "", nil
	}
	if trimmed != "" {
		cfg, err := config.LoadFile(trimmed)
		if err != nil {
			return nil, "", &ExitError{Code: model.ExitInvalidInput, Err: err}
		}
		return cfg, trimmed, nil
	}
	cwd, err := os.Getwd()
	if err != nil {
		return nil, "", nil
	}
	found, ok := config.Discover(cwd)
	if !ok {
		return nil, "", nil
	}
	cfg, err := config.LoadFile(found)
	if err != nil {
		return nil, "", &ExitError{Code: model.ExitInvalidInput, Err: err}
	}
	return cfg, found, nil
}

func resolveFailOn(cmd *cobra.Command, failOnRaw string, cfg *config.Config) (model.Severity, error) {
	if (cmd == nil || !cmd.Flags().Changed("fail-on")) && cfg != nil {
		if cfgFailOn, ok := cfg.FailOnSeverity(); ok {
			return cfgFailOn, nil
		}
	}
	return parseFailOn(failOnRaw)
}

func parsePositiveDuration(flagName, raw string) (time.Duration, error) {
	d, err := model.ParseDurationDays(raw)
	if err != nil {
		return 0, &ExitError{
			Code: model.ExitInvalidInput,
			Err:  fmt.Errorf("invalid %s value: %w", flagName, err),
		}
	}
	if d <= 0 {
		return 0, &ExitError{
			Code: model.ExitInvalidInput,
			Err:  fmt.Errorf("%s must be greater than zero, got %q", flagName, raw),
		}
	}
	return d, nil
}

func renderReport(out io.Writer, rep *model.Report, format string, compact, noColor, noTimestamp bool) error {
	switch format {
	case "json":
		return report.WriteJSON(out, rep, noTimestamp)
	case "sarif":
		return report.WriteSARIF(out, rep, noTimestamp)
	default:
		return report.WriteText(out, rep, report.TextOptions{
			Compact: compact,
			NoColor: noColor,
		})
	}
}

type assuranceRequest struct {
	mode             engine.CommandMode
	configPath       string
	noConfig         bool
	planPath         string
	statePath        string
	live             bool
	scopeFromInputs  bool
	region           string
	profile          string
	vpcIDs           []string
	runtimeEvidence  string
	cwLogGroup       string
	s3Bucket         string
	s3Prefix         string
	athenaDB         string
	athenaTable      string
	athenaOutput     string
	athenaWorkgroup  string
	runtimeWindow    string
	runtimeMinWindow string
	cwTimeout        string
	failOn           string
	outputFormat     string
	formatFlag       string
	compact          bool
	noColor          bool
	noTimestamp      bool
}

func runAssurance(ctx context.Context, cmd *cobra.Command, deps Deps, req assuranceRequest) error {
	outFormat, err := resolveOutputFormat(cmd, req.outputFormat, req.formatFlag)
	if err != nil {
		return err
	}
	if cmd != nil && cmd.Flags().Changed("config") && req.noConfig {
		return &ExitError{
			Code: model.ExitInvalidInput,
			Err:  errors.New("--config and --no-config are mutually exclusive"),
		}
	}
	cfg, resolvedConfigPath, err := loadConfig(req.configPath, req.noConfig)
	if err != nil {
		return err
	}
	failOn, err := resolveFailOn(cmd, req.failOn, cfg)
	if err != nil {
		return err
	}

	runtimeSources := 0
	if req.runtimeEvidence != "" {
		runtimeSources++
	}
	if req.cwLogGroup != "" {
		runtimeSources++
	}
	if req.s3Bucket != "" {
		runtimeSources++
	}
	if req.athenaDB != "" || req.athenaTable != "" {
		runtimeSources++
	}
	if runtimeSources > 1 {
		return &ExitError{
			Code: model.ExitInvalidInput,
			Err:  errors.New("only one runtime evidence source may be specified: --runtime-evidence, --runtime-cw-log-group, --runtime-s3-bucket, or --runtime-athena-database/--runtime-athena-table"),
		}
	}
	if (req.athenaDB != "") != (req.athenaTable != "") {
		return &ExitError{
			Code: model.ExitInvalidInput,
			Err:  errors.New("--runtime-athena-database and --runtime-athena-table must both be set"),
		}
	}
	if (req.cwLogGroup != "" || req.s3Bucket != "" || req.athenaDB != "") && !req.live {
		return &ExitError{
			Code: model.ExitInvalidInput,
			Err:  errors.New("--live is required for cloud runtime Flow Log queries"),
		}
	}
	if req.s3Bucket != "" {
		if _, _, err := runtime.ParseS3Location(req.s3Bucket, req.s3Prefix); err != nil {
			return &ExitError{Code: model.ExitInvalidInput, Err: err}
		}
	}
	rtWindow, err := parsePositiveDuration("--runtime-window", req.runtimeWindow)
	if err != nil {
		return err
	}
	rtMinWindow, err := parsePositiveDuration("--runtime-min-window", req.runtimeMinWindow)
	if err != nil {
		return err
	}
	cwTimeout, err := parsePositiveDuration("--runtime-cw-timeout", req.cwTimeout)
	if err != nil {
		return err
	}

	var planBundle *tfplan.PlanBundle
	if req.planPath != "" {
		planBundle, err = tfplan.ParseFile(req.planPath)
		if err != nil {
			return &ExitError{Code: model.ExitInvalidInput, Err: err}
		}
	}

	var stateBundle *tfstate.StateBundle
	if req.statePath != "" {
		stateBundle, err = tfstate.ParseFile(req.statePath)
		if err != nil {
			return &ExitError{Code: model.ExitInvalidInput, Err: err}
		}
	}

	var runtimeEv *model.RuntimeEvidence
	var runtimeErr error
	var runtimeSource string

	if req.runtimeEvidence != "" {
		ev, loadErr := runtime.LoadFile(req.runtimeEvidence)
		if loadErr != nil {
			var ioErr *runtime.IOError
			if errors.As(loadErr, &ioErr) {
				return &ExitError{Code: model.ExitInvalidInput, Err: loadErr}
			}
			var valErr *runtime.ValidationError
			if errors.As(loadErr, &valErr) {
				_, _ = fmt.Fprintf(deps.Err, "warning: %v\n", loadErr)
				runtimeErr = loadErr
				runtimeSource = "file"
			} else {
				return &ExitError{Code: model.ExitInvalidInput, Err: loadErr}
			}
		} else {
			runtimeEv = ev
			runtimeSource = "file"
		}
	}

	var liveRes *aws.CollectResult
	if req.live {
		clients, clientErr := deps.NewAWSClients(ctx, req.region, req.profile)
		if clientErr != nil {
			return &ExitError{Code: model.ExitOperationalError, Err: clientErr}
		}

		var vpcIDs []string
		if req.scopeFromInputs {
			vpcIDs = collectPlanStateVPCIDs(planBundle, stateBundle, req.vpcIDs)
		} else {
			vpcIDs = dedupeSort(req.vpcIDs)
		}

		liveRes, err = aws.Collect(ctx, clients, aws.CollectOptions{VPCIDs: vpcIDs})
		if err != nil {
			return &ExitError{Code: model.ExitOperationalError, Err: err}
		}
		for _, ce := range liveRes.Errors {
			_, _ = fmt.Fprintf(deps.Err, "warning: AWS collector %s\n", ce.Error())
		}

		// Guard account/region before issuing cloud runtime Flow Log queries.
		if alignErr := engine.ValidateAccountRegionAlignment(engine.RunOptions{
			Mode:  req.mode,
			Plan:  planBundle,
			State: stateBundle,
			Live:  liveRes,
		}); alignErr != nil {
			return &ExitError{Code: model.ExitInvalidInput, Err: alignErr}
		}

		if req.cwLogGroup != "" {
			runtimeSource = "aws_vpc_flow_logs"
			eniIDs := extractTargetENIs(liveRes.Snapshot)
			if len(eniIDs) == 0 {
				_, _ = fmt.Fprintf(deps.Err, "warning: skipping CloudWatch Logs Insights query for %s: no unambiguously resolved target ENIs\n", req.cwLogGroup)
				end := time.Now().UTC()
				runtimeEv = &model.RuntimeEvidence{
					SchemaVersion:   "v1",
					Source:          "aws_vpc_flow_logs",
					AccountID:       liveRes.AccountID,
					Region:          liveRes.Region,
					Window:          model.TimeWindow{Start: end.Add(-rtWindow), End: end},
					FlowLogCoverage: slices.Clone(liveRes.Snapshot.FlowLogCoverages),
				}
			} else {
				hasDir, hasFlags := flowLogFieldSupport(liveRes.Snapshot.FlowLogCoverages)
				ev, qErr := runtime.QueryFlowLogs(ctx, clients.CWLogs, runtime.CWQueryOptions{
					LogGroup:         req.cwLogGroup,
					AccountID:        liveRes.AccountID,
					Region:           liveRes.Region,
					ENIIDs:           eniIDs,
					Window:           rtWindow,
					Timeout:          cwTimeout,
					HasFlowDirection: hasDir,
					HasTCPFlags:      hasFlags,
					Coverages:        liveRes.Snapshot.FlowLogCoverages,
				})
				if qErr != nil {
					_, _ = fmt.Fprintf(deps.Err, "warning: runtime CloudWatch Logs query failed: %v\n", qErr)
					runtimeErr = qErr
				} else {
					runtimeEv = ev
				}
			}
		}

		if req.s3Bucket != "" {
			runtimeSource = "aws_vpc_flow_logs_s3"
			eniIDs := extractTargetENIs(liveRes.Snapshot)
			if len(eniIDs) == 0 {
				_, _ = fmt.Fprintf(deps.Err, "warning: skipping S3 Flow Logs query for %s: no unambiguously resolved target ENIs\n", req.s3Bucket)
				end := time.Now().UTC()
				runtimeEv = &model.RuntimeEvidence{
					SchemaVersion:   "v1",
					Source:          "aws_vpc_flow_logs_s3",
					AccountID:       liveRes.AccountID,
					Region:          liveRes.Region,
					Window:          model.TimeWindow{Start: end.Add(-rtWindow), End: end},
					FlowLogCoverage: slices.Clone(liveRes.Snapshot.FlowLogCoverages),
				}
			} else {
				ev, qErr := runtime.QueryS3FlowLogs(ctx, clients.S3, runtime.S3QueryOptions{
					Bucket:    req.s3Bucket,
					Prefix:    req.s3Prefix,
					AccountID: liveRes.AccountID,
					Region:    liveRes.Region,
					ENIIDs:    eniIDs,
					Window:    rtWindow,
					Timeout:   cwTimeout,
					Coverages: liveRes.Snapshot.FlowLogCoverages,
				})
				if qErr != nil {
					_, _ = fmt.Fprintf(deps.Err, "warning: runtime S3 Flow Logs query failed: %v\n", qErr)
					runtimeErr = qErr
				} else {
					runtimeEv = ev
				}
			}
		}

		if req.athenaDB != "" {
			runtimeSource = "aws_vpc_flow_logs_athena"
			eniIDs := extractTargetENIs(liveRes.Snapshot)
			if len(eniIDs) == 0 {
				_, _ = fmt.Fprintf(deps.Err, "warning: skipping Athena Flow Logs query for %s.%s: no unambiguously resolved target ENIs\n", req.athenaDB, req.athenaTable)
				end := time.Now().UTC()
				runtimeEv = &model.RuntimeEvidence{
					SchemaVersion:   "v1",
					Source:          "aws_vpc_flow_logs_athena",
					AccountID:       liveRes.AccountID,
					Region:          liveRes.Region,
					Window:          model.TimeWindow{Start: end.Add(-rtWindow), End: end},
					FlowLogCoverage: slices.Clone(liveRes.Snapshot.FlowLogCoverages),
				}
			} else {
				hasDir, hasFlags := flowLogFieldSupport(liveRes.Snapshot.FlowLogCoverages)
				ev, qErr := runtime.QueryAthenaFlowLogs(ctx, clients.Athena, runtime.AthenaQueryOptions{
					Database:         req.athenaDB,
					Table:            req.athenaTable,
					OutputLocation:   req.athenaOutput,
					Workgroup:        req.athenaWorkgroup,
					AccountID:        liveRes.AccountID,
					Region:           liveRes.Region,
					ENIIDs:           eniIDs,
					Window:           rtWindow,
					Timeout:          cwTimeout,
					HasFlowDirection: hasDir,
					HasTCPFlags:      hasFlags,
					Coverages:        liveRes.Snapshot.FlowLogCoverages,
				})
				if qErr != nil {
					_, _ = fmt.Fprintf(deps.Err, "warning: runtime Athena Flow Logs query failed: %v\n", qErr)
					runtimeErr = qErr
				} else {
					runtimeEv = ev
				}
			}
		}
	}

	rep, exitCode, err := engine.Run(engine.RunOptions{
		Mode:             req.mode,
		PlanPath:         req.planPath,
		StatePath:        req.statePath,
		ConfigPath:       resolvedConfigPath,
		Config:           cfg,
		Plan:             planBundle,
		State:            stateBundle,
		Live:             liveRes,
		Runtime:          runtimeEv,
		RuntimeErr:       runtimeErr,
		RuntimeSource:    runtimeSource,
		RuntimeMinWindow: rtMinWindow,
		FailOn:           failOn,
		ToolVersion:      deps.Version,
	})
	if err != nil {
		return &ExitError{Code: exitCode, Err: err}
	}

	for _, w := range rep.Warnings {
		_, _ = fmt.Fprintf(deps.Err, "warning: %s\n", w)
	}

	if err := renderReport(deps.Out, rep, outFormat, req.compact, req.noColor, req.noTimestamp); err != nil {
		return &ExitError{Code: model.ExitOperationalError, Err: err}
	}
	if exitCode != model.ExitClean {
		return &ExitError{Code: exitCode}
	}
	return nil
}

func collectPlanStateVPCIDs(plan *tfplan.PlanBundle, state *tfstate.StateBundle, extra []string) []string {
	var ids []string
	addVPCID := func(raw string) {
		v := strings.TrimSpace(raw)
		if strings.HasPrefix(v, "vpc-") {
			ids = append(ids, v)
		}
	}
	addSnap := func(snap *model.LayerSnapshot) {
		if snap == nil {
			return
		}
		for _, v := range snap.VPCs {
			if v != nil && strings.TrimSpace(v.CloudID) != "" {
				ids = append(ids, v.CloudID)
			}
		}
		for _, s := range snap.Subnets {
			if s != nil {
				addVPCID(s.VPCKey)
			}
		}
		for _, rt := range snap.RouteTables {
			if rt != nil {
				addVPCID(rt.VPCKey)
			}
		}
		for _, igw := range snap.InternetGateways {
			if igw != nil {
				addVPCID(igw.VPCKey)
			}
		}
		for _, nacl := range snap.NetworkACLs {
			if nacl != nil {
				addVPCID(nacl.VPCKey)
			}
		}
		for _, lb := range snap.LoadBalancers {
			if lb != nil {
				addVPCID(lb.VPCKey)
			}
		}
		for _, tg := range snap.TargetGroups {
			if tg != nil {
				addVPCID(tg.VPCKey)
			}
		}
		for _, sg := range snap.SecurityGroups {
			if sg != nil {
				addVPCID(sg.VPCKey)
			}
		}
		for _, grp := range snap.DBSubnetGroups {
			if grp != nil {
				addVPCID(grp.VPCKey)
			}
		}
		for _, w := range snap.Workloads {
			if w != nil {
				addVPCID(w.VPCKey)
			}
		}
	}
	if plan != nil {
		addSnap(plan.Declared)
		addSnap(plan.PriorState)
	}
	if state != nil {
		addSnap(state.Snapshot)
	}
	ids = append(ids, extra...)
	return dedupeSort(ids)
}

func extractTargetENIs(snap *model.LayerSnapshot) []string {
	if snap == nil {
		return nil
	}
	var ids []string
	for _, w := range snap.Workloads {
		if w == nil || strings.EqualFold(w.ENIMatchConfidence, "ambiguous") {
			continue
		}
		for _, eni := range w.ResolvedENIs {
			if strings.TrimSpace(eni.ID) != "" {
				ids = append(ids, eni.ID)
			}
		}
	}
	return dedupeSort(ids)
}

func flowLogFieldSupport(coverages []model.FlowLogCoverage) (hasFlowDir, hasTCPFlags bool) {
	found := false
	hasFlowDir = true
	hasTCPFlags = true
	for _, c := range coverages {
		if !c.Active {
			continue
		}
		tt := strings.ToUpper(strings.TrimSpace(c.TrafficType))
		if tt != "" && tt != "ALL" && tt != "ACCEPT" {
			continue
		}
		found = true
		if !c.HasFlowDirection {
			hasFlowDir = false
		}
		if !c.HasTCPFlags {
			hasTCPFlags = false
		}
	}
	if !found {
		return false, false
	}
	return hasFlowDir, hasTCPFlags
}

func dedupeSort(values []string) []string {
	if len(values) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(values))
	out := make([]string, 0, len(values))
	for _, raw := range values {
		v := strings.TrimSpace(raw)
		if v == "" {
			continue
		}
		if _, ok := seen[v]; ok {
			continue
		}
		seen[v] = struct{}{}
		out = append(out, v)
	}
	if len(out) == 0 {
		return nil
	}
	slices.Sort(out)
	return out
}
