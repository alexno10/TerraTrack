package cli

import (
	"fmt"

	"github.com/spf13/cobra"

	"github.com/alexno10/TerraTrack/internal/ingest/aws"
	"github.com/alexno10/TerraTrack/internal/model"
	"github.com/alexno10/TerraTrack/internal/report"
)

func newDoctorCmd(deps Deps) *cobra.Command {
	var (
		region          string
		profile         string
		cwLogGroup      string
		s3Bucket        string
		s3Prefix        string
		athenaDB        string
		athenaWorkgroup string
		outputFormat    string
		noColor         bool
	)

	cmd := &cobra.Command{
		Use:   "doctor",
		Short: "Verify AWS identity, region, and read-only IAM permissions",
		Args:  exactArgs(0),
		RunE: func(cmd *cobra.Command, _ []string) error {
			outFormat, err := parseOutputFormat(outputFormat)
			if err != nil {
				return err
			}
			if outFormat == "sarif" {
				return &ExitError{
					Code: model.ExitInvalidInput,
					Err:  fmt.Errorf("invalid output format %q for doctor (expected text or json)", outputFormat),
				}
			}

			clients, err := deps.NewAWSClients(cmd.Context(), region, profile)
			if err != nil {
				return &ExitError{Code: model.ExitOperationalError, Err: err}
			}

			res, err := aws.RunDoctorWithOptions(cmd.Context(), clients, aws.DoctorOptions{
				CWLogGroup:      cwLogGroup,
				S3Bucket:        s3Bucket,
				S3Prefix:        s3Prefix,
				AthenaDatabase:  athenaDB,
				AthenaWorkgroup: athenaWorkgroup,
			})
			if err != nil {
				return &ExitError{Code: model.ExitOperationalError, Err: err}
			}

			if outFormat == "json" {
				err = report.WriteDoctorJSON(deps.Out, res)
			} else {
				err = report.WriteDoctorText(deps.Out, res, noColor)
			}
			if err != nil {
				return &ExitError{Code: model.ExitOperationalError, Err: err}
			}

			if res.AllOK {
				return nil
			}
			for _, p := range res.Probes {
				if p.Status != "ok" && p.Status != "access_denied" {
					return &ExitError{Code: model.ExitOperationalError}
				}
			}
			if res.HasAccessDenied {
				return &ExitError{Code: model.ExitAssuranceIncomplete}
			}
			return &ExitError{Code: model.ExitOperationalError}
		},
	}

	flags := cmd.Flags()
	flags.StringVar(&region, "region", "", "AWS region override")
	flags.StringVar(&profile, "profile", "", "AWS shared config profile")
	flags.StringVar(&cwLogGroup, "runtime-cw-log-group", "", "CloudWatch Logs group name to probe")
	flags.StringVar(&s3Bucket, "runtime-s3-bucket", "", "S3 bucket name or s3://bucket/prefix URI to probe")
	flags.StringVar(&s3Prefix, "runtime-s3-prefix", "", "Optional S3 key prefix to probe")
	flags.StringVar(&athenaDB, "runtime-athena-database", "", "Athena database name to probe")
	flags.StringVar(&athenaWorkgroup, "runtime-athena-workgroup", "primary", "Athena workgroup name to probe")
	flags.StringVarP(&outputFormat, "output", "o", "text", "Output format: text or json")
	flags.BoolVar(&noColor, "no-color", false, "Disable ANSI colors")
	return cmd
}
