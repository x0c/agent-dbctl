package cli

import (
	"fmt"
	"net/http"
	"net/url"

	"github.com/spf13/cobra"

	"github.com/x0c/agent-dbctl/internal/types"
)

func newOpCmd(ioCtx func() IOContext, version, commit string, exitCode *int) *cobra.Command {
	// ---- op ----
	opCmd := &cobra.Command{Use: "op", Short: "Inspect or cancel execution operations"}
	var opStatusOut string
	var opStatusForce bool
	var opStatusFormat string
	var opStatusVerbose bool
	opStatusCmd := &cobra.Command{
		Use:   "status <operation_id>",
		Short: "Check status and retrieve result of an operation",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			ic := ioCtx()
			format, fmtErr := normalizeExecFormat(opStatusFormat)
			if fmtErr != nil {
				*exitCode = ic.WriteError(types.ErrCodeInvalidUsage, false, fmtErr.Error(), "Use --format auto, rows, or objects.", nil, nil, types.Meta{})
				return nil
			}
			client, err := ensureDaemon(ic, version, commit)
			if err != nil {
				*exitCode = writeClientInitErr(ic, err)
				return nil
			}
			var resp types.ExecResponse
			if err := client.DoJSON(cmd.Context(), http.MethodGet, "/rpc/v1/ops/"+url.PathEscape(args[0]), nil, &resp); err != nil {
				*exitCode = writeRPCErr(ic, err)
				return nil
			}
			*exitCode = renderExecOutcomeWithOpts(ic, resp, execRenderOpts{
				outPath:  opStatusOut,
				forceOut: opStatusForce,
				format:   format,
				verbose:  opStatusVerbose,
			}, types.Meta{})
			return nil
		},
	}
	opStatusCmd.Flags().StringVar(&opStatusFormat, "format", "auto", "Result row format: auto, rows, or objects")
	opStatusCmd.Flags().BoolVar(&opStatusVerbose, "verbose", false, "Include full policy evaluation and preflight plan_raw metadata")
	opStatusCmd.Flags().StringVar(&opStatusOut, "out", "", "Write result JSON atomically to file path")
	opStatusCmd.Flags().BoolVar(&opStatusForce, "force", false, "Overwrite existing --out file")
	annotateCommand(opStatusCmd, RiskRead, "agent-dbctl op status op_012345 --json")

	var opListTarget, opListEnv, opListSystem, opListStatus string
	var opListLimit int
	opListCmd := &cobra.Command{
		Use:   "list",
		Short: "List recent operations",
		RunE: func(cmd *cobra.Command, args []string) error {
			ic := ioCtx()
			client, err := ensureDaemon(ic, version, commit)
			if err != nil {
				*exitCode = writeClientInitErr(ic, err)
				return nil
			}
			limit := opListLimit
			if limit <= 0 {
				limit = 50
			} else if limit > 500 {
				limit = 500
			}
			q := url.Values{}
			if opListTarget != "" {
				q.Set("target", opListTarget)
			}
			if opListEnv != "" {
				q.Set("env", opListEnv)
			}
			if opListSystem != "" {
				q.Set("system", opListSystem)
			}
			if opListStatus != "" {
				q.Set("status", opListStatus)
			}
			q.Set("limit", fmt.Sprintf("%d", limit))

			var res struct {
				Items []types.Operation `json:"items"`
			}
			path := "/rpc/v1/ops?" + q.Encode()
			if err := client.DoJSON(cmd.Context(), http.MethodGet, path, nil, &res); err != nil {
				*exitCode = writeRPCErr(ic, err)
				return nil
			}
			if ic.JSONMode {
				*exitCode = ic.WriteSuccess(map[string]any{
					"items":     res.Items,
					"count":     len(res.Items),
					"limit":     limit,
					"truncated": len(res.Items) >= limit,
				}, types.Meta{})
				return nil
			}
			rows := make([][]string, 0, len(res.Items))
			for _, op := range res.Items {
				rows = append(rows, []string{op.ID, op.TargetRef, op.EnvironmentCode, string(op.RiskLevel), string(op.Status), fmt.Sprintf("%dms", op.LatencyMs)})
			}
			renderTable(ic.Stdout, []string{"OP_ID", "TARGET", "ENV", "RISK", "STATUS", "LATENCY"}, rows)
			return nil
		},
	}
	opListCmd.Flags().StringVar(&opListTarget, "db", "", "Filter by target ref or alias")
	opListCmd.Flags().StringVar(&opListEnv, "env", "", "Filter by environment code")
	opListCmd.Flags().StringVar(&opListSystem, "system", "", "Filter by system slug")
	opListCmd.Flags().StringVar(&opListStatus, "status", "", "Filter by status")
	opListCmd.Flags().IntVar(&opListLimit, "limit", 50, "Maximum operations to return (1..500)")
	annotateCommand(opListCmd, RiskRead, "agent-dbctl op list --json")

	opCancelCmd := &cobra.Command{
		Use:   "cancel <operation_id>",
		Short: "Cancel a waiting approval or running operation",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			ic := ioCtx()
			client, err := ensureDaemon(ic, version, commit)
			if err != nil {
				*exitCode = writeClientInitErr(ic, err)
				return nil
			}
			var resp types.ExecResponse
			if err := client.DoJSON(cmd.Context(), http.MethodPost, "/rpc/v1/ops/"+url.PathEscape(args[0])+"/cancel", map[string]any{}, &resp); err != nil {
				*exitCode = writeRPCErr(ic, err)
				return nil
			}
			*exitCode = ic.WriteSuccess(resp, types.Meta{})
			if !ic.JSONMode {
				_, _ = fmt.Fprintf(ic.Stdout, "Cancelled %s (%s)\n", resp.OperationID, resp.Status)
			}
			return nil
		},
	}
	annotateCommand(opCancelCmd, RiskExecuteRemote, "agent-dbctl op cancel op_012345 --json")
	opWaitCmd := newOpWaitCmd(ioCtx, version, commit, exitCode)
	opCmd.AddCommand(opStatusCmd, opListCmd, opCancelCmd, opWaitCmd)
	return opCmd
}
