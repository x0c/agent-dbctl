package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/x0c/agent-dbctl/internal/config"
	"github.com/x0c/agent-dbctl/internal/driver"
	"github.com/x0c/agent-dbctl/internal/types"
)

func newExecCmd(ioCtx func() IOContext, version, commit string, exitCode *int) *cobra.Command {
	// ---- exec ----
	var execOpts struct {
		db        string
		sql       string
		file      string
		stdin     bool
		reason    string
		dryRun    bool
		preflight bool
		maxRows   int
		maxBytes  int64
		timeout   time.Duration
		format    string
		verbose   bool
		out       string
		force     bool
		wait      bool
		noBrowser bool
	}
	execCmd := &cobra.Command{
		Use:   "exec [query]",
		Short: "Execute verbatim engine-native queries through environment guardrails",
		Long: `Execute verbatim queries against a configured target without handling drivers, tunnels, or passwords.

Engine syntax notes:
  - SQL (postgres/mysql/sqlite/clickhouse/mssql/oracle): standard SQL via --sql, --file, --stdin, or positional arg.
  - MongoDB: JSON RunCommand (e.g. '{"find":"orders","filter":{"id":1},"limit":10}') or 'show collections'.
  - Redis/Valkey: line-delimited commands (e.g. 'GET user:1' or 'SCAN 0 COUNT 50').
  - Elasticsearch/OpenSearch: HTTP+JSON ('GET /idx/_search') or JSON search body.

Agent defaults:
  - Non-TTY calls emit JSON automatically and default to --wait=false when --wait is omitted,
    returning exit code 7 (waiting_approval) immediately with operation_id and approval_url.
  - Use --format objects for SQL [{col: val}] records; use --verbose for full policy and EXPLAIN trees.`,
		Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			ic := ioCtx()
			if strings.TrimSpace(execOpts.db) == "" {
				*exitCode = ic.WriteError(types.ErrCodeInvalidUsage, false, "--db is required.", "Run db list first to pick a target ref or alias.", nil, []string{ic.BinPath + " db list --json"}, types.Meta{})
				return nil
			}
			if strings.Contains(execOpts.db, ",") || strings.EqualFold(strings.TrimSpace(execOpts.db), "all") {
				*exitCode = ic.WriteError(types.ErrCodeMultiTargetWrite, false, "exec targets exactly one database at a time.", "Pass a single target ref or alias to --db.", nil, []string{ic.BinPath + " db list --json"}, types.Meta{})
				return nil
			}
			if execOpts.dryRun && execOpts.preflight {
				*exitCode = ic.WriteError(types.ErrCodeInvalidUsage, false, "--dry-run and --preflight are mutually exclusive.", "Use --dry-run for offline checks or --preflight for live EXPLAIN.", nil, nil, types.Meta{})
				return nil
			}
			format, fmtErr := normalizeExecFormat(execOpts.format)
			if fmtErr != nil {
				*exitCode = ic.WriteError(types.ErrCodeInvalidUsage, false, fmtErr.Error(), "Use --format auto, rows, or objects.", nil, nil, types.Meta{})
				return nil
			}

			inlineQuery := execOpts.sql
			if len(args) == 1 {
				if execOpts.sql != "" || execOpts.file != "" || execOpts.stdin {
					*exitCode = ic.WriteError(types.ErrCodeInvalidUsage, false, "Specify query via --sql, --file, --stdin, or a single positional argument, not multiple.", "", nil, nil, types.Meta{})
					return nil
				}
				inlineQuery = args[0]
			}

			query, err := readQueryInput(inlineQuery, execOpts.file, execOpts.stdin, ic.StdinIsTTY)
			if err != nil {
				*exitCode = ic.WriteError(types.ErrCodeInvalidInput, false, err.Error(), "Pass --sql, --file, positional query, or pipe query to stdin.", nil, nil, types.Meta{})
				return nil
			}

			client, err := ensureDaemon(ic, version, commit)
			if err != nil {
				*exitCode = writeClientInitErr(ic, err)
				return nil
			}
			cwd, gitRemotes := detectWorkspaceContextForIO(cmd.Context(), ic, false)
			tSec := int(execOpts.timeout.Seconds())
			waitVal := execOpts.wait
			if !cmd.Flags().Changed("wait") && ic.NoInput {
				waitVal = false
			}
			start := time.Now()

			rpcWait := waitVal
			if client.IsRemote() {
				rpcWait = false
			}

			var resp types.ExecResponse
			err = client.DoJSON(cmd.Context(), http.MethodPost, "/rpc/v1/exec", types.ExecRequest{
				TargetRefOrAlias:    execOpts.db,
				Query:               query,
				Reason:              execOpts.reason,
				Actor:               "agent-cli",
				WorkspaceCWD:        cwd,
				WorkspaceGitRemotes: gitRemotes,
				DryRun:              execOpts.dryRun,
				Preflight:           execOpts.preflight,
				MaxRows:             execOpts.maxRows,
				MaxBytes:            execOpts.maxBytes,
				TimeoutSec:          tSec,
				Wait:                rpcWait,
			}, &resp)
			if err != nil {
				*exitCode = writeRPCErr(ic, err)
				return nil
			}
			var browserOpened *bool
			var browserOpenErr string
			if client.IsRemote() && resp.Status == types.OpWaitingApproval && !execOpts.dryRun && !execOpts.preflight {
				opened := false
				if !execOpts.noBrowser {
					if openURL, ok := resolveAutoOpenApprovalURL(resp.ApprovalURL); ok {
						if bErr := openBrowserFn(openURL); bErr != nil {
							browserOpenErr = bErr.Error()
						} else {
							opened = true
						}
					}
				}
				browserOpened = &opened
			}
			if client.IsRemote() && waitVal && !execOpts.dryRun && !execOpts.preflight &&
				(resp.Status == types.OpWaitingApproval || resp.Status == types.OpRunning || resp.Status == types.OpPending) {
				if resp.Status == types.OpWaitingApproval && resp.ApprovalURL != "" {
					_, _ = fmt.Fprintf(ic.Stderr, "Waiting for approval %s: %s\n", resp.OperationID, resp.ApprovalURL)
				}
				var waitDur time.Duration
				if resp.Evaluation.EffectivePolicy.ApprovalTimeoutSec > 0 {
					waitDur = time.Duration(resp.Evaluation.EffectivePolicy.ApprovalTimeoutSec)*time.Second + waitApprovalExecutionGrace
				}
				if wResp, wErr := waitForOperationLoop(cmd.Context(), client, resp.OperationID, waitDur); wErr == nil {
					resp = wResp
				}
			}
			meta := types.Meta{
				DurationMs: time.Since(start).Milliseconds(),
				DryRun:     execOpts.dryRun,
				Preflight:  execOpts.preflight,
			}

			*exitCode = renderExecOutcomeWithOpts(ic, resp, execRenderOpts{
				outPath:        execOpts.out,
				forceOut:       execOpts.force,
				format:         format,
				verbose:        execOpts.verbose,
				browserOpened:  browserOpened,
				browserOpenErr: browserOpenErr,
			}, meta)
			return nil
		},
	}
	execCmd.Flags().StringVar(&execOpts.db, "db", "", "Target database ref or alias (aliases: --target/--source)")
	execCmd.Flags().StringVar(&execOpts.db, "target", "", "Alias for --db")
	execCmd.Flags().StringVar(&execOpts.db, "source", "", "Alias for --db")
	_ = execCmd.Flags().MarkHidden("target")
	_ = execCmd.Flags().MarkHidden("source")

	execCmd.Flags().StringVar(&execOpts.sql, "sql", "", "Verbatim SQL/command text (aliases: --query/--cmd)")
	execCmd.Flags().StringVar(&execOpts.sql, "query", "", "Alias for --sql")
	execCmd.Flags().StringVar(&execOpts.sql, "cmd", "", "Alias for --sql")
	_ = execCmd.Flags().MarkHidden("query")
	_ = execCmd.Flags().MarkHidden("cmd")

	execCmd.Flags().StringVar(&execOpts.file, "file", "", "Read verbatim query from file")
	execCmd.Flags().BoolVar(&execOpts.stdin, "stdin", false, "Read verbatim query from stdin")
	execCmd.Flags().StringVar(&execOpts.reason, "reason", "", "Business reason shown on Web approval and audit log (required when approval is triggered)")
	execCmd.Flags().BoolVar(&execOpts.dryRun, "dry-run", false, "Offline risk & policy analysis only (never dials DB)")
	execCmd.Flags().BoolVar(&execOpts.preflight, "preflight", false, "Remote read-only EXPLAIN check without execution")
	execCmd.Flags().IntVar(&execOpts.maxRows, "max-rows", 0, "Cap returned rows (alias: --limit)")
	execCmd.Flags().IntVar(&execOpts.maxRows, "limit", 0, "Alias for --max-rows")
	_ = execCmd.Flags().MarkHidden("limit")
	execCmd.Flags().Int64Var(&execOpts.maxBytes, "max-bytes", 0, "Cap returned bytes")
	execCmd.Flags().DurationVar(&execOpts.timeout, "timeout", 0, "Execution timeout override (capped by policy)")
	execCmd.Flags().StringVar(&execOpts.format, "format", "auto", "Result row format: auto, rows, or objects")
	execCmd.Flags().BoolVar(&execOpts.verbose, "verbose", false, "Include full policy evaluation and preflight plan_raw metadata")
	execCmd.Flags().StringVar(&execOpts.out, "out", "", "Write result JSON atomically to file path")
	execCmd.Flags().BoolVar(&execOpts.force, "force", false, "Overwrite existing --out file")
	execCmd.Flags().BoolVar(&execOpts.wait, "wait", true, "Wait for human approval (defaults to true in TTY, false in non-TTY/agent mode)")
	execCmd.Flags().BoolVar(&execOpts.noBrowser, "no-browser", false, "Do not automatically open the approval URL in the local browser")
	annotateCommand(execCmd, RiskExecuteRemote, "agent-dbctl exec --db prod-orders --sql \"SELECT id FROM orders LIMIT 20\" --json\nagent-dbctl exec --db prod-orders --format objects --sql \"SELECT id, status FROM orders LIMIT 5\" --json\nagent-dbctl exec --db prod-orders --preflight --reason \"Fix stuck order\" --sql \"UPDATE orders SET status='paid' WHERE id=42\" --json")
	return execCmd
}

type execRenderOpts struct {
	outPath        string
	forceOut       bool
	format         string
	verbose        bool
	browserOpened  *bool
	browserOpenErr string
}

func normalizeExecFormat(raw string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "auto", "rows":
		if strings.EqualFold(strings.TrimSpace(raw), "rows") {
			return "rows", nil
		}
		return "auto", nil
	case "objects":
		return "objects", nil
	default:
		return "", fmt.Errorf("unsupported --format %q (expected auto, rows, or objects)", raw)
	}
}

func buildCompactExecOutcome(resp types.ExecResponse, format string) types.ExecCompactOutcome {
	out := types.ExecCompactOutcome{
		OperationID:     resp.OperationID,
		Status:          resp.Status,
		TargetRef:       resp.TargetRef,
		EnvironmentCode: resp.EnvironmentCode,
		Engine:          resp.Engine,
		CredentialMode:  resp.CredentialMode,
		RiskLevel:       resp.Classification.RiskLevel,
		Reviewer:        resp.Reviewer,
		ReviewerNote:    resp.ReviewerNote,
	}
	if resp.Result != nil {
		out.Family = resp.Result.Family
		out.Columns = resp.Result.Columns
		out.Documents = resp.Result.Documents
		out.KVResult = resp.Result.KVResult
		out.RawText = resp.Result.RawText
		out.AffectedRows = resp.Result.AffectedRows
		out.FetchedRows = resp.Result.FetchedRows
		out.ReturnedRows = resp.Result.ReturnedRows
		out.ReturnedBytes = resp.Result.ReturnedBytes
		out.Truncated = resp.Result.Truncated
		out.CutoffReason = resp.Result.CutoffReason
		out.Messages = resp.Result.Messages
		out.LatencyMs = resp.Result.LatencyMs
		if format == "objects" && len(resp.Result.Columns) > 0 {
			out.Records = driver.BuildRecordsFromSQL(resp.Result.Columns, resp.Result.Rows)
		} else {
			out.Rows = resp.Result.Rows
		}
	}
	return out
}

func renderExecOutcomeWithOpts(ic IOContext, resp types.ExecResponse, opts execRenderOpts, meta types.Meta) int {
	if opts.outPath != "" && resp.Result != nil {
		var payload any = resp
		if !opts.verbose {
			payload = buildCompactExecOutcome(resp, opts.format)
		}
		raw, _ := json.MarshalIndent(payload, "", "  ")
		absPath, err := WriteAtomicOutput(opts.outPath, raw, opts.forceOut)
		if err != nil {
			code := types.ErrCodeInvalidInput
			if errors.Is(err, errOutputExists) {
				code = types.ErrCodeOutputExists
			}
			return ic.WriteError(code, false, err.Error(), "", nil, nil, meta)
		}
		// Return path + bounded summary rather than duplicating megabytes on stdout.
		if ic.JSONMode {
			if opts.verbose {
				resp.Result.Rows = nil
				resp.Result.Documents = nil
				resp.Result.KVResult = nil
				resp.Result.RawText = ""
				return ic.WriteSuccess(map[string]any{
					"operation":   resp,
					"output_file": absPath,
				}, meta)
			}
			return ic.WriteSuccess(map[string]any{
				"operation_id":  resp.OperationID,
				"target_ref":    resp.TargetRef,
				"status":        resp.Status,
				"output_file":   absPath,
				"fetched_rows":  resp.Result.FetchedRows,
				"returned_rows": resp.Result.ReturnedRows,
				"truncated":     resp.Result.Truncated,
				"cutoff_reason": resp.Result.CutoffReason,
			}, meta)
		}
		_, _ = fmt.Fprintf(ic.Stdout, "Wrote result (%d rows, truncated=%v) to %s\n", resp.Result.ReturnedRows, resp.Result.Truncated, absPath)
		return types.ExitSuccess
	}

	if resp.ErrorCode != "" && resp.Status != types.OpSucceeded {
		hint := ""
		var next []string
		ctxMap := map[string]any{
			"target_ref": resp.TargetRef,
			"status":     resp.Status,
		}
		if resp.OperationID != "" {
			ctxMap["operation_id"] = resp.OperationID
		}
		if resp.ApprovalID != "" {
			ctxMap["approval_id"] = resp.ApprovalID
		}
		if resp.ApprovalURL != "" {
			ctxMap["approval_url"] = resp.ApprovalURL
		}
		if resp.ApprovalExpires != "" {
			ctxMap["expires_at_utc"] = resp.ApprovalExpires
		}
		if resp.Status == types.OpWaitingApproval && opts.browserOpened != nil {
			ctxMap["browser_opened"] = *opts.browserOpened
			if opts.browserOpenErr != "" {
				ctxMap["browser_open_error"] = opts.browserOpenErr
			}
		}
		if resp.ReviewerNote != "" {
			ctxMap["reviewer_note"] = resp.ReviewerNote
			hint = "Reviewer note: " + resp.ReviewerNote
		}
		if len(resp.Evaluation.TriggerReasons) > 0 {
			ctxMap["trigger_reasons"] = resp.Evaluation.TriggerReasons
		}
		if len(resp.Evaluation.MatchedRules) > 0 {
			ctxMap["matched_rules"] = resp.Evaluation.MatchedRules
		}
		if opts.verbose {
			ctxMap["classification"] = resp.Classification
			if resp.Preflight != nil {
				ctxMap["preflight"] = resp.Preflight
			}
		}

		switch {
		case resp.ErrorCode == types.ErrCodeReasonRequired:
			if resp.Evaluation.RequireReason && resp.Evaluation.Decision == types.DecisionAllow {
				hint = `Scan-read policy on this target requires --reason (scan_read_mode=reason_only). Pass --reason "<business reason>" to run without browser approval.`
			} else {
				hint = `Pass --reason "<concise business reason>" explaining why this operation is needed for human reviewers.`
			}
			if resp.TargetRef != "" {
				next = append(next, fmt.Sprintf("%s exec --db %s --reason \"<reason>\" --sql \"...\" --json", ic.BinPath, resp.TargetRef))
			}
		case resp.ErrorCode == types.ErrCodePolicyDenied && sliceContains(resp.Evaluation.TriggerReasons, "read_only_target"):
			hint = "Target is configured with read-only credentials only. Re-register with --access-level read_write or attach a read-write credential via `db set --rw-cred`."
			if resp.TargetRef != "" {
				next = append(next, fmt.Sprintf("%s db set %s --rw-cred <cred> --json", ic.BinPath, resp.TargetRef))
			}
		case resp.Status == types.OpTimedOut && !resp.Classification.IsReadOnly:
			hint = "Write/mutating query timed out; verify state via read-only query before retrying."
		case resp.Status == types.OpWaitingApproval:
			hint = "Human confirmation requested. Run `op wait` as a background shell task to resume automatically when approved or rejected, and share approval_url as fallback."
			if len(resp.Evaluation.MatchedRules) > 0 {
				top := resp.Evaluation.MatchedRules[0]
				label := top.ConfirmTitle
				if label == "" {
					label = top.RuleName
				}
				hint = fmt.Sprintf("High-risk pattern matched (%s). Run `op wait` as a background shell task to resume automatically after confirmation in browser.", label)
			} else if resp.Classification.RiskLevel == types.RiskSafeRead && sliceContains(resp.Evaluation.TriggerReasons, "preflight_full_scan") {
				hint = "Safe read triggered approval because EXPLAIN detected a full table scan. Run `op wait` as a background shell task while confirming in browser, or configure `--scan-read-mode reason_only` on this target."
			}
			if opts.browserOpenErr != "" {
				hint = fmt.Sprintf("Could not auto-open browser (%s). Share or open approval_url manually. %s", opts.browserOpenErr, hint)
			}
			if resp.OperationID != "" {
				next = append(next,
					fmt.Sprintf("%s op wait %s --json", ic.BinPath, resp.OperationID),
					fmt.Sprintf("%s op status %s --json", ic.BinPath, resp.OperationID),
				)
			}
			if resp.TargetRef != "" && resp.Classification.RiskLevel == types.RiskSafeRead && sliceContains(resp.Evaluation.TriggerReasons, "preflight_full_scan") {
				next = append(next, fmt.Sprintf("%s db set %s --scan-read-mode reason_only --json", ic.BinPath, resp.TargetRef))
			}
		case resp.ErrorCode == types.ErrCodeDriverError:
			drvHint, drvNext := buildDriverErrorGuidance(ic.BinPath, resp)
			if hint == "" {
				hint = drvHint
			}
			next = append(next, drvNext...)
		}
		return ic.WriteError(resp.ErrorCode, resp.Retryable, resp.ErrorMessage, hint, ctxMap, next, meta)
	}

	if ic.JSONMode {
		if meta.DryRun || meta.Preflight || opts.verbose {
			return ic.WriteSuccess(resp, meta)
		}
		return ic.WriteSuccess(buildCompactExecOutcome(resp, opts.format), meta)
	}

	if resp.Result != nil && len(resp.Result.Columns) > 0 {
		headers := make([]string, len(resp.Result.Columns))
		for i, c := range resp.Result.Columns {
			headers[i] = c.Name
		}
		rows := make([][]string, 0, len(resp.Result.Rows))
		for _, r := range resp.Result.Rows {
			line := make([]string, len(r))
			for i, v := range r {
				line[i] = fmt.Sprintf("%v", v)
			}
			rows = append(rows, line)
		}
		renderTable(ic.Stdout, headers, rows)
		if resp.Result.Truncated {
			_, _ = fmt.Fprintf(ic.Stderr, "(truncated at %s: returned %d of %d fetched rows)\n", resp.Result.CutoffReason, resp.Result.ReturnedRows, resp.Result.FetchedRows)
		}
		return types.ExitSuccess
	}

	if resp.Result != nil && len(resp.Result.Documents) > 0 {
		b, _ := json.MarshalIndent(resp.Result.Documents, "", "  ")
		_, _ = fmt.Fprintln(ic.Stdout, string(b))
		if resp.Result.Truncated {
			_, _ = fmt.Fprintf(ic.Stderr, "(truncated at %s: returned %d of %d fetched docs)\n", resp.Result.CutoffReason, resp.Result.ReturnedRows, resp.Result.FetchedRows)
		}
		return types.ExitSuccess
	}

	if resp.Result != nil && resp.Result.Family == types.FamilyKV {
		b, _ := json.MarshalIndent(resp.Result.KVResult, "", "  ")
		_, _ = fmt.Fprintln(ic.Stdout, string(b))
		if resp.Result.Truncated {
			_, _ = fmt.Fprintf(ic.Stderr, "(truncated at %s: returned %d of %d fetched items)\n", resp.Result.CutoffReason, resp.Result.ReturnedRows, resp.Result.FetchedRows)
		}
		return types.ExitSuccess
	}

	if resp.Result != nil && resp.Result.AffectedRows != nil {
		_, _ = fmt.Fprintf(ic.Stdout, "OK (%d row(s) affected, %dms)\n", *resp.Result.AffectedRows, resp.Result.LatencyMs)
		return types.ExitSuccess
	}

	if resp.Result != nil {
		if strings.TrimSpace(resp.Result.RawText) != "" {
			_, _ = fmt.Fprintln(ic.Stdout, resp.Result.RawText)
		} else {
			_, _ = fmt.Fprintf(ic.Stdout, "OK (%d row(s), %dms)\n", resp.Result.ReturnedRows, resp.Result.LatencyMs)
		}
		return types.ExitSuccess
	}

	renderExecSummary(ic.Stdout, resp, meta)
	return types.ExitSuccess
}

func renderExecSummary(w io.Writer, resp types.ExecResponse, meta types.Meta) {
	_, _ = fmt.Fprintf(w, "Target:    %s (%s, %s)\n", resp.TargetRef, resp.EnvironmentCode, resp.Engine)
	switch {
	case meta.DryRun:
		_, _ = fmt.Fprintln(w, "Mode:      dry-run")
	case meta.Preflight:
		_, _ = fmt.Fprintln(w, "Mode:      preflight")
	default:
		_, _ = fmt.Fprintf(w, "Status:    %s\n", resp.Status)
	}
	_, _ = fmt.Fprintf(w, "Risk:      %s (read_only=%v)\n", resp.Classification.RiskLevel, resp.Classification.IsReadOnly)
	if len(resp.Classification.RiskFlags) > 0 {
		_, _ = fmt.Fprintf(w, "Flags:     %s\n", strings.Join(resp.Classification.RiskFlags, ", "))
	}
	_, _ = fmt.Fprintf(w, "Decision:  %s (credential=%s)\n", resp.Evaluation.Decision, resp.CredentialMode)
	if len(resp.Evaluation.TriggerReasons) > 0 {
		_, _ = fmt.Fprintf(w, "Reasons:   %s\n", strings.Join(resp.Evaluation.TriggerReasons, ", "))
	}
	if len(resp.Evaluation.MatchedRules) > 0 {
		_, _ = fmt.Fprintln(w, "Patterns:")
		for _, mr := range resp.Evaluation.MatchedRules {
			title := mr.RuleName
			if mr.ConfirmTitle != "" {
				title = fmt.Sprintf("%s (%s)", mr.RuleName, mr.ConfirmTitle)
			}
			if mr.MatchedFragment != "" {
				_, _ = fmt.Fprintf(w, "  - %s [%s, %s]: %s\n", title, mr.Action, mr.Scope, mr.MatchedFragment)
			} else {
				_, _ = fmt.Fprintf(w, "  - %s [%s, %s]\n", title, mr.Action, mr.Scope)
			}
		}
	}
	if resp.Preflight != nil {
		_, _ = fmt.Fprintf(w, "Preflight: supported=%v full_scan=%v est_rows=%d\n",
			resp.Preflight.Supported, resp.Preflight.FullScan, resp.Preflight.EstimatedRows)
		if strings.TrimSpace(resp.Preflight.PlanSummary) != "" {
			_, _ = fmt.Fprintf(w, "Plan:      %s\n", strings.TrimSpace(resp.Preflight.PlanSummary))
		}
		if len(resp.Preflight.Warnings) > 0 {
			_, _ = fmt.Fprintf(w, "Warnings:  %s\n", strings.Join(resp.Preflight.Warnings, "; "))
		}
	}
	if resp.Evaluation.DenyMessage != "" {
		_, _ = fmt.Fprintf(w, "Deny:      %s\n", resp.Evaluation.DenyMessage)
	}
}

func readQueryInput(inline, filePath string, useStdin, stdinTTY bool) (string, error) {
	if inline != "" {
		return inline, nil
	}
	if filePath != "" {
		abs, err := filepath.Abs(filePath)
		if err != nil {
			return "", err
		}
		if err := config.ValidateRegularFile(abs); err != nil {
			return "", err
		}
		b, err := os.ReadFile(abs)
		if err != nil {
			return "", err
		}
		return string(b), nil
	}
	if useStdin || !stdinTTY {
		b, err := io.ReadAll(io.LimitReader(os.Stdin, 2<<20))
		if err != nil {
			return "", err
		}
		if strings.TrimSpace(string(b)) != "" {
			return string(b), nil
		}
	}
	return "", fmt.Errorf("missing query input")
}
