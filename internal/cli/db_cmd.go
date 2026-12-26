package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/spf13/cobra"

	"github.com/x0c/agent-dbctl/internal/daemon"
	"github.com/x0c/agent-dbctl/internal/types"
)

func newDBCmd(ioCtx func() IOContext, version, commit string, exitCode *int) *cobra.Command {
	// ---- db ----
	dbCmd := &cobra.Command{Use: "db", Short: "Discover databases, inspect schemas, and probe connectivity (read-only)"}
	var dbListOpts struct {
		system string
		env    string
		engine string
		tag    string
		search string
		detail bool
	}
	dbListCmd := &cobra.Command{
		Use:   "list",
		Short: "List databases (prioritizes systems matching current workspace)",
		RunE: func(cmd *cobra.Command, args []string) error {
			ic := ioCtx()
			client, err := ensureDaemon(ic, version, commit)
			if err != nil {
				*exitCode = writeClientInitErr(ic, err)
				return nil
			}
			cwd, gitRemotes := detectWorkspaceContextForIO(cmd.Context(), ic, false)
			var res struct {
				Items             []types.TargetDetail `json:"items"`
				SimilarNames      []string             `json:"similar_names"`
				UnsearchedSources []string             `json:"unsearched_sources"`
			}
			err = client.DoJSON(cmd.Context(), http.MethodPost, "/rpc/v1/db/list", daemon.ListFilter{
				System:              dbListOpts.system,
				Env:                 dbListOpts.env,
				Engine:              dbListOpts.engine,
				Tag:                 dbListOpts.tag,
				Search:              dbListOpts.search,
				WorkspaceCWD:        cwd,
				WorkspaceGitRemotes: gitRemotes,
			}, &res)
			if err != nil {
				*exitCode = writeRPCErr(ic, err)
				return nil
			}
			if ic.JSONMode {
				var outItems any = res.Items
				if !dbListOpts.detail {
					summaries := make([]types.TargetSummary, 0, len(res.Items))
					for _, d := range res.Items {
						summaries = append(summaries, daemon.SummarizeTarget(d))
					}
					outItems = summaries
				}
				payload := map[string]any{
					"items":              outItems,
					"count":              len(res.Items),
					"similar_names":      res.SimilarNames,
					"unsearched_sources": res.UnsearchedSources,
				}
				if len(res.Items) == 0 && len(res.SimilarNames) == 0 && len(res.UnsearchedSources) == 0 {
					payload["hint"] = "No database targets configured yet. Onboard one via CLI 'db add', apply a 'topology' bundle, or open the Web Console."
					payload["next_commands"] = []string{
						ic.BinPath + " db add --dsn <dsn> --open-secret --json",
						ic.BinPath + " topology schema --json",
						ic.BinPath + " driver list --json",
						ic.BinPath + " ui open --tab catalog",
					}
				}
				*exitCode = ic.WriteSuccess(payload, types.Meta{})
				return nil
			}
			if len(res.Items) == 0 {
				_, _ = fmt.Fprintln(ic.Stdout, "No matching databases found.")
				if len(res.SimilarNames) > 0 {
					_, _ = fmt.Fprintf(ic.Stdout, "Similar: %s\n", strings.Join(res.SimilarNames, ", "))
				} else if len(res.UnsearchedSources) == 0 {
					_, _ = fmt.Fprintf(ic.Stdout, "Hint: configure a database via `%s db add --dsn <dsn> --open-secret`, `%s topology apply -f topology.yaml`, or `%s ui open --tab catalog`.\n", ic.BinPath, ic.BinPath, ic.BinPath)
				}
				return nil
			}
			rows := make([][]string, 0, len(res.Items))
			for _, d := range res.Items {
				wsMark := ""
				if d.WorkspaceMatch {
					wsMark = "*"
				}
				sysSlug := ""
				if d.OwnerSystem != nil {
					sysSlug = d.OwnerSystem.Slug
				}
				eng := ""
				if d.Instance != nil {
					eng = d.Instance.Engine
				}
				rows = append(rows, []string{wsMark + d.Target.Ref, d.Target.Alias, sysSlug, d.Target.EnvironmentCode, eng, string(d.EffectivePolicy.SafetyTier)})
			}
			renderTable(ic.Stdout, []string{"REF", "ALIAS", "SYSTEM", "ENV", "ENGINE", "TIER"}, rows)
			return nil
		},
	}
	dbListCmd.Flags().StringVar(&dbListOpts.system, "system", "", "Filter by system slug or ID")
	dbListCmd.Flags().StringVar(&dbListOpts.env, "env", "", "Filter by comma-separated environments")
	dbListCmd.Flags().StringVar(&dbListOpts.engine, "engine", "", "Filter by database engine")
	dbListCmd.Flags().StringVar(&dbListOpts.tag, "tag", "", "Filter by system tag")
	dbListCmd.Flags().StringVar(&dbListOpts.search, "search", "", "Substring search across ref/alias/description")
	dbListCmd.Flags().StringVar(&dbListOpts.search, "grep", "", "Alias for --search")
	dbListCmd.Flags().BoolVar(&dbListOpts.detail, "detail", false, "Include full TargetDetail policy/network/credential metadata")
	_ = dbListCmd.Flags().MarkHidden("grep")
	annotateCommand(dbListCmd, RiskRead, "agent-dbctl db list --env prod --json")

	var dbShowDetail bool
	dbShowCmd := &cobra.Command{
		Use:   "show <ref-or-alias>",
		Short: "Show target metadata and effective guardrails",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			ic := ioCtx()
			client, err := ensureDaemon(ic, version, commit)
			if err != nil {
				*exitCode = writeClientInitErr(ic, err)
				return nil
			}
			cwd, gitRemotes := detectWorkspaceContextForIO(cmd.Context(), ic, false)
			var detail types.TargetDetail
			err = client.DoJSON(cmd.Context(), http.MethodPost, "/rpc/v1/db/show", map[string]any{
				"target":                args[0],
				"workspace_cwd":         cwd,
				"workspace_git_remotes": gitRemotes,
			}, &detail)
			if err != nil {
				*exitCode = writeRPCErr(ic, err)
				return nil
			}
			if ic.JSONMode {
				if dbShowDetail {
					*exitCode = ic.WriteSuccess(detail, types.Meta{})
				} else {
					*exitCode = ic.WriteSuccess(daemon.SummarizeTargetShow(detail), types.Meta{})
				}
				return nil
			}
			eng, endpoint, netLabel := "—", "—", "direct"
			if detail.Instance != nil {
				eng = detail.Instance.Engine
				if eng == "sqlite" {
					endpoint = detail.Instance.Host
				} else {
					endpoint = fmt.Sprintf("%s:%d", detail.Instance.Host, detail.Instance.Port)
				}
			}
			if detail.NetworkProfile != nil {
				netLabel = fmt.Sprintf("%s (%s)", detail.NetworkProfile.Name, detail.NetworkProfile.Mode)
			}
			roName, rwName := "—", "—"
			if detail.ROCredential != nil {
				roName = detail.ROCredential.Name
			}
			if detail.RWCredential != nil {
				rwName = detail.RWCredential.Name
			}
			_, _ = fmt.Fprintf(ic.Stdout,
				"Ref:       %s (alias: %s)\nStatus:    %s\nEnv:       %s (%s)\nWritable:  %v\nScanRead:  %s\nEngine:    %s\nEndpoint:  %s\nDatabase:  %s\nNetwork:   %s\nCreds:     ro=%s, rw=%s\nTimeout:   %ds (%s)\nMaxRows:   %d (%s)\nMaxBytes:  %d (%s)\nExplain:   max_rows=%d (%s)\nMultiStmt: %v\n",
				detail.Target.Ref, detail.Target.Alias, detail.Target.Status,
				detail.Target.EnvironmentCode, detail.EffectivePolicy.SafetyTier,
				SummarizeWritable(detail), detail.EffectivePolicy.ScanReadMode,
				eng, endpoint, detail.Target.DatabaseName, netLabel, roName, rwName,
				detail.EffectivePolicy.ExecTimeoutSec, detail.EffectivePolicy.Sources["exec_timeout_sec"],
				detail.EffectivePolicy.MaxRows, detail.EffectivePolicy.Sources["max_rows"],
				detail.EffectivePolicy.MaxBytes, detail.EffectivePolicy.Sources["max_bytes"],
				detail.EffectivePolicy.ExplainMaxRows, detail.EffectivePolicy.Sources["explain_max_rows"],
				detail.EffectivePolicy.AllowMultiStatement)
			if len(detail.EffectivePolicy.PatternRules) > 0 {
				_, _ = fmt.Fprintf(ic.Stdout, "Patterns:  %d active rule(s)\n", len(detail.EffectivePolicy.PatternRules))
			}
			return nil
		},
	}
	dbShowCmd.Flags().BoolVar(&dbShowDetail, "detail", false, "Include full TargetDetail policy/network/credential provenance")
	annotateCommand(dbShowCmd, RiskRead, "agent-dbctl db show prod-orders --json")

	var dbSchemaOpts struct {
		search  string
		limit   int
		outPath string
		force   bool
	}
	dbSchemaCmd := &cobra.Command{
		Use:   "schema <ref-or-alias> [table-or-collection]",
		Short: "Inspect tables, collections, indexes, columns, or key prefixes (read-only)",
		Long:  "Unified read-only schema introspection across SQL engines (postgres/mysql/sqlite/clickhouse/mssql/oracle), MongoDB, Redis/Valkey, and Elasticsearch/OpenSearch. Omit the second argument to list tables/collections/indices/key prefixes; pass an object name or pattern to inspect columns, indexes, mappings, or samples.",
		Args:  cobra.RangeArgs(1, 2),
		RunE: func(cmd *cobra.Command, args []string) error {
			ic := ioCtx()
			client, err := ensureDaemon(ic, version, commit)
			if err != nil {
				*exitCode = writeClientInitErr(ic, err)
				return nil
			}
			cwd, gitRemotes := detectWorkspaceContextForIO(cmd.Context(), ic, false)
			table := ""
			if len(args) == 2 {
				table = args[1]
			}
			reqBody := map[string]any{
				"target":                args[0],
				"table":                 table,
				"search":                dbSchemaOpts.search,
				"limit":                 dbSchemaOpts.limit,
				"workspace_cwd":         cwd,
				"workspace_git_remotes": gitRemotes,
			}

			if table == "" {
				var listRes types.SchemaListResult
				if err := client.DoJSON(cmd.Context(), http.MethodPost, "/rpc/v1/db/schema", reqBody, &listRes); err != nil {
					*exitCode = writeRPCErr(ic, err)
					return nil
				}
				if dbSchemaOpts.outPath != "" {
					raw, _ := json.MarshalIndent(listRes, "", "  ")
					absPath, err := WriteAtomicOutput(dbSchemaOpts.outPath, raw, dbSchemaOpts.force)
					if err != nil {
						errCode := types.ErrCodeInvalidInput
						if errors.Is(err, errOutputExists) {
							errCode = types.ErrCodeOutputExists
						}
						*exitCode = ic.WriteError(errCode, false, err.Error(), "", nil, nil, types.Meta{})
						return nil
					}
					if ic.JSONMode {
						*exitCode = ic.WriteSuccess(map[string]any{
							"target_ref":     listRes.TargetRef,
							"output_file":    absPath,
							"returned_count": listRes.ReturnedCount,
							"total_count":    listRes.TotalCount,
							"truncated":      listRes.Truncated,
						}, types.Meta{})
						return nil
					}
					_, _ = fmt.Fprintf(ic.Stdout, "Wrote schema list (%d of %d) to %s\n", listRes.ReturnedCount, listRes.TotalCount, absPath)
					return nil
				}
				if ic.JSONMode {
					*exitCode = ic.WriteSuccess(listRes, types.Meta{})
					return nil
				}
				if len(listRes.Items) == 0 {
					_, _ = fmt.Fprintln(ic.Stdout, "No matching tables/collections/keys found.")
					return nil
				}
				rows := make([][]string, 0, len(listRes.Items))
				for _, it := range listRes.Items {
					extra := ""
					if it.EstimatedRows != nil {
						extra = fmt.Sprintf("~%d rows", *it.EstimatedRows)
					} else if it.SampleCount > 0 {
						extra = fmt.Sprintf("%d sampled", it.SampleCount)
					}
					rows = append(rows, []string{it.Schema, it.Name, it.Type, extra})
				}
				renderTable(ic.Stdout, []string{"SCHEMA", "NAME", "TYPE", "INFO"}, rows)
				for _, note := range listRes.Notes {
					_, _ = fmt.Fprintf(ic.Stderr, "Note: %s\n", note)
				}
				return nil
			}

			var tblRes types.TableSchema
			if err := client.DoJSON(cmd.Context(), http.MethodPost, "/rpc/v1/db/schema", reqBody, &tblRes); err != nil {
				*exitCode = writeRPCErr(ic, err)
				return nil
			}
			if dbSchemaOpts.outPath != "" {
				raw, _ := json.MarshalIndent(tblRes, "", "  ")
				absPath, err := WriteAtomicOutput(dbSchemaOpts.outPath, raw, dbSchemaOpts.force)
				if err != nil {
					errCode := types.ErrCodeInvalidInput
					if errors.Is(err, errOutputExists) {
						errCode = types.ErrCodeOutputExists
					}
					*exitCode = ic.WriteError(errCode, false, err.Error(), "", nil, nil, types.Meta{})
					return nil
				}
				if ic.JSONMode {
					*exitCode = ic.WriteSuccess(map[string]any{
						"target_ref":  tblRes.TargetRef,
						"name":        tblRes.Name,
						"output_file": absPath,
					}, types.Meta{})
					return nil
				}
				_, _ = fmt.Fprintf(ic.Stdout, "Wrote schema for %s to %s\n", tblRes.Name, absPath)
				return nil
			}
			if ic.JSONMode {
				*exitCode = ic.WriteSuccess(tblRes, types.Meta{})
				return nil
			}
			_, _ = fmt.Fprintf(ic.Stdout, "%s (%s, %s)\n", tblRes.Name, tblRes.ObjectType, tblRes.Engine)
			if len(tblRes.Columns) > 0 {
				rows := make([][]string, 0, len(tblRes.Columns))
				for _, c := range tblRes.Columns {
					pk := ""
					if c.PrimaryKey {
						pk = "PK"
					}
					rows = append(rows, []string{c.Name, c.Type, fmt.Sprintf("%v", c.Nullable), pk, c.Default})
				}
				renderTable(ic.Stdout, []string{"COLUMN", "TYPE", "NULLABLE", "KEY", "DEFAULT"}, rows)
			}
			if len(tblRes.SampleFields) > 0 {
				rows := make([][]string, 0, len(tblRes.SampleFields))
				for _, f := range tblRes.SampleFields {
					rows = append(rows, []string{f.Name, strings.Join(f.Types, "|")})
				}
				renderTable(ic.Stdout, []string{"FIELD", "TYPES"}, rows)
			}
			if len(tblRes.KeySamples) > 0 {
				rows := make([][]string, 0, len(tblRes.KeySamples))
				for _, k := range tblRes.KeySamples {
					rows = append(rows, []string{k.Key, k.Type, fmt.Sprintf("%ds", k.TTL)})
				}
				renderTable(ic.Stdout, []string{"KEY", "TYPE", "TTL"}, rows)
			}
			if len(tblRes.Indexes) > 0 {
				_, _ = fmt.Fprintf(ic.Stdout, "\nIndexes (%d):\n", len(tblRes.Indexes))
				for _, idx := range tblRes.Indexes {
					_, _ = fmt.Fprintf(ic.Stdout, "  - %s (%s) unique=%v\n", idx.Name, strings.Join(idx.Columns, ", "), idx.Unique)
				}
			}
			if len(tblRes.ForeignKeys) > 0 {
				_, _ = fmt.Fprintf(ic.Stdout, "\nForeign Keys (%d):\n", len(tblRes.ForeignKeys))
				for _, fk := range tblRes.ForeignKeys {
					_, _ = fmt.Fprintf(ic.Stdout, "  - %s -> %s.%s\n", fk.Column, fk.ReferencedTable, fk.ReferencedColumn)
				}
			}
			return nil
		},
	}
	dbSchemaCmd.Flags().StringVar(&dbSchemaOpts.search, "search", "", "Filter tables/collections/keys by substring")
	dbSchemaCmd.Flags().IntVar(&dbSchemaOpts.limit, "limit", 100, "Maximum schema objects to list (1..500)")
	dbSchemaCmd.Flags().StringVar(&dbSchemaOpts.outPath, "out", "", "Write schema JSON atomically to file path")
	dbSchemaCmd.Flags().BoolVar(&dbSchemaOpts.force, "force", false, "Overwrite existing --out file")
	annotateCommand(dbSchemaCmd, RiskRead, "agent-dbctl db schema prod-orders --json\nagent-dbctl db schema prod-orders orders --json")

	var dbTestAll bool
	var dbTestEnv, dbTestSys string
	dbTestCmd := &cobra.Command{
		Use:   "test [ref-or-alias]",
		Short: "Probe live database connectivity",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			ic := ioCtx()
			if !dbTestAll && len(args) == 0 {
				*exitCode = ic.WriteError(types.ErrCodeInvalidUsage, false, "Target ref/alias or --all is required.", "", nil, []string{ic.BinPath + " db list --json"}, types.Meta{})
				return nil
			}
			client, err := ensureDaemon(ic, version, commit)
			if err != nil {
				*exitCode = writeClientInitErr(ic, err)
				return nil
			}
			cwd, gitRemotes := detectWorkspaceContextForIO(cmd.Context(), ic, false)
			target := ""
			if len(args) == 1 {
				target = args[0]
			}
			var res struct {
				Results []types.PingResult `json:"results"`
			}
			err = client.DoJSON(cmd.Context(), http.MethodPost, "/rpc/v1/db/test", map[string]any{
				"target": target,
				"all":    dbTestAll,
				"filter": daemon.ListFilter{System: dbTestSys, Env: dbTestEnv, WorkspaceCWD: cwd, WorkspaceGitRemotes: gitRemotes},
			}, &res)
			if err != nil {
				*exitCode = writeRPCErr(ic, err)
				return nil
			}
			reachableCount := 0
			for _, r := range res.Results {
				if r.Reachable {
					reachableCount++
				}
			}
			partial := len(res.Results) > 1 && reachableCount > 0 && reachableCount < len(res.Results)
			if ic.JSONMode {
				if reachableCount == 0 && len(res.Results) > 0 {
					errMsg := "All tested database targets are unreachable."
					next := []string{ic.BinPath + " doctor --live --json"}
					if len(res.Results) == 1 {
						r0 := res.Results[0]
						if r0.Error != "" {
							errMsg = fmt.Sprintf("Target %s is unreachable: %s", r0.TargetRef, r0.Error)
						}
						if r0.TargetRef != "" {
							next = append([]string{fmt.Sprintf("%s db show %s --json", ic.BinPath, r0.TargetRef)}, next...)
						}
					} else {
						var details []string
						for _, r := range res.Results {
							if r.Error != "" {
								details = append(details, fmt.Sprintf("%s: %s", r.TargetRef, r.Error))
							}
						}
						if len(details) > 0 {
							errMsg = "Targets unreachable: " + strings.Join(details, "; ")
						}
					}
					*exitCode = ic.WriteError(types.ErrCodeDriverError, true, errMsg, "Inspect per-target errors in context and verify endpoint, TLS mode, network profile, or credentials.", map[string]any{"results": res.Results}, next, types.Meta{Partial: partial})
					return nil
				}
				*exitCode = ic.WriteSuccess(map[string]any{"results": res.Results}, types.Meta{Partial: partial})
				return nil
			}
			rows := make([][]string, 0, len(res.Results))
			for _, r := range res.Results {
				rows = append(rows, []string{r.TargetRef, r.Engine, fmt.Sprintf("%v", r.Reachable), fmt.Sprintf("%dms", r.LatencyMs), r.ServerVersion, r.Error})
			}
			renderTable(ic.Stdout, []string{"TARGET", "ENGINE", "REACHABLE", "LATENCY", "VERSION", "ERROR"}, rows)
			if reachableCount == 0 && len(res.Results) > 0 {
				*exitCode = types.ExitFailure
			}
			return nil
		},
	}
	dbTestCmd.Flags().BoolVar(&dbTestAll, "all", false, "Test all matching databases")
	dbTestCmd.Flags().StringVar(&dbTestSys, "system", "", "Filter --all by system")
	dbTestCmd.Flags().StringVar(&dbTestEnv, "env", "", "Filter --all by environment")
	annotateCommand(dbTestCmd, RiskExecuteRemote, "agent-dbctl db test --all --json")

	dbCmd.AddCommand(dbListCmd, dbShowCmd, dbSchemaCmd, dbTestCmd)
	registerDBWriteCommands(dbCmd, ioCtx, ensureDaemon, writeClientInitErr, writeRPCErr, func(c int) { *exitCode = c }, version, commit)
	return dbCmd
}
