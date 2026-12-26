package cli

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strings"

	"github.com/spf13/cobra"

	"github.com/x0c/agent-dbctl/internal/approval"
	"github.com/x0c/agent-dbctl/internal/config"
	"github.com/x0c/agent-dbctl/internal/daemon"
	"github.com/x0c/agent-dbctl/internal/driver"
	"github.com/x0c/agent-dbctl/internal/driver/builtin"
	drvplugin "github.com/x0c/agent-dbctl/internal/driver/plugin"
	"github.com/x0c/agent-dbctl/internal/secrets"
	"github.com/x0c/agent-dbctl/internal/skillinstall"
	"github.com/x0c/agent-dbctl/internal/store"
	"github.com/x0c/agent-dbctl/internal/types"
)

func newDoctorCmd(ioCtx func() IOContext, version, commit string, exitCode *int) *cobra.Command {
	var doctorLive bool
	doctorCmd := &cobra.Command{
		Use:   "doctor",
		Short: "Check config permissions, SQLite WAL, secret backend, daemon identity, and plugins",
		RunE: func(cmd *cobra.Command, args []string) error {
			ic := ioCtx()
			if isRemoteIO(ic) {
				client, err := ensureDaemon(ic, version, commit)
				if err != nil {
					*exitCode = writeClientInitErr(ic, err)
					return nil
				}
				id, err := client.GetIdentity(cmd.Context())
				if err != nil {
					*exitCode = writeRPCErr(ic, err)
					return nil
				}
				var whoami types.Principal
				_ = client.DoJSON(cmd.Context(), http.MethodGet, "/rpc/v1/whoami", nil, &whoami)
				var plugRes struct {
					Plugins []drvplugin.DiscoveredPlugin `json:"plugins"`
				}
				_ = client.DoJSON(cmd.Context(), http.MethodGet, "/rpc/v1/plugins", nil, &plugRes)
				report := map[string]any{
					"binary_path":   ic.BinPath,
					"version":       version,
					"commit":        commit,
					"context":       ic.Context,
					"mode":          ic.Mode,
					"daemon":        id,
					"principal":     whoami,
					"plugins_count": len(plugRes.Plugins),
				}
				if doctorLive {
					var testRes struct {
						Results []types.PingResult `json:"results"`
					}
					if err := client.DoJSON(cmd.Context(), http.MethodPost, "/rpc/v1/db/test", map[string]any{
						"all":    true,
						"filter": daemon.ListFilter{},
					}, &testRes); err != nil {
						*exitCode = writeRPCErr(ic, err)
						return nil
					}
					reachable, failed := 0, 0
					for _, r := range testRes.Results {
						if r.Reachable {
							reachable++
						} else {
							failed++
						}
					}
					report["live_checked"] = true
					report["live_targets_total"] = len(testRes.Results)
					report["live_targets_reachable"] = reachable
					report["live_targets_failed"] = failed
					report["live_results"] = testRes.Results
				}
				if ic.JSONMode {
					*exitCode = ic.WriteSuccess(report, types.Meta{})
					return nil
				}
				_, _ = fmt.Fprintf(ic.Stdout, "Version: %s (%s)\nContext: %s (%s)\nServer: %s (%s)\nPrincipal: %s\n",
					version, commit, ic.Context, ic.Mode, id.WebURL, id.Version, whoami.Subject)
				return nil
			}
			paths, err := config.ResolvePaths(ic.Session)
			if err != nil {
				*exitCode = ic.WriteError(types.ErrCodeInternalError, false, err.Error(), "", nil, nil, types.Meta{})
				return nil
			}
			st, err := store.Open(cmd.Context(), paths.DBPath)
			if err != nil {
				*exitCode = ic.WriteError(types.ErrCodeInternalError, false, err.Error(), "", nil, nil, types.Meta{})
				return nil
			}
			defer func() { _ = st.Close() }()
			walMode, _ := st.VerifyWAL(cmd.Context())
			chainRes, _ := st.VerifyAuditChain(cmd.Context())
			sec := secrets.NewStore(paths)
			plugins, _ := drvplugin.ScanPlugins(paths.PluginsDir)

			dirMode, dbMode, permOK := inspectFilePermissions(paths)
			webhookConfigured := strings.TrimSpace(os.Getenv(approval.EnvWebhookURL)) != ""

			var daemonID *daemon.Identity
			if cl, err := daemon.NewClient(paths); err == nil {
				if id, err := cl.GetIdentity(cmd.Context()); err == nil {
					daemonID = &id
				}
			}

			report := map[string]any{
				"binary_path":        ic.BinPath,
				"version":            version,
				"commit":             commit,
				"config_home":        paths.ConfigHome,
				"session":            paths.Session,
				"config_dir_mode":    dirMode,
				"db_file_mode":       dbMode,
				"permissions_ok":     permOK,
				"sqlite_wal":         walMode,
				"audit_valid":        chainRes.Valid,
				"audit_entries":      chainRes.CheckedCount,
				"secret_backend":     sec.Name(),
				"webhook_configured": webhookConfigured,
				"daemon":             daemonID,
				"plugins_count":      len(plugins),
			}

			if doctorLive {
				cl, clErr := ensureDaemon(ic, version, commit)
				if clErr != nil {
					*exitCode = writeClientInitErr(ic, clErr)
					return nil
				}
				if id, err := cl.GetIdentity(cmd.Context()); err == nil {
					daemonID = &id
					report["daemon"] = daemonID
				}
				cwd, _ := os.Getwd()
				var testRes struct {
					Results []types.PingResult `json:"results"`
				}
				if err := cl.DoJSON(cmd.Context(), http.MethodPost, "/rpc/v1/db/test", map[string]any{
					"all":    true,
					"filter": daemon.ListFilter{WorkspaceCWD: cwd},
				}, &testRes); err != nil {
					*exitCode = writeRPCErr(ic, err)
					return nil
				}
				reachable, failed := 0, 0
				for _, r := range testRes.Results {
					if r.Reachable {
						reachable++
					} else {
						failed++
					}
				}
				report["live_checked"] = true
				report["live_targets_total"] = len(testRes.Results)
				report["live_targets_reachable"] = reachable
				report["live_targets_failed"] = failed
				report["live_results"] = testRes.Results
			}

			if ic.JSONMode {
				*exitCode = ic.WriteSuccess(report, types.Meta{})
				return nil
			}
			_, _ = fmt.Fprintf(ic.Stdout, "Version: %s (%s)\nConfig: %s (dir=%s, db=%s, ok=%v)\nSQLite WAL: %s\nAudit Chain: valid=%v (%d entries)\nSecret Backend: %s\nWebhook Configured: %v\n",
				version, commit, paths.ConfigHome, dirMode, dbMode, permOK, walMode, chainRes.Valid, chainRes.CheckedCount, sec.Name(), webhookConfigured)
			if doctorLive {
				_, _ = fmt.Fprintf(ic.Stdout, "Live Targets: %v reachable / %v total\n", report["live_targets_reachable"], report["live_targets_total"])
			}
			return nil
		},
	}
	doctorCmd.Flags().BoolVar(&doctorLive, "live", false, "Include live database connectivity checks")
	annotateCommand(doctorCmd, RiskRead, "agent-dbctl doctor --json")
	return doctorCmd
}

func newDescribeCmd(root *cobra.Command, ioCtx func() IOContext, exitCode *int) *cobra.Command {
	describeCmd := &cobra.Command{
		Use:   "describe [command...]",
		Short: "Machine-readable command & flag schema generated directly from parser",
		Args:  cobra.ArbitraryArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			ic := ioCtx()
			target := strings.TrimSpace(strings.Join(args, " "))
			specs := BuildDescribeSpecs(root, target)
			if target != "" && len(specs) == 0 {
				*exitCode = ic.WriteError(types.ErrCodeInvalidUsage, false, fmt.Sprintf("Unknown command %q", target), "", nil, []string{ic.BinPath + " describe --json"}, types.Meta{})
				return nil
			}
			if ic.JSONMode {
				*exitCode = ic.WriteSuccess(map[string]any{
					"commands":   specs,
					"exit_codes": DefaultExitCodes(),
				}, types.Meta{})
				return nil
			}
			for _, s := range specs {
				_, _ = fmt.Fprintf(ic.Stdout, "%s [%s] - %s\n", s.Path, s.Risk, s.Summary)
			}
			return nil
		},
	}
	annotateCommand(describeCmd, RiskRead, "agent-dbctl describe exec --json")
	return describeCmd
}

func newVersionCmd(ioCtx func() IOContext, version, commit string, exitCode *int) *cobra.Command {
	versionCmd := &cobra.Command{
		Use:   "version",
		Short: "Print CLI version and commit offline",
		RunE: func(cmd *cobra.Command, args []string) error {
			ic := ioCtx()
			payload := map[string]any{"version": version, "commit": commit, "binary": ic.BinPath}
			if ic.JSONMode {
				*exitCode = ic.WriteSuccess(payload, types.Meta{})
				return nil
			}
			_, _ = fmt.Fprintf(ic.Stdout, "agent-dbctl %s (%s)\n", version, commit)
			return nil
		},
	}
	annotateCommand(versionCmd, RiskRead, "agent-dbctl version --json")
	return versionCmd
}

func newCapabilitiesCmd(ioCtx func() IOContext, version string, exitCode *int) *cobra.Command {
	capabilitiesCmd := &cobra.Command{
		Use:   "capabilities",
		Short: "Report supported built-in drivers, approval providers, and contract features offline",
		RunE: func(cmd *cobra.Command, args []string) error {
			ic := ioCtx()
			reg := driver.NewRegistry()
			builtin.RegisterAll(reg)
			metas := reg.List()
			engines := make([]string, 0, len(metas))
			for _, m := range metas {
				engines = append(engines, m.Engine)
			}
			caps := map[string]any{
				"version":            version,
				"builtin_engines":    engines,
				"plugin_protocol":    "grpc-v2",
				"host_api_version":   drvplugin.SupportedHostAPIVersion,
				"approval_providers": []string{"local-web", "webhook"},
				"features":           []string{"cli_catalog_admin", "cli_policy_admin", "dsn_onboarding", "topology_schema_apply", "keychain_web_handoff", "web_session_csrf", "dry_run", "preflight", "dml_preflight", "schema_introspection", "format_objects", "async_wait_false", "op_wait", "hash_chain_audit", "audit_list_export", "crash_recovery", "system_workspace_match"},
			}
			if ic.JSONMode {
				*exitCode = ic.WriteSuccess(caps, types.Meta{})
				return nil
			}
			b, _ := json.MarshalIndent(caps, "", "  ")
			_, _ = fmt.Fprintln(ic.Stdout, string(b))
			return nil
		},
	}
	annotateCommand(capabilitiesCmd, RiskRead, "agent-dbctl capabilities --json")
	return capabilitiesCmd
}

func newSkillCmd(ioCtx func() IOContext, version string, exitCode *int) *cobra.Command {
	skillCmd := &cobra.Command{Use: "skill", Short: "Manage companion SKILL.md integration for coding agents"}
	var skillOpts struct {
		dryRun  bool
		force   bool
		runtime string
	}
	skillInstallCmd := &cobra.Command{
		Use:   "install",
		Short: "Install or update the companion SKILL.md in detected agent skill directories",
		RunE: func(cmd *cobra.Command, args []string) error {
			ic := ioCtx()
			res, err := skillinstall.Install(skillinstall.InstallOpts{
				DryRun:        skillOpts.dryRun,
				Force:         skillOpts.force,
				Runtime:       skillOpts.runtime,
				Version:       version,
				SkillMarkdown: SkillMarkdown,
			})
			if err != nil {
				*exitCode = ic.WriteError(types.ErrCodeInternalError, false, err.Error(), "", nil, nil, types.Meta{})
				return nil
			}
			if ic.JSONMode {
				*exitCode = ic.WriteSuccess(res, types.Meta{})
				return nil
			}
			for _, a := range res.Actions {
				_, _ = fmt.Fprintf(ic.Stdout, "%s\t%s\t(%s)\t%s\n", a.Action, a.Path, strings.Join(a.Runtimes, ","), a.State)
			}
			if len(res.Actions) == 0 {
				_, _ = fmt.Fprintln(ic.Stdout, "No coding-agent skill directories detected.")
			}
			return nil
		},
	}
	skillInstallCmd.Flags().BoolVar(&skillOpts.dryRun, "dry-run", false, "Preview skill changes without writing files")
	skillInstallCmd.Flags().BoolVar(&skillOpts.force, "force", false, "Overwrite existing non-symlink SKILL.md conflicts")
	skillInstallCmd.Flags().StringVar(&skillOpts.runtime, "runtime", "", "Filter to a specific runtime (claude, codex, cursor, opencode, pi, antigravity, agents)")
	annotateCommand(skillInstallCmd, RiskWriteLocal, "agent-dbctl skill install --json")

	skillStatusCmd := &cobra.Command{
		Use:   "status",
		Short: "Show companion SKILL.md installation status across coding agents",
		RunE: func(cmd *cobra.Command, args []string) error {
			ic := ioCtx()
			res, err := skillinstall.Status(version, SkillMarkdown, skillOpts.runtime)
			if err != nil {
				*exitCode = ic.WriteError(types.ErrCodeInternalError, false, err.Error(), "", nil, nil, types.Meta{})
				return nil
			}
			if ic.JSONMode {
				*exitCode = ic.WriteSuccess(res, types.Meta{})
				return nil
			}
			for _, t := range res.Targets {
				_, _ = fmt.Fprintf(ic.Stdout, "%s\t%s\t[%s]\n", t.State, t.Path, strings.Join(t.Runtimes, ","))
			}
			return nil
		},
	}
	skillStatusCmd.Flags().StringVar(&skillOpts.runtime, "runtime", "", "Filter to a specific runtime")
	annotateCommand(skillStatusCmd, RiskRead, "agent-dbctl skill status --json")

	skillUninstallCmd := &cobra.Command{
		Use:   "uninstall",
		Short: "Remove unmodified agent-dbctl SKILL.md copies managed by this tool",
		RunE: func(cmd *cobra.Command, args []string) error {
			ic := ioCtx()
			res, err := skillinstall.Uninstall(skillOpts.dryRun, skillOpts.runtime, SkillMarkdown)
			if err != nil {
				*exitCode = ic.WriteError(types.ErrCodeInternalError, false, err.Error(), "", nil, nil, types.Meta{})
				return nil
			}
			if ic.JSONMode {
				*exitCode = ic.WriteSuccess(res, types.Meta{})
				return nil
			}
			for _, a := range res.Actions {
				_, _ = fmt.Fprintf(ic.Stdout, "%s\t%s\t(%s)\n", a.Action, a.Path, a.State)
			}
			return nil
		},
	}
	skillUninstallCmd.Flags().BoolVar(&skillOpts.dryRun, "dry-run", false, "Preview removal without deleting files")
	skillUninstallCmd.Flags().StringVar(&skillOpts.runtime, "runtime", "", "Filter to a specific runtime")
	annotateCommand(skillUninstallCmd, RiskWriteLocal, "agent-dbctl skill uninstall --json")

	skillPrintCmd := &cobra.Command{
		Use:   "print",
		Short: "Print companion SKILL.md instructions",
		RunE: func(cmd *cobra.Command, args []string) error {
			ic := ioCtx()
			if ic.JSONMode {
				*exitCode = ic.WriteSuccess(map[string]string{"skill_markdown": SkillMarkdown}, types.Meta{})
				return nil
			}
			_, _ = fmt.Fprint(ic.Stdout, SkillMarkdown)
			return nil
		},
	}
	annotateCommand(skillPrintCmd, RiskRead, "agent-dbctl skill print")
	skillCmd.AddCommand(skillInstallCmd, skillStatusCmd, skillUninstallCmd, skillPrintCmd)

	return skillCmd
}
