package cli

import (
	"fmt"
	"os"
	"strings"

	"github.com/spf13/cobra"

	"github.com/x0c/agent-dbctl/internal/config"
	"github.com/x0c/agent-dbctl/internal/skillinstall"
	"github.com/x0c/agent-dbctl/internal/types"
)

// SkillMarkdown holds the embedded companion SKILL.md template printed by `skill print`.
var SkillMarkdown string

type globalOpts struct {
	jsonOut     bool
	noColor     bool
	noInput     bool
	session     string
	contextName string
}

// Execute builds the root CLI command, executes it, and returns the OS exit code.
func Execute(version, commit string) int {
	var g globalOpts
	var exitCode int

	root := &cobra.Command{
		Use:   "agent-dbctl",
		Short: "Database execution gate, enterprise catalog, and audit CLI for coding agents",
		Long: `agent-dbctl lets coding agents query and modify configured databases without managing drivers, network tunnels, or credentials.

Typical agent workflow:
  1. Discover targets:   agent-dbctl db list --json
  2. Inspect schema:     agent-dbctl db schema <ref-or-alias> [table] --json
  3. Execute CRUD:       agent-dbctl exec --db <ref-or-alias> --reason "..." --sql "..." --json
  4. Wait if approved:   agent-dbctl op wait <operation_id> --timeout 60s --json`,
		SilenceErrors: true,
		SilenceUsage:  true,
		PersistentPreRunE: func(cmd *cobra.Command, _ []string) error {
			if cmd.Flags().Changed("session") && (cmd.Flags().Changed("context") || strings.TrimSpace(os.Getenv(config.EnvContext)) != "") {
				return fmt.Errorf("--session and --context cannot be combined")
			}
			switch cmd.CommandPath() {
			case "agent-dbctl serve", "agent-dbctl skill install", "agent-dbctl skill status", "agent-dbctl skill uninstall", "agent-dbctl skill print":
				return nil
			}
			if cmd.Parent() != nil && cmd.Parent().Name() == "completion" {
				return nil
			}
			skillinstall.AutoSync(version, SkillMarkdown)
			return nil
		},
	}
	root.PersistentFlags().BoolVar(&g.jsonOut, "json", false, "Output structured JSON envelope")
	root.PersistentFlags().BoolVar(&g.noColor, "no-color", false, "Disable ANSI colors")
	root.PersistentFlags().BoolVar(&g.noInput, "no-input", false, "Disable interactive prompts")
	root.PersistentFlags().BoolVar(&g.noInput, "non-interactive", false, "Alias for --no-input")
	root.PersistentFlags().StringVar(&g.session, "session", "", "Daemon session name (or AGENT_DBCTL_SESSION)")
	root.PersistentFlags().StringVar(&g.contextName, "context", "", "Target client context name (or AGENT_DBCTL_CONTEXT)")
	_ = root.PersistentFlags().MarkHidden("non-interactive")

	ioCtx := func() IOContext {
		sess := g.session
		if sess == "" {
			sess = os.Getenv(config.EnvSession)
		}
		if sess == "" {
			sess = "default"
		}
		ic := DetectIO(g.jsonOut, g.noColor, g.noInput, version, sess)
		ic.Context = strings.TrimSpace(g.contextName)
		if ic.Context == "" {
			ic.Context = strings.TrimSpace(os.Getenv(config.EnvContext))
		}
		ic.Mode = string(config.ContextModeLocal)
		if paths, err := config.ResolvePaths(sess); err == nil {
			if active, _, ctxErr := config.ResolveActiveContext(paths, ic.Context); ctxErr == nil {
				ic.Context = active.Name
				ic.Mode = string(active.Mode)
			} else if strings.TrimSpace(os.Getenv(config.EnvEndpoint)) != "" && ic.Context == "" {
				ic.Context = "env"
				ic.Mode = string(config.ContextModeRemote)
			}
		}
		return ic
	}

	root.AddCommand(
		newDBCmd(ioCtx, version, commit, &exitCode),
		newExecCmd(ioCtx, version, commit, &exitCode),
		newOpCmd(ioCtx, version, commit, &exitCode),
		newUICmd(ioCtx, version, commit, &exitCode),
		newDaemonCmd(ioCtx, version, commit, &exitCode),
		newPluginCmd(ioCtx, version, commit, &exitCode),
		newAuditCmd(ioCtx, version, commit, &exitCode),
		newDoctorCmd(ioCtx, version, commit, &exitCode),
		newDescribeCmd(root, ioCtx, &exitCode),
		newVersionCmd(ioCtx, version, commit, &exitCode),
		newCapabilitiesCmd(ioCtx, version, &exitCode),
		newSkillCmd(ioCtx, version, &exitCode),
		newServeCmd(ioCtx, version, commit, &exitCode),
		newContextCmd(ioCtx, &exitCode),
		newLoginCmd(ioCtx, version, commit, &exitCode),
		newLogoutCmd(ioCtx, &exitCode),
		newWhoamiCmd(ioCtx, version, commit, &exitCode),
		newTokenCmd(ioCtx, version, commit, &exitCode),
	)
	registerCatalogCommands(root, ioCtx, ensureDaemon, writeClientInitErr, writeRPCErr, func(c int) { exitCode = c }, version, commit)
	registerPolicyCommands(root, ioCtx, ensureDaemon, writeClientInitErr, writeRPCErr, func(c int) { exitCode = c }, version, commit)

	if err := root.Execute(); err != nil {
		ic := ioCtx()
		code := types.ErrCodeInvalidUsage
		if strings.Contains(err.Error(), "unknown flag") || strings.Contains(err.Error(), "unknown shorthand") {
			code = types.ErrCodeUnknownFlag
		}
		return ic.WriteError(code, false, err.Error(), "Check command syntax with --help or describe.", nil, []string{ic.BinPath + " describe --json"}, types.Meta{})
	}
	return exitCode
}
