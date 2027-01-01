package cli

import (
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strings"

	"github.com/spf13/cobra"

	"github.com/x0c/agent-dbctl/internal/config"
	"github.com/x0c/agent-dbctl/internal/daemon"
	drvplugin "github.com/x0c/agent-dbctl/internal/driver/plugin"
	"github.com/x0c/agent-dbctl/internal/types"
)

func newUICmd(ioCtx func() IOContext, version, commit string, exitCode *int) *cobra.Command {
	// ---- ui ----
	uiCmd := &cobra.Command{Use: "ui", Short: "Open the local human Web Console"}
	var uiNoOpen bool
	var uiTab, uiCred string
	uiOpenCmd := &cobra.Command{
		Use:   "open",
		Short: "Start daemon if needed and open the local Web Console",
		RunE: func(cmd *cobra.Command, args []string) error {
			ic := ioCtx()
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
			targetURL := strings.TrimRight(id.WebURL, "/")
			if uiCred != "" {
				var credRes struct {
					Items []types.CredentialProfile `json:"items"`
				}
				if err := client.DoJSON(cmd.Context(), http.MethodGet, "/rpc/v1/credentials", nil, &credRes); err != nil {
					*exitCode = writeRPCErr(ic, err)
					return nil
				}
				credID := ""
				for _, c := range credRes.Items {
					if c.ID == uiCred || strings.EqualFold(c.Name, uiCred) {
						credID = c.ID
						break
					}
				}
				if credID == "" {
					*exitCode = ic.WriteError(types.ErrCodeNotFound, false, fmt.Sprintf("credential %q not found", uiCred), "List credentials with `cred list --json`.", nil, []string{ic.BinPath + " cred list --json"}, types.Meta{})
					return nil
				}
				targetURL += "/catalog?subtab=credentials&credential=" + url.QueryEscape(credID)
			} else if uiTab != "" {
				tab := strings.ToLower(strings.TrimSpace(uiTab))
				switch tab {
				case "approvals", "targets", "catalog", "policies", "audit", "drivers", "access":
					targetURL += "/" + tab
				default:
					*exitCode = ic.WriteError(types.ErrCodeInvalidUsage, false, fmt.Sprintf("unknown --tab %q", uiTab), "Supported tabs: approvals, targets, catalog, policies, audit, drivers, access.", nil, nil, types.Meta{})
					return nil
				}
			}
			browserOpened := false
			browserOpenErr := ""
			if !uiNoOpen && os.Getenv(config.EnvNoBrowser) != "1" {
				if bErr := openBrowserFn(targetURL); bErr != nil {
					browserOpenErr = bErr.Error()
				} else {
					browserOpened = true
				}
			}
			if ic.JSONMode {
				payload := map[string]any{
					"web_url":        targetURL,
					"base_url":       id.WebURL,
					"session":        id.Session,
					"browser_opened": browserOpened,
				}
				if browserOpenErr != "" {
					payload["browser_open_error"] = browserOpenErr
				}
				*exitCode = ic.WriteSuccess(payload, types.Meta{})
				return nil
			}
			_, _ = fmt.Fprintf(ic.Stdout, "Web Console: %s\n", targetURL)
			if browserOpenErr != "" {
				_, _ = fmt.Fprintf(ic.Stderr, "Warning: failed to open browser: %s\n", browserOpenErr)
			}
			return nil
		},
	}
	uiOpenCmd.Flags().BoolVar(&uiNoOpen, "no-open", false, "Print URL without opening browser")
	uiOpenCmd.Flags().StringVar(&uiTab, "tab", "", "Open specific tab (approvals|targets|catalog|policies|audit|drivers)")
	uiOpenCmd.Flags().StringVar(&uiCred, "credential", "", "Open password-entry modal for credential name or ID")
	annotateCommand(uiOpenCmd, RiskWriteLocal, "agent-dbctl ui open --tab catalog\nagent-dbctl ui open --credential orders-ro")
	uiCmd.AddCommand(uiOpenCmd)
	return uiCmd
}

func newDaemonCmd(ioCtx func() IOContext, version, commit string, exitCode *int) *cobra.Command {
	// ---- daemon ----
	daemonCmd := &cobra.Command{Use: "daemon", Short: "Manage the local agent-dbctl daemon"}
	var servePort string
	daemonServeCmd := &cobra.Command{
		Use:    "serve",
		Short:  "Run daemon in foreground",
		Hidden: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			ic := ioCtx()
			paths, err := config.ResolvePaths(ic.Session)
			if err != nil {
				return err
			}
			srv, err := daemon.StartServer(cmd.Context(), paths, version, commit, servePort)
			if err != nil {
				return err
			}
			return srv.Run(cmd.Context())
		},
	}
	daemonServeCmd.Flags().StringVar(&servePort, "web-port", "", "Pin local web port")

	daemonStartCmd := &cobra.Command{
		Use:   "start",
		Short: "Start background daemon for current session",
		RunE: func(cmd *cobra.Command, args []string) error {
			ic := ioCtx()
			if isRemoteIO(ic) {
				*exitCode = ic.WriteError(types.ErrCodeRemoteUnsupported, false, "daemon start is unsupported on remote contexts", "Switch to local context (`agent-dbctl context use local`) to manage a local daemon.", nil, nil, types.Meta{})
				return nil
			}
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
			if ic.JSONMode {
				*exitCode = ic.WriteSuccess(id, types.Meta{})
				return nil
			}
			_, _ = fmt.Fprintf(ic.Stdout, "Daemon running (pid=%d, version=%s, web=%s)\n", id.PID, id.Version, id.WebURL)
			return nil
		},
	}
	annotateCommand(daemonStartCmd, RiskWriteLocal, "agent-dbctl daemon start --json")

	daemonStatusCmd := &cobra.Command{
		Use:   "status",
		Short: "Check running daemon identity and version",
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
				if ic.JSONMode {
					*exitCode = ic.WriteSuccess(id, types.Meta{})
					return nil
				}
				_, _ = fmt.Fprintf(ic.Stdout, "Mode: %s\nVersion: %s (%s)\nNode: %s\nWeb: %s\n", id.Mode, id.Version, id.Commit, id.NodeID, id.WebURL)
				return nil
			}
			paths, err := config.ResolvePaths(ic.Session)
			if err != nil {
				*exitCode = ic.WriteError(types.ErrCodeInternalError, false, err.Error(), "", nil, nil, types.Meta{})
				return nil
			}
			client, err := daemon.NewClient(paths)
			if err != nil {
				*exitCode = ic.WriteError(types.ErrCodeDaemonUnavailable, true, "Daemon is not running for session "+ic.Session, "Start it with daemon start.", nil, []string{ic.BinPath + " daemon start --json"}, types.Meta{})
				return nil
			}
			id, err := client.GetIdentity(cmd.Context())
			if err != nil {
				*exitCode = ic.WriteError(types.ErrCodeDaemonUnavailable, true, "Daemon socket unresponsive: "+err.Error(), "", nil, []string{ic.BinPath + " daemon restart --json"}, types.Meta{})
				return nil
			}
			if ic.JSONMode {
				*exitCode = ic.WriteSuccess(id, types.Meta{})
				return nil
			}
			_, _ = fmt.Fprintf(ic.Stdout, "PID: %d\nVersion: %s (%s)\nSession: %s\nWeb: %s\n", id.PID, id.Version, id.Commit, id.Session, id.WebURL)
			return nil
		},
	}
	annotateCommand(daemonStatusCmd, RiskRead, "agent-dbctl daemon status --json")

	daemonStopCmd := &cobra.Command{
		Use:   "stop",
		Short: "Stop the running session daemon",
		RunE: func(cmd *cobra.Command, args []string) error {
			ic := ioCtx()
			if isRemoteIO(ic) {
				*exitCode = ic.WriteError(types.ErrCodeRemoteUnsupported, false, "daemon stop is unsupported on remote contexts", "Switch to local context (`agent-dbctl context use local`) to manage a local daemon.", nil, nil, types.Meta{})
				return nil
			}
			paths, err := config.ResolvePaths(ic.Session)
			if err != nil {
				*exitCode = ic.WriteError(types.ErrCodeInternalError, false, err.Error(), "", nil, nil, types.Meta{})
				return nil
			}
			if err := stopDaemon(cmd.Context(), paths); err != nil {
				*exitCode = ic.WriteError(types.ErrCodeInternalError, false, err.Error(), "", nil, nil, types.Meta{})
				return nil
			}
			if ic.JSONMode {
				*exitCode = ic.WriteSuccess(map[string]bool{"stopped": true}, types.Meta{})
				return nil
			}
			_, _ = fmt.Fprintln(ic.Stdout, "Daemon stopped.")
			return nil
		},
	}
	annotateCommand(daemonStopCmd, RiskWriteLocal, "agent-dbctl daemon stop --json")

	daemonRestartCmd := &cobra.Command{
		Use:   "restart",
		Short: "Restart the session daemon with the current binary version",
		RunE: func(cmd *cobra.Command, args []string) error {
			ic := ioCtx()
			if isRemoteIO(ic) {
				*exitCode = ic.WriteError(types.ErrCodeRemoteUnsupported, false, "daemon restart is unsupported on remote contexts", "Switch to local context (`agent-dbctl context use local`) to manage a local daemon.", nil, nil, types.Meta{})
				return nil
			}
			paths, err := config.ResolvePaths(ic.Session)
			if err != nil {
				*exitCode = ic.WriteError(types.ErrCodeInternalError, false, err.Error(), "", nil, nil, types.Meta{})
				return nil
			}
			_ = stopDaemon(cmd.Context(), paths)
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
			if ic.JSONMode {
				*exitCode = ic.WriteSuccess(id, types.Meta{})
				return nil
			}
			_, _ = fmt.Fprintf(ic.Stdout, "Daemon restarted (pid=%d, version=%s, web=%s)\n", id.PID, id.Version, id.WebURL)
			return nil
		},
	}
	annotateCommand(daemonRestartCmd, RiskWriteLocal, "agent-dbctl daemon restart --json")

	daemonCmd.AddCommand(daemonServeCmd, daemonStartCmd, daemonStatusCmd, daemonStopCmd, daemonRestartCmd)
	return daemonCmd
}

func newPluginCmd(ioCtx func() IOContext, version, commit string, exitCode *int) *cobra.Command {
	// ---- plugin ----
	pluginCmd := &cobra.Command{Use: "plugin", Short: "Inspect and verify Tier-3 external driver plugins"}
	pluginListCmd := &cobra.Command{
		Use:   "list",
		Short: "List built-in drivers and discovered external plugins",
		RunE: func(cmd *cobra.Command, args []string) error {
			ic := ioCtx()
			if isRemoteIO(ic) {
				client, err := ensureDaemon(ic, version, commit)
				if err != nil {
					*exitCode = writeClientInitErr(ic, err)
					return nil
				}
				var res struct {
					Drivers []any                        `json:"drivers"`
					Plugins []drvplugin.DiscoveredPlugin `json:"plugins"`
				}
				if err := client.DoJSON(cmd.Context(), http.MethodGet, "/rpc/v1/plugins", nil, &res); err != nil {
					*exitCode = writeRPCErr(ic, err)
					return nil
				}
				if ic.JSONMode {
					*exitCode = ic.WriteSuccess(res, types.Meta{})
					return nil
				}
				rows := make([][]string, 0, len(res.Plugins))
				for _, p := range res.Plugins {
					rows = append(rows, []string{p.Manifest.ID, p.Manifest.Engine, p.Manifest.Version, fmt.Sprintf("%v", p.Verified), p.VerificationErr})
				}
				renderTable(ic.Stdout, []string{"ID", "ENGINE", "VERSION", "VERIFIED", "ERROR"}, rows)
				return nil
			}
			paths, err := config.ResolvePaths(ic.Session)
			if err != nil {
				*exitCode = ic.WriteError(types.ErrCodeInternalError, false, err.Error(), "", nil, nil, types.Meta{})
				return nil
			}
			plugins, err := drvplugin.ScanPlugins(paths.PluginsDir)
			if err != nil {
				*exitCode = ic.WriteError(types.ErrCodeInternalError, false, err.Error(), "", nil, nil, types.Meta{})
				return nil
			}
			if ic.JSONMode {
				*exitCode = ic.WriteSuccess(map[string]any{"plugins_dir": paths.PluginsDir, "plugins": plugins}, types.Meta{})
				return nil
			}
			rows := make([][]string, 0, len(plugins))
			for _, p := range plugins {
				rows = append(rows, []string{p.Manifest.ID, p.Manifest.Engine, p.Manifest.Version, fmt.Sprintf("%v", p.Verified), p.VerificationErr})
			}
			renderTable(ic.Stdout, []string{"ID", "ENGINE", "VERSION", "VERIFIED", "ERROR"}, rows)
			return nil
		},
	}
	annotateCommand(pluginListCmd, RiskRead, "agent-dbctl plugin list --json")

	pluginVerifyCmd := &cobra.Command{
		Use:   "verify",
		Short: "Verify manifest.json and SHA-256 checksums for all plugins",
		RunE: func(cmd *cobra.Command, args []string) error {
			ic := ioCtx()
			if isRemoteIO(ic) {
				*exitCode = ic.WriteError(types.ErrCodeRemoteUnsupported, false, "plugin verify inspects local plugins on the server host only; use `plugin list` in remote mode", "", nil, nil, types.Meta{})
				return nil
			}
			paths, err := config.ResolvePaths(ic.Session)
			if err != nil {
				*exitCode = ic.WriteError(types.ErrCodeInternalError, false, err.Error(), "", nil, nil, types.Meta{})
				return nil
			}
			plugins, err := drvplugin.ScanPlugins(paths.PluginsDir)
			if err != nil {
				*exitCode = ic.WriteError(types.ErrCodeInternalError, false, err.Error(), "", nil, nil, types.Meta{})
				return nil
			}
			allOK := true
			for _, p := range plugins {
				if !p.Verified {
					allOK = false
				}
			}
			if !allOK {
				*exitCode = ic.WriteError(types.ErrCodePluginInvalid, false, "One or more external plugins failed SHA-256 or API compatibility verification.", "Inspect plugins in context and fix manifest.json checksums.", map[string]any{"plugins": plugins}, nil, types.Meta{})
				return nil
			}
			if ic.JSONMode {
				*exitCode = ic.WriteSuccess(map[string]any{"verified": true, "count": len(plugins), "plugins": plugins}, types.Meta{})
				return nil
			}
			_, _ = fmt.Fprintf(ic.Stdout, "All %d plugin(s) verified.\n", len(plugins))
			return nil
		},
	}
	annotateCommand(pluginVerifyCmd, RiskRead, "agent-dbctl plugin verify --json")

	pluginReloadCmd := &cobra.Command{
		Use:   "reload",
		Short: "Reload external plugins inside the running daemon",
		RunE: func(cmd *cobra.Command, args []string) error {
			ic := ioCtx()
			client, err := ensureDaemon(ic, version, commit)
			if err != nil {
				*exitCode = writeClientInitErr(ic, err)
				return nil
			}
			var res map[string]any
			if err := client.DoJSON(cmd.Context(), http.MethodPost, "/rpc/v1/plugins/reload", map[string]any{}, &res); err != nil {
				*exitCode = writeRPCErr(ic, err)
				return nil
			}
			if ic.JSONMode {
				*exitCode = ic.WriteSuccess(res, types.Meta{})
				return nil
			}
			_, _ = fmt.Fprintln(ic.Stdout, "Reloaded external plugins.")
			return nil
		},
	}
	annotateCommand(pluginReloadCmd, RiskWriteLocal, "agent-dbctl plugin reload --json")
	pluginCmd.AddCommand(pluginListCmd, pluginVerifyCmd, pluginReloadCmd)
	return pluginCmd
}
