package cli

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/x0c/agent-dbctl/internal/approval"
	"github.com/x0c/agent-dbctl/internal/config"
	"github.com/x0c/agent-dbctl/internal/daemon"
	"github.com/x0c/agent-dbctl/internal/types"
)

func daemonIdentityMatches(id daemon.Identity, version, commit string) bool {
	if id.Version != version {
		return false
	}
	return commit == "dev" || id.Commit == commit
}

func daemonHasRunningOps(ctx context.Context, cl *daemon.Client) bool {
	qCtx, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	var res struct {
		Items []types.Operation `json:"items"`
	}
	if err := cl.DoJSON(qCtx, http.MethodGet, "/rpc/v1/ops?status=running&limit=1", nil, &res); err != nil {
		return false
	}
	return len(res.Items) > 0
}

func parseSemverParts(raw string) (major, minor, patch int, suffix string, ok bool) {
	s := strings.TrimSpace(raw)
	s = strings.TrimPrefix(s, "v")
	core, suf, _ := strings.Cut(s, "-")
	parts := strings.Split(core, ".")
	if len(parts) != 3 {
		return 0, 0, 0, "", false
	}
	var nums [3]int
	for i, p := range parts {
		if p == "" {
			return 0, 0, 0, "", false
		}
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 {
			return 0, 0, 0, "", false
		}
		nums[i] = n
	}
	return nums[0], nums[1], nums[2], suf, true
}

func isGitDescribeAheadSuffix(suf string) bool {
	countStr, rest, found := strings.Cut(suf, "-")
	if !found || countStr == "" || !strings.HasPrefix(rest, "g") {
		return false
	}
	n, err := strconv.Atoi(countStr)
	return err == nil && n > 0
}

// compareVersions compares two semantic versions.
// Returns (-1/0/1, true) when both are parseable semver, or (0, false) for dev/non-semver builds.
func compareVersions(a, b string) (int, bool) {
	majA, minA, patA, sufA, okA := parseSemverParts(a)
	majB, minB, patB, sufB, okB := parseSemverParts(b)
	if !okA || !okB {
		return 0, false
	}
	if majA != majB {
		if majA < majB {
			return -1, true
		}
		return 1, true
	}
	if minA != minB {
		if minA < minB {
			return -1, true
		}
		return 1, true
	}
	if patA != patB {
		if patA < patB {
			return -1, true
		}
		return 1, true
	}
	if sufA == sufB {
		return 0, true
	}
	if sufA == "" && isGitDescribeAheadSuffix(sufB) {
		return -1, true
	}
	if isGitDescribeAheadSuffix(sufA) && sufB == "" {
		return 1, true
	}
	return 0, true
}

func ensureDaemon(ic IOContext, version, commit string) (*daemon.Client, error) {
	paths, err := config.ResolvePaths(ic.Session)
	if err != nil {
		return nil, err
	}
	if ctxCfg, _, ctxErr := config.ResolveActiveContext(paths, ic.Context); ctxErr != nil {
		return nil, ctxErr
	} else if ctxCfg.Mode == config.ContextModeRemote {
		tok := resolveRemoteToken(paths, ctxCfg)
		return daemon.NewRemoteClient(ctxCfg, tok)
	}
	if cl, err := daemon.NewClient(paths); err == nil {
		if id, idErr := cl.GetIdentity(context.Background()); idErr == nil && daemonIdentityMatches(id, version, commit) {
			return cl, nil
		}
	}

	startLock, lockErr := daemon.AcquireFileLock(paths.StartLock, true)
	if lockErr == nil {
		defer daemon.ReleaseFileLock(startLock)
	}

	if cl, err := daemon.NewClient(paths); err == nil {
		if id, idErr := cl.GetIdentity(context.Background()); idErr == nil {
			if daemonIdentityMatches(id, version, commit) {
				return cl, nil
			}
			if os.Getenv(config.EnvNoDaemonSpawn) == "1" {
				return nil, fmt.Errorf("%s: daemon version %s (%s) does not match CLI %s (%s)", types.ErrCodeDaemonVersionMismatch, id.Version, id.Commit, version, commit)
			}
			if cmp, ok := compareVersions(id.Version, version); ok && cmp > 0 {
				return nil, fmt.Errorf("%s: running daemon version %s (%s) is newer than CLI %s (%s)", types.ErrCodeDaemonVersionMismatch, id.Version, id.Commit, version, commit)
			}
			if daemonHasRunningOps(context.Background(), cl) {
				return nil, fmt.Errorf("%s: daemon version %s (%s) does not match CLI %s (%s) and has active running operation(s)", types.ErrCodeDaemonVersionMismatch, id.Version, id.Commit, version, commit)
			}
			_ = stopDaemonWithPID(context.Background(), paths, id.PID)
		}
	}

	if os.Getenv(config.EnvNoDaemonSpawn) == "1" {
		return nil, fmt.Errorf("%s: daemon not running and auto-spawn disabled", types.ErrCodeDaemonUnavailable)
	}
	if meta, metaErr := daemon.ReadDaemonMeta(paths); metaErr == nil && meta.PID > 0 && daemon.IsProcessAlive(meta.PID) {
		_ = stopDaemonWithPID(context.Background(), paths, meta.PID)
	}
	if err := daemon.SpawnDetached(ic.BinPath, []string{"daemon", "serve", "--session", ic.Session}); err != nil {
		return nil, fmt.Errorf("spawn daemon: %w", err)
	}

	deadline := time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) {
		if cl, err := daemon.NewClient(paths); err == nil {
			if id, idErr := cl.GetIdentity(context.Background()); idErr == nil && id.PID > 0 && daemonIdentityMatches(id, version, commit) {
				return cl, nil
			}
		}
		time.Sleep(80 * time.Millisecond)
	}
	return nil, fmt.Errorf("%s: timed out waiting for daemon startup", types.ErrCodeDaemonUnavailable)
}

func stopDaemon(ctx context.Context, paths config.Paths) error {
	return stopDaemonWithPID(ctx, paths, 0)
}

func stopDaemonWithPID(ctx context.Context, paths config.Paths, knownPID int) error {
	pid := knownPID
	if meta, err := daemon.ReadDaemonMeta(paths); err == nil && meta.PID > 0 {
		pid = meta.PID
	}
	if cl, err := daemon.NewClient(paths); err == nil {
		if pid == 0 {
			if id, idErr := cl.GetIdentity(ctx); idErr == nil && id.PID > 0 {
				pid = id.PID
			}
		}
		_ = cl.Shutdown(ctx)
	}
	if pid > 0 {
		_ = daemon.WaitOrTerminatePID(pid, 600*time.Millisecond, 1500*time.Millisecond)
	}
	_ = os.Remove(paths.SocketPath)
	_ = os.Remove(paths.DaemonMeta)
	return nil
}

func writeClientInitErr(ic IOContext, err error) int {
	var le *daemon.LookupError
	if errors.As(err, &le) {
		return writeRPCErr(ic, err)
	}
	msg := err.Error()
	if isRemoteIO(ic) {
		return ic.WriteError(types.ErrCodeRemoteUnreachable, true, msg, "Check context endpoint/TLS config with `agent-dbctl context show` and ensure server is reachable.", nil, []string{ic.BinPath + " context show --json"}, types.Meta{})
	}
	if strings.Contains(msg, types.ErrCodeDaemonVersionMismatch) {
		hint := "Restart the daemon to match the current CLI binary."
		if strings.Contains(msg, "is newer than CLI") {
			hint = "The running daemon is newer than this CLI binary. Upgrade this binary (or check PATH) rather than downgrading, or run daemon restart explicitly if intended."
		} else if strings.Contains(msg, "active running operation") {
			hint = "Wait for active operation(s) to finish, or run daemon restart to force a restart."
		}
		return ic.WriteError(types.ErrCodeDaemonVersionMismatch, false, msg, hint, nil, []string{ic.BinPath + " daemon restart --session " + ic.Session + " --json"}, types.Meta{})
	}
	return ic.WriteError(types.ErrCodeDaemonUnavailable, true, msg, "Run doctor or daemon start to inspect local daemon state.", nil, []string{ic.BinPath + " doctor --json"}, types.Meta{})
}

func buildDriverErrorGuidance(binPath string, resp types.ExecResponse) (hint string, next []string) {
	msg := strings.ToLower(resp.ErrorMessage)
	ref := resp.TargetRef
	switch {
	case strings.Contains(msg, "json runcommand") || strings.Contains(msg, "parse mongodb command"):
		hint = `MongoDB targets require JSON RunCommand syntax (e.g. {"find":"orders","filter":{},"limit":20}) or show collections.`
		if ref != "" {
			next = append(next, fmt.Sprintf("%s db schema %s --json", binPath, ref))
		}
	case strings.Contains(msg, "does not exist") || strings.Contains(msg, "doesn't exist") ||
		strings.Contains(msg, "unknown column") || strings.Contains(msg, "no such table") ||
		strings.Contains(msg, "no such column") || strings.Contains(msg, "undefined"):
		hint = "Inspect available tables, collections, and columns via db schema before rewriting the query."
		if ref != "" {
			next = append(next, fmt.Sprintf("%s db schema %s --json", binPath, ref))
		}
	case strings.Contains(msg, "read-only") || strings.Contains(msg, "read only") || strings.Contains(msg, "readonly") ||
		strings.Contains(msg, "permission denied") || strings.Contains(msg, "access denied") || strings.Contains(msg, "not authorized"):
		hint = "Operation hit a read-only guardrail or lacked DB privileges; inspect target credentials and policy via db show."
		if ref != "" {
			next = append(next, fmt.Sprintf("%s db show %s --json", binPath, ref))
		}
	case strings.Contains(msg, "connection refused") || strings.Contains(msg, "dial") ||
		strings.Contains(msg, "timed out") || strings.Contains(msg, "eof") || strings.Contains(msg, "broken pipe"):
		hint = "Database connectivity failed; probe live reachability with db test."
		if ref != "" {
			next = append(next, fmt.Sprintf("%s db test %s --json", binPath, ref))
		}
	case strings.Contains(msg, "syntax"):
		hint = "Fix the query syntax for this engine and retry."
		if ref != "" {
			next = append(next, fmt.Sprintf("%s db show %s --json", binPath, ref))
		}
	}
	return hint, next
}

func writeRPCErr(ic IOContext, err error) int {
	var le *daemon.LookupError
	if errors.As(err, &le) {
		ctxMap := map[string]any{}
		if len(le.SimilarNames) > 0 {
			ctxMap["similar_names"] = le.SimilarNames
		}
		if len(le.UnsearchedSources) > 0 {
			ctxMap["unsearched_sources"] = le.UnsearchedSources
		}
		var next []string
		hint := "Pick an exact target ref or alias from context."
		if le.Hint != "" {
			hint = le.Hint
		} else if len(le.Candidates) > 0 {
			cands := make([]map[string]string, 0, len(le.Candidates))
			for _, c := range le.Candidates {
				eng := ""
				if c.Instance != nil {
					eng = c.Instance.Engine
				}
				cands = append(cands, map[string]string{
					"ref":    c.Target.Ref,
					"alias":  c.Target.Alias,
					"env":    c.Target.EnvironmentCode,
					"engine": eng,
				})
				next = append(next, fmt.Sprintf("%s db show %s --json", ic.BinPath, c.Target.Ref))
			}
			ctxMap["candidates"] = cands
		} else if le.Code == types.ErrCodeDBNotFound {
			if len(le.SimilarNames) > 0 {
				hint = "Database not found; pick a similar configured target or list all targets."
				next = append(next, ic.BinPath+" db list --json")
			} else {
				hint = "Database target not found. List configured targets or onboard it via `db add` / `topology apply`."
				next = append(next,
					ic.BinPath+" db list --json",
					ic.BinPath+" db add --dsn <dsn> --open-secret --json",
					ic.BinPath+" topology schema --json",
				)
			}
		} else if le.Code == types.ErrCodeInvalidUsage {
			next = append(next, ic.BinPath+" db list --json")
		} else if le.Code == types.ErrCodeAuthRequired {
			hint = "Authentication is required or token expired. Run `agent-dbctl login` or supply AGENT_DBCTL_TOKEN."
			next = append(next, ic.BinPath+" login")
		} else if le.Code == types.ErrCodeForbidden {
			hint = "Your user or token role lacks permission for this action."
			next = append(next, ic.BinPath+" whoami --json")
		} else if le.Code == types.ErrCodeNotFound {
			hint = "Requested catalog or policy resource does not exist; inspect configured resources first."
		} else if le.Code == types.ErrCodeConflict {
			hint = "Conflict or dependent resource exists; resolve dependencies before retrying."
		} else if le.Code == types.ErrCodeInvalidInput {
			hint = "Fix invalid input fields or flags and retry."
		} else {
			hint = "Inspect error message and verify target state or query."
		}
		if len(le.NextCommands) > 0 {
			for _, cmdStr := range le.NextCommands {
				if strings.HasPrefix(cmdStr, "agent-dbctl ") {
					cmdStr = ic.BinPath + cmdStr[len("agent-dbctl"):]
				}
				next = append(next, cmdStr)
			}
		}
		if len(ctxMap) == 0 {
			ctxMap = nil
		}
		return ic.WriteError(le.Code, false, le.Message, hint, ctxMap, next, types.Meta{})
	}
	return ic.WriteError(types.ErrCodeInternalError, false, err.Error(), "", nil, nil, types.Meta{})
}

func SummarizeWritable(d types.TargetDetail) bool {
	return daemon.SummarizeTarget(d).Writable
}

func sliceContains(items []string, target string) bool {
	for _, it := range items {
		if it == target {
			return true
		}
	}
	return false
}

func inspectFilePermissions(paths config.Paths) (dirMode string, dbMode string, ok bool) {
	ok = true
	if info, err := os.Stat(paths.ConfigHome); err == nil {
		perm := info.Mode().Perm()
		dirMode = fmt.Sprintf("%04o", perm)
		if runtime.GOOS != "windows" && perm&0o077 != 0 {
			ok = false
		}
	}
	if info, err := os.Stat(paths.DBPath); err == nil {
		perm := info.Mode().Perm()
		dbMode = fmt.Sprintf("%04o", perm)
		if runtime.GOOS != "windows" && perm&0o077 != 0 {
			ok = false
		}
	}
	return dirMode, dbMode, ok
}

func detectWorkspaceContext(ctx context.Context, noWorkspace bool) (string, []string) {
	if noWorkspace {
		return "", nil
	}
	cwd, _ := os.Getwd()
	return cwd, config.DetectGitRemotes(ctx, cwd)
}

var openBrowserFn = approval.OpenBrowser

func isHeadlessCIEnv() bool {
	for _, key := range []string{
		"GITHUB_ACTIONS",
		"GITLAB_CI",
		"BUILDKITE",
		"CIRCLECI",
		"JENKINS_URL",
		"TEAMCITY_VERSION",
		"TF_BUILD",
		"CODEBUILD_BUILD_ID",
		"TRAVIS",
		"BITBUCKET_BUILD_NUMBER",
	} {
		if strings.TrimSpace(os.Getenv(key)) != "" {
			return true
		}
	}
	if runtime.GOOS == "linux" && strings.TrimSpace(os.Getenv("DISPLAY")) == "" && strings.TrimSpace(os.Getenv("WAYLAND_DISPLAY")) == "" {
		return true
	}
	return false
}

func resolveAutoOpenApprovalURL(rawURL string) (string, bool) {
	if os.Getenv(config.EnvNoBrowser) == "1" {
		return "", false
	}
	if isHeadlessCIEnv() {
		return "", false
	}
	clean := approval.SanitizeTicketURL(rawURL)
	if clean == "" {
		return "", false
	}
	u, err := url.Parse(clean)
	if err != nil || u.Host == "" {
		return "", false
	}
	if u.Scheme != "https" && (u.Scheme != "http" || !config.IsLoopbackURL(clean)) {
		return "", false
	}
	return clean, true
}
