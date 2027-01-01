package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/x0c/agent-dbctl/internal/config"
	"github.com/x0c/agent-dbctl/internal/types"
)

func clearHeadlessCIEnv(t *testing.T) {
	t.Helper()
	t.Setenv(config.EnvNoBrowser, "")
	t.Setenv("CI", "")
	for _, key := range []string{
		"GITHUB_ACTIONS", "GITLAB_CI", "BUILDKITE", "CIRCLECI",
		"JENKINS_URL", "TEAMCITY_VERSION", "TF_BUILD",
		"CODEBUILD_BUILD_ID", "TRAVIS", "BITBUCKET_BUILD_NUMBER",
	} {
		t.Setenv(key, "")
	}
	t.Setenv("DISPLAY", ":99")
}

func TestResolveAutoOpenApprovalURL(t *testing.T) {
	clearHeadlessCIEnv(t)

	cases := []struct {
		name   string
		raw    string
		want   string
		wantOK bool
	}{
		{"https_strips_token", "https://dbctl.caozc.com/approvals/apr_123?token=secret", "https://dbctl.caozc.com/approvals/apr_123", true},
		{"https_clean", "https://dbctl.caozc.com/approvals/apr_123", "https://dbctl.caozc.com/approvals/apr_123", true},
		{"loopback_http", "http://127.0.0.1:8080/approvals/apr_123", "http://127.0.0.1:8080/approvals/apr_123", true},
		{"remote_http_rejected", "http://dbctl.example.com/approvals/apr_123", "", false},
		{"file_scheme_rejected", "file:///etc/passwd", "", false},
		{"empty_rejected", "", "", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := resolveAutoOpenApprovalURL(tc.raw)
			if ok != tc.wantOK || got != tc.want {
				t.Fatalf("resolveAutoOpenApprovalURL(%q) = (%q, %v), want (%q, %v)", tc.raw, got, ok, tc.want, tc.wantOK)
			}
		})
	}

	t.Setenv(config.EnvNoBrowser, "1")
	if _, ok := resolveAutoOpenApprovalURL("https://dbctl.caozc.com/approvals/apr_123"); ok {
		t.Fatal("expected AGENT_DBCTL_NO_BROWSER=1 to suppress auto-open")
	}

	t.Setenv(config.EnvNoBrowser, "")
	t.Setenv("CI", "1")
	if got, ok := resolveAutoOpenApprovalURL("https://dbctl.caozc.com/approvals/apr_123"); !ok || got != "https://dbctl.caozc.com/approvals/apr_123" {
		t.Fatalf("expected generic CI=1 (coding-agent shell) to still allow auto-open, got (%q, %v)", got, ok)
	}

	t.Setenv("GITHUB_ACTIONS", "true")
	if _, ok := resolveAutoOpenApprovalURL("https://dbctl.caozc.com/approvals/apr_123"); ok {
		t.Fatal("expected GITHUB_ACTIONS=true to suppress auto-open")
	}
}

func captureExecuteStdout(t *testing.T, args []string) (int, string, string) {
	t.Helper()
	origArgs := os.Args
	origOut := os.Stdout
	origErr := os.Stderr
	defer func() {
		os.Args = origArgs
		os.Stdout = origOut
		os.Stderr = origErr
	}()

	rOut, wOut, err := os.Pipe()
	if err != nil {
		t.Fatalf("pipe stdout: %v", err)
	}
	rErr, wErr, err := os.Pipe()
	if err != nil {
		t.Fatalf("pipe stderr: %v", err)
	}
	os.Stdout = wOut
	os.Stderr = wErr
	os.Args = args

	code := Execute("test", "abc1234")
	_ = wOut.Close()
	_ = wErr.Close()

	var outBuf, errBuf bytes.Buffer
	_, _ = outBuf.ReadFrom(rOut)
	_, _ = errBuf.ReadFrom(rErr)
	_ = rOut.Close()
	_ = rErr.Close()
	return code, outBuf.String(), errBuf.String()
}

func TestRemoteExecAutoOpensBrowserOnWaitingApproval(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/rpc/v1/exec":
			_ = json.NewEncoder(w).Encode(types.ExecResponse{
				OperationID:     "op_remote_1",
				Status:          types.OpWaitingApproval,
				TargetRef:       "app/prod/main",
				ApprovalID:      "apr_remote_1",
				ApprovalURL:     "https://dbctl.example.com/approvals/apr_remote_1?token=dropme",
				ApprovalExpires: "2026-12-25T16:00:00Z",
				ErrorCode:       types.ErrCodeWaitingApproval,
				ErrorMessage:    "Execution requires human approval (write_operation).",
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	t.Setenv(config.EnvConfigHome, t.TempDir())
	t.Setenv(config.EnvEndpoint, srv.URL)
	t.Setenv(config.EnvToken, "adb_live_test_token")
	t.Setenv(config.EnvNoSkillSync, "1")
	clearHeadlessCIEnv(t)

	var opened []string
	var openErr error
	origOpen := openBrowserFn
	openBrowserFn = func(u string) error {
		opened = append(opened, u)
		return openErr
	}
	defer func() { openBrowserFn = origOpen }()

	// 1. Success path: browser opens, telemetry reports browser_opened=true, next_commands omits --timeout 60s.
	code, stdout, _ := captureExecuteStdout(t, []string{
		"agent-dbctl", "exec", "--db", "app/prod/main", "--wait=false",
		"--reason", "test", "--sql", "UPDATE t SET x=1 WHERE id=1", "--json",
	})
	if code != types.ExitWaitingApproval {
		t.Fatalf("expected exit %d, got %d (stdout=%s)", types.ExitWaitingApproval, code, stdout)
	}
	if len(opened) != 1 || opened[0] != "https://dbctl.example.com/approvals/apr_remote_1" {
		t.Fatalf("expected clean approval URL to open once, got %v", opened)
	}
	var env types.Envelope
	if err := json.Unmarshal([]byte(stdout), &env); err != nil {
		t.Fatalf("unmarshal envelope: %v (raw=%s)", err, stdout)
	}
	if env.Error == nil || env.Error.Context["browser_opened"] != true {
		t.Fatalf("expected browser_opened=true in error.context, got %+v", env.Error)
	}
	if _, hasErr := env.Error.Context["browser_open_error"]; hasErr {
		t.Fatalf("unexpected browser_open_error on success: %+v", env.Error.Context)
	}
	if len(env.Error.NextCommands) == 0 || !strings.Contains(env.Error.NextCommands[0], "op wait op_remote_1") || strings.Contains(env.Error.NextCommands[0], "--timeout") {
		t.Fatalf("expected full-window op wait (without fixed --timeout) in next_commands, got %+v", env.Error.NextCommands)
	}

	// 2. Launcher failure path: surfaces browser_opened=false, browser_open_error, and manual-open hint.
	opened = nil
	openErr = errors.New("exit status 1: LaunchServices unavailable")
	code, stdout, _ = captureExecuteStdout(t, []string{
		"agent-dbctl", "exec", "--db", "app/prod/main", "--wait=false",
		"--reason", "test", "--sql", "UPDATE t SET x=1 WHERE id=1", "--json",
	})
	if code != types.ExitWaitingApproval {
		t.Fatalf("expected exit %d, got %d", types.ExitWaitingApproval, code)
	}
	env = types.Envelope{}
	if err := json.Unmarshal([]byte(stdout), &env); err != nil {
		t.Fatalf("unmarshal failure envelope: %v", err)
	}
	if env.Error.Context["browser_opened"] != false {
		t.Fatalf("expected browser_opened=false on launcher error, got %+v", env.Error.Context)
	}
	if !strings.Contains(env.Error.Context["browser_open_error"].(string), "LaunchServices unavailable") {
		t.Fatalf("expected browser_open_error details, got %+v", env.Error.Context)
	}
	if !strings.Contains(env.Error.Hint, "Could not auto-open browser") {
		t.Fatalf("expected hint to report auto-open failure, got %q", env.Error.Hint)
	}

	// 3. --no-browser suppresses auto-open cleanly.
	opened = nil
	openErr = nil
	code, stdout, _ = captureExecuteStdout(t, []string{
		"agent-dbctl", "exec", "--db", "app/prod/main", "--wait=false", "--no-browser",
		"--reason", "test", "--sql", "UPDATE t SET x=1 WHERE id=1", "--json",
	})
	if code != types.ExitWaitingApproval {
		t.Fatalf("expected exit %d with --no-browser, got %d", types.ExitWaitingApproval, code)
	}
	if len(opened) != 0 {
		t.Fatalf("expected --no-browser to suppress browser open, got %v", opened)
	}
	env = types.Envelope{}
	_ = json.Unmarshal([]byte(stdout), &env)
	if env.Error.Context["browser_opened"] != false {
		t.Fatalf("expected browser_opened=false with --no-browser, got %+v", env.Error.Context)
	}
}

func TestOpWaitAutoSettledAndTransientRetry(t *testing.T) {
	origBackoff := waitRetryBackoffBase
	waitRetryBackoffBase = 5 * time.Millisecond
	t.Cleanup(func() { waitRetryBackoffBase = origBackoff })

	var calls atomic.Int32
	affected := int64(107)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/rpc/v1/ops/op_wait_1/wait" {
			http.NotFound(w, r)
			return
		}
		n := calls.Add(1)
		switch n {
		case 1:
			_ = json.NewEncoder(w).Encode(types.ExecResponse{
				OperationID:     "op_wait_1",
				Status:          types.OpWaitingApproval,
				TargetRef:       "app/prod/main",
				ApprovalExpires: time.Now().UTC().Add(10 * time.Minute).Format(time.RFC3339Nano),
				ErrorCode:       types.ErrCodeWaitingApproval,
			})
		case 2:
			// Simulate transient reverse-proxy 502 blip during background wait.
			http.Error(w, "bad gateway", http.StatusBadGateway)
		default:
			_ = json.NewEncoder(w).Encode(types.ExecResponse{
				OperationID:     "op_wait_1",
				Status:          types.OpSucceeded,
				TargetRef:       "app/prod/main",
				EnvironmentCode: "prod",
				Engine:          "postgres",
				Result: &types.ExecResult{
					Family:       types.FamilySQL,
					AffectedRows: &affected,
					LatencyMs:    42,
				},
			})
		}
	}))
	defer srv.Close()

	t.Setenv(config.EnvConfigHome, t.TempDir())
	t.Setenv(config.EnvEndpoint, srv.URL)
	t.Setenv(config.EnvToken, "adb_live_test_token")
	t.Setenv(config.EnvNoSkillSync, "1")

	code, stdout, _ := captureExecuteStdout(t, []string{"agent-dbctl", "op", "wait", "op_wait_1", "--json"})
	if code != types.ExitSuccess {
		t.Fatalf("expected exit 0 after approval settles, got %d (stdout=%s)", code, stdout)
	}
	if calls.Load() != 3 {
		t.Fatalf("expected 3 chunked wait calls (pending -> 502 retry -> succeeded), got %d", calls.Load())
	}
	if !strings.Contains(stdout, `"status": "succeeded"`) || !strings.Contains(stdout, `"affected_rows": 107`) {
		t.Fatalf("unexpected op wait output: %s", stdout)
	}
}

func TestOpWaitFailsFastOnNonRetryableRPCError(t *testing.T) {
	origBackoff := waitRetryBackoffBase
	waitRetryBackoffBase = 5 * time.Millisecond
	t.Cleanup(func() { waitRetryBackoffBase = origBackoff })

	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusNotFound)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"code":    types.ErrCodeOperationNotFound,
			"message": "operation not found",
		})
	}))
	defer srv.Close()

	t.Setenv(config.EnvConfigHome, t.TempDir())
	t.Setenv(config.EnvEndpoint, srv.URL)
	t.Setenv(config.EnvToken, "adb_live_test_token")
	t.Setenv(config.EnvNoSkillSync, "1")

	code, stdout, _ := captureExecuteStdout(t, []string{"agent-dbctl", "op", "wait", "op_missing", "--json"})
	if code != types.ExitNotFound {
		t.Fatalf("expected exit %d, got %d (stdout=%s)", types.ExitNotFound, code, stdout)
	}
	if calls.Load() != 1 {
		t.Fatalf("expected fail-fast with 1 RPC call on 404 LookupError, got %d", calls.Load())
	}
}

func TestRemoteExecWaitTrueAutoOpensBrowserAndResumes(t *testing.T) {
	var opened []string
	origOpen := openBrowserFn
	openBrowserFn = func(u string) error {
		opened = append(opened, u)
		return nil
	}
	defer func() { openBrowserFn = origOpen }()

	affected := int64(3)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/rpc/v1/exec":
			_ = json.NewEncoder(w).Encode(types.ExecResponse{
				OperationID:     "op_remote_wait",
				Status:          types.OpWaitingApproval,
				TargetRef:       "app/prod/main",
				ApprovalID:      "apr_remote_wait",
				ApprovalURL:     "https://dbctl.example.com/approvals/apr_remote_wait",
				ApprovalExpires: time.Now().UTC().Add(10 * time.Minute).Format(time.RFC3339Nano),
				ErrorCode:       types.ErrCodeWaitingApproval,
			})
		case "/rpc/v1/ops/op_remote_wait/wait":
			if len(opened) != 1 {
				t.Errorf("expected browser to open before entering wait loop, got %v", opened)
			}
			_ = json.NewEncoder(w).Encode(types.ExecResponse{
				OperationID:     "op_remote_wait",
				Status:          types.OpSucceeded,
				TargetRef:       "app/prod/main",
				EnvironmentCode: "prod",
				Engine:          "postgres",
				Result: &types.ExecResult{
					Family:       types.FamilySQL,
					AffectedRows: &affected,
					LatencyMs:    15,
				},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	t.Setenv(config.EnvConfigHome, t.TempDir())
	t.Setenv(config.EnvEndpoint, srv.URL)
	t.Setenv(config.EnvToken, "adb_live_test_token")
	t.Setenv(config.EnvNoSkillSync, "1")
	clearHeadlessCIEnv(t)

	code, stdout, stderr := captureExecuteStdout(t, []string{
		"agent-dbctl", "exec", "--db", "app/prod/main", "--wait=true",
		"--reason", "test", "--sql", "UPDATE t SET x=1", "--json",
	})
	if code != types.ExitSuccess {
		t.Fatalf("expected exit 0 after approval resumes, got %d (stdout=%s stderr=%s)", code, stdout, stderr)
	}
	if !strings.Contains(stdout, `"status": "succeeded"`) || !strings.Contains(stdout, `"affected_rows": 3`) {
		t.Fatalf("unexpected exec --wait=true output: %s", stdout)
	}
	if !strings.Contains(stderr, "https://dbctl.example.com/approvals/apr_remote_wait") {
		t.Fatalf("expected approval URL notice on stderr, got %q", stderr)
	}
}
