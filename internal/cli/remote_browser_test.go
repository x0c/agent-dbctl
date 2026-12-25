package cli

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"

	"github.com/x0c/agent-dbctl/internal/config"
	"github.com/x0c/agent-dbctl/internal/types"
)

func TestResolveAutoOpenApprovalURL(t *testing.T) {
	t.Setenv(config.EnvNoBrowser, "")
	t.Setenv("CI", "")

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
	t.Setenv(config.EnvNoBrowser, "")
	t.Setenv("CI", "")

	var opened []string
	origOpen := openBrowserFn
	openBrowserFn = func(u string) error {
		opened = append(opened, u)
		return nil
	}
	defer func() { openBrowserFn = origOpen }()

	origArgs := os.Args
	defer func() { os.Args = origArgs }()

	os.Args = []string{"agent-dbctl", "exec", "--db", "app/prod/main", "--wait=false", "--reason", "test", "--sql", "UPDATE t SET x=1 WHERE id=1", "--json"}
	code := Execute("test", "abc1234")
	if code != types.ExitWaitingApproval {
		t.Fatalf("expected exit %d, got %d", types.ExitWaitingApproval, code)
	}
	if len(opened) != 1 || opened[0] != "https://dbctl.example.com/approvals/apr_remote_1" {
		t.Fatalf("expected clean approval URL to open once, got %v", opened)
	}

	// Verify --no-browser suppresses auto-open.
	opened = nil
	os.Args = []string{"agent-dbctl", "exec", "--db", "app/prod/main", "--wait=false", "--no-browser", "--reason", "test", "--sql", "UPDATE t SET x=1 WHERE id=1", "--json"}
	code = Execute("test", "abc1234")
	if code != types.ExitWaitingApproval {
		t.Fatalf("expected exit %d with --no-browser, got %d", types.ExitWaitingApproval, code)
	}
	if len(opened) != 0 {
		t.Fatalf("expected --no-browser to suppress browser open, got %v", opened)
	}
}
