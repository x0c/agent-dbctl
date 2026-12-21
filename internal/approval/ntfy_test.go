package approval

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/x0c/agent-dbctl/internal/types"
)

func TestValidateNtfyURL(t *testing.T) {
	if _, err := ValidateNtfyURL("http://ntfy.example.com/topic"); err == nil {
		t.Fatal("expected remote http URL to be rejected")
	}
	if _, err := ValidateNtfyURL("https://ntfy.example.com/topic"); err != nil {
		t.Fatalf("expected https URL to pass, got %v", err)
	}
	if _, err := ValidateNtfyURL("http://127.0.0.1:8089/topic"); err != nil {
		t.Fatalf("expected loopback http URL to pass, got %v", err)
	}
	if _, err := ValidateNtfyURL("ftp://ntfy.example.com/topic"); err == nil {
		t.Fatal("expected ftp URL to be rejected")
	}
}

func TestNtfyNotifierRedactsAndStripsToken(t *testing.T) {
	var gotAuth string
	var gotContentType string
	var gotPayload map[string]any

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		gotContentType = r.Header.Get("Content-Type")
		if err := json.NewDecoder(r.Body).Decode(&gotPayload); err != nil {
			t.Errorf("decode body: %v", err)
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	n, err := NewNtfyNotifier(NtfyConfig{
		EndpointURL: srv.URL + "/dbctl",
		BearerToken: "test-bearer-token",
		Timeout:     3 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewNtfyNotifier: %v", err)
	}

	req := SubmissionRequest{
		ApprovalID: "apr_123",
		Operation: types.Operation{
			TargetRef:       "orders/prod",
			EnvironmentCode: "prod",
			Actor:           "agent:bot",
			Reason:          "Backfill stuck rows",
			RiskLevel:       types.RiskWrite,
			TriggerReasons:  []string{"env_requires_approval"},
			QueryText:       "UPDATE users SET password = 'super-secret-value' WHERE email = 'alice@example.com'",
			MatchedRules: []types.MatchedRule{
				{ConfirmTitle: "Sensitive User Update"},
			},
		},
	}

	err = n.NotifyRequested(context.Background(), req, "https://approve.example.com/approvals/apr_123?token=one-time-secret")
	if err != nil {
		t.Fatalf("NotifyRequested: %v", err)
	}
	if gotAuth != "Bearer test-bearer-token" {
		t.Fatalf("unexpected Authorization header: %q", gotAuth)
	}
	if gotContentType != "application/json" {
		t.Fatalf("unexpected Content-Type: %q", gotContentType)
	}
	title, _ := gotPayload["title"].(string)
	if !strings.Contains(title, "orders/prod") || !strings.Contains(title, "prod") || !strings.Contains(title, "Sensitive User Update") {
		t.Fatalf("unexpected title: %q", title)
	}
	msg, _ := gotPayload["message"].(string)
	if strings.Contains(msg, "super-secret-value") || strings.Contains(msg, "alice@example.com") {
		t.Fatalf("expected SQL literals to be redacted in message: %q", msg)
	}
	if !strings.Contains(msg, "Backfill stuck rows") || !strings.Contains(msg, "agent:bot") {
		t.Fatalf("expected reason and actor in message: %q", msg)
	}
	click, _ := gotPayload["click"].(string)
	if click != "https://approve.example.com/approvals/apr_123" {
		t.Fatalf("expected sanitized click URL without token, got %q", click)
	}
	prio, _ := gotPayload["priority"].(float64)
	if prio != 5 {
		t.Fatalf("expected priority 5 for prod, got %v", prio)
	}
}

func TestNtfyNotifierHandlesErrors(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "downstream unavailable", http.StatusBadGateway)
	}))
	defer srv.Close()

	n, err := NewNtfyNotifier(NtfyConfig{EndpointURL: srv.URL, Timeout: time.Second})
	if err != nil {
		t.Fatalf("NewNtfyNotifier: %v", err)
	}
	if err := n.NotifyRequested(context.Background(), SubmissionRequest{ApprovalID: "apr_1"}, ""); err == nil {
		t.Fatal("expected HTTP 502 to return error")
	}
	if err := n.NotifyResolved(context.Background(), types.ApprovalRequest{}); err != nil {
		t.Fatalf("expected NotifyResolved to be no-op, got %v", err)
	}
}
