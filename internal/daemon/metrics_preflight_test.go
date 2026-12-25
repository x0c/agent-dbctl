package daemon

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/x0c/agent-dbctl/internal/approval"
	"github.com/x0c/agent-dbctl/internal/classify"
	"github.com/x0c/agent-dbctl/internal/config"
	"github.com/x0c/agent-dbctl/internal/driver"
	"github.com/x0c/agent-dbctl/internal/rbac"
	"github.com/x0c/agent-dbctl/internal/types"
)

type spyPreflightDriver struct {
	mu             sync.Mutex
	openConfigs    []driver.ConnectionConfig
	preflightUsers []string
}

func (d *spyPreflightDriver) Metadata() types.DriverMetadata {
	return types.DriverMetadata{
		ID:           "spy-sql",
		Engine:       "spy_sql",
		DisplayName:  "Spy SQL",
		Family:       types.FamilySQL,
		Tier:         "builtin",
		Version:      "1.0.0",
		Capabilities: []string{"ping", "preflight", "execute"},
		Verified:     true,
	}
}

func (d *spyPreflightDriver) Classify(_ context.Context, raw string) (types.Classification, error) {
	return classify.Classify("postgres", raw), nil
}

func (d *spyPreflightDriver) Open(_ context.Context, cfg driver.ConnectionConfig) (driver.Conn, error) {
	d.mu.Lock()
	d.openConfigs = append(d.openConfigs, cfg)
	d.mu.Unlock()
	return &spyPreflightConn{drv: d, cfg: cfg}, nil
}

type spyPreflightConn struct {
	drv *spyPreflightDriver
	cfg driver.ConnectionConfig
}

func (c *spyPreflightConn) Ping(context.Context) (types.PingResult, error) {
	return types.PingResult{Engine: "spy_sql", Reachable: true}, nil
}
func (c *spyPreflightConn) ListDatabases(context.Context) ([]string, error) { return []string{"main"}, nil }
func (c *spyPreflightConn) Preflight(_ context.Context, raw string, _ driver.PreflightOpts) (*types.PreflightReport, error) {
	c.drv.mu.Lock()
	c.drv.preflightUsers = append(c.drv.preflightUsers, c.cfg.Credential.Username)
	c.drv.mu.Unlock()
	if strings.HasPrefix(strings.ToUpper(strings.TrimSpace(raw)), "UPDATE") && c.cfg.Credential.Username != "rw_user" {
		return &types.PreflightReport{
			Supported: true,
			Warnings:  []string{"EXPLAIN failed: ERROR: permission denied for table coverage_window (SQLSTATE 42501)"},
		}, nil
	}
	return &types.PreflightReport{
		Supported:     true,
		EstimatedRows: 1,
		PlanSummary:   "Top node: ModifyTable, estimated rows: 1, full_scan: false",
	}, nil
}
func (c *spyPreflightConn) Execute(context.Context, string, driver.ExecOpts) (*types.ExecResult, error) {
	return &types.ExecResult{Family: types.FamilySQL}, nil
}
func (c *spyPreflightConn) CancelAndDiscard() error { return nil }
func (c *spyPreflightConn) Close() error            { return nil }

func TestWritePreflightUsesRWCredentialWithReadOnlySession(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	t.Setenv(config.EnvConfigHome, tmp)
	t.Setenv(config.EnvSecretBackend, "file")
	t.Setenv(config.EnvNoBrowser, "1")

	paths, err := config.ResolvePaths("test-write-pf")
	if err != nil {
		t.Fatal(err)
	}
	svc, err := NewService(ctx, paths, "test", "abc")
	if err != nil {
		t.Fatal(err)
	}
	defer svc.Shutdown()
	svc.SetWebURL("http://127.0.0.1:18080")

	spy := &spyPreflightDriver{}
	svc.drivers.Register(spy)

	sys, err := svc.store.UpsertSystem(ctx, "test", types.System{Slug: "alpha", Name: "Alpha"})
	if err != nil {
		t.Fatal(err)
	}
	roCred, err := svc.store.UpsertCredentialProfile(ctx, "test", types.CredentialProfile{
		Name: "alpha-ro", Kind: types.CredKeychain, AccessLevel: types.AccessReadOnly, Username: "ro_user",
	})
	if err != nil {
		t.Fatal(err)
	}
	rwCred, err := svc.store.UpsertCredentialProfile(ctx, "test", types.CredentialProfile{
		Name: "alpha-rw", Kind: types.CredKeychain, AccessLevel: types.AccessReadWrite, Username: "rw_user",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.secrets.Put(ctx, "cred:"+roCred.ID, "ro-secret"); err != nil {
		t.Fatal(err)
	}
	if err := svc.secrets.Put(ctx, "cred:"+rwCred.ID, "rw-secret"); err != nil {
		t.Fatal(err)
	}
	inst, err := svc.store.UpsertInstance(ctx, "test", types.Instance{
		Name: "alpha-pg", Engine: "spy_sql", Host: "127.0.0.1", Port: 5432, Role: types.RolePrimary,
	})
	if err != nil {
		t.Fatal(err)
	}
	_, err = svc.store.UpsertTarget(ctx, "test", types.Target{
		Ref: "alpha/prod/main", OwnerSystemID: sys.ID, EnvironmentCode: "prod",
		InstanceID: inst.ID, DatabaseName: "alpha",
		ROCredentialID: roCred.ID, RWCredentialID: rwCred.ID, Status: types.TargetActive,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Write preflight must use RWCredential while still enforcing ReadOnly=true.
	resp, err := svc.Execute(ctx, types.ExecRequest{
		TargetRefOrAlias: "alpha/prod/main",
		Query:            "UPDATE coverage_window SET status = 'FINALIZED' WHERE id = 1",
		Reason:           "test write preflight",
		Preflight:        true,
	})
	if err != nil {
		t.Fatalf("write preflight failed: %v", err)
	}
	if resp.Preflight == nil || len(resp.Preflight.Warnings) != 0 {
		t.Fatalf("expected clean write preflight without permission warnings, got %+v", resp.Preflight)
	}
	if len(spy.openConfigs) != 1 {
		t.Fatalf("expected 1 driver open, got %d", len(spy.openConfigs))
	}
	if spy.openConfigs[0].Credential.Username != "rw_user" || !spy.openConfigs[0].ReadOnly {
		t.Fatalf("expected rw_user with ReadOnly=true, got user=%q readOnly=%v", spy.openConfigs[0].Credential.Username, spy.openConfigs[0].ReadOnly)
	}

	// Read preflight must still use ROCredential with ReadOnly=true.
	spy.openConfigs = nil
	_, err = svc.Execute(ctx, types.ExecRequest{
		TargetRefOrAlias: "alpha/prod/main",
		Query:            "SELECT 1 FROM coverage_window WHERE id = 1 LIMIT 1",
		Preflight:        true,
	})
	if err != nil {
		t.Fatalf("read preflight failed: %v", err)
	}
	if len(spy.openConfigs) != 1 || spy.openConfigs[0].Credential.Username != "ro_user" || !spy.openConfigs[0].ReadOnly {
		t.Fatalf("expected ro_user with ReadOnly=true for read preflight, got %+v", spy.openConfigs)
	}

	// Server mode with ReadOnlyForced token must never use RWCredential even for write preflight.
	spy.openConfigs = nil
	spy.preflightUsers = nil
	svc.mode = types.ModeServer
	roPrincipal := types.Principal{
		Kind:           types.PrincipalAgentToken,
		ID:             "tok_ro",
		Subject:        "agent:test:ro",
		ReadOnlyForced: true,
		RoleCeiling:    types.RoleDeveloper,
		Roles: []types.RoleBinding{
			{Role: types.RoleDeveloper, ScopeType: types.ScopeGlobal},
		},
	}
	roResp, err := svc.Execute(rbac.WithPrincipal(ctx, roPrincipal), types.ExecRequest{
		TargetRefOrAlias: "alpha/prod/main",
		Query:            "UPDATE coverage_window SET status = 'FINALIZED' WHERE id = 1",
		Preflight:        true,
	})
	if err != nil {
		t.Fatalf("read-only token preflight failed: %v", err)
	}
	if len(spy.preflightUsers) != 1 || spy.preflightUsers[0] != "ro_user" {
		t.Fatalf("expected ReadOnlyForced principal preflight to run on ro_user, got %v (opens=%+v)", spy.preflightUsers, spy.openConfigs)
	}
	if roResp.Evaluation.Decision != types.DecisionDeny || roResp.Evaluation.DenyCode != types.ErrCodeForbidden {
		t.Fatalf("expected ReadOnlyForced write preflight decision=deny/forbidden, got decision=%q code=%q", roResp.Evaluation.Decision, roResp.Evaluation.DenyCode)
	}
}

func TestServerMetricsAndHeadlessApprovalURL(t *testing.T) {
	m := NewServerMetrics("v0.5.3", "abc1234")
	m.RecordHTTP("full", http.MethodGet, http.StatusOK)
	m.RecordHTTP("approval_only", http.MethodPost, http.StatusInternalServerError)
	m.RecordPreflight("alphaforge/prod/postgres", "prod", "postgres", "error")
	m.RecordApproval("alphaforge/prod/postgres", "prod", "expired")
	m.RecordNotification("ntfy", errors.New("timeout"))
	m.SetTargetProbe("alphaforge/prod/postgres", "prod", "postgres", true, 42)

	svc := &Service{metrics: m}
	rec := httptest.NewRecorder()
	NewMetricsHandler(svc).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on /metrics, got %d", rec.Code)
	}
	body := rec.Body.String()
	for _, want := range []string{
		`agent_dbctl_info{version="v0.5.3",commit="abc1234"} 1`,
		`agent_dbctl_http_requests_total{surface="approval_only",method="POST",status_class="5xx"} 1`,
		`agent_dbctl_preflight_total{target="alphaforge/prod/postgres",env="prod",engine="postgres",outcome="error"} 1`,
		`agent_dbctl_approvals_total{target="alphaforge/prod/postgres",env="prod",outcome="expired"} 1`,
		`agent_dbctl_notifications_total{channel="ntfy",outcome="error"} 1`,
		`agent_dbctl_target_probe_up{target="alphaforge/prod/postgres",env="prod",engine="postgres"} 1`,
		`agent_dbctl_approvals_pending 0`,
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("expected /metrics to contain %q, got:\n%s", want, body)
		}
	}

	lw := approval.NewLocalWebProvider(nil)
	lw.SetHeadless(true)
	lw.SetBaseURL("https://dbctl.caozc.com")
	res, err := lw.Submit(context.Background(), approval.SubmissionRequest{
		ApprovalID:   "apr_clean_1",
		OneTimeToken: "secret-tok",
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.ExternalTicketURL != "https://dbctl.caozc.com/approvals/apr_clean_1" {
		t.Fatalf("expected headless local-web to omit ?token=, got %q", res.ExternalTicketURL)
	}
}
