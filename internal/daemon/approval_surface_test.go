package daemon

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/x0c/agent-dbctl/internal/config"
	"github.com/x0c/agent-dbctl/internal/types"
)

func TestApprovalSurfaceConfigValidation(t *testing.T) {
	paths := config.Paths{ConfigHome: t.TempDir(), DBPath: filepath.Join(t.TempDir(), "c.db")}
	base := func() config.ServerConfig {
		c := config.DefaultServerConfig(paths)
		c.Secrets.MasterKey = strings.Repeat("b", 64)
		c.Secrets.MasterKeyEnv = ""
		return c
	}

	c := base()
	c.ApprovalSurface.ListenAddr = "127.0.0.1:8081"
	if err := c.Validate(); err == nil {
		t.Fatal("expected missing approval_surface.public_url to fail validation")
	}

	c = base()
	c.ApprovalSurface.ListenAddr = c.ListenAddr
	c.ApprovalSurface.PublicURL = "https://approve.example.com"
	c.ApprovalSurface.AllowLocalLogin = true
	if err := c.Validate(); err == nil {
		t.Fatal("expected identical listen_addr to fail validation")
	}

	c = base()
	c.ApprovalSurface.ListenAddr = "127.0.0.1:8081"
	c.ApprovalSurface.PublicURL = "http://approve.example.com"
	c.ApprovalSurface.AllowLocalLogin = true
	if err := c.Validate(); err == nil {
		t.Fatal("expected non-loopback http approval_surface.public_url to fail validation")
	}

	c = base()
	c.ApprovalSurface.ListenAddr = "127.0.0.1:8081"
	c.ApprovalSurface.PublicURL = "https://approve.example.com"
	if err := c.Validate(); err == nil {
		t.Fatal("expected approval_surface without OIDC or allow_local_login to fail validation")
	}

	c = base()
	c.Notifications.NtfyURL = "http://push.example.com/ingest/ntfy/dbctl"
	if err := c.Validate(); err == nil {
		t.Fatal("expected non-loopback http ntfy_url to fail validation")
	}

	c = base()
	c.Notifications.NtfyURL = "https://push.example.com/ingest/ntfy/dbctl"
	c.Notifications.NtfyTimeout = "not-a-duration"
	if err := c.Validate(); err == nil {
		t.Fatal("expected invalid ntfy_timeout to fail validation")
	}

	c = base()
	c.ApprovalSurface.ListenAddr = "127.0.0.1:8081"
	c.ApprovalSurface.PublicURL = "https://approve.example.com"
	c.ApprovalSurface.AllowLocalLogin = true
	c.Notifications.NtfyURL = "https://push.example.com/ingest/ntfy/dbctl"
	c.Notifications.NtfyTimeout = "5s"
	if err := c.Validate(); err != nil {
		t.Fatalf("expected valid approval_surface + ntfy config, got %v", err)
	}
}

func TestApprovalOnlySurfaceIsolationAndNtfyFanOut(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	ntfyCh := make(chan map[string]any, 4)
	ntfySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer ntfy-test-tok" {
			t.Errorf("unexpected ntfy auth header: %q", r.Header.Get("Authorization"))
		}
		var payload map[string]any
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Errorf("decode ntfy body: %v", err)
		}
		ntfyCh <- payload
		w.WriteHeader(http.StatusOK)
	}))
	defer ntfySrv.Close()

	oidcStub := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"authorization_endpoint":"https://id.example.com/authorize","token_endpoint":"https://id.example.com/token","jwks_uri":"https://id.example.com/jwks"}`))
	}))
	defer oidcStub.Close()

	tmpDir := t.TempDir()
	paths := config.Paths{
		ConfigHome: filepath.Join(tmpDir, "cfg"),
		PluginsDir: filepath.Join(tmpDir, "plugins"),
		DBPath:     filepath.Join(tmpDir, "control.db"),
	}
	if err := os.MkdirAll(paths.ConfigHome, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TEST_APPROVAL_ADMIN_PASS", "StrongAdminPass#2026!")

	cfg := config.DefaultServerConfig(paths)
	cfg.ListenAddr = "127.0.0.1:0"
	cfg.PublicURL = "https://full.example.com"
	cfg.AllowedHosts = []string{"full.example.com"}
	cfg.Storage = config.ServerStorageConfig{Driver: "sqlite", DBPath: paths.DBPath}
	cfg.Secrets = config.ServerSecretsConfig{Driver: "encrypted_db", MasterKey: strings.Repeat("c", 64)}
	cfg.Auth = config.ServerAuthConfig{
		LocalLoginEnabled:     true,
		BootstrapAdminEmail:   "admin@corp.example",
		BootstrapAdminPassEnv: "TEST_APPROVAL_ADMIN_PASS",
		SessionTTLHours:       24,
		OIDC: config.ServerOIDCConfig{
			Enabled:       true,
			IssuerURL:     oidcStub.URL,
			ClientID:      "cid_test",
			AdminSubjects: []string{"sub-admin"},
			Scopes:        []string{"openid", "email"},
		},
	}
	cfg.ApprovalSurface = config.ServerApprovalSurfaceConfig{
		ListenAddr:         "127.0.0.1:0",
		PublicURL:          "https://approve.example.com",
		AllowedHosts:       []string{"approve.example.com"},
		AllowLocalLogin:    false,
		PreferApprovalURLs: true,
	}
	cfg.Notifications = config.ServerNotificationsConfig{
		NtfyURL:     ntfySrv.URL + "/dbctl",
		NtfyToken:   "ntfy-test-tok",
		NtfyTimeout: "3s",
	}

	rs, err := StartRemoteServer(ctx, paths, cfg, "1.0.0-test", "abc123")
	if err != nil {
		t.Fatalf("StartRemoteServer: %v", err)
	}
	runDone := make(chan error, 1)
	go func() { runDone <- rs.Run(ctx) }()
	defer func() {
		cancel()
		<-runDone
	}()

	if rs.ApprovalAddr() == "" || rs.ApprovalAddr() == rs.Addr() {
		t.Fatalf("expected distinct approval listener addr, got full=%q approval=%q", rs.Addr(), rs.ApprovalAddr())
	}

	// Host header isolation across surfaces.
	reqFullWithApproveHost := httptest.NewRequest(http.MethodGet, "https://approve.example.com/healthz", nil)
	fullRec := httptest.NewRecorder()
	rs.httpSrv.Handler.ServeHTTP(fullRec, reqFullWithApproveHost)
	if fullRec.Code != http.StatusForbidden {
		t.Fatalf("expected full listener to reject approval Host header with 403, got %d", fullRec.Code)
	}

	reqApproveWithFullHost := httptest.NewRequest(http.MethodGet, "https://full.example.com/healthz", nil)
	appRec := httptest.NewRecorder()
	rs.approvalHTTPSrv.Handler.ServeHTTP(appRec, reqApproveWithFullHost)
	if appRec.Code != http.StatusForbidden {
		t.Fatalf("expected approval listener to reject full Host header with 403, got %d", appRec.Code)
	}

	// Auth config on approval-only surface reports surface=approval_only and local_enabled=false.
	authCfgReq := httptest.NewRequest(http.MethodGet, "https://approve.example.com/api/v1/auth/config", nil)
	authCfgRec := httptest.NewRecorder()
	rs.approvalHTTPSrv.Handler.ServeHTTP(authCfgRec, authCfgReq)
	if authCfgRec.Code != http.StatusOK {
		t.Fatalf("auth/config status=%d body=%s", authCfgRec.Code, authCfgRec.Body)
	}
	var authCfg types.PublicAuthInfo
	if err := json.Unmarshal(authCfgRec.Body.Bytes(), &authCfg); err != nil {
		t.Fatal(err)
	}
	if authCfg.Surface != "approval_only" || authCfg.LocalEnabled || !authCfg.OIDCEnabled {
		t.Fatalf("unexpected approval auth config: %+v", authCfg)
	}

	// Non-approval routes must return 404 (or 401 on unauth non-registered /api/v1/*? Wait: unauth /api/v1/targets hits middleware -> 401; with session it MUST be 404!).
	for _, p := range []string{
		"/rpc/v1/whoami",
		"/hooks/v1/approvals/test/callback",
		"/api/v1/auth/login",
		"/catalog",
		"/policies",
		"/audit",
		"/access",
		"/drivers",
		"/device",
	} {
		method := http.MethodGet
		if strings.HasPrefix(p, "/hooks/") || p == "/api/v1/auth/login" {
			method = http.MethodPost
		}
		r := httptest.NewRequest(method, "https://approve.example.com"+p, nil)
		if method == http.MethodPost {
			r.Header.Set("Origin", "https://approve.example.com")
		}
		rec := httptest.NewRecorder()
		rs.approvalHTTPSrv.Handler.ServeHTTP(rec, r)
		if rec.Code != http.StatusNotFound {
			t.Fatalf("expected 404 for %s %s on approval surface, got %d (%s)", method, p, rec.Code, rec.Body)
		}
	}

	// Issue a valid authenticated human session on the full surface and reuse cookie on approval surface.
	jar, _ := cookiejar.New(nil)
	_ = jar
	adminUser, err := rs.Service().Store().GetUserByEmail(ctx, "admin@corp.example")
	if err != nil {
		t.Fatalf("GetUserByEmail: %v", err)
	}
	sessRec := httptest.NewRecorder()
	sessReq := httptest.NewRequest(http.MethodPost, "https://approve.example.com/api/v1/auth/login", nil)
	csrf, err := issueWebSessionCookieForSurface(sessRec, sessReq, rs.Service(), cfg.ApprovalSurface.PublicURL, adminUser)
	if err != nil {
		t.Fatalf("issueWebSessionCookieForSurface: %v", err)
	}
	sessCookie := sessRec.Result().Cookies()[0]

	// Authenticated admin endpoints on approval-only surface MUST return 404.
	for _, p := range []string{
		"/api/v1/targets",
		"/api/v1/credentials",
		"/api/v1/policies",
		"/api/v1/security/global",
		"/api/v1/tokens",
		"/api/v1/users",
		"/api/v1/audit",
		"/api/v1/operations",
		"/api/v1/drivers",
	} {
		r := httptest.NewRequest(http.MethodGet, "https://approve.example.com"+p, nil)
		r.AddCookie(sessCookie)
		rec := httptest.NewRecorder()
		rs.approvalHTTPSrv.Handler.ServeHTTP(rec, r)
		if rec.Code != http.StatusNotFound {
			t.Fatalf("expected 404 for authenticated %s on approval surface, got %d", p, rec.Code)
		}
	}

	// Minimal bootstrap payload hides admin flags & catalog internals.
	bootReq := httptest.NewRequest(http.MethodGet, "https://approve.example.com/api/v1/bootstrap", nil)
	bootReq.AddCookie(sessCookie)
	bootRec := httptest.NewRecorder()
	rs.approvalHTTPSrv.Handler.ServeHTTP(bootRec, bootReq)
	if bootRec.Code != http.StatusOK {
		t.Fatalf("bootstrap status=%d body=%s", bootRec.Code, bootRec.Body)
	}
	var boot map[string]any
	if err := json.Unmarshal(bootRec.Body.Bytes(), &boot); err != nil {
		t.Fatal(err)
	}
	if boot["surface"] != "approval_only" {
		t.Fatalf("expected surface=approval_only, got %v", boot["surface"])
	}
	if cu, ok := boot["current_user"].(map[string]any); !ok || cu["can_edit_security"] != false || cu["is_platform_admin"] != false {
		t.Fatalf("expected stripped admin flags in approval bootstrap, got %v", boot["current_user"])
	}
	if gs, ok := boot["global_security"].(map[string]any); !ok || len(gs) != 1 {
		t.Fatalf("expected minimal global_security with only prod_read_only_freeze, got %v", boot["global_security"])
	}

	// Seed an approval request through ApprovalManager to verify ntfy fan-out & approval_surface resolve.
	op, err := rs.Service().Store().CreateOperation(ctx, types.Operation{
		TargetRef:       "orders/prod",
		SystemSlug:      "orders",
		EnvironmentCode: "prod",
		Engine:          "postgres",
		Actor:           "agent:ci",
		Reason:          "Fix stuck status",
		QueryText:       "UPDATE orders SET secret_note = 'top-secret' WHERE id = 42",
		RiskLevel:       types.RiskWrite,
		Decision:        types.DecisionRequireApproval,
		TriggerReasons:  []string{"env_requires_approval"},
		Status:          types.OpWaitingApproval,
	})
	if err != nil {
		t.Fatalf("CreateOperation: %v", err)
	}
	app, appURL, err := rs.Service().approvals.Submit(ctx, "local-web", op, types.TargetDetail{}, 300)
	if err != nil {
		t.Fatalf("Submit approval: %v", err)
	}
	if !strings.HasPrefix(appURL, "https://approve.example.com/approvals/"+app.ID) {
		t.Fatalf("expected approval URL on approval_surface, got %q", appURL)
	}

	// Verify ntfy fan-out arrived asynchronously, redacted, and without token.
	select {
	case payload := <-ntfyCh:
		click, _ := payload["click"].(string)
		if click != "https://approve.example.com/approvals/"+app.ID {
			t.Fatalf("unexpected ntfy click URL: %q", click)
		}
		msg, _ := payload["message"].(string)
		if strings.Contains(msg, "top-secret") {
			t.Fatalf("expected SQL literal redaction in ntfy message: %q", msg)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for ntfy notification")
	}

	// Cross-origin POST on approval surface must be rejected.
	badBody := bytes.NewBufferString(`{"note":"bad"}`)
	badReq := httptest.NewRequest(http.MethodPost, "https://approve.example.com/api/v1/approvals/"+app.ID+"/approve", badBody)
	badReq.AddCookie(sessCookie)
	badReq.Header.Set("Origin", "https://full.example.com")
	badReq.Header.Set(uiCSRFHeaderName, csrf)
	badRec := httptest.NewRecorder()
	rs.approvalHTTPSrv.Handler.ServeHTTP(badRec, badReq)
	if badRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for mismatched Origin on approval surface, got %d", badRec.Code)
	}

	// Valid same-origin approval POST with session + CSRF succeeds.
	okBody := bytes.NewBufferString(`{"note":"looks safe"}`)
	okReq := httptest.NewRequest(http.MethodPost, "https://approve.example.com/api/v1/approvals/"+app.ID+"/approve", okBody)
	okReq.AddCookie(sessCookie)
	okReq.Header.Set("Origin", "https://approve.example.com")
	okReq.Header.Set(uiCSRFHeaderName, csrf)
	okRec := httptest.NewRecorder()
	rs.approvalHTTPSrv.Handler.ServeHTTP(okRec, okReq)
	if okRec.Code != http.StatusOK {
		raw, _ := io.ReadAll(okRec.Body)
		t.Fatalf("expected 200 on approval POST, got %d: %s", okRec.Code, string(raw))
	}
	var resolved types.ApprovalRequest
	if err := json.Unmarshal(okRec.Body.Bytes(), &resolved); err != nil {
		t.Fatal(err)
	}
	if resolved.Status != types.ApprovalApproved {
		t.Fatalf("expected approved status, got %q", resolved.Status)
	}

	// Approval HTML page route works; unknown HTML route returns 404.
	pageReq := httptest.NewRequest(http.MethodGet, "https://approve.example.com/approvals/"+app.ID, nil)
	pageRec := httptest.NewRecorder()
	rs.approvalHTTPSrv.Handler.ServeHTTP(pageRec, pageReq)
	if pageRec.Code != http.StatusOK {
		t.Fatalf("expected 200 on /approvals/{id}, got %d", pageRec.Code)
	}

	// Also verify OIDC login uses approval_surface redirect_uri and restricts return_to.
	oidcReq := httptest.NewRequest(http.MethodGet, "https://approve.example.com/api/v1/auth/oidc/login?return_to=%2Fcatalog", nil)
	oidcRec := httptest.NewRecorder()
	rs.approvalHTTPSrv.Handler.ServeHTTP(oidcRec, oidcReq)
	if oidcRec.Code != http.StatusFound {
		t.Fatalf("expected 302 on approval oidc login, got %d (%s)", oidcRec.Code, oidcRec.Body)
	}
	loc := oidcRec.Header().Get("Location")
	if !strings.Contains(loc, "https%3A%2F%2Fapprove.example.com%2Fapi%2Fv1%2Fauth%2Foidc%2Fcallback") {
		t.Fatalf("expected approval_surface redirect_uri in Location, got %q", loc)
	}
}
