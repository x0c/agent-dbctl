package daemon_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/x0c/agent-dbctl/internal/daemon"
)

func TestWebAPIAddDatabaseEndpoint(t *testing.T) {
	srv, _ := setupIsolatedServer(t)
	handler := daemon.NewWebHandler(srv.Service())
	cookie, csrf := issueTestWebSession(t, handler)

	dbFile := filepath.Join(t.TempDir(), "web-add.sqlite")
	if err := os.WriteFile(dbFile, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	payload := fmt.Sprintf(`{"engine":"sqlite","host":%q,"system":"checkout","env":"dev","alias":"checkout-dev","test":true}`, dbFile)
	req := newAuthedWebPOST("/api/v1/db/add", strings.NewReader(payload), cookie, csrf)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /api/v1/db/add HTTP %d: %s", rec.Code, rec.Body.String())
	}
	var res daemon.DBAddResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &res); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if res.Status != "created" || res.Target.System != "checkout" || res.Ping == nil || !res.Ping.Reachable {
		t.Fatalf("unexpected /api/v1/db/add response: %+v", res)
	}
	// Verify Web UI onboarding does not bind daemon's CWD into System.WorkspacePaths.
	sys, err := srv.Service().Store().ResolveSystem(context.Background(), "checkout")
	if err != nil || len(sys.WorkspacePaths) != 0 {
		t.Fatalf("expected empty workspace_paths from Web UI db add, got %+v err=%v", sys, err)
	}
}

func TestWebAPIUpdateDatabaseUnifiedEndpoint(t *testing.T) {
	srv, _ := setupIsolatedServer(t)
	handler := daemon.NewWebHandler(srv.Service())
	cookie, csrf := issueTestWebSession(t, handler)
	ctx := context.Background()

	// 1. Add a postgres target and verify exclusive edit updates instance + credential in place.
	addPayload := `{"engine":"postgres","host":"127.0.0.1","port":5432,"database":"orders","system":"alphaforge","env":"prod","alias":"pg-orig","user":"ro_user","secret_value":"oldpass","secret_provided":true,"access_level":"read_only"}`
	req := newAuthedWebPOST("/api/v1/db/add", strings.NewReader(addPayload), cookie, csrf)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /api/v1/db/add HTTP %d: %s", rec.Code, rec.Body.String())
	}

	before, err := srv.Service().ResolveTarget(ctx, "alphaforge/prod/orders", "")
	if err != nil {
		t.Fatalf("resolve created target: %v", err)
	}
	origInstID := before.Instance.ID
	origCredID := before.ROCredential.ID

	updatePayload := `{"ref":"alphaforge/prod/orders-v2","alias":"pg-v2","description":"Updated prod db","status":"maintenance","system":"alphaforge","env":"prod","database":"orders_v2","engine":"postgres","host":"127.0.0.1","port":5433,"network":"","tls_mode":"disable","connection_edited":true,"credential_mode":"inline","user":"rw_user","access_level":"read_write","secret_value":"newpass","secret_provided":true}`
	putReq := httptest.NewRequest(http.MethodPut, "/api/v1/targets/"+before.Target.ID, strings.NewReader(updatePayload))
	putReq.Host = "127.0.0.1"
	putReq.Header.Set("Origin", "http://127.0.0.1")
	putReq.Header.Set("Content-Type", "application/json")
	putReq.Header.Set("X-Agent-DBCTL-CSRF", csrf)
	putReq.AddCookie(cookie)
	putRec := httptest.NewRecorder()
	handler.ServeHTTP(putRec, putReq)
	if putRec.Code != http.StatusOK {
		t.Fatalf("PUT /api/v1/targets/{id} HTTP %d: %s", putRec.Code, putRec.Body.String())
	}

	after, err := srv.Service().ResolveTarget(ctx, "alphaforge/prod/orders-v2", "")
	if err != nil {
		t.Fatalf("resolve updated target: %v", err)
	}
	if after.Target.ID != before.Target.ID {
		t.Fatalf("expected target ID preserved: got %q want %q", after.Target.ID, before.Target.ID)
	}
	if after.Instance.ID != origInstID || after.Instance.Port != 5433 || after.Instance.TLSMode != "disable" {
		t.Fatalf("expected exclusive instance updated in place, got %+v", after.Instance)
	}
	if after.Target.ROCredentialID != "" || after.Target.RWCredentialID != origCredID {
		t.Fatalf("expected access_level change to move exclusive credential to RW slot, got ro=%q rw=%q", after.Target.ROCredentialID, after.Target.RWCredentialID)
	}
	if after.RWCredential == nil || after.RWCredential.Username != "rw_user" || after.RWCredential.AccessLevel != "read_write" {
		t.Fatalf("unexpected updated rw credential: %+v", after.RWCredential)
	}
	if after.Target.Alias != "pg-v2" || after.Target.Status != "maintenance" || after.Target.Description != "Updated prod db" {
		t.Fatalf("unexpected updated target metadata: %+v", after.Target)
	}

	// 2. Add a second target sharing the same instance, then edit target 1's port and verify target 2 stays on 5433.
	addSecond := `{"engine":"postgres","host":"127.0.0.1","port":5433,"database":"analytics","system":"alphaforge","env":"prod","user":"ana_ro","access_level":"read_only"}`
	req2 := newAuthedWebPOST("/api/v1/db/add", strings.NewReader(addSecond), cookie, csrf)
	rec2 := httptest.NewRecorder()
	handler.ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusOK {
		t.Fatalf("second db/add HTTP %d: %s", rec2.Code, rec2.Body.String())
	}
	secondBefore, err := srv.Service().ResolveTarget(ctx, "alphaforge/prod/analytics", "")
	if err != nil {
		t.Fatalf("resolve second target: %v", err)
	}
	if secondBefore.Instance.ID != origInstID {
		t.Fatalf("expected second target to share instance %q, got %q", origInstID, secondBefore.Instance.ID)
	}

	forkPayload := `{"ref":"alphaforge/prod/orders-v2","alias":"pg-v2","description":"Updated prod db","status":"active","system":"alphaforge","env":"prod","database":"orders_v2","engine":"postgres","host":"127.0.0.1","port":5434,"network":"","tls_mode":"disable","connection_edited":true,"credential_mode":"inline","user":"rw_user","access_level":"read_write"}`
	forkReq := httptest.NewRequest(http.MethodPut, "/api/v1/targets/"+after.Target.ID, strings.NewReader(forkPayload))
	forkReq.Host = "127.0.0.1"
	forkReq.Header.Set("Origin", "http://127.0.0.1")
	forkReq.Header.Set("Content-Type", "application/json")
	forkReq.Header.Set("X-Agent-DBCTL-CSRF", csrf)
	forkReq.AddCookie(cookie)
	forkRec := httptest.NewRecorder()
	handler.ServeHTTP(forkRec, forkReq)
	if forkRec.Code != http.StatusOK {
		t.Fatalf("fork PUT HTTP %d: %s", forkRec.Code, forkRec.Body.String())
	}

	firstAfterFork, err := srv.Service().ResolveTarget(ctx, "alphaforge/prod/orders-v2", "")
	if err != nil {
		t.Fatalf("resolve first after fork: %v", err)
	}
	secondAfterFork, err := srv.Service().ResolveTarget(ctx, "alphaforge/prod/analytics", "")
	if err != nil {
		t.Fatalf("resolve second after fork: %v", err)
	}
	if firstAfterFork.Instance.ID == origInstID || firstAfterFork.Instance.Port != 5434 {
		t.Fatalf("expected first target forked to new instance on port 5434, got %+v", firstAfterFork.Instance)
	}
	if secondAfterFork.Instance.ID != origInstID || secondAfterFork.Instance.Port != 5433 {
		t.Fatalf("expected sibling target untouched on port 5433, got %+v", secondAfterFork.Instance)
	}
}
