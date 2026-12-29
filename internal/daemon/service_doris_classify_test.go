package daemon

import (
	"context"
	"testing"

	"github.com/x0c/agent-dbctl/internal/config"
	"github.com/x0c/agent-dbctl/internal/types"
)

func TestEffectiveClassifyEngine_PrefersDorisFamilyDialect(t *testing.T) {
	if got := effectiveClassifyEngine("mysql", &types.ServerCapabilities{Dialect: "doris"}); got != "doris" {
		t.Fatalf("got %q want doris", got)
	}
	if got := effectiveClassifyEngine("mysql", &types.ServerCapabilities{Dialect: "starrocks"}); got != "starrocks" {
		t.Fatalf("got %q want starrocks", got)
	}
	if got := effectiveClassifyEngine("mysql", &types.ServerCapabilities{Dialect: "mariadb"}); got != "mysql" {
		t.Fatalf("got %q want mysql", got)
	}
	if got := effectiveClassifyEngine("doris", nil); got != "doris" {
		t.Fatalf("got %q want doris", got)
	}
}

func TestTestRiskPattern_DorisEmbedClassifiedAsAdmin(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv(config.EnvConfigHome, tmp)
	t.Setenv(config.EnvSecretBackend, "file")
	t.Setenv(config.EnvNoBrowser, "1")
	paths, err := config.ResolvePaths("test-doris-cls")
	if err != nil {
		t.Fatalf("ResolvePaths: %v", err)
	}
	ctx := context.Background()
	svc, err := NewService(ctx, paths, "test", "abc")
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	t.Cleanup(svc.Shutdown)

	res, err := svc.TestRiskPattern(ctx, types.PatternTestRequest{
		Engine: "doris",
		Query:  "SELECT EMBED('model_a', 'secret')",
	})
	if err != nil {
		t.Fatalf("TestRiskPattern: %v", err)
	}
	if res.Classification.Engine != "doris" {
		t.Fatalf("classification.Engine = %q, want doris", res.Classification.Engine)
	}
	if res.Classification.RiskLevel != types.RiskAdmin || res.Classification.IsReadOnly {
		t.Fatalf("expected RiskAdmin non-readonly for Doris EMBED, got %+v", res.Classification)
	}
}
