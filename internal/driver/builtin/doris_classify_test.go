package builtin

import (
	"context"
	"testing"

	"github.com/x0c/agent-dbctl/internal/driver"
	"github.com/x0c/agent-dbctl/internal/types"
)

func TestMySQLDriverClassifyForEngine_DorisFamily(t *testing.T) {
	drv := &MySQLDriver{}
	for _, eng := range []string{"doris", "selectdb", "starrocks"} {
		cls, err := driver.ClassifyWithEngine(context.Background(), drv, eng, "SELECT EMBED('model_a', 'hello')")
		if err != nil {
			t.Fatalf("ClassifyWithEngine(%s): %v", eng, err)
		}
		if cls.Engine != eng {
			t.Fatalf("engine=%q want %q", cls.Engine, eng)
		}
		if cls.RiskLevel != types.RiskAdmin || cls.IsReadOnly {
			t.Fatalf("%s SELECT EMBED should be RiskAdmin non-readonly, got %+v", eng, cls)
		}
	}
}

func TestMySQLConnEffectiveEngine_UsesNegotiatedDorisDialect(t *testing.T) {
	mc := &mysqlConn{cfg: driver.ConnectionConfig{Engine: "mysql"}}
	caps := types.ServerCapabilities{Dialect: "doris"}
	mc.caps.Store(&caps)
	if got := mc.effectiveEngine(); got != "doris" {
		t.Fatalf("effectiveEngine() = %q, want doris", got)
	}
}
