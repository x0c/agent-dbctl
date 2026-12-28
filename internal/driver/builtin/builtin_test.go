package builtin

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"math"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo/readpref"

	"github.com/x0c/agent-dbctl/internal/driver"
	"github.com/x0c/agent-dbctl/internal/secrets"
	"github.com/x0c/agent-dbctl/internal/types"
)

func TestSQLiteReadOnlySpecialPathAndBinaryValues(t *testing.T) {
	ctx := context.Background()
	drv := &SQLiteDriver{}

	// 1. Read-only probe against non-existent file must NOT create an empty file on disk.
	missingPath := filepath.Join(t.TempDir(), "does not exist #1.sqlite")
	if _, err := drv.Open(ctx, driver.ConnectionConfig{
		Engine:       "sqlite",
		DatabaseName: missingPath,
		ReadOnly:     true,
	}); err == nil {
		t.Fatal("expected error opening missing sqlite file in read_only mode")
	}
	if _, statErr := os.Stat(missingPath); !os.IsNotExist(statErr) {
		t.Fatalf("read-only open should not create missing file, statErr=%v", statErr)
	}

	// 2. Special characters in path + Params + BLOB + JSON + CloseHook idempotency.
	dbPath := filepath.Join(t.TempDir(), "my db #1%test.sqlite")
	var hookCalls atomic.Int32
	rwConn, err := drv.Open(ctx, driver.ConnectionConfig{
		Engine:       "sqlite",
		DatabaseName: dbPath,
		Params:       map[string]string{"journal_mode": "WAL"},
		CloseHook:    func() error { hookCalls.Add(1); return nil },
	})
	if err != nil {
		t.Fatalf("open rw sqlite: %v", err)
	}

	if _, err := rwConn.Execute(ctx, "CREATE TABLE items(id INT PRIMARY KEY, payload TEXT, raw BLOB); INSERT INTO items VALUES (1, '{\"ok\":true}', X'FFFF00')", driver.ExecOpts{}); err != nil {
		t.Fatalf("seed sqlite: %v", err)
	}
	res, err := rwConn.Execute(ctx, "SELECT id, payload, raw FROM items", driver.ExecOpts{MaxRows: 10})
	if err != nil {
		t.Fatalf("select sqlite: %v", err)
	}
	if len(res.Rows) != 1 {
		t.Fatalf("expected 1 row, got %d", len(res.Rows))
	}
	if res.Rows[0][1] != `{"ok":true}` {
		t.Fatalf("expected verbatim TEXT string for SQLite TEXT column, got %T (%v)", res.Rows[0][1], res.Rows[0][1])
	}
	if m, ok := normalizeTypedSQLValue([]byte(`{"ok":true}`), "JSON").(map[string]any); !ok || m["ok"] != true {
		t.Fatalf("expected parsed JSON map for JSON column bytes, got %T", normalizeTypedSQLValue([]byte(`{"ok":true}`), "JSON"))
	}
	if s := normalizeTypedSQLValue([]byte("user@example.com"), "VARCHAR"); s != "user@example.com" {
		t.Fatalf("expected plain string for VARCHAR bytes, got %T (%v)", s, s)
	}
	wantB64 := base64.StdEncoding.EncodeToString([]byte{0xff, 0xff, 0x00})
	if res.Rows[0][2] != wantB64 {
		t.Fatalf("expected base64 %q for binary BLOB, got %v", wantB64, res.Rows[0][2])
	}

	_ = rwConn.CancelAndDiscard()
	_ = rwConn.Close()
	if hookCalls.Load() != 1 {
		t.Fatalf("expected CloseHook called exactly once across CancelAndDiscard+Close, got %d", hookCalls.Load())
	}

	// 3. Reopen read-only and verify writes fail.
	roConn, err := drv.Open(ctx, driver.ConnectionConfig{
		Engine:       "sqlite",
		DatabaseName: dbPath,
		ReadOnly:     true,
	})
	if err != nil {
		t.Fatalf("open ro sqlite: %v", err)
	}
	defer func() { _ = roConn.Close() }()
	if _, err := roConn.Execute(ctx, "INSERT INTO items VALUES (2, 'x', X'01')", driver.ExecOpts{}); err == nil {
		t.Fatal("expected write to fail on read-only sqlite connection")
	}
}

func TestPostgresMultiVersionConfigAndPlans(t *testing.T) {
	pgCfg, err := buildPGConfig(driver.ConnectionConfig{
		Engine:       "postgres",
		Host:         "::1",
		Port:         5432,
		DatabaseName: "orders/prod?v1",
		ReadOnly:     true,
		Credential:   secrets.ResolvedSecret{Username: "ro", Secret: "pw"},
		Params: map[string]string{
			"exec_mode":                     "simple_protocol",
			"default_transaction_read_only": "off", // must NOT bypass cfg.ReadOnly
			"statement_timeout":             "5000",
		},
	})
	if err != nil {
		t.Fatalf("buildPGConfig: %v", err)
	}
	if pgCfg.Host != "::1" || pgCfg.Database != "orders/prod?v1" {
		t.Fatalf("unexpected pg host/db: host=%q db=%q", pgCfg.Host, pgCfg.Database)
	}
	if pgCfg.DefaultQueryExecMode != pgx.QueryExecModeSimpleProtocol {
		t.Fatalf("expected simple_protocol exec mode, got %v", pgCfg.DefaultQueryExecMode)
	}
	if pgCfg.RuntimeParams["default_transaction_read_only"] != "on" {
		t.Fatalf("readOnly must not be bypassed by Params, got %q", pgCfg.RuntimeParams["default_transaction_read_only"])
	}
	if pgCfg.RuntimeParams["statement_timeout"] != "5000" {
		t.Fatalf("expected statement_timeout runtime param, got %v", pgCfg.RuntimeParams)
	}

	// Parallel Seq Scan detection (PG 9.6 - 17+).
	report := &types.PreflightReport{}
	walkPGPlan(map[string]any{
		"Node Type": "Gather",
		"Plan Rows": float64(100),
		"Plans": []any{
			map[string]any{
				"Node Type": "Parallel Seq Scan",
				"Plan Rows": float64(42000),
			},
		},
	}, report)
	if !report.FullScan || report.EstimatedRows != 42000 {
		t.Fatalf("expected Parallel Seq Scan FullScan=true EstimatedRows=42000, got %+v", report)
	}

	// Catalog-only Seq Scan (pg_catalog / pg_class) must not trigger false-positive FullScan.
	catReport := &types.PreflightReport{}
	walkPGPlan(map[string]any{
		"Node Type":     "Seq Scan",
		"Schema":        "pg_catalog",
		"Relation Name": "pg_class",
		"Plan Rows":     float64(90),
	}, catReport)
	if catReport.FullScan {
		t.Fatalf("expected pg_catalog Seq Scan not to flag FullScan, got %+v", catReport)
	}

	// Fallback text EXPLAIN parsing.
	textReport := &types.PreflightReport{}
	parsePGTextPlan([]string{"Seq Scan on orders  (cost=0.00..25.00 rows=1234 width=32)"}, textReport)
	if !textReport.FullScan || textReport.EstimatedRows != 1234 {
		t.Fatalf("expected text plan FullScan=true EstimatedRows=1234, got %+v", textReport)
	}

	// Non-finite floats and pgtype.Numeric.
	if normalizePGValue(math.NaN(), "FLOAT8") != "NaN" {
		t.Fatal("expected NaN stringification")
	}
	if normalizePGValue(pgtype.Numeric{NaN: true, Valid: true}, "NUMERIC") != "NaN" {
		t.Fatal("expected pgtype.Numeric NaN stringification")
	}
}

func TestMySQLMultiVersionConfigAndPlans(t *testing.T) {
	myCfg, err := buildMySQLConfig(driver.ConnectionConfig{
		Engine:       "mysql",
		Host:         "127.0.0.1",
		Port:         3306,
		DatabaseName: "orders",
		ReadOnly:     true,
		Credential:   secrets.ResolvedSecret{Username: "ro", Secret: "pw"},
		Params: map[string]string{
			"multiStatements":         "true", // blocked in ReadOnly
			"allowAllFiles":           "true", // blocked
			"allowCleartextPasswords": "true", // blocked
			"collation":               "utf8mb4_unicode_ci",
			"readTimeout":             "5s",
		},
	})
	if err != nil {
		t.Fatalf("buildMySQLConfig: %v", err)
	}
	if myCfg.MultiStatements || myCfg.AllowAllFiles || myCfg.AllowCleartextPasswords {
		t.Fatalf("security flags must be protected: %+v", myCfg)
	}
	if myCfg.Collation != "utf8mb4_unicode_ci" || myCfg.ReadTimeout.Seconds() != 5 {
		t.Fatalf("expected collation and readTimeout mapped, got %+v", myCfg)
	}

	// MySQL 8.4 explain_json_format_version=2
	r84 := &types.PreflightReport{}
	walkMySQLPlan(map[string]any{
		"query_plan": map[string]any{
			"operation":      "Table scan on orders",
			"access_type":    "table_scan",
			"estimated_rows": float64(9800),
		},
	}, r84)
	if !r84.FullScan || r84.EstimatedRows != 9800 {
		t.Fatalf("expected MySQL 8.4 v2 full scan 9800, got %+v", r84)
	}

	// MariaDB JSON EXPLAIN ("rows" instead of "rows_examined_per_scan")
	rMaria := &types.PreflightReport{}
	walkMySQLPlan(map[string]any{
		"query_block": map[string]any{
			"table": map[string]any{
				"access_type": "ALL",
				"rows":        float64(5432),
			},
		},
	}, rMaria)
	if !rMaria.FullScan || rMaria.EstimatedRows != 5432 {
		t.Fatalf("expected MariaDB full scan 5432, got %+v", rMaria)
	}

	// TiDB / MySQL 5.5 tabular EXPLAIN fallback (large table stays FullScan=true)
	rTab := &types.PreflightReport{}
	parseMySQLTabularPlan(&types.ExecResult{
		Columns: []types.Column{{Name: "id"}, {Name: "estRows"}},
		Rows:    [][]any{{"TableFullScan_5", "7770.00"}},
	}, rTab)
	if !rTab.FullScan || rTab.EstimatedRows != 7770 {
		t.Fatalf("expected TiDB tabular full scan 7770, got %+v", rTab)
	}

	// Small-table MySQL/TiDB scans (<= 1000 pre-filter rows) exempt; missing rows fail closed.
	rSmallTab := &types.PreflightReport{}
	parseMySQLTabularPlan(&types.ExecResult{
		Columns: []types.Column{{Name: "id"}, {Name: "estRows"}},
		Rows:    [][]any{{"TableFullScan_5", "50.00"}},
	}, rSmallTab)
	if rSmallTab.FullScan || rSmallTab.EstimatedRows != 50 {
		t.Fatalf("expected small TiDB table scan (50 rows) to exempt FullScan, got %+v", rSmallTab)
	}
	rSmallJSON := &types.PreflightReport{}
	walkMySQLPlan(map[string]any{
		"query_block": map[string]any{
			"table": map[string]any{
				"access_type":            "ALL",
				"rows_examined_per_scan": float64(12),
			},
		},
	}, rSmallJSON)
	if rSmallJSON.FullScan || rSmallJSON.EstimatedRows != 12 {
		t.Fatalf("expected small MySQL JSON table scan (12 rows) to exempt FullScan, got %+v", rSmallJSON)
	}
	rMissingRows := &types.PreflightReport{}
	walkMySQLPlan(map[string]any{
		"query_block": map[string]any{
			"table": map[string]any{
				"access_type": "ALL",
			},
		},
	}, rMissingRows)
	if !rMissingRows.FullScan {
		t.Fatalf("expected MySQL ALL scan without row estimate to fail closed, got %+v", rMissingRows)
	}
}

func TestDorisConfigExplainSchemaAndReadOnlyGuard(t *testing.T) {
	// 1. Session resource params pass through while dangerous flags stay blocked.
	dorisCfg, err := buildMySQLConfig(driver.ConnectionConfig{
		Engine:       "doris",
		Host:         "127.0.0.1",
		Port:         9030,
		DatabaseName: "analytics",
		ReadOnly:     true,
		Credential:   secrets.ResolvedSecret{Username: "ro", Secret: "pw"},
		Params: map[string]string{
			"exec_mem_limit":          "4294967296",
			"query_timeout":           "30",
			"workload_group":          "agent_ro",
			"multiStatements":         "true",
			"allowAllFiles":           "true",
			"allowCleartextPasswords": "true",
		},
	})
	if err != nil {
		t.Fatalf("buildMySQLConfig doris: %v", err)
	}
	if dorisCfg.MultiStatements || dorisCfg.AllowAllFiles || dorisCfg.AllowCleartextPasswords {
		t.Fatalf("security flags must remain blocked on doris: %+v", dorisCfg)
	}
	if dorisCfg.Params["exec_mem_limit"] != "4294967296" || dorisCfg.Params["query_timeout"] != "30" || dorisCfg.Params["workload_group"] != "agent_ro" {
		t.Fatalf("expected doris session params forwarded, got %+v", dorisCfg.Params)
	}

	// 2. Nereids EXPLAIN: unpruned multi-partition scan flags FullScan even if cardinality is low.
	unpruned := &types.PreflightReport{}
	parseDorisExplainPlan(&types.ExecResult{
		Columns: []types.Column{{Name: "Explain String(Nereids Planner)"}},
		Rows: [][]any{
			{"PLAN FRAGMENT 1"},
			{"0:VOlapScanNode(120)"},
			{"TABLE: analytics.events(events), PREAGGREGATION: ON"},
			{"partitions=12/12 (p1,p2,...)"},
			{"tabletRatio=120/120"},
			{"cardinality=500000"},
		},
	}, unpruned)
	if !unpruned.FullScan || unpruned.EstimatedRows != 500000 || len(unpruned.Warnings) == 0 {
		t.Fatalf("expected unpruned doris scan FullScan=true rows=500000 with warning, got %+v", unpruned)
	}

	// 3. Pruned multi-partition scan with predicates and small cardinality exempts FullScan.
	pruned := &types.PreflightReport{}
	parseDorisExplainPlan(&types.ExecResult{
		Columns: []types.Column{{Name: "Explain String(Nereids Planner)"}},
		Rows: [][]any{
			{"0:VOlapScanNode(120)"},
			{"TABLE: analytics.events(events), PREAGGREGATION: ON"},
			{"PREDICATES: (dt[#0] = '2026-12-01')"},
			{"partitions=2/30 (p1,p2)"},
			{"tabletRatio=4/60"},
			{"cardinality=800"},
		},
	}, pruned)
	if pruned.FullScan || pruned.EstimatedRows != 800 {
		t.Fatalf("expected pruned doris scan FullScan=false rows=800, got %+v", pruned)
	}

	// 4. Small single-partition scan exempts FullScan.
	smallSingle := &types.PreflightReport{}
	parseDorisExplainPlan(&types.ExecResult{
		Columns: []types.Column{{Name: "Explain String"}},
		Rows: [][]any{
			{"0:OlapScanNode"},
			{"TABLE: analytics.dim_region"},
			{"partitions=1/1"},
			{"cardinality=50"},
		},
	}, smallSingle)
	if smallSingle.FullScan || smallSingle.EstimatedRows != 50 {
		t.Fatalf("expected small single-partition doris scan FullScan=false rows=50, got %+v", smallSingle)
	}

	// 5. Unknown statistics (cardinality=-1 or missing) fail closed.
	unknownCard := &types.PreflightReport{}
	parseDorisExplainPlan(&types.ExecResult{
		Columns: []types.Column{{Name: "Explain String(Nereids Planner)"}},
		Rows: [][]any{
			{"0:VOlapScanNode(12)"},
			{"TABLE: analytics.no_stats"},
			{"PREDICATES: (id[#0] = 1)"},
			{"cardinality=-1"},
		},
	}, unknownCard)
	if !unknownCard.FullScan || len(unknownCard.Warnings) == 0 {
		t.Fatalf("expected unknown cardinality doris scan to fail closed, got %+v", unknownCard)
	}

	// 6. External lakehouse VFileScanNode without predicates fails closed.
	extScan := &types.PreflightReport{}
	parseDorisExplainPlan(&types.ExecResult{
		Columns: []types.Column{{Name: "Explain String(Nereids Planner)"}},
		Rows: [][]any{
			{"0:VFileScanNode(99)"},
			{"TABLE: lake.events_iceberg"},
			{"cardinality=50000"},
		},
	}, extScan)
	if !extScan.FullScan || extScan.EstimatedRows != 50000 || len(extScan.Warnings) == 0 {
		t.Fatalf("expected unfiltered external doris scan to fail closed, got %+v", extScan)
	}

	// 7. System schema scans are exempt.
	sysScan := &types.PreflightReport{}
	parseDorisExplainPlan(&types.ExecResult{
		Columns: []types.Column{{Name: "Explain String(Nereids Planner)"}},
		Rows: [][]any{
			{"0:VOlapScanNode(1)"},
			{"TABLE: internal.information_schema.tables"},
			{"cardinality=-1"},
		},
	}, sysScan)
	if sysScan.FullScan {
		t.Fatalf("expected doris system schema scan exempt, got %+v", sysScan)
	}

	// 7b. Doris 4.1.3 Nereids unknown column statistics footer + tablets= + __DORIS_DELETE_SIGN__ fails closed.
	doris413Unknown := &types.PreflightReport{}
	parseDorisExplainPlan(&types.ExecResult{
		Columns: []types.Column{{Name: "Explain String(Nereids Planner)"}},
		Rows: [][]any{
			{"0:VOlapScanNode(61)"},
			{"TABLE: agent_dbctl_test.no_stats_tbl(no_stats_tbl), PREAGGREGATION: ON"},
			{"PREDICATES: (__DORIS_DELETE_SIGN__[#2] = 0)"},
			{"partitions=1/1 (no_stats_tbl)"},
			{"tablets=1/1, tabletList=1798450763747"},
			{"cardinality=1, avgRowSize=0.0, numNodes=1"},
			{"========== STATISTICS =========="},
			{"planned with unknown column statistics"},
		},
	}, doris413Unknown)
	if !doris413Unknown.FullScan || len(doris413Unknown.Warnings) == 0 {
		t.Fatalf("expected Doris 4.1.3 unknown column statistics footer to fail closed, got %+v", doris413Unknown)
	}

	// 8. 3-part catalog.db.table splitting & SHOW CREATE TABLE note extraction.
	cat, sch, tbl := splitDorisObjectName("`hive_cat`.`sales`.`orders`")
	if cat != "hive_cat" || sch != "sales" || tbl != "orders" {
		t.Fatalf("splitDorisObjectName = (%q, %q, %q)", cat, sch, tbl)
	}
	notes := parseDorisCreateTableNotes(`CREATE TABLE orders (
  dt DATE,
  id BIGINT
) ENGINE=OLAP
DUPLICATE KEY(dt, id)
PARTITION BY RANGE(dt) ()
DISTRIBUTED BY HASH(id) BUCKETS 16
PROPERTIES ("replication_num" = "3");`)
	if len(notes) != 3 {
		t.Fatalf("expected 3 Doris DDL notes, got %+v", notes)
	}

	// 9. Driver-level fail-closed ReadOnly guard in Execute blocks non-read queries before touching DB handle.
	mc := &mysqlConn{cfg: driver.ConnectionConfig{Engine: "doris", ReadOnly: true}}
	for _, blocked := range []string{
		"INSERT INTO events VALUES (1)",
		"SELECT * FROM s3('uri'='s3://b/f.csv') LIMIT 10",
		"SELECT /*+ SET_VAR(query_timeout=9999) */ 1",
		"SELECT AI_SUMMARIZE('res', body) FROM events WHERE id = 1 LIMIT 1",
	} {
		if _, err := mc.Execute(context.Background(), blocked, driver.ExecOpts{}); err == nil {
			t.Fatalf("expected ReadOnly mysqlConn.Execute to reject %q", blocked)
		} else if !strings.Contains(err.Error(), "read-only mode blocks") {
			t.Fatalf("unexpected error for %q: %v", blocked, err)
		}
	}
}

func TestMongoOptionsAndBSONNormalization(t *testing.T) {
	opts, err := buildMongoClientOptions(driver.ConnectionConfig{
		Engine:   "mongodb",
		Host:     "127.0.0.1",
		Port:     27017,
		ReadOnly: true,
		DialContext: func(context.Context, string, string) (net.Conn, error) {
			return nil, nil
		},
		Params: map[string]string{"serverAPIVersion": "1"},
	})
	if err != nil {
		t.Fatalf("buildMongoClientOptions: %v", err)
	}
	if opts.Direct == nil || !*opts.Direct {
		t.Fatal("expected Direct=true when DialContext is set for single host")
	}
	if opts.ReadPreference == nil || opts.ReadPreference.Mode() != readpref.SecondaryPreferredMode {
		t.Fatalf("expected SecondaryPreferred read preference on ReadOnly, got %v", opts.ReadPreference)
	}
	if opts.ServerAPIOptions == nil {
		t.Fatal("expected ServerAPIOptions set for serverAPIVersion=1")
	}

	dec, err := bson.ParseDecimal128("1234.56")
	if err != nil {
		t.Fatal(err)
	}
	norm := normalizeBSON(bson.D{
		{Key: "amount", Value: dec},
		{Key: "ts", Value: bson.Timestamp{T: 100, I: 2}},
		{Key: "re", Value: bson.Regex{Pattern: "^ord", Options: "i"}},
		{Key: "bin", Value: bson.Binary{Data: []byte{0xff, 0x00}}},
		{Key: "nan", Value: math.NaN()},
	})
	raw, err := json.Marshal(norm)
	if err != nil {
		t.Fatalf("json.Marshal normalized BSON failed: %v", err)
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	if m["amount"] != "1234.56" || m["ts"] != "100:2" || m["nan"] != "NaN" {
		t.Fatalf("unexpected normalized BSON fields: %+v", m)
	}
	if collectionFromNS("orders_test.line_items") != "line_items" {
		t.Fatal("collectionFromNS failed")
	}
}

func TestRedisOptionsNormalizationAndCapping(t *testing.T) {
	uopts, isCluster, err := buildRedisOptions(driver.ConnectionConfig{
		Engine:       "redis",
		Host:         "127.0.0.1:6379,127.0.0.1:6380",
		ReadOnly:     true,
		DatabaseName: "0",
		Params:       map[string]string{"protocol": "2", "client_name": "agent-test"},
	})
	if err != nil {
		t.Fatalf("buildRedisOptions: %v", err)
	}
	if !isCluster || len(uopts.Addrs) != 2 || uopts.Protocol != 2 || !uopts.ReadOnly {
		t.Fatalf("unexpected redis cluster options: cluster=%v opts=%+v", isCluster, uopts)
	}

	// RESP3 map[any]any must normalize to JSON-safe map[string]any.
	resp3 := map[any]any{
		"field": "val",
		123:     []any{1, math.Inf(1)},
	}
	norm := normalizeRedisValue(resp3)
	if _, err := json.Marshal(norm); err != nil {
		t.Fatalf("normalized RESP3 value must be JSON-marshalable: %v", err)
	}

	buf := driver.RowBuffer{MaxRows: 2, MaxBytes: 1024}
	capped, returned := capRedisSingleResult([]any{"a", "b", "c", "d"}, &buf)
	if returned != 2 || !buf.Truncated || buf.CutoffReason != "max_rows" {
		t.Fatalf("expected slice capped at 2 rows, got returned=%d buf=%+v capped=%v", returned, buf, capped)
	}
}

func TestMongoExplainPlanInspectionAndPreflightWarnings(t *testing.T) {
	cases := []struct {
		name        string
		explain     any
		wantFull    bool
		wantBounded bool
	}{
		{
			name: "winning IXSCAN ignores rejected COLLSCAN",
			explain: map[string]any{
				"queryPlanner": map[string]any{
					"winningPlan": map[string]any{
						"stage": "FETCH",
						"inputStage": map[string]any{
							"stage":     "IXSCAN",
							"indexName": "symbol_1",
						},
					},
					"rejectedPlans": []any{
						map[string]any{"stage": "COLLSCAN"},
					},
				},
			},
			wantFull:    false,
			wantBounded: false,
		},
		{
			name: "bounded LIMIT int32 BSON over COLLSCAN",
			explain: map[string]any{
				"queryPlanner": map[string]any{
					"winningPlan": map[string]any{
						"stage":       "LIMIT",
						"limitAmount": int32(2),
						"inputStage": map[string]any{
							"stage": "COLLSCAN",
						},
					},
				},
			},
			wantFull:    false,
			wantBounded: true,
		},
		{
			name: "bounded LIMIT float64 over PROJECTION_SIMPLE and COLLSCAN",
			explain: map[string]any{
				"queryPlanner": map[string]any{
					"winningPlan": map[string]any{
						"stage":       "LIMIT",
						"limitAmount": float64(20),
						"inputStage": map[string]any{
							"stage": "PROJECTION_SIMPLE",
							"inputStage": map[string]any{
								"stage": "COLLSCAN",
							},
						},
					},
				},
			},
			wantFull:    false,
			wantBounded: true,
		},
		{
			name: "over-cap LIMIT 5000 over COLLSCAN stays full_scan",
			explain: map[string]any{
				"queryPlanner": map[string]any{
					"winningPlan": map[string]any{
						"stage":       "LIMIT",
						"limitAmount": int32(5000),
						"inputStage":  map[string]any{"stage": "COLLSCAN"},
					},
				},
			},
			wantFull:    true,
			wantBounded: false,
		},
		{
			name: "zero LIMIT over COLLSCAN stays full_scan",
			explain: map[string]any{
				"queryPlanner": map[string]any{
					"winningPlan": map[string]any{
						"stage":       "LIMIT",
						"limitAmount": int32(0),
						"inputStage":  map[string]any{"stage": "COLLSCAN"},
					},
				},
			},
			wantFull:    true,
			wantBounded: false,
		},
		{
			name: "uncapped COLLSCAN",
			explain: map[string]any{
				"queryPlanner": map[string]any{
					"winningPlan": map[string]any{"stage": "COLLSCAN"},
				},
			},
			wantFull:    true,
			wantBounded: false,
		},
		{
			name: "SORT with limitAmount blocks bounded COLLSCAN",
			explain: map[string]any{
				"queryPlanner": map[string]any{
					"winningPlan": map[string]any{
						"stage":       "SORT",
						"limitAmount": int32(2),
						"inputStage":  map[string]any{"stage": "COLLSCAN"},
					},
				},
			},
			wantFull:    true,
			wantBounded: false,
		},
		{
			name: "LIMIT over SORT over COLLSCAN stays full_scan",
			explain: map[string]any{
				"queryPlanner": map[string]any{
					"winningPlan": map[string]any{
						"stage":       "LIMIT",
						"limitAmount": int32(2),
						"inputStage": map[string]any{
							"stage":      "SORT",
							"inputStage": map[string]any{"stage": "COLLSCAN"},
						},
					},
				},
			},
			wantFull:    true,
			wantBounded: false,
		},
		{
			name: "LIMIT over GROUP over COLLSCAN stays full_scan",
			explain: map[string]any{
				"queryPlanner": map[string]any{
					"winningPlan": map[string]any{
						"stage":       "LIMIT",
						"limitAmount": int32(2),
						"inputStage": map[string]any{
							"stage":      "GROUP",
							"inputStage": map[string]any{"stage": "COLLSCAN"},
						},
					},
				},
			},
			wantFull:    true,
			wantBounded: false,
		},
		{
			name: "LIMIT over large SKIP over COLLSCAN stays full_scan",
			explain: map[string]any{
				"queryPlanner": map[string]any{
					"winningPlan": map[string]any{
						"stage":       "LIMIT",
						"limitAmount": int32(2),
						"inputStage": map[string]any{
							"stage":      "SKIP",
							"skipAmount": int32(50000),
							"inputStage": map[string]any{"stage": "COLLSCAN"},
						},
					},
				},
			},
			wantFull:    true,
			wantBounded: false,
		},
		{
			name: "SBE winningPlan.queryPlan bounded LIMIT",
			explain: map[string]any{
				"queryPlanner": map[string]any{
					"winningPlan": map[string]any{
						"queryPlan": map[string]any{
							"stage":       "LIMIT",
							"limitAmount": int32(5),
							"inputStage":  map[string]any{"stage": "COLLSCAN"},
						},
					},
				},
			},
			wantFull:    false,
			wantBounded: true,
		},
		{
			name: "SBE winningPlan.queryPlan SORT over COLLSCAN",
			explain: map[string]any{
				"queryPlanner": map[string]any{
					"winningPlan": map[string]any{
						"queryPlan": map[string]any{
							"stage":      "SORT",
							"inputStage": map[string]any{"stage": "COLLSCAN"},
						},
					},
				},
			},
			wantFull:    true,
			wantBounded: false,
		},
		{
			name: "sharded SHARD_MERGE with bounded/IXSCAN shards",
			explain: map[string]any{
				"queryPlanner": map[string]any{
					"winningPlan": map[string]any{
						"stage": "SHARD_MERGE",
						"shards": []any{
							map[string]any{
								"winningPlan": map[string]any{
									"stage":       "LIMIT",
									"limitAmount": int32(2),
									"inputStage":  map[string]any{"stage": "COLLSCAN"},
								},
							},
							map[string]any{
								"winningPlan": map[string]any{"stage": "IXSCAN"},
							},
						},
					},
				},
			},
			wantFull:    false,
			wantBounded: true,
		},
		{
			name: "sharded SHARD_MERGE with uncapped shard",
			explain: map[string]any{
				"queryPlanner": map[string]any{
					"winningPlan": map[string]any{
						"stage": "SHARD_MERGE",
						"shards": []any{
							map[string]any{
								"winningPlan": map[string]any{"stage": "COLLSCAN"},
							},
							map[string]any{
								"winningPlan": map[string]any{"stage": "IXSCAN"},
							},
						},
					},
				},
			},
			wantFull:    true,
			wantBounded: false,
		},
		{
			name: "sharded SHARD_MERGE_SORT over COLLSCAN",
			explain: map[string]any{
				"queryPlanner": map[string]any{
					"winningPlan": map[string]any{
						"stage": "SHARD_MERGE_SORT",
						"shards": []any{
							map[string]any{
								"winningPlan": map[string]any{
									"stage":       "LIMIT",
									"limitAmount": int32(2),
									"inputStage":  map[string]any{"stage": "COLLSCAN"},
								},
							},
						},
					},
				},
			},
			wantFull:    true,
			wantBounded: false,
		},
		{
			name: "aggregation cursor IXSCAN ignores rejected COLLSCAN",
			explain: map[string]any{
				"stages": []any{
					map[string]any{
						"$cursor": map[string]any{
							"queryPlanner": map[string]any{
								"winningPlan": map[string]any{"stage": "IXSCAN"},
								"rejectedPlans": []any{
									map[string]any{"stage": "COLLSCAN"},
								},
							},
						},
					},
				},
			},
			wantFull:    false,
			wantBounded: false,
		},
		{
			name: "aggregation cursor uncapped COLLSCAN",
			explain: map[string]any{
				"stages": []any{
					map[string]any{
						"$cursor": map[string]any{
							"queryPlanner": map[string]any{
								"winningPlan": map[string]any{"stage": "COLLSCAN"},
							},
						},
					},
				},
			},
			wantFull:    true,
			wantBounded: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			gotFull, gotBounded, _ := inspectMongoExplain(tc.explain)
			if gotFull != tc.wantFull || gotBounded != tc.wantBounded {
				t.Fatalf("inspectMongoExplain() = (fullScan=%v, bounded=%v), want (%v, %v)",
					gotFull, gotBounded, tc.wantFull, tc.wantBounded)
			}
		})
	}

	mc := &mongoConn{dbName: "alphaforge"}
	rep, err := mc.Preflight(context.Background(), "db.instrument_master.find({}).limit(2)", driver.PreflightOpts{})
	if err != nil {
		t.Fatalf("Preflight mongosh syntax: %v", err)
	}
	if rep.Supported || len(rep.Warnings) == 0 {
		t.Fatalf("expected Supported=false with warning for mongosh syntax, got %+v", rep)
	}
	warn := rep.Warnings[0]
	if !strings.Contains(warn, "JSON RunCommand") || !strings.Contains(warn, `{"find": "coll", "filter": {}, "limit": 20}`) {
		t.Fatalf("unexpected RunCommand warning: %q", warn)
	}

	showRep, err := mc.Preflight(context.Background(), "show collections", driver.PreflightOpts{})
	if err != nil {
		t.Fatalf("Preflight show collections: %v", err)
	}
	if showRep.Supported || len(showRep.Warnings) != 0 {
		t.Fatalf("expected metadata command preflight Supported=false without warnings, got %+v", showRep)
	}
}

func TestBuildSQLiteDSNWindowsAndRelativePaths(t *testing.T) {
	cases := []struct {
		name       string
		cfg        driver.ConnectionConfig
		wantPrefix string
		wantQuery  string
	}{
		{
			name: "windows_drive_path_uses_triple_slash",
			cfg: driver.ConnectionConfig{
				DatabaseName: `C:\Users\RUNNER~1\my db #1%test.sqlite`,
				ReadOnly:     true,
			},
			wantPrefix: "file:///C:/Users/RUNNER~1/my%20db%20%231%25test.sqlite?",
			wantQuery:  "mode=ro",
		},
		{
			name: "unix_absolute_path_uses_triple_slash",
			cfg: driver.ConnectionConfig{
				DatabaseName: "/tmp/my db #1.sqlite",
			},
			wantPrefix: "file:///tmp/my%20db%20%231.sqlite?",
		},
		{
			name: "relative_path_uses_omithost",
			cfg: driver.ConnectionConfig{
				DatabaseName: "data/my #1.sqlite",
			},
			wantPrefix: "file:data/my%20%231.sqlite?",
		},
		{
			name: "in_memory_special_path",
			cfg: driver.ConnectionConfig{
				DatabaseName: ":memory:",
			},
			wantPrefix: "file::memory:?",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dsn, err := buildSQLiteDSN(tc.cfg)
			if err != nil {
				t.Fatalf("buildSQLiteDSN: %v", err)
			}
			if !strings.HasPrefix(dsn, tc.wantPrefix) {
				t.Fatalf("dsn %q does not start with %q", dsn, tc.wantPrefix)
			}
			if tc.wantQuery != "" && !strings.Contains(dsn, tc.wantQuery) {
				t.Fatalf("dsn %q missing expected query param %q", dsn, tc.wantQuery)
			}
		})
	}
}

func TestSQLiteSchemaReturningAndDMLPreflight(t *testing.T) {
	ctx := context.Background()
	drv := &SQLiteDriver{}
	dbPath := filepath.Join(t.TempDir(), "schema-test.sqlite")

	rwConn, err := drv.Open(ctx, driver.ConnectionConfig{
		Engine:       "sqlite",
		DatabaseName: dbPath,
	})
	if err != nil {
		t.Fatalf("open rw sqlite: %v", err)
	}
	defer func() { _ = rwConn.Close() }()

	if _, err := rwConn.Execute(ctx, `
		CREATE TABLE users(id INTEGER PRIMARY KEY, email TEXT NOT NULL UNIQUE);
		CREATE TABLE orders(id INTEGER PRIMARY KEY, user_id INTEGER REFERENCES users(id), status TEXT DEFAULT 'pending');
		CREATE INDEX idx_orders_user ON orders(user_id);
	`, driver.ExecOpts{}); err != nil {
		t.Fatalf("seed tables: %v", err)
	}

	// 1. INSERT ... RETURNING must return rows rather than dropping them.
	insRes, err := rwConn.Execute(ctx, "INSERT INTO users(id, email) VALUES (1, 'alice@example.com') RETURNING id, email", driver.ExecOpts{MaxRows: 10})
	if err != nil {
		t.Fatalf("insert returning: %v", err)
	}
	if len(insRes.Columns) != 2 || len(insRes.Rows) != 1 || insRes.Rows[0][1] != "alice@example.com" {
		t.Fatalf("expected RETURNING columns & row, got %+v", insRes)
	}
	recs := driver.BuildRecordsFromSQL(insRes.Columns, insRes.Rows)
	if len(recs) != 1 || recs[0]["email"] != "alice@example.com" {
		t.Fatalf("unexpected BuildRecordsFromSQL output: %+v", recs)
	}

	// 2. Read-only SchemaInspector + DML Preflight.
	roConn, err := drv.Open(ctx, driver.ConnectionConfig{
		Engine:       "sqlite",
		DatabaseName: dbPath,
		ReadOnly:     true,
	})
	if err != nil {
		t.Fatalf("open ro sqlite: %v", err)
	}
	defer func() { _ = roConn.Close() }()

	si, ok := roConn.(driver.SchemaInspector)
	if !ok {
		t.Fatal("sqliteConn must implement driver.SchemaInspector")
	}
	listRes, err := si.ListTables(ctx, driver.SchemaListOpts{})
	if err != nil || len(listRes.Items) != 2 {
		t.Fatalf("expected 2 tables, got %+v err=%v", listRes, err)
	}
	tbl, err := si.DescribeTable(ctx, "orders")
	if err != nil {
		t.Fatalf("describe orders: %v", err)
	}
	if len(tbl.Columns) != 3 || !tbl.Columns[0].PrimaryKey || len(tbl.Indexes) == 0 || len(tbl.ForeignKeys) != 1 {
		t.Fatalf("unexpected DescribeTable output: %+v", tbl)
	}
	if _, err := si.DescribeTable(ctx, "does_not_exist"); err == nil {
		t.Fatal("expected error for nonexistent table")
	}

	// DML Preflight on read-only SQLite connection must run EXPLAIN QUERY PLAN without mutating.
	pfIndexed, err := roConn.Preflight(ctx, "UPDATE orders SET status = 'paid' WHERE user_id = 1", driver.PreflightOpts{})
	if err != nil || !pfIndexed.Supported || pfIndexed.Executed || pfIndexed.FullScan {
		t.Fatalf("expected indexed DML preflight full_scan=false, got %+v err=%v", pfIndexed, err)
	}
	pfFull, err := roConn.Preflight(ctx, "DELETE FROM orders WHERE status = 'pending'", driver.PreflightOpts{})
	if err != nil || !pfFull.Supported || pfFull.Executed || !pfFull.FullScan {
		t.Fatalf("expected unindexed DML preflight full_scan=true, got %+v err=%v", pfFull, err)
	}
}
func TestPGSmallTableVsLargeAndSelectiveSeqScan(t *testing.T) {
	// 1. Small table Seq Scan (low Plan Rows + low Total Cost) -> FullScan=false
	smallRep := &types.PreflightReport{}
	walkPGPlan(map[string]any{
		"Node Type":     "Seq Scan",
		"Relation Name": "billing_accounts",
		"Plan Rows":     float64(2),
		"Total Cost":    float64(4.14),
	}, smallRep)
	if smallRep.FullScan || smallRep.EstimatedRows != 2 {
		t.Fatalf("expected small PG table Seq Scan to exempt FullScan, got %+v", smallRep)
	}

	// 2. Selective-filter Seq Scan on huge table (low Plan Rows, high Total Cost) -> FullScan=true
	selectiveRep := &types.PreflightReport{}
	walkPGPlan(map[string]any{
		"Node Type":     "Seq Scan",
		"Relation Name": "huge_events",
		"Plan Rows":     float64(1),
		"Total Cost":    float64(25000.0),
	}, selectiveRep)
	if !selectiveRep.FullScan {
		t.Fatalf("expected selective-filter Seq Scan on huge table (high Total Cost) to remain FullScan=true, got %+v", selectiveRep)
	}

	// 3. Seq Scan missing Total Cost -> fail closed (FullScan=true)
	noCostRep := &types.PreflightReport{}
	walkPGPlan(map[string]any{
		"Node Type":     "Seq Scan",
		"Relation Name": "accounts",
		"Plan Rows":     float64(5),
	}, noCostRep)
	if !noCostRep.FullScan {
		t.Fatalf("expected Seq Scan missing Total Cost to fail closed, got %+v", noCostRep)
	}

	// 4. Parallel Seq Scan and Foreign Scan -> never exempted
	for _, nt := range []string{"Parallel Seq Scan", "Foreign Scan"} {
		r := &types.PreflightReport{}
		walkPGPlan(map[string]any{
			"Node Type":     nt,
			"Relation Name": "remote_tbl",
			"Plan Rows":     float64(5),
			"Total Cost":    float64(10.0),
		}, r)
		if !r.FullScan {
			t.Fatalf("expected %s to never be exempted, got %+v", nt, r)
		}
	}

	// 5. Mixed join (1 small table + 1 large table) -> FullScan=true
	mixedRep := &types.PreflightReport{}
	walkPGPlan(map[string]any{
		"Node Type":  "Hash Join",
		"Plan Rows":  float64(10),
		"Total Cost": float64(5000.0),
		"Plans": []any{
			map[string]any{"Node Type": "Seq Scan", "Relation Name": "small_cfg", "Plan Rows": float64(2), "Total Cost": float64(1.02)},
			map[string]any{"Node Type": "Seq Scan", "Relation Name": "big_orders", "Plan Rows": float64(50000), "Total Cost": float64(4500.0)},
		},
	}, mixedRep)
	if !mixedRep.FullScan {
		t.Fatalf("expected mixed small+large join to keep FullScan=true, got %+v", mixedRep)
	}

	// 6. Text EXPLAIN: small table exempt, selective high-cost stays FullScan=true, pg_catalog exempt
	txtSmall := &types.PreflightReport{}
	parsePGTextPlan([]string{"Seq Scan on schema_migrations  (cost=0.00..1.10 rows=10 width=32)"}, txtSmall)
	if txtSmall.FullScan || txtSmall.EstimatedRows != 10 {
		t.Fatalf("expected small text Seq Scan to exempt FullScan, got %+v", txtSmall)
	}
	txtSelective := &types.PreflightReport{}
	parsePGTextPlan([]string{"Seq Scan on big_events  (cost=0.00..18500.00 rows=2 width=32)"}, txtSelective)
	if !txtSelective.FullScan {
		t.Fatalf("expected high-cost text Seq Scan to stay FullScan=true, got %+v", txtSelective)
	}
	txtCatalog := &types.PreflightReport{}
	parsePGTextPlan([]string{"Seq Scan on pg_class  (cost=0.00..350.00 rows=2000 width=64)"}, txtCatalog)
	if txtCatalog.FullScan {
		t.Fatalf("expected pg_class text Seq Scan to be catalog-exempt, got %+v", txtCatalog)
	}
}

func TestMongoV2NestedBSONDCursorAndIndexParsing(t *testing.T) {
	// In go.mongodb.org/mongo-driver/v2, decoding RunCommand into bson.M decodes nested
	// documents as bson.D rather than bson.M. Verify cursor extraction, batch unwrapping,
	// and RowBuffer truncation work identically for bson.D-nested responses.
	rawResp := bson.M{
		"ok": 1.0,
		"cursor": bson.D{
			{Key: "id", Value: int64(0)},
			{Key: "ns", Value: "shop.orders"},
			{Key: "firstBatch", Value: bson.A{
				bson.D{{Key: "_id", Value: int32(1)}, {Key: "status", Value: "paid"}},
				bson.D{{Key: "_id", Value: int32(2)}, {Key: "status", Value: "open"}},
				bson.D{{Key: "_id", Value: int32(3)}, {Key: "status", Value: "closed"}},
			}},
		},
	}

	cur, ok := asBSONMap(rawResp["cursor"])
	if !ok {
		t.Fatalf("asBSONMap failed to extract bson.D cursor")
	}
	mc := &mongoConn{dbName: "shop"}
	res, err := mc.collectMongoCursor(context.Background(), cur, driver.ExecOpts{MaxRows: 2, MaxBytes: 64 * 1024}, time.Now())
	if err != nil {
		t.Fatalf("collectMongoCursor: %v", err)
	}
	if res.ReturnedRows != 2 || len(res.Documents) != 2 || !res.Truncated {
		t.Fatalf("expected 2 returned rows with Truncated=true, got returned=%d len=%d truncated=%v", res.ReturnedRows, len(res.Documents), res.Truncated)
	}
	first, ok := res.Documents[0].(map[string]any)
	if !ok || first["status"] != "paid" {
		t.Fatalf("unexpected first unwrapped doc: %#v", res.Documents[0])
	}

	// Verify compound index key order is preserved from bson.D in listIndexes output.
	rawIdx := bson.D{
		{Key: "v", Value: int32(2)},
		{Key: "key", Value: bson.D{{Key: "tenant_id", Value: int32(1)}, {Key: "created_at", Value: int32(-1)}, {Key: "user_id", Value: int32(1)}}},
		{Key: "name", Value: "idx_tenant_created_user"},
		{Key: "unique", Value: true},
	}
	idx, ok := parseMongoIndexSummary(rawIdx)
	if !ok {
		t.Fatalf("parseMongoIndexSummary failed for bson.D index")
	}
	if idx.Name != "idx_tenant_created_user" || !idx.Unique || idx.Primary {
		t.Fatalf("unexpected index metadata: %+v", idx)
	}
	wantCols := []string{"tenant_id", "created_at", "user_id"}
	if len(idx.Columns) != len(wantCols) || idx.Columns[0] != wantCols[0] || idx.Columns[1] != wantCols[1] || idx.Columns[2] != wantCols[2] {
		t.Fatalf("expected preserved compound key order %v, got %v", wantCols, idx.Columns)
	}
}
