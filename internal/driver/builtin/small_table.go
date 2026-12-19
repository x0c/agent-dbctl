package builtin

import (
	"strconv"
	"strings"
)

const (
	// pgSmallTableMaxTotalCost bounds PostgreSQL / openGauss / KingbaseES Seq Scan
	// Total Cost for small-table exemption. Requiring both low Plan Rows and low
	// Total Cost prevents selective-filter Seq Scans on large tables (low post-filter
	// Plan Rows, high I/O Total Cost) from bypassing full-scan approval.
	pgSmallTableMaxTotalCost = 250.0

	// mssqlSmallTableMaxCost bounds SQL Server SHOWPLAN_ALL TotalSubtreeCost for
	// small-table Table/Clustered Index Scan exemption (~1-20 pages).
	mssqlSmallTableMaxCost = 0.05

	// oracleSmallTableMaxCost bounds Oracle DBMS_XPLAN Cost for small-table exemption.
	oracleSmallTableMaxCost int64 = 15

	// damengSmallTableMaxCost bounds Dameng DM8 EXPLAIN cost for small-table exemption.
	damengSmallTableMaxCost int64 = 15
)

func asFloat64(v any) (float64, bool) {
	switch n := v.(type) {
	case float64:
		return n, true
	case float32:
		return float64(n), true
	case int64:
		return float64(n), true
	case int:
		return float64(n), true
	case uint64:
		return float64(n), true
	case string:
		f, err := strconv.ParseFloat(strings.TrimSpace(n), 64)
		if err != nil {
			return 0, false
		}
		return f, true
	default:
		return 0, false
	}
}
