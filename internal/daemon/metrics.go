package daemon

import (
	"fmt"
	"io"
	"net/http"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/x0c/agent-dbctl/internal/types"
)

type httpMetricKey struct {
	surface     string
	method      string
	statusClass string
}

type opMetricKey struct {
	target    string
	env       string
	engine    string
	risk      string
	status    string
	errorCode string
}

type preflightMetricKey struct {
	target  string
	env     string
	engine  string
	outcome string
}

type approvalMetricKey struct {
	target  string
	env     string
	outcome string
}

type notifyMetricKey struct {
	channel string
	outcome string
}

type targetProbeMetric struct {
	target    string
	env       string
	engine    string
	up        float64
	latencyMs float64
}

// ServerMetrics tracks operational counters and gauges exported in Prometheus text format.
type ServerMetrics struct {
	startedAt time.Time
	version   string
	commit    string

	mu            sync.Mutex
	httpRequests  map[httpMetricKey]int64
	operations    map[opMetricKey]int64
	preflights    map[preflightMetricKey]int64
	approvals     map[approvalMetricKey]int64
	notifications map[notifyMetricKey]int64
	targetProbes  map[string]targetProbeMetric
}

// NewServerMetrics constructs a metrics registry for `agent-dbctl serve`.
func NewServerMetrics(version, commit string) *ServerMetrics {
	return &ServerMetrics{
		startedAt:     time.Now().UTC(),
		version:       version,
		commit:        commit,
		httpRequests:  make(map[httpMetricKey]int64),
		operations:    make(map[opMetricKey]int64),
		preflights:    make(map[preflightMetricKey]int64),
		approvals:     make(map[approvalMetricKey]int64),
		notifications: make(map[notifyMetricKey]int64),
		targetProbes:  make(map[string]targetProbeMetric),
	}
}

func (m *ServerMetrics) RecordHTTP(surface, method string, statusCode int) {
	if m == nil {
		return
	}
	sc := fmt.Sprintf("%dxx", statusCode/100)
	if statusCode < 100 || statusCode > 599 {
		sc = "other"
	}
	k := httpMetricKey{surface: surface, method: method, statusClass: sc}
	m.mu.Lock()
	m.httpRequests[k]++
	m.mu.Unlock()
}

func (m *ServerMetrics) RecordOperation(target, env, engine string, risk types.RiskLevel, status types.OperationStatus, errCode string) {
	if m == nil {
		return
	}
	k := opMetricKey{
		target:    target,
		env:       env,
		engine:    engine,
		risk:      string(risk),
		status:    string(status),
		errorCode: errCode,
	}
	m.mu.Lock()
	m.operations[k]++
	m.mu.Unlock()
}

func (m *ServerMetrics) RecordPreflight(target, env, engine, outcome string) {
	if m == nil {
		return
	}
	k := preflightMetricKey{target: target, env: env, engine: engine, outcome: outcome}
	m.mu.Lock()
	m.preflights[k]++
	m.mu.Unlock()
}

func (m *ServerMetrics) RecordApproval(target, env, outcome string) {
	if m == nil {
		return
	}
	k := approvalMetricKey{target: target, env: env, outcome: outcome}
	m.mu.Lock()
	m.approvals[k]++
	m.mu.Unlock()
}

func (m *ServerMetrics) RecordNotification(channel string, err error) {
	if m == nil {
		return
	}
	outcome := "ok"
	if err != nil {
		outcome = "error"
	}
	k := notifyMetricKey{channel: channel, outcome: outcome}
	m.mu.Lock()
	m.notifications[k]++
	m.mu.Unlock()
}

func (m *ServerMetrics) SetTargetProbe(target, env, engine string, reachable bool, latencyMs int64) {
	if m == nil || target == "" {
		return
	}
	up := 0.0
	if reachable {
		up = 1.0
	}
	m.mu.Lock()
	m.targetProbes[target] = targetProbeMetric{
		target:    target,
		env:       env,
		engine:    engine,
		up:        up,
		latencyMs: float64(latencyMs),
	}
	m.mu.Unlock()
}

// PruneTargetProbes drops metrics for targets no longer present in activeTargetRefs.
func (m *ServerMetrics) PruneTargetProbes(activeTargetRefs map[string]bool) {
	if m == nil {
		return
	}
	m.mu.Lock()
	for ref := range m.targetProbes {
		if !activeTargetRefs[ref] {
			delete(m.targetProbes, ref)
		}
	}
	m.mu.Unlock()
}

// WritePrometheus writes all metrics in Prometheus text exposition format (0.0.4).
func (m *ServerMetrics) WritePrometheus(w io.Writer, pendingApprovals int) {
	if m == nil {
		return
	}
	var b strings.Builder
	b.Grow(4096)

	fmt.Fprintf(&b, "# HELP agent_dbctl_info Build metadata for agent-dbctl server.\n")
	fmt.Fprintf(&b, "# TYPE agent_dbctl_info gauge\n")
	fmt.Fprintf(&b, "agent_dbctl_info{version=%q,commit=%q} 1\n", m.version, m.commit)

	fmt.Fprintf(&b, "# HELP process_start_time_seconds Start time of the server process since unix epoch.\n")
	fmt.Fprintf(&b, "# TYPE process_start_time_seconds gauge\n")
	fmt.Fprintf(&b, "process_start_time_seconds %.3f\n", float64(m.startedAt.UnixMilli())/1000.0)

	fmt.Fprintf(&b, "# HELP go_goroutines Number of goroutines currently running.\n")
	fmt.Fprintf(&b, "# TYPE go_goroutines gauge\n")
	fmt.Fprintf(&b, "go_goroutines %d\n", runtime.NumGoroutine())

	fmt.Fprintf(&b, "# HELP agent_dbctl_approvals_pending Current number of pending approval requests.\n")
	fmt.Fprintf(&b, "# TYPE agent_dbctl_approvals_pending gauge\n")
	fmt.Fprintf(&b, "agent_dbctl_approvals_pending %d\n", pendingApprovals)

	m.mu.Lock()
	httpSnap := make([]struct {
		k httpMetricKey
		v int64
	}, 0, len(m.httpRequests))
	for k, v := range m.httpRequests {
		httpSnap = append(httpSnap, struct {
			k httpMetricKey
			v int64
		}{k, v})
	}
	opSnap := make([]struct {
		k opMetricKey
		v int64
	}, 0, len(m.operations))
	for k, v := range m.operations {
		opSnap = append(opSnap, struct {
			k opMetricKey
			v int64
		}{k, v})
	}
	pfSnap := make([]struct {
		k preflightMetricKey
		v int64
	}, 0, len(m.preflights))
	for k, v := range m.preflights {
		pfSnap = append(pfSnap, struct {
			k preflightMetricKey
			v int64
		}{k, v})
	}
	aprSnap := make([]struct {
		k approvalMetricKey
		v int64
	}, 0, len(m.approvals))
	for k, v := range m.approvals {
		aprSnap = append(aprSnap, struct {
			k approvalMetricKey
			v int64
		}{k, v})
	}
	notSnap := make([]struct {
		k notifyMetricKey
		v int64
	}, 0, len(m.notifications))
	for k, v := range m.notifications {
		notSnap = append(notSnap, struct {
			k notifyMetricKey
			v int64
		}{k, v})
	}
	probeSnap := make([]targetProbeMetric, 0, len(m.targetProbes))
	for _, p := range m.targetProbes {
		probeSnap = append(probeSnap, p)
	}
	m.mu.Unlock()

	sort.Slice(httpSnap, func(i, j int) bool {
		a, c := httpSnap[i].k, httpSnap[j].k
		if a.surface != c.surface {
			return a.surface < c.surface
		}
		if a.method != c.method {
			return a.method < c.method
		}
		return a.statusClass < c.statusClass
	})
	fmt.Fprintf(&b, "# HELP agent_dbctl_http_requests_total Total HTTP requests handled by surface and status class.\n")
	fmt.Fprintf(&b, "# TYPE agent_dbctl_http_requests_total counter\n")
	for _, it := range httpSnap {
		fmt.Fprintf(&b, "agent_dbctl_http_requests_total{surface=%q,method=%q,status_class=%q} %d\n",
			it.k.surface, it.k.method, it.k.statusClass, it.v)
	}

	sort.Slice(opSnap, func(i, j int) bool {
		a, c := opSnap[i].k, opSnap[j].k
		if a.target != c.target {
			return a.target < c.target
		}
		if a.status != c.status {
			return a.status < c.status
		}
		return a.errorCode < c.errorCode
	})
	fmt.Fprintf(&b, "# HELP agent_dbctl_operations_total Total terminal database operations by target, risk, status, and error code.\n")
	fmt.Fprintf(&b, "# TYPE agent_dbctl_operations_total counter\n")
	for _, it := range opSnap {
		fmt.Fprintf(&b, "agent_dbctl_operations_total{target=%q,env=%q,engine=%q,risk=%q,status=%q,error_code=%q} %d\n",
			it.k.target, it.k.env, it.k.engine, it.k.risk, it.k.status, it.k.errorCode, it.v)
	}

	sort.Slice(pfSnap, func(i, j int) bool {
		a, c := pfSnap[i].k, pfSnap[j].k
		if a.target != c.target {
			return a.target < c.target
		}
		return a.outcome < c.outcome
	})
	fmt.Fprintf(&b, "# HELP agent_dbctl_preflight_total Total preflight EXPLAIN checks by outcome.\n")
	fmt.Fprintf(&b, "# TYPE agent_dbctl_preflight_total counter\n")
	for _, it := range pfSnap {
		fmt.Fprintf(&b, "agent_dbctl_preflight_total{target=%q,env=%q,engine=%q,outcome=%q} %d\n",
			it.k.target, it.k.env, it.k.engine, it.k.outcome, it.v)
	}

	sort.Slice(aprSnap, func(i, j int) bool {
		a, c := aprSnap[i].k, aprSnap[j].k
		if a.target != c.target {
			return a.target < c.target
		}
		return a.outcome < c.outcome
	})
	fmt.Fprintf(&b, "# HELP agent_dbctl_approvals_total Total approval lifecycle transitions by outcome.\n")
	fmt.Fprintf(&b, "# TYPE agent_dbctl_approvals_total counter\n")
	for _, it := range aprSnap {
		fmt.Fprintf(&b, "agent_dbctl_approvals_total{target=%q,env=%q,outcome=%q} %d\n",
			it.k.target, it.k.env, it.k.outcome, it.v)
	}

	sort.Slice(notSnap, func(i, j int) bool {
		a, c := notSnap[i].k, notSnap[j].k
		if a.channel != c.channel {
			return a.channel < c.channel
		}
		return a.outcome < c.outcome
	})
	fmt.Fprintf(&b, "# HELP agent_dbctl_notifications_total Total out-of-band approval notification deliveries.\n")
	fmt.Fprintf(&b, "# TYPE agent_dbctl_notifications_total counter\n")
	for _, it := range notSnap {
		fmt.Fprintf(&b, "agent_dbctl_notifications_total{channel=%q,outcome=%q} %d\n",
			it.k.channel, it.k.outcome, it.v)
	}

	sort.Slice(probeSnap, func(i, j int) bool { return probeSnap[i].target < probeSnap[j].target })
	fmt.Fprintf(&b, "# HELP agent_dbctl_target_probe_up Live connectivity probe status (1=reachable, 0=unreachable) for active targets.\n")
	fmt.Fprintf(&b, "# TYPE agent_dbctl_target_probe_up gauge\n")
	for _, p := range probeSnap {
		fmt.Fprintf(&b, "agent_dbctl_target_probe_up{target=%q,env=%q,engine=%q} %.0f\n",
			p.target, p.env, p.engine, p.up)
	}
	fmt.Fprintf(&b, "# HELP agent_dbctl_target_probe_latency_ms Last live connectivity probe latency in milliseconds.\n")
	fmt.Fprintf(&b, "# TYPE agent_dbctl_target_probe_latency_ms gauge\n")
	for _, p := range probeSnap {
		fmt.Fprintf(&b, "agent_dbctl_target_probe_latency_ms{target=%q,env=%q,engine=%q} %.0f\n",
			p.target, p.env, p.engine, p.latencyMs)
	}

	_, _ = io.WriteString(w, b.String())
}

type statusCaptureWriter struct {
	http.ResponseWriter
	status int
}

func (w *statusCaptureWriter) WriteHeader(code int) {
	if w.status == 0 {
		w.status = code
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *statusCaptureWriter) Write(p []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	return w.ResponseWriter.Write(p)
}

func (w *statusCaptureWriter) Flush() {
	if f, ok := w.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func (w *statusCaptureWriter) Unwrap() http.ResponseWriter {
	return w.ResponseWriter
}

func classifyPreflightOutcome(pf *types.PreflightReport, openErr error) (string, string) {
	if openErr != nil {
		return "error", openErr.Error()
	}
	if pf == nil {
		return "skipped", ""
	}
	for _, w := range pf.Warnings {
		lw := strings.ToLower(w)
		if strings.Contains(lw, "failed") || strings.Contains(lw, "error") {
			return "error", strings.Join(pf.Warnings, "; ")
		}
	}
	for _, w := range pf.Warnings {
		if strings.Contains(strings.ToLower(w), "skipped") {
			return "skipped", ""
		}
	}
	if pf.FullScan {
		return "full_scan", ""
	}
	return "ok", ""
}

// NewMetricsHandler serves Prometheus /metrics and /healthz on an isolated internal listener.
func NewMetricsHandler(svc *Service) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		writeJSONResp(w, http.StatusOK, map[string]string{"status": "running", "surface": "metrics"})
	})
	mux.HandleFunc("GET /metrics", func(w http.ResponseWriter, r *http.Request) {
		pendingCount := 0
		if svc != nil && svc.store != nil {
			if items, err := svc.store.ListApprovals(r.Context(), string(types.ApprovalPending), 500); err == nil {
				pendingCount = len(items)
			}
		}
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		svc.metrics.WritePrometheus(w, pendingCount)
	})
	return mux
}

func (s *Service) logInfo(msg string, args ...any) {
	if s != nil && s.logger != nil {
		s.logger.Info(msg, args...)
	}
}

func (s *Service) logWarn(msg string, args ...any) {
	if s != nil && s.logger != nil {
		s.logger.Warn(msg, args...)
	}
}

func (s *Service) logError(msg string, args ...any) {
	if s != nil && s.logger != nil {
		s.logger.Error(msg, args...)
	}
}

func observabilityMiddleware(svc *Service, surface string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		cw := &statusCaptureWriter{ResponseWriter: w}
		next.ServeHTTP(cw, r)
		status := cw.status
		if status == 0 {
			status = http.StatusOK
		}
		if svc != nil {
			svc.metrics.RecordHTTP(surface, r.Method, status)
			if status >= 500 {
				svc.logError("http server error",
					"surface", surface,
					"method", r.Method,
					"path", r.URL.Path,
					"status", status,
					"duration_ms", time.Since(start).Milliseconds(),
				)
			} else if status >= 400 &&
				!(status == http.StatusUnauthorized && r.URL.Path == "/api/v1/bootstrap") &&
				!(status == http.StatusNotFound && !strings.HasPrefix(r.URL.Path, "/api/") && !strings.HasPrefix(r.URL.Path, "/rpc/")) {
				svc.logWarn("http client error",
					"surface", surface,
					"method", r.Method,
					"path", r.URL.Path,
					"status", status,
					"duration_ms", time.Since(start).Milliseconds(),
				)
			}
		}
	})
}
