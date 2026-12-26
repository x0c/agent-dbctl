package daemon

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"log/slog"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/x0c/agent-dbctl/internal/approval"
	"github.com/x0c/agent-dbctl/internal/audit"
	"github.com/x0c/agent-dbctl/internal/auth"
	"github.com/x0c/agent-dbctl/internal/config"
	"github.com/x0c/agent-dbctl/internal/driver"
	"github.com/x0c/agent-dbctl/internal/driver/builtin"
	drvplugin "github.com/x0c/agent-dbctl/internal/driver/plugin"
	"github.com/x0c/agent-dbctl/internal/netdial"
	"github.com/x0c/agent-dbctl/internal/rbac"
	"github.com/x0c/agent-dbctl/internal/secrets"
	"github.com/x0c/agent-dbctl/internal/store"
	"github.com/x0c/agent-dbctl/internal/types"
)

// Identity identifies the running daemon process so CLIs detect stale versions cleanly.
type Identity struct {
	Version       string           `json:"version"`
	Commit        string           `json:"commit"`
	PID           int              `json:"pid,omitempty"`
	Session       string           `json:"session,omitempty"`
	ConfigHome    string           `json:"config_home,omitempty"`
	WebURL        string           `json:"web_url"`
	StartedAt     string           `json:"started_at_utc"`
	Mode          types.ServerMode `json:"mode,omitempty"`
	APIVersion    int              `json:"api_version,omitempty"`
	MinCLIVersion string           `json:"min_cli_version,omitempty"`
	NodeID        string           `json:"node_id,omitempty"`
}

// Event is pushed over SSE to live Web Console subscribers and cross-node Pub/Sub.
type Event struct {
	Type    string          `json:"type"`
	Data    any             `json:"data,omitempty"`
	RawData json.RawMessage `json:"-"`
}

type sseSubscriber struct {
	ch        chan Event
	principal types.Principal
}

// Service owns all local or remote daemon business orchestration.
type Service struct {
	mode         types.ServerMode
	nodeID       string
	serverCfg    *config.ServerConfig
	paths        config.Paths
	store        *store.Store
	secrets      secrets.Store
	drivers      *driver.Registry
	plugins      *drvplugin.Manager
	approvals    *approval.Manager
	localWeb     *approval.LocalWebProvider
	slots        audit.ResultRelay
	bus          EventBus
	tunnels      *netdial.TunnelPool
	connPool     *driver.ConnPool
	dialPolicy   netdial.DialPolicy
	secretPolicy secrets.ServerPolicy
	oidcClient   *auth.OIDCClient
	identity     Identity
	logger       *slog.Logger
	metrics      *ServerMetrics

	rootCtx    context.Context
	cancelRoot context.CancelFunc
	wgMu       sync.RWMutex
	stopping   bool
	wg         sync.WaitGroup

	opMu      sync.Mutex
	opWaiters map[string]chan types.ExecResponse
	opActive  map[string]context.CancelFunc

	sseMu   sync.Mutex
	sseSubs map[*sseSubscriber]struct{}

	uiSessionToken string
	uiCSRFToken    string
}

// NewService wires up Store, Secrets, Drivers, Plugins, Approvals, TunnelPool, ConnPool, and ResultSlots for local mode.
func NewService(ctx context.Context, paths config.Paths, version, commit string) (*Service, error) {
	st, err := store.Open(ctx, paths.DBPath)
	if err != nil {
		return nil, err
	}
	sec := secrets.NewStore(paths)
	reg := driver.NewRegistry()
	builtin.RegisterAll(reg)

	pm := drvplugin.NewManager(paths.PluginsDir, reg)
	_, _ = pm.Reload()

	slots := audit.NewMemoryResultRelay(10 * time.Minute)
	appMgr := approval.NewManager(st)
	tunnels := netdial.NewTunnelPool(netdial.TunnelPoolConfig{})
	connPool := driver.NewConnPool(driver.ConnPoolConfig{})
	bus := NewMemoryEventBus()

	rootCtx, cancelRoot := context.WithCancel(context.Background())
	svc := &Service{
		mode:      types.ModeLocal,
		nodeID:    "local-" + randomHexToken(4),
		paths:     paths,
		store:     st,
		secrets:   sec,
		drivers:   reg,
		plugins:   pm,
		approvals: appMgr,
		slots:     slots,
		bus:       bus,
		tunnels:   tunnels,
		connPool:  connPool,
		identity: Identity{
			Version:    version,
			Commit:     commit,
			PID:        os.Getpid(),
			Session:    paths.Session,
			ConfigHome: paths.ConfigHome,
			StartedAt:  time.Now().UTC().Format(time.RFC3339),
			Mode:       types.ModeLocal,
			APIVersion: 1,
		},
		rootCtx:        rootCtx,
		cancelRoot:     cancelRoot,
		opWaiters:      make(map[string]chan types.ExecResponse),
		opActive:       make(map[string]context.CancelFunc),
		sseSubs:        make(map[*sseSubscriber]struct{}),
		uiSessionToken: randomHexToken(32),
		uiCSRFToken:    randomHexToken(32),
	}

	lw := approval.NewLocalWebProvider(func(approvalID string) {
		svc.broadcast(Event{Type: "approval_created", Data: map[string]string{"approval_id": approvalID}})
	})
	svc.localWeb = lw
	appMgr.RegisterProvider(lw)

	_ = bus.Start(rootCtx, svc.handleBusEvent)
	slots.Start(rootCtx)
	return svc, nil
}

// SetWebURL updates the active loopback Web Console URL after binding.
func (s *Service) SetWebURL(u string) {
	s.identity.WebURL = u
	s.localWeb.SetBaseURL(u)
}

// Identity returns daemon runtime metadata.
func (s *Service) Identity() Identity {
	return s.identity
}

// Store exposes the transactional SQLite store for HTTP CRUD handlers.
func (s *Service) Store() *store.Store {
	return s.store
}

// Secrets exposes the credential secret store.
func (s *Service) Secrets() secrets.Store {
	return s.secrets
}

// Drivers exposes the driver registry.
func (s *Service) Drivers() *driver.Registry {
	return s.drivers
}

// Plugins exposes the external plugin manager.
func (s *Service) Plugins() *drvplugin.Manager {
	return s.plugins
}

// UISessionToken returns the daemon-scoped cryptographic browser session cookie token.
func (s *Service) UISessionToken() string {
	return s.uiSessionToken
}

// UICSRFToken returns the daemon-scoped cryptographic CSRF token required on mutating Web API calls.
func (s *Service) UICSRFToken() string {
	return s.uiCSRFToken
}

// CredentialSetupURL builds a deep-link URL to open the password-entry dialog for a credential in Web UI.
func (s *Service) CredentialSetupURL(credID string) string {
	base := strings.TrimRight(s.identity.WebURL, "/")
	if base == "" || credID == "" {
		return ""
	}
	return base + "/catalog?subtab=credentials&credential=" + url.QueryEscape(credID)
}

func randomHexToken(nBytes int) string {
	b := make([]byte, nBytes)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// Done returns a channel closed when the daemon begins shutting down.
func (s *Service) Done() <-chan struct{} {
	return s.rootCtx.Done()
}

// CancelBackground cancels long-lived background streams/waiters at shutdown start.
func (s *Service) CancelBackground() {
	s.wgMu.Lock()
	s.stopping = true
	if s.cancelRoot != nil {
		s.cancelRoot()
	}
	s.wgMu.Unlock()
}

func (s *Service) goBackground(fn func(context.Context)) bool {
	if s == nil {
		return false
	}
	s.wgMu.RLock()
	if s.stopping || s.rootCtx == nil || s.rootCtx.Err() != nil {
		s.wgMu.RUnlock()
		return false
	}
	s.wg.Add(1)
	s.wgMu.RUnlock()
	go func() {
		defer s.wg.Done()
		fn(s.rootCtx)
	}()
	return true
}

// Shutdown gracefully stops background workers, slots, pools, approvals, plugins, and store.
func (s *Service) Shutdown() {
	s.CancelBackground()
	s.approvals.Shutdown()
	s.wg.Wait()
	s.slots.Wait()
	_ = s.slots.Close()
	if s.bus != nil {
		_ = s.bus.Close()
	}
	if s.connPool != nil {
		_ = s.connPool.Close()
	}
	if s.tunnels != nil {
		_ = s.tunnels.Close()
	}
	s.plugins.Shutdown()
	_ = s.store.Close()
}

// Mode returns the active daemon runtime mode ("local" or "server").
func (s *Service) Mode() types.ServerMode {
	if s.mode == "" {
		return types.ModeLocal
	}
	return s.mode
}

// IsServerMode reports whether Service is running as a multi-user remote server.
func (s *Service) IsServerMode() bool {
	return s.Mode() == types.ModeServer
}

// ServerConfig returns the active server configuration (nil in local mode).
func (s *Service) ServerConfig() *config.ServerConfig {
	return s.serverCfg
}

// InvalidateCatalogPools clears pooled connections/tunnels locally and notifies replicas.
func (s *Service) InvalidateCatalogPools(kind, id string) {
	s.invalidateLocalPools(kind, id)
	s.broadcast(Event{Type: "catalog_updated", Data: map[string]string{"kind": kind, "id": id}})
}

func (s *Service) invalidateLocalPools(kind, id string) {
	if s.connPool != nil {
		switch kind {
		case "target":
			s.connPool.InvalidateTarget(id)
		case "instance":
			s.connPool.InvalidateInstance(id)
		case "network", "network_profile":
			s.connPool.InvalidateNetwork(id)
		case "credential":
			s.connPool.InvalidateCredential(id)
		default:
			s.connPool.InvalidateAll()
		}
	}
	if s.tunnels != nil {
		if (kind == "network" || kind == "network_profile") && id != "" {
			s.tunnels.InvalidateProfile(id)
		} else if kind == "topology" || kind == "" || kind == "credential" {
			s.tunnels.InvalidateAll()
		}
	}
}

func (s *Service) handleBusEvent(ev Event) {
	switch ev.Type {
	case "approval_resolved":
		if len(ev.RawData) > 0 {
			var app types.ApprovalRequest
			if json.Unmarshal(ev.RawData, &app) == nil && app.ID != "" {
				s.approvals.NotifyExternalResolution(app)
			}
		}
	case "operation_cancel":
		if len(ev.RawData) > 0 {
			var payload struct {
				OperationID string `json:"operation_id"`
			}
			if json.Unmarshal(ev.RawData, &payload) == nil && payload.OperationID != "" {
				s.opMu.Lock()
				cancelFn := s.opActive[payload.OperationID]
				s.opMu.Unlock()
				if cancelFn != nil {
					cancelFn()
				}
			}
		}
		return
	case "catalog_updated":
		if len(ev.RawData) > 0 {
			var payload struct {
				Kind string `json:"kind"`
				ID   string `json:"id"`
			}
			if json.Unmarshal(ev.RawData, &payload) == nil {
				s.invalidateLocalPools(payload.Kind, payload.ID)
			}
		}
	}
	s.broadcastLocalSSE(ev)
}

func (s *Service) subscribeSSE(p types.Principal) *sseSubscriber {
	sub := &sseSubscriber{
		ch:        make(chan Event, 32),
		principal: p,
	}
	s.sseMu.Lock()
	s.sseSubs[sub] = struct{}{}
	s.sseMu.Unlock()
	return sub
}

func (s *Service) unsubscribeSSE(sub *sseSubscriber) {
	s.sseMu.Lock()
	delete(s.sseSubs, sub)
	s.sseMu.Unlock()
	close(sub.ch)
}

func (s *Service) broadcast(ev Event) {
	s.broadcastLocalSSE(ev)
	if s.bus != nil {
		_ = s.bus.Publish(context.Background(), ev)
	}
}

func (s *Service) broadcastLocalSSE(ev Event) {
	s.sseMu.Lock()
	defer s.sseMu.Unlock()
	for sub := range s.sseSubs {
		filtered, allowed := s.filterEventForPrincipal(sub.principal, ev)
		if !allowed {
			continue
		}
		select {
		case sub.ch <- filtered:
		default:
		}
	}
}

func (s *Service) filterEventForPrincipal(p types.Principal, ev Event) (Event, bool) {
	if !s.IsServerMode() || rbac.IsPlatformAdmin(p) {
		return ev, true
	}
	switch ev.Type {
	case "operation_updated":
		var op types.Operation
		if rawOp, ok := ev.Data.(types.Operation); ok {
			op = rawOp
		} else if len(ev.RawData) > 0 {
			_ = json.Unmarshal(ev.RawData, &op)
		}
		if op.ID != "" && !rbac.CanViewOperation(p, op) {
			return Event{}, false
		}
		// Never broadcast raw unredacted SQL over SSE in server mode.
		op.QueryText = ""
		ev.Data = op
		return ev, true
	case "approval_resolved":
		var app types.ApprovalRequest
		if rawApp, ok := ev.Data.(types.ApprovalRequest); ok {
			app = rawApp
		} else if len(ev.RawData) > 0 {
			_ = json.Unmarshal(ev.RawData, &app)
		}
		if app.ID != "" && (app.PrincipalID == "" || app.PrincipalID != p.ID) {
			sysID := ""
			if app.SystemSlug != "" {
				if sys, err := s.store.ResolveSystem(context.Background(), app.SystemSlug); err == nil {
					sysID = sys.ID
				}
			}
			if rbac.EffectiveRoleForScope(p, rbac.ResourceScope{
				SystemID:        sysID,
				SystemSlug:      app.SystemSlug,
				EnvironmentCode: app.EnvironmentCode,
			}) == "" {
				return Event{}, false
			}
		}
		app.QueryText = ""
		ev.Data = app
		return ev, true
	default:
		return ev, true
	}
}
