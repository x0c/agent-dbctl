package daemon

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/x0c/agent-dbctl/internal/approval"
	"github.com/x0c/agent-dbctl/internal/audit"
	"github.com/x0c/agent-dbctl/internal/auth"
	"github.com/x0c/agent-dbctl/internal/config"
	"github.com/x0c/agent-dbctl/internal/driver"
	"github.com/x0c/agent-dbctl/internal/driver/builtin"
	drvplugin "github.com/x0c/agent-dbctl/internal/driver/plugin"
	"github.com/x0c/agent-dbctl/internal/netdial"
	"github.com/x0c/agent-dbctl/internal/secrets"
	"github.com/x0c/agent-dbctl/internal/store"
	"github.com/x0c/agent-dbctl/internal/types"
)

// NewServerService constructs a multi-user enterprise Service configured by ServerConfig.
func NewServerService(ctx context.Context, paths config.Paths, srvCfg config.ServerConfig, version, commit string) (*Service, error) {
	if err := srvCfg.Validate(); err != nil {
		return nil, err
	}

	var st *store.Store
	var err error
	if srvCfg.Storage.PostgresSkipMigrations {
		st, err = store.OpenPreparedPostgres(ctx, srvCfg.Storage.DSN)
	} else if strings.EqualFold(srvCfg.Storage.Driver, "postgres") {
		st, err = store.OpenPostgres(ctx, srvCfg.Storage.DSN)
	} else {
		st, err = store.Open(ctx, srvCfg.Storage.DBPath)
	}
	if err != nil {
		return nil, err
	}

	kek, err := secrets.ParseMasterKey(srvCfg.Secrets.MasterKey)
	if err != nil {
		_ = st.Close()
		return nil, fmt.Errorf("parse server master key: %w", err)
	}

	var secStore secrets.Store
	if strings.EqualFold(srvCfg.Secrets.Driver, "encrypted_file") {
		secStore, err = secrets.NewEncryptedFileStore(paths.ConfigHome+"/secrets.enc", kek)
	} else {
		secStore, err = secrets.NewEncryptedDBStore(st, kek)
	}
	if err != nil {
		_ = st.Close()
		return nil, err
	}

	var slots audit.ResultRelay
	switch strings.ToLower(srvCfg.ResultSlot.Driver) {
	case "redis":
		slots, err = audit.NewRedisResultRelay(srvCfg.ResultSlot.RedisURL, 10*time.Minute, 32<<20)
		if err != nil {
			_ = st.Close()
			return nil, err
		}
	case "postgres":
		slots = audit.NewDBResultRelay(st, 10*time.Minute, 32<<20)
	default:
		slots = audit.NewMemoryResultRelay(10 * time.Minute)
	}

	nodeID := "srv-" + randomHexToken(6)
	var bus EventBus
	switch strings.ToLower(srvCfg.PubSub.Driver) {
	case "postgres":
		bus, err = NewPostgresEventBus(srvCfg.Storage.DSN, nodeID)
		if err != nil {
			_ = slots.Close()
			_ = st.Close()
			return nil, err
		}
	case "redis":
		bus, err = NewRedisEventBus(srvCfg.ResultSlot.RedisURL, nodeID)
		if err != nil {
			_ = slots.Close()
			_ = st.Close()
			return nil, err
		}
	default:
		bus = NewMemoryEventBus()
	}

	dialPol, err := netdial.ParseDialPolicy(true, srvCfg.DisableSSHAuthSock, true, srvCfg.BlockedEgressCIDRs, srvCfg.AllowedEgressCIDRs)
	if err != nil {
		_ = bus.Close()
		_ = slots.Close()
		_ = st.Close()
		return nil, err
	}

	reg := driver.NewRegistry()
	builtin.RegisterAll(reg)
	pm := drvplugin.NewManager(paths.PluginsDir, reg)
	_, _ = pm.Reload()

	appMgr := approval.NewManager(st)
	tunnels := netdial.NewTunnelPool(netdial.TunnelPoolConfig{})
	connPool := driver.NewConnPool(driver.ConnPoolConfig{})

	var oidcClient *auth.OIDCClient
	if srvCfg.Auth.OIDC.Enabled {
		oidcClient = auth.NewOIDCClient(srvCfg.Auth.OIDC.IssuerURL, srvCfg.Auth.OIDC.ClientID, srvCfg.Auth.OIDC.ClientSecret, srvCfg.Auth.OIDC.Scopes)
	}

	cfgCopy := srvCfg
	rootCtx, cancelRoot := context.WithCancel(context.Background())
	svc := &Service{
		mode:       types.ModeServer,
		nodeID:     nodeID,
		serverCfg:  &cfgCopy,
		paths:      paths,
		store:      st,
		secrets:    secStore,
		drivers:    reg,
		plugins:    pm,
		approvals:  appMgr,
		slots:      slots,
		bus:        bus,
		tunnels:    tunnels,
		connPool:   connPool,
		dialPolicy: dialPol,
		secretPolicy: secrets.ServerPolicy{
			Enabled:             true,
			AllowExecForAdmin:   srvCfg.Secrets.AllowExecProviderForAdmin,
			AllowedExecPrefixes: srvCfg.Secrets.AllowedExecPrefixes,
			AllowedEnvPrefixes:  srvCfg.Secrets.AllowedEnvPrefixes,
		},
		oidcClient: oidcClient,
		logger:     slog.New(slog.NewJSONHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo})),
		metrics:    NewServerMetrics(version, commit),
		identity: Identity{
			Version:       version,
			Commit:        commit,
			WebURL:        srvCfg.PublicURL,
			StartedAt:     time.Now().UTC().Format(time.RFC3339),
			Mode:          types.ModeServer,
			APIVersion:    1,
			MinCLIVersion: srvCfg.MinCLIVersion,
			NodeID:        nodeID,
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
	lw.SetHeadless(true)
	reviewBaseURL := srvCfg.PublicURL
	if srvCfg.ApprovalSurface.Enabled() && srvCfg.ApprovalSurface.PreferApprovalURLs {
		reviewBaseURL = srvCfg.ApprovalSurface.PublicURL
	}
	lw.SetBaseURL(reviewBaseURL)
	svc.localWeb = lw
	appMgr.RegisterProvider(lw)
	appMgr.SetNotifierObserver(func(channel, approvalID string, err error) {
		svc.metrics.RecordNotification(channel, err)
		if err != nil {
			svc.logError("approval notification delivery failed", "channel", channel, "approval_id", approvalID, "error", err.Error())
		}
	})
	_ = svc.RegisterWebhookProviderFromEnv()
	if strings.TrimSpace(srvCfg.Notifications.NtfyURL) != "" {
		var timeout time.Duration
		if raw := strings.TrimSpace(srvCfg.Notifications.NtfyTimeout); raw != "" {
			parsed, parseErr := time.ParseDuration(raw)
			if parseErr != nil || parsed <= 0 {
				svc.Shutdown()
				return nil, fmt.Errorf("invalid notifications.ntfy_timeout %q", raw)
			}
			timeout = parsed
		}
		ntfyNotifier, nErr := approval.NewNtfyNotifier(approval.NtfyConfig{
			EndpointURL: srvCfg.Notifications.NtfyURL,
			BearerToken: srvCfg.Notifications.NtfyToken,
			Timeout:     timeout,
		})
		if nErr != nil {
			svc.Shutdown()
			return nil, nErr
		}
		appMgr.RegisterNotifier(ntfyNotifier)
	}

	var issuer string
	var adminSubjects []string
	if oidcClient != nil {
		issuer = oidcClient.IssuerURL
		adminSubjects = srvCfg.Auth.OIDC.AdminSubjects
	}
	if err := st.ReconcileOIDCAdminBindings(ctx, issuer, adminSubjects); err != nil {
		svc.Shutdown()
		return nil, fmt.Errorf("reconcile OIDC admin bindings: %w", err)
	}
	if err := seedBootstrapAdminIfEmpty(ctx, st, srvCfg); err != nil {
		svc.Shutdown()
		return nil, err
	}
	if err := bus.Start(rootCtx, svc.handleBusEvent); err != nil {
		svc.Shutdown()
		return nil, err
	}
	slots.Start(rootCtx)
	return svc, nil
}

func seedBootstrapAdminIfEmpty(ctx context.Context, st *store.Store, cfg config.ServerConfig) error {
	if !cfg.Auth.LocalLoginEnabled || (cfg.Auth.OIDC.Enabled && len(cfg.Auth.OIDC.AdminSubjects) != 0 && cfg.Auth.BootstrapAdminEmail == "") {
		return nil
	}
	cnt, err := st.CountUsers(ctx)
	if err != nil || cnt > 0 {
		return err
	}
	email := strings.TrimSpace(cfg.Auth.BootstrapAdminEmail)
	if email == "" {
		email = "admin@localhost"
	}
	pass := ""
	if cfg.Auth.BootstrapAdminPassEnv != "" {
		pass = strings.TrimSpace(os.Getenv(cfg.Auth.BootstrapAdminPassEnv))
	}
	if pass == "" {
		return fmt.Errorf("first local administrator requires a password via auth.bootstrap_admin_password_env")
	}
	hash, err := auth.HashPassword(pass)
	if err != nil {
		return err
	}
	u, err := st.CreateUser(ctx, "system", types.User{
		Email:        email,
		DisplayName:  "Platform Admin",
		PasswordHash: hash,
		Status:       "active",
	})
	if err != nil {
		return err
	}
	if _, err := st.UpsertRoleBinding(ctx, "system", types.RoleBinding{
		UserID:    u.ID,
		Role:      types.RolePlatformAdmin,
		ScopeType: types.ScopeGlobal,
		CreatedBy: "system",
	}); err != nil {
		return err
	}
	return nil
}

// RemoteServer hosts the unified HTTPS-ready Web Console + RPC API for `agent-dbctl serve`.
type RemoteServer struct {
	svc             *Service
	ln              net.Listener
	httpSrv         *http.Server
	approvalLn      net.Listener
	approvalHTTPSrv *http.Server
	metricsLn       net.Listener
	metricsHTTPSrv  *http.Server
	shutdownCh      chan struct{}
}

// StartRemoteServer binds the server listener(s), recovers stale node operations, and starts lease reaping.
func StartRemoteServer(ctx context.Context, paths config.Paths, srvCfg config.ServerConfig, version, commit string) (*RemoteServer, error) {
	svc, err := NewServerService(ctx, paths, srvCfg, version, commit)
	if err != nil {
		return nil, err
	}
	if _, err := svc.store.RecoverNodeOperations(ctx, svc.nodeID, "system"); err != nil {
		svc.Shutdown()
		return nil, fmt.Errorf("recover server operations: %w", err)
	}
	ln, err := net.Listen("tcp", srvCfg.ListenAddr)
	if err != nil {
		svc.Shutdown()
		return nil, fmt.Errorf("listen %s: %w", srvCfg.ListenAddr, err)
	}
	rs := &RemoteServer{
		svc:        svc,
		ln:         ln,
		shutdownCh: make(chan struct{}),
	}
	rs.httpSrv = &http.Server{
		Handler:           NewRemoteServerHandler(svc),
		ReadHeaderTimeout: 5 * time.Second,
	}
	if srvCfg.ApprovalSurface.Enabled() {
		appLn, err := net.Listen("tcp", srvCfg.ApprovalSurface.ListenAddr)
		if err != nil {
			_ = ln.Close()
			svc.Shutdown()
			return nil, fmt.Errorf("listen approval_surface %s: %w", srvCfg.ApprovalSurface.ListenAddr, err)
		}
		rs.approvalLn = appLn
		rs.approvalHTTPSrv = &http.Server{
			Handler:           NewApprovalOnlyServerHandler(svc),
			ReadHeaderTimeout: 5 * time.Second,
		}
	}
	if strings.TrimSpace(srvCfg.MetricsListenAddr) != "" {
		mLn, err := net.Listen("tcp", srvCfg.MetricsListenAddr)
		if err != nil {
			if rs.approvalLn != nil {
				_ = rs.approvalLn.Close()
			}
			_ = ln.Close()
			svc.Shutdown()
			return nil, fmt.Errorf("listen metrics %s: %w", srvCfg.MetricsListenAddr, err)
		}
		rs.metricsLn = mLn
		rs.metricsHTTPSrv = &http.Server{
			Handler:           NewMetricsHandler(svc),
			ReadHeaderTimeout: 5 * time.Second,
		}
	}
	return rs, nil
}

func (s *RemoteServer) Addr() string { return s.ln.Addr().String() }
func (s *RemoteServer) ApprovalAddr() string {
	if s.approvalLn == nil {
		return ""
	}
	return s.approvalLn.Addr().String()
}
func (s *RemoteServer) MetricsAddr() string {
	if s.metricsLn == nil {
		return ""
	}
	return s.metricsLn.Addr().String()
}
func (s *RemoteServer) Service() *Service { return s.svc }

func (s *RemoteServer) Run(ctx context.Context) error {
	s.svc.logInfo("agent-dbctl server starting",
		"version", s.svc.identity.Version,
		"commit", s.svc.identity.Commit,
		"listen_addr", s.Addr(),
		"approval_listen_addr", s.ApprovalAddr(),
		"metrics_listen_addr", s.MetricsAddr(),
		"public_url", s.svc.identity.WebURL,
	)

	// Periodic lease reaper for multi-replica stale operation cleanup.
	s.svc.wg.Add(1)
	go func() {
		defer s.svc.wg.Done()
		ticker := time.NewTicker(15 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-s.svc.rootCtx.Done():
				return
			case <-ticker.C:
				if rep, err := s.svc.store.RecoverNodeOperations(s.svc.rootCtx, s.svc.nodeID, "system"); err != nil {
					s.svc.logWarn("lease recovery failed", "error", err.Error())
				} else if rep.ExpiredApprovals > 0 || rep.InterruptedOps > 0 {
					s.svc.logWarn("reaper reconciled stale records", "expired_approvals", rep.ExpiredApprovals, "interrupted_ops", rep.InterruptedOps)
				}
			}
		}
	}()

	// Periodic active-target connectivity probe feeding agent_dbctl_target_probe_up.
	probeInterval := 5 * time.Minute
	if cfg := s.svc.ServerConfig(); cfg != nil && strings.TrimSpace(cfg.TargetProbeInterval) != "" {
		if strings.TrimSpace(cfg.TargetProbeInterval) == "0" {
			probeInterval = 0
		} else if d, err := time.ParseDuration(cfg.TargetProbeInterval); err == nil {
			probeInterval = d
		}
	}
	if probeInterval > 0 && s.metricsLn != nil {
		s.svc.wg.Add(1)
		go func() {
			defer s.svc.wg.Done()
			runProbe := func() {
				probeCtx, cancel := context.WithTimeout(s.svc.rootCtx, 45*time.Second)
				defer cancel()
				details, err := s.svc.BuildTargetDetails(probeCtx, "")
				if err != nil {
					s.svc.logWarn("background target probe list failed", "error", err.Error())
					return
				}
				active := make([]types.TargetDetail, 0, len(details))
				activeRefs := make(map[string]bool, len(details))
				for _, d := range details {
					if d.Target.Status == types.TargetActive {
						active = append(active, d)
						activeRefs[d.Target.Ref] = true
					}
				}
				s.svc.metrics.PruneTargetProbes(activeRefs)
				results := s.svc.PingTargets(probeCtx, active)
				for _, r := range results {
					if !r.Reachable {
						s.svc.logWarn("active target unreachable", "target", r.TargetRef, "engine", r.Engine, "error", r.Error)
					}
				}
			}
			initTimer := time.NewTimer(10 * time.Second)
			select {
			case <-s.svc.rootCtx.Done():
				initTimer.Stop()
				return
			case <-initTimer.C:
				runProbe()
			}
			ticker := time.NewTicker(probeInterval)
			defer ticker.Stop()
			for {
				select {
				case <-s.svc.rootCtx.Done():
					return
				case <-ticker.C:
					runProbe()
				}
			}
		}()
	}

	errCh := make(chan error, 3)
	go func() {
		if err := s.httpSrv.Serve(s.ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
	}()
	if s.approvalHTTPSrv != nil && s.approvalLn != nil {
		go func() {
			if err := s.approvalHTTPSrv.Serve(s.approvalLn); err != nil && !errors.Is(err, http.ErrServerClosed) {
				errCh <- err
			}
		}()
	}
	if s.metricsHTTPSrv != nil && s.metricsLn != nil {
		go func() {
			if err := s.metricsHTTPSrv.Serve(s.metricsLn); err != nil && !errors.Is(err, http.ErrServerClosed) {
				errCh <- err
			}
		}()
	}

	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	defer signal.Stop(sigCh)

	var runErr error
	select {
	case <-ctx.Done():
	case <-sigCh:
	case <-s.shutdownCh:
	case e := <-errCh:
		runErr = e
		s.svc.logError("http listener error", "error", e.Error())
	}

	s.svc.logInfo("agent-dbctl server shutting down")
	s.svc.CancelBackground()
	shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := s.httpSrv.Shutdown(shutCtx); err != nil {
		_ = s.httpSrv.Close()
	}
	if s.approvalHTTPSrv != nil {
		if err := s.approvalHTTPSrv.Shutdown(shutCtx); err != nil {
			_ = s.approvalHTTPSrv.Close()
		}
	}
	if s.metricsHTTPSrv != nil {
		if err := s.metricsHTTPSrv.Shutdown(shutCtx); err != nil {
			_ = s.metricsHTTPSrv.Close()
		}
	}
	s.svc.Shutdown()
	return runErr
}
