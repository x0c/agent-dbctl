package daemon

import (
	"context"
	"fmt"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/x0c/agent-dbctl/internal/classify"
	"github.com/x0c/agent-dbctl/internal/driver"
	"github.com/x0c/agent-dbctl/internal/netdial"
	"github.com/x0c/agent-dbctl/internal/rbac"
	"github.com/x0c/agent-dbctl/internal/secrets"
	"github.com/x0c/agent-dbctl/internal/store"
	"github.com/x0c/agent-dbctl/internal/types"
)

func (s *Service) hasCredentialSecret(ctx context.Context, cp types.CredentialProfile) bool {
	switch cp.Kind {
	case types.CredKeychain:
		ok, err := s.secrets.Has(ctx, "cred:"+cp.ID)
		return err == nil && ok
	case types.CredEnvRef:
		return cp.EnvVarName != "" && os.Getenv(cp.EnvVarName) != ""
	case types.CredExecProvider:
		return strings.TrimSpace(cp.ExecCommand) != ""
	default:
		return false
	}
}

// BuildDisplayCatalog constructs server-driven metadata catalogs (zero hardcoded labels in frontend).
func (s *Service) BuildDisplayCatalog(ctx context.Context) (types.DisplayCatalog, error) {
	envs, err := s.store.ListEnvironments(ctx)
	if err != nil {
		return types.DisplayCatalog{}, err
	}
	envItems := make([]types.DisplayMetaItem, 0, len(envs))
	for _, e := range envs {
		envItems = append(envItems, types.DisplayMetaItem{
			Code:   e.Code,
			Labels: e.Labels,
			Color:  e.Color,
			Order:  e.SortOrder,
		})
	}
	drvList := s.drivers.List()
	engineItems := make([]types.DisplayMetaItem, 0, len(drvList))
	for i, d := range drvList {
		lbl := d.Labels
		if len(lbl) == 0 {
			lbl = map[string]string{"en": d.DisplayName, "zh": d.DisplayName}
		}
		color := "#4B5563"
		if d.Tier == "plugin" {
			color = "#7C3AED"
		}
		engineItems = append(engineItems, types.DisplayMetaItem{
			Code:   d.Engine,
			Labels: lbl,
			Color:  color,
			Order:  (i + 1) * 10,
		})
	}

	providerNames := s.approvals.ProviderNames()
	if len(providerNames) == 0 {
		providerNames = []string{"local-web"}
	}
	sort.Slice(providerNames, func(i, j int) bool {
		rank := func(name string) int {
			switch name {
			case "local-web":
				return 0
			case "webhook":
				return 1
			default:
				return 2
			}
		}
		ri, rj := rank(providerNames[i]), rank(providerNames[j])
		if ri != rj {
			return ri < rj
		}
		return providerNames[i] < providerNames[j]
	})
	approvalItems := make([]types.DisplayMetaItem, 0, len(providerNames))
	for i, name := range providerNames {
		item := types.DisplayMetaItem{
			Code:  name,
			Color: "#4B5563",
			Order: (i + 1) * 10,
		}
		switch name {
		case "local-web":
			item.Labels = map[string]string{"en": "Local Web Popup", "zh": "本机 Web 弹窗确认"}
			item.Color = "#2563EB"
		case "webhook":
			item.Labels = map[string]string{"en": "Webhook Notification", "zh": "Webhook 外部审批"}
			item.Color = "#7C3AED"
		default:
			item.Labels = map[string]string{"en": name, "zh": name}
		}
		approvalItems = append(approvalItems, item)
	}

	return types.DisplayCatalog{
		CatalogVersion: 1,
		Environments:   envItems,
		OperationStatuses: []types.DisplayMetaItem{
			{Code: string(types.OpPending), Labels: map[string]string{"en": "Pending", "zh": "排队中"}, Color: "#6B7280", Order: 10},
			{Code: string(types.OpWaitingApproval), Labels: map[string]string{"en": "Waiting Approval", "zh": "待人工审批"}, Color: "#D97706", Order: 20},
			{Code: string(types.OpRunning), Labels: map[string]string{"en": "Running", "zh": "执行中"}, Color: "#2563EB", Order: 30},
			{Code: string(types.OpSucceeded), Labels: map[string]string{"en": "Succeeded", "zh": "执行成功"}, Color: "#16A34A", Order: 40},
			{Code: string(types.OpFailed), Labels: map[string]string{"en": "Failed", "zh": "执行失败"}, Color: "#DC2626", Order: 50},
			{Code: string(types.OpDenied), Labels: map[string]string{"en": "Policy Denied", "zh": "策略拒绝"}, Color: "#B91C1C", Order: 60},
			{Code: string(types.OpRejected), Labels: map[string]string{"en": "Rejected", "zh": "审批拒绝"}, Color: "#DC2626", Order: 70},
			{Code: string(types.OpExpired), Labels: map[string]string{"en": "Expired", "zh": "审批超时"}, Color: "#9333EA", Order: 80},
			{Code: string(types.OpCancelled), Labels: map[string]string{"en": "Cancelled", "zh": "已撤回"}, Color: "#6B7280", Order: 90},
			{Code: string(types.OpTimedOut), Labels: map[string]string{"en": "Timed Out", "zh": "执行超时"}, Color: "#EA580C", Order: 100},
		},
		RiskLevels: []types.DisplayMetaItem{
			{Code: string(types.RiskSafeRead), Labels: map[string]string{"en": "Safe Read", "zh": "安全只读"}, Color: "#16A34A", Order: 10},
			{Code: string(types.RiskHighCostRead), Labels: map[string]string{"en": "High-Cost Read", "zh": "高危高耗读"}, Color: "#D97706", Order: 20},
			{Code: string(types.RiskWrite), Labels: map[string]string{"en": "Write (DML)", "zh": "写操作"}, Color: "#EA580C", Order: 30},
			{Code: string(types.RiskDDL), Labels: map[string]string{"en": "Schema (DDL)", "zh": "结构变更"}, Color: "#DC2626", Order: 40},
			{Code: string(types.RiskAdmin), Labels: map[string]string{"en": "Admin", "zh": "管理指令"}, Color: "#991B1B", Order: 50},
			{Code: string(types.RiskUnknown), Labels: map[string]string{"en": "Unknown (Fail-Closed)", "zh": "未知高危"}, Color: "#7C3AED", Order: 60},
		},
		Engines:           engineItems,
		ApprovalProviders: approvalItems,
	}, nil
}

func (s *Service) resolveNetworkProfile(ctx context.Context, npID string) *types.NetworkProfile {
	if npID == "" {
		return nil
	}
	nets, err := s.store.ListNetworkProfiles(ctx)
	if err != nil {
		return nil
	}
	for _, np := range nets {
		if np.ID == npID {
			npCopy := np
			return &npCopy
		}
	}
	return nil
}

func (s *Service) resolveCredentialProfile(ctx context.Context, credID string) *types.CredentialProfile {
	if credID == "" {
		return nil
	}
	creds, err := s.store.ListCredentialProfiles(ctx)
	if err != nil {
		return nil
	}
	for _, cp := range creds {
		if cp.ID == credID {
			cpCopy := cp
			return &cpCopy
		}
	}
	return nil
}

func (s *Service) openDriverConn(ctx context.Context, detail types.TargetDetail, credMode types.AccessLevel, preferReplica bool) (driver.Conn, error) {
	return s.openDriverConnOpts(ctx, detail, credMode, credMode == types.AccessReadOnly, preferReplica, false)
}

func (s *Service) openDriverConnOpts(ctx context.Context, detail types.TargetDetail, credMode types.AccessLevel, readOnlySession bool, preferReplica bool, bypassPool bool) (driver.Conn, error) {
	if detail.Instance == nil {
		return nil, fmt.Errorf("target %q references missing instance", detail.Target.Ref)
	}
	inst := *detail.Instance
	if s.IsServerMode() && (s.serverCfg == nil || !s.serverCfg.AllowSQLiteTargets) && classify.CanonicalEngine(inst.Engine) == "sqlite" {
		return nil, fmt.Errorf("sqlite targets are disabled in server mode")
	}
	effectiveNet := detail.NetworkProfile
	// Route read-only queries to replica instance if configured, resolving the replica's own NetworkProfile.
	if preferReplica && inst.Role == types.RolePrimary {
		allInsts, err := s.store.ListInstances(ctx)
		if err == nil {
			var replicas []types.Instance
			for _, candidate := range allInsts {
				if candidate.PrimaryInstanceID == inst.ID && candidate.Role == types.RoleReplica && strings.EqualFold(candidate.Engine, inst.Engine) {
					replicas = append(replicas, candidate)
				}
			}
			if len(replicas) > 0 {
				sort.Slice(replicas, func(i, j int) bool {
					if replicas[i].Name != replicas[j].Name {
						return replicas[i].Name < replicas[j].Name
					}
					return replicas[i].ID < replicas[j].ID
				})
				chosen := replicas[0]
				if chosen.NetworkProfileID != inst.NetworkProfileID {
					effectiveNet = s.resolveNetworkProfile(ctx, chosen.NetworkProfileID)
				}
				inst = chosen
			}
		}
	}

	drv, ok := s.drivers.Get(inst.Engine)
	if !ok {
		return nil, fmt.Errorf("no driver registered for engine %q", inst.Engine)
	}

	var chosenCred *types.CredentialProfile
	readOnly := readOnlySession
	if credMode == types.AccessReadOnly && detail.ROCredential != nil {
		chosenCred = detail.ROCredential
	} else if credMode == types.AccessReadWrite && detail.RWCredential != nil {
		chosenCred = detail.RWCredential
	} else if detail.ROCredential != nil {
		chosenCred = detail.ROCredential
		readOnly = true
	} else if detail.RWCredential != nil {
		chosenCred = detail.RWCredential
	}

	var resolvedCred secrets.ResolvedSecret
	if chosenCred != nil {
		var err error
		resolvedCred, err = secrets.ResolveCredentialWithOptions(ctx, s.secrets, chosenCred, s.secretPolicy)
		if err != nil {
			return nil, err
		}
	}

	var bastionCred secrets.ResolvedSecret
	if effectiveNet != nil && effectiveNet.BastionCredentialID != "" {
		if cp := s.resolveCredentialProfile(ctx, effectiveNet.BastionCredentialID); cp != nil {
			var err error
			bastionCred, err = secrets.ResolveCredentialWithOptions(ctx, s.secrets, cp, s.secretPolicy)
			if err != nil {
				return nil, fmt.Errorf("resolve bastion credential: %w", err)
			}
		}
	}

	needsBridge := s.dialPolicy.EnforceEgressGuard || (effectiveNet != nil &&
		effectiveNet.Mode != "" &&
		effectiveNet.Mode != types.NetworkDirect)

	connCfg := driver.ConnectionConfig{
		Engine:                 inst.Engine,
		Host:                   inst.Host,
		Port:                   inst.Port,
		DatabaseName:           detail.Target.DatabaseName,
		Params:                 inst.Params,
		ReadOnly:               readOnly,
		Credential:             resolvedCred,
		NeedsDialBridge:        needsBridge,
		NegotiatedCapabilities: inst.Capabilities,
	}

	openFresh := func(openCtx context.Context) (driver.Conn, error) {
		var dialRes netdial.DialResult
		var err error
		if s.tunnels != nil {
			dialRes, err = s.tunnels.BuildContextWithPolicy(openCtx, effectiveNet, bastionCred, inst.TLSMode, inst.Host, s.dialPolicy)
		} else {
			dialRes, err = netdial.BuildContextWithPolicy(openCtx, effectiveNet, bastionCred, inst.TLSMode, inst.Host, s.dialPolicy)
		}
		if err != nil {
			return nil, err
		}
		cfgCopy := connCfg
		cfgCopy.DialContext = dialRes.DialContext
		cfgCopy.TLSMode = dialRes.TLSMode
		cfgCopy.TLSConfig = dialRes.TLSConfig
		cfgCopy.CloseHook = driver.CloseOnce(dialRes.Close)
		conn, openErr := drv.Open(openCtx, cfgCopy)
		if openErr != nil {
			_ = dialRes.Close()
			return nil, openErr
		}
		return conn, nil
	}

	if bypassPool || s.connPool == nil || !readOnly || credMode != types.AccessReadOnly || driver.ShouldBypassPool(connCfg) || (drv.Metadata().Tier == "plugin" && needsBridge) {
		return openFresh(ctx)
	}

	netID, netHash := "", ""
	if effectiveNet != nil {
		netID = effectiveNet.ID
		netHash = effectiveNet.ID + "|" + string(effectiveNet.Mode) + "|" + effectiveNet.UpdatedAtUTC + "|" + effectiveNet.TLSMode
	}
	credID := ""
	var credKind types.CredentialKind
	if chosenCred != nil {
		credID = chosenCred.ID
		credKind = chosenCred.Kind
	}
	meta := driver.ConnPoolMeta{
		TargetID:         detail.Target.ID,
		InstanceID:       inst.ID,
		NetworkProfileID: netID,
		CredentialID:     credID,
		CredKind:         credKind,
		ReadOnly:         true,
	}
	meta.Key = driver.BuildConnPoolKey(meta, connCfg, netHash)
	return s.connPool.Acquire(ctx, meta, openFresh)
}

// PingTarget tests live connectivity for one resolved target.
func (s *Service) PingTarget(ctx context.Context, detail types.TargetDetail) types.PingResult {
	res := types.PingResult{
		TargetRef: detail.Target.Ref,
	}
	if detail.Instance != nil {
		res.InstanceID = detail.Instance.ID
		res.Engine = detail.Instance.Engine
		res.Role = string(detail.Instance.Role)
	}
	connCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	conn, err := s.openDriverConn(connCtx, detail, types.AccessReadOnly, false)
	if err != nil {
		msg := err.Error()
		if classify.CanonicalEngine(res.Engine) == "sqlite" && strings.Contains(strings.ToLower(msg), "unable to open database file") && detail.Instance != nil {
			dbPath := strings.TrimSpace(detail.Target.DatabaseName)
			if dbPath == "" {
				dbPath = strings.TrimSpace(detail.Instance.Host)
			}
			if dbPath != "" && dbPath != ":memory:" && !strings.HasPrefix(dbPath, "file:") {
				checkPath := dbPath
				if strings.HasPrefix(checkPath, "~/") {
					if home, hErr := os.UserHomeDir(); hErr == nil {
						checkPath = home + checkPath[1:]
					}
				}
				if _, statErr := os.Stat(checkPath); os.IsNotExist(statErr) {
					msg += fmt.Sprintf(" (SQLite file %q does not exist yet; read-only probes open with mode=ro and do not create empty files — create the file or run a write query in a yolo environment first)", dbPath)
				}
			}
		}
		res.Error = msg
		if detail.Target.Status == types.TargetActive {
			s.metrics.SetTargetProbe(detail.Target.Ref, detail.Target.EnvironmentCode, res.Engine, false, res.LatencyMs)
		}
		return res
	}
	defer func() { _ = conn.Close() }()

	pingOut, err := conn.Ping(connCtx)
	res.ServerVersion = pingOut.ServerVersion
	res.Dialect = pingOut.Dialect
	res.Capabilities = pingOut.Capabilities
	if res.Capabilities == nil {
		if dac, ok := conn.(driver.DialectAwareConn); ok {
			res.Capabilities = dac.Capabilities()
		}
	}
	if res.Dialect == "" && res.Capabilities != nil {
		res.Dialect = res.Capabilities.Dialect
	}
	res.LatencyMs = pingOut.LatencyMs
	if err != nil {
		res.Reachable = false
		res.Error = err.Error()
		if detail.Target.Status == types.TargetActive {
			s.metrics.SetTargetProbe(detail.Target.Ref, detail.Target.EnvironmentCode, res.Engine, false, res.LatencyMs)
		}
		return res
	}
	res.Reachable = pingOut.Reachable
	res.Error = pingOut.Error
	if !res.Reachable && strings.TrimSpace(res.Error) == "" {
		res.Error = "connectivity probe failed without a driver error message"
	}
	if detail.Target.Status == types.TargetActive {
		s.metrics.SetTargetProbe(detail.Target.Ref, detail.Target.EnvironmentCode, res.Engine, res.Reachable, res.LatencyMs)
	}
	if res.Reachable && res.Capabilities != nil && detail.Instance != nil {
		_ = s.store.UpdateInstanceCapabilities(ctx, detail.Instance.ID, res.Capabilities)
	}
	return res
}

// PingTargets probes multiple targets concurrently while preserving input order.
func (s *Service) PingTargets(ctx context.Context, details []types.TargetDetail) []types.PingResult {
	results := make([]types.PingResult, len(details))
	if len(details) == 0 {
		return results
	}
	workers := 8
	if len(details) < workers {
		workers = len(details)
	}
	sem := make(chan struct{}, workers)
	var wg sync.WaitGroup
	for i, d := range details {
		wg.Add(1)
		go func(idx int, detail types.TargetDetail) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			results[idx] = s.PingTarget(ctx, detail)
		}(i, d)
	}
	wg.Wait()
	return results
}

func (s *Service) authorizeInstanceAction(ctx context.Context, inst types.Instance, credID string, action rbac.Action) (*types.CredentialProfile, error) {
	p := rbac.PrincipalFromContext(ctx)
	if s.IsServerMode() {
		st := strings.ToLower(strings.TrimSpace(inst.ScopeType))
		if st == "" || st == "global" {
			if !rbac.IsPlatformAdmin(p) {
				return nil, fmt.Errorf("forbidden: action %s on global instance requires platform_admin", action)
			}
		} else {
			if err := rbac.Authorize(p, action, s.scopeForScopedResource(ctx, inst.ScopeType, inst.ScopeID)); err != nil {
				return nil, err
			}
		}
	}
	var cp *types.CredentialProfile
	if strings.TrimSpace(credID) != "" {
		cp = s.resolveCredentialProfile(ctx, credID)
		if cp == nil {
			return nil, fmt.Errorf("%w: credential profile %q not found", store.ErrNotFound, credID)
		}
		if s.IsServerMode() {
			cst := strings.ToLower(strings.TrimSpace(cp.ScopeType))
			if cst != "" && cst != "global" {
				if err := rbac.Authorize(p, rbac.ActionCatalogRead, s.scopeForScopedResource(ctx, cp.ScopeType, cp.ScopeID)); err != nil {
					return nil, err
				}
			}
		}
	}
	return cp, nil
}

// PingInstance tests an instance directly and discovers databases on it.
func (s *Service) PingInstance(ctx context.Context, instanceID, credID, dbName string) (types.PingResult, error) {
	inst, err := s.store.GetInstance(ctx, instanceID)
	if err != nil {
		return types.PingResult{}, err
	}
	cp, err := s.authorizeInstanceAction(ctx, inst, credID, rbac.ActionDBTest)
	if err != nil {
		return types.PingResult{}, err
	}
	detail := types.TargetDetail{
		Target:         types.Target{Ref: inst.Name, DatabaseName: dbName, ROCredentialID: credID},
		Instance:       &inst,
		NetworkProfile: s.resolveNetworkProfile(ctx, inst.NetworkProfileID),
		ROCredential:   cp,
	}
	return s.PingTarget(ctx, detail), nil
}

// DiscoverInstance enumerates logical databases/schemas on an instance.
func (s *Service) DiscoverInstance(ctx context.Context, instanceID, credID, dbName string) ([]string, error) {
	inst, err := s.store.GetInstance(ctx, instanceID)
	if err != nil {
		return nil, err
	}
	cp, err := s.authorizeInstanceAction(ctx, inst, credID, rbac.ActionInstanceDiscover)
	if err != nil {
		return nil, err
	}
	detail := types.TargetDetail{
		Target:         types.Target{Ref: inst.Name, DatabaseName: dbName, ROCredentialID: credID},
		Instance:       &inst,
		NetworkProfile: s.resolveNetworkProfile(ctx, inst.NetworkProfileID),
		ROCredential:   cp,
	}
	connCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	conn, err := s.openDriverConn(connCtx, detail, types.AccessReadOnly, false)
	if err != nil {
		return nil, err
	}
	defer func() { _ = conn.Close() }()
	dbs, err := conn.ListDatabases(connCtx)
	if err == nil {
		_ = s.store.RecordAuditEvent(ctx, s.effectiveActor(ctx, ""), "instance.discover", inst.ID, "", map[string]any{
			"instance": inst.Name,
			"count":    len(dbs),
		})
	}
	return dbs, err
}

// InspectSchema lists tables/collections/key prefixes or describes one object on a target using read-only credentials.
func (s *Service) InspectSchema(ctx context.Context, targetRefOrAlias, workspaceCWD, table, search string, limit int, gitRemotes ...string) (any, error) {
	p := rbac.PrincipalFromContext(ctx)
	detail, err := s.ResolveTarget(ctx, targetRefOrAlias, workspaceCWD, gitRemotes...)
	if err != nil {
		return nil, err
	}
	if s.IsServerMode() {
		if authErr := rbac.Authorize(p, rbac.ActionDBSchema, scopeForTarget(detail)); authErr != nil {
			return nil, &TargetLookupError{
				Code:    types.ErrCodeForbidden,
				Message: authErr.Error(),
			}
		}
	}
	if detail.Target.Status == types.TargetDisabled || detail.Target.Status == types.TargetMaintenance {
		return nil, &TargetLookupError{
			Code:    types.ErrCodeTargetMaintenance,
			Message: fmt.Sprintf("Target %q is currently %s", detail.Target.Ref, detail.Target.Status),
		}
	}
	if !detail.EffectivePolicy.AllowSafeRead {
		return nil, &TargetLookupError{
			Code:    types.ErrCodePolicyDenied,
			Message: fmt.Sprintf("Target %q disallows safe read inspection", detail.Target.Ref),
		}
	}
	timeoutSec := detail.EffectivePolicy.ExecTimeoutSec
	if timeoutSec <= 0 {
		timeoutSec = 15
	}
	schemaCtx, cancel := context.WithTimeout(ctx, time.Duration(timeoutSec)*time.Second)
	defer cancel()

	conn, err := s.openDriverConn(schemaCtx, detail, types.AccessReadOnly, true)
	if err != nil {
		return nil, &TargetLookupError{
			Code:    types.ErrCodeDriverError,
			Message: err.Error(),
		}
	}
	defer func() { _ = conn.Close() }()

	si, ok := conn.(driver.SchemaInspector)
	if !ok {
		eng := ""
		if detail.Instance != nil {
			eng = detail.Instance.Engine
		}
		return nil, &TargetLookupError{
			Code:    types.ErrCodeDriverError,
			Message: fmt.Sprintf("driver for engine %q does not support db schema introspection; run a read-only query with exec", eng),
		}
	}

	if strings.TrimSpace(table) == "" {
		res, err := driver.ExecuteWithCancelGuard(schemaCtx, conn, func(cctx context.Context) (*types.SchemaListResult, error) {
			return si.ListTables(cctx, driver.SchemaListOpts{Search: search, Limit: limit})
		})
		if err != nil {
			return nil, &TargetLookupError{
				Code:    types.ErrCodeDriverError,
				Message: err.Error(),
			}
		}
		actor := s.effectiveActor(ctx, "")
		res.TargetRef = detail.Target.Ref
		_ = s.store.RecordAuditEvent(ctx, actor, "schema.list", detail.Target.ID, "", map[string]any{
			"target_ref": detail.Target.Ref,
			"search":     search,
			"returned":   res.ReturnedCount,
		})
		return res, nil
	}

	tblSchema, err := driver.ExecuteWithCancelGuard(schemaCtx, conn, func(cctx context.Context) (*types.TableSchema, error) {
		return si.DescribeTable(cctx, table)
	})
	if err != nil {
		return nil, &TargetLookupError{
			Code:    types.ErrCodeDriverError,
			Message: err.Error(),
		}
	}
	actor := s.effectiveActor(ctx, "")
	tblSchema.TargetRef = detail.Target.Ref
	_ = s.store.RecordAuditEvent(ctx, actor, "schema.describe", detail.Target.ID, "", map[string]any{
		"target_ref": detail.Target.Ref,
		"table":      tblSchema.Name,
	})
	return tblSchema, nil
}
