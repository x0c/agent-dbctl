package daemon

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"reflect"
	"sort"
	"strings"

	"github.com/x0c/agent-dbctl/internal/config"
	"github.com/x0c/agent-dbctl/internal/policy"
	"github.com/x0c/agent-dbctl/internal/rbac"
	"github.com/x0c/agent-dbctl/internal/store"
	"github.com/x0c/agent-dbctl/internal/types"
)

// AdminUpdateGlobalSecurity updates GlobalSecurityConfig idempotently with optional dry-run.
func (s *Service) AdminUpdateGlobalSecurity(ctx context.Context, actor string, cfg types.GlobalSecurityConfig, dryRun bool) (AdminMutationResult[types.GlobalSecurityConfig], error) {
	actor = s.effectiveActor(ctx, actor)
	if s.IsServerMode() {
		if err := rbac.Authorize(rbac.PrincipalFromContext(ctx), rbac.ActionGlobalSecurityWrite, rbac.ResourceScope{}); err != nil {
			return AdminMutationResult[types.GlobalSecurityConfig]{}, err
		}
	}
	if err := policy.ValidateGlobalConfig(cfg); err != nil {
		return AdminMutationResult[types.GlobalSecurityConfig]{}, err
	}
	if cfg.DefaultApprovalProvider == "" {
		cfg.DefaultApprovalProvider = "local-web"
	}
	cur, err := s.store.GetGlobalSecurityConfig(ctx)
	if err != nil {
		return AdminMutationResult[types.GlobalSecurityConfig]{}, err
	}
	curNorm := cur
	curNorm.UpdatedAtUTC = ""
	nextNorm := cfg
	nextNorm.UpdatedAtUTC = ""
	action := "updated"
	if curNorm == nextNorm {
		action = "unchanged"
	}
	if dryRun {
		return AdminMutationResult[types.GlobalSecurityConfig]{
			DryRun: true,
			Status: planOrUnchanged(action),
			Action: action,
			Item:   cfg,
		}, nil
	}
	if action == "unchanged" {
		return AdminMutationResult[types.GlobalSecurityConfig]{
			DryRun: false,
			Status: "unchanged",
			Action: "unchanged",
			Item:   cur,
		}, nil
	}
	saved, err := s.store.UpdateGlobalSecurityConfig(ctx, actor, cfg)
	if err != nil {
		return AdminMutationResult[types.GlobalSecurityConfig]{}, err
	}
	s.broadcast(Event{Type: "security_updated", Data: saved})
	return AdminMutationResult[types.GlobalSecurityConfig]{
		DryRun: false,
		Status: "updated",
		Action: "updated",
		Item:   saved,
	}, nil
}

// AdminUpsertPolicy creates or updates a PolicyRuleSet idempotently with natural-key scope resolution.
func (s *Service) AdminUpsertPolicy(ctx context.Context, actor string, p types.PolicyRuleSet, dryRun bool) (AdminMutationResult[types.PolicyRuleSet], error) {
	actor = s.effectiveActor(ctx, actor)
	if strings.TrimSpace(p.Name) == "" {
		return AdminMutationResult[types.PolicyRuleSet]{}, fmt.Errorf("policy name is required")
	}
	var existing *types.PolicyRuleSet
	if p.ID != "" {
		if cur, err := s.store.ResolvePolicy(ctx, p.ID); err == nil {
			existing = &cur
		}
	} else if cur, err := s.store.ResolvePolicy(ctx, p.Name); err == nil {
		existing = &cur
		p.ID = cur.ID
	}

	if p.ScopeType == "" && existing != nil {
		p.ScopeType = existing.ScopeType
	}
	if p.ScopeID == "" && existing != nil {
		p.ScopeID = existing.ScopeID
	}
	resolvedScope, err := s.resolveScopeTarget(ctx, p.ScopeType, p.ScopeID)
	if err != nil {
		return AdminMutationResult[types.PolicyRuleSet]{}, err
	}
	p.ScopeID = resolvedScope
	if err := s.authorizeScopedWrite(ctx, rbac.ActionPolicyWrite, p.ScopeType, p.ScopeID); err != nil {
		return AdminMutationResult[types.PolicyRuleSet]{}, err
	}
	if err := policy.ValidateRuleSet(p); err != nil {
		return AdminMutationResult[types.PolicyRuleSet]{}, err
	}

	action := "created"
	if existing != nil {
		if policiesEqual(*existing, p) {
			action = "unchanged"
		} else {
			action = "updated"
		}
	}
	if dryRun {
		return AdminMutationResult[types.PolicyRuleSet]{
			DryRun: true,
			Status: planOrUnchanged(action),
			Action: action,
			Item:   p,
		}, nil
	}
	if action == "unchanged" && existing != nil {
		return AdminMutationResult[types.PolicyRuleSet]{
			DryRun: false,
			Status: "unchanged",
			Action: "unchanged",
			Item:   *existing,
		}, nil
	}
	saved, err := s.store.UpsertPolicy(ctx, actor, p)
	if err != nil {
		return AdminMutationResult[types.PolicyRuleSet]{}, err
	}
	s.broadcast(Event{Type: "catalog_updated", Data: map[string]string{"kind": "policy", "id": saved.ID}})
	return AdminMutationResult[types.PolicyRuleSet]{
		DryRun: false,
		Status: action,
		Action: action,
		Item:   saved,
	}, nil
}

// AdminSetTargetScanReadMode creates or updates a target-scoped policy's ScanReadMode without disturbing other overrides.
func (s *Service) AdminSetTargetScanReadMode(ctx context.Context, actor, targetIDOrRef string, mode types.ScanReadMode, dryRun bool) (AdminMutationResult[types.PolicyRuleSet], error) {
	actor = s.effectiveActor(ctx, actor)
	switch mode {
	case types.ScanReadAllow, types.ScanReadReasonOnly, types.ScanReadRequireApproval:
	default:
		return AdminMutationResult[types.PolicyRuleSet]{}, fmt.Errorf("invalid scan_read_mode %q (expected allow, reason_only, or require_approval)", mode)
	}
	if strings.TrimSpace(targetIDOrRef) == "" && dryRun {
		return AdminMutationResult[types.PolicyRuleSet]{
			DryRun: true,
			Status: "planned",
			Action: "created",
			Item: types.PolicyRuleSet{
				ScopeType:    "target",
				ScanReadMode: mode,
			},
		}, nil
	}
	tgt, err := s.store.ResolveTargetRecord(ctx, targetIDOrRef)
	if err != nil {
		return AdminMutationResult[types.PolicyRuleSet]{}, err
	}
	policies, err := s.store.ListPolicies(ctx)
	if err != nil {
		return AdminMutationResult[types.PolicyRuleSet]{}, err
	}
	var existing *types.PolicyRuleSet
	for _, p := range policies {
		if (tgt.PolicyOverrideID != "" && p.ID == tgt.PolicyOverrideID) ||
			(p.ScopeType == "target" && p.ScopeID == tgt.ID) {
			cp := p
			existing = &cp
			break
		}
	}
	if existing != nil {
		existing.ScanReadMode = mode
		return s.AdminUpsertPolicy(ctx, actor, *existing, dryRun)
	}
	return s.AdminUpsertPolicy(ctx, actor, types.PolicyRuleSet{
		Name:         sanitizeSlug(tgt.Ref) + "-policy",
		ScopeType:    "target",
		ScopeID:      tgt.ID,
		ScanReadMode: mode,
	}, dryRun)
}

func summarizeTargetAccessLevel(roCredID, rwCredID string, writable bool) string {
	if rwCredID != "" {
		return string(types.AccessReadWrite)
	}
	if roCredID != "" {
		return string(types.AccessReadOnly)
	}
	if writable {
		return string(types.AccessReadWrite)
	}
	return string(types.AccessReadOnly)
}

func (s *Service) dryRunTargetSummary(ctx context.Context, sysObj types.System, envObj types.Environment, tgtInput types.Target, engine, roCredID, rwCredID string, overrideScanMode types.ScanReadMode) types.TargetSummary {
	global, _ := s.store.GetGlobalSecurityConfig(ctx)
	policies, _ := s.store.ListPolicies(ctx)
	var linked []types.System
	if len(tgtInput.LinkedSystemIDs) > 0 {
		if allSys, err := s.store.ListSystems(ctx); err == nil {
			byID := make(map[string]types.System, len(allSys))
			for _, sys := range allSys {
				byID[sys.ID] = sys
			}
			for _, id := range tgtInput.LinkedSystemIDs {
				if sys, ok := byID[id]; ok {
					linked = append(linked, sys)
				}
			}
		}
	}
	eff := policy.ResolveEffectivePolicyWithSystems(global, &envObj, &sysObj, linked, tgtInput, policies)
	if overrideScanMode != "" {
		eff.ScanReadMode = overrideScanMode
	}
	hasRWPath := rwCredID != "" || (roCredID == "" && rwCredID == "")
	frozen := eff.ProdReadOnlyFreeze && eff.SafetyTier == types.SafetyTierStrict
	writable := tgtInput.Status == types.TargetActive && hasRWPath && !frozen

	return types.TargetSummary{
		Ref:             tgtInput.Ref,
		Alias:           tgtInput.Alias,
		System:          sysObj.Slug,
		Env:             envObj.Code,
		SafetyTier:      eff.SafetyTier,
		Engine:          engine,
		Database:        tgtInput.DatabaseName,
		Status:          tgtInput.Status,
		Writable:        writable,
		ScanReadMode:    eff.ScanReadMode,
		MaxRows:         eff.MaxRows,
		ExecTimeoutSec:  eff.ExecTimeoutSec,
		QuerySyntaxHint: engineQuerySyntaxHint(engine),
		Description:     tgtInput.Description,
	}
}

// AdminDeletePolicy removes a PolicyRuleSet by ID or name.
func (s *Service) AdminDeletePolicy(ctx context.Context, actor, idOrName string) error {
	cur, err := s.store.ResolvePolicy(ctx, idOrName)
	if err != nil {
		return err
	}
	if err := s.authorizeScopedWrite(ctx, rbac.ActionPolicyWrite, cur.ScopeType, cur.ScopeID); err != nil {
		return err
	}
	if err := s.store.DeletePolicy(ctx, s.effectiveActor(ctx, actor), cur.ID); err != nil {
		return err
	}
	s.broadcast(Event{Type: "catalog_updated", Data: map[string]string{"kind": "policy", "id": cur.ID}})
	return nil
}

// AdminUpsertRiskPattern creates or updates a RiskPatternRule idempotently with optional dry-run.
func (s *Service) AdminUpsertRiskPattern(ctx context.Context, actor string, r types.RiskPatternRule, dryRun bool) (AdminMutationResult[types.RiskPatternRule], error) {
	actor = s.effectiveActor(ctx, actor)
	r.Name = strings.TrimSpace(r.Name)
	if r.ScopeType == "" {
		r.ScopeType = "global"
	}
	resolvedScope, err := s.resolveScopeTarget(ctx, r.ScopeType, r.ScopeID)
	if err != nil {
		return AdminMutationResult[types.RiskPatternRule]{}, err
	}
	r.ScopeID = resolvedScope
	if err := s.authorizeScopedWrite(ctx, rbac.ActionPatternWrite, r.ScopeType, r.ScopeID); err != nil {
		return AdminMutationResult[types.RiskPatternRule]{}, err
	}
	if err := policy.ValidateRiskPatternRule(r); err != nil {
		return AdminMutationResult[types.RiskPatternRule]{}, err
	}
	if r.Engines == nil {
		r.Engines = []string{}
	}
	if r.Families == nil {
		r.Families = []types.EngineFamily{}
	}

	var existing *types.RiskPatternRule
	if r.ID != "" {
		if cur, err := s.store.ResolveRiskPatternRule(ctx, r.ID, "", ""); err == nil {
			existing = &cur
		}
	} else if cur, err := s.store.ResolveRiskPatternRule(ctx, r.Name, r.ScopeType, r.ScopeID); err == nil {
		existing = &cur
		r.ID = cur.ID
	}

	action := "created"
	if existing != nil {
		if patternsEqual(*existing, r) {
			action = "unchanged"
		} else {
			action = "updated"
		}
	}
	if dryRun {
		return AdminMutationResult[types.RiskPatternRule]{
			DryRun: true,
			Status: planOrUnchanged(action),
			Action: action,
			Item:   r,
		}, nil
	}
	if action == "unchanged" && existing != nil {
		return AdminMutationResult[types.RiskPatternRule]{
			DryRun: false,
			Status: "unchanged",
			Action: "unchanged",
			Item:   *existing,
		}, nil
	}
	saved, err := s.store.UpsertRiskPatternRule(ctx, actor, r)
	if err != nil {
		return AdminMutationResult[types.RiskPatternRule]{}, err
	}
	s.broadcast(Event{Type: "patterns_updated", Data: saved})
	return AdminMutationResult[types.RiskPatternRule]{
		DryRun: false,
		Status: action,
		Action: action,
		Item:   saved,
	}, nil
}

// AdminDeleteRiskPattern removes a RiskPatternRule by ID or name+scope.
func (s *Service) AdminDeleteRiskPattern(ctx context.Context, actor, idOrName, scopeType, scopeID string) error {
	cur, err := s.store.ResolveRiskPatternRule(ctx, idOrName, scopeType, scopeID)
	if err != nil {
		return err
	}
	if err := s.authorizeScopedWrite(ctx, rbac.ActionPatternWrite, cur.ScopeType, cur.ScopeID); err != nil {
		return err
	}
	if err := s.store.DeleteRiskPatternRule(ctx, s.effectiveActor(ctx, actor), cur.ID); err != nil {
		return err
	}
	s.broadcast(Event{Type: "patterns_updated", Data: map[string]string{"id": cur.ID}})
	return nil
}

// AdminInstallRulePack installs a builtin risk pattern pack for a scope (supporting dry-run).
func (s *Service) AdminInstallRulePack(ctx context.Context, actor, packID, scopeType, scopeID string, dryRun bool) (map[string]any, error) {
	actor = s.effectiveActor(ctx, actor)
	pack, ok := policy.GetBuiltinRulePack(packID)
	if !ok {
		return nil, fmt.Errorf("%w: unknown builtin rule pack %q", store.ErrNotFound, packID)
	}
	if scopeType == "" {
		scopeType = "global"
	}
	resolvedScope, err := s.resolveScopeTarget(ctx, scopeType, scopeID)
	if err != nil {
		return nil, err
	}
	if err := s.authorizeScopedWrite(ctx, rbac.ActionPatternWrite, scopeType, resolvedScope); err != nil {
		return nil, err
	}
	if dryRun {
		items := make([]types.RiskPatternRule, 0, len(pack.Rules))
		for _, r := range pack.Rules {
			r.ScopeType = scopeType
			r.ScopeID = resolvedScope
			items = append(items, r)
		}
		return map[string]any{
			"dry_run":    true,
			"status":     "planned",
			"pack_id":    packID,
			"scope_type": scopeType,
			"scope_id":   resolvedScope,
			"items":      items,
		}, nil
	}
	installed, err := s.store.InstallBuiltinRulePack(ctx, actor, packID, scopeType, resolvedScope)
	if err != nil {
		return nil, err
	}
	s.broadcast(Event{Type: "patterns_updated", Data: map[string]any{"pack_id": packID, "count": len(installed)}})
	return map[string]any{
		"dry_run":    false,
		"status":     "applied",
		"pack_id":    packID,
		"scope_type": scopeType,
		"scope_id":   resolvedScope,
		"items":      installed,
	}, nil
}

func (s *Service) resolveScopeTarget(ctx context.Context, scopeType, scopeID string) (string, error) {
	switch scopeType {
	case "global":
		return "global", nil
	case "env":
		env, err := s.store.ResolveEnvironment(ctx, scopeID)
		if err != nil {
			return "", err
		}
		return env.Code, nil
	case "system":
		sys, err := s.store.ResolveSystem(ctx, scopeID)
		if err != nil {
			return "", err
		}
		return sys.ID, nil
	case "target":
		tgt, err := s.store.ResolveTargetRecord(ctx, scopeID)
		if err != nil {
			return "", err
		}
		return tgt.ID, nil
	default:
		return strings.TrimSpace(scopeID), nil
	}
}

func buildDBAddTargetInput(ref string, req DBAddRequest, sysID, envCode, instID, dbName, roCredID, rwCredID string) types.Target {
	status := req.Status
	if status == "" {
		status = types.TargetActive
	}
	return types.Target{
		Ref:             ref,
		Alias:           strings.TrimSpace(req.Alias),
		OwnerSystemID:   sysID,
		LinkedSystemIDs: req.LinkedSystemIDs,
		EnvironmentCode: envCode,
		InstanceID:      instID,
		DatabaseName:    dbName,
		ROCredentialID:  roCredID,
		RWCredentialID:  rwCredID,
		Status:          status,
		Description:     strings.TrimSpace(req.Description),
	}
}

func deriveDBLabel(canonEngine, host, dbName string) string {
	if canonEngine == "sqlite" {
		if dbName == ":memory:" || host == ":memory:" {
			return "memory"
		}
		base := filepath.Base(firstNonEmpty(dbName, host))
		ext := filepath.Ext(base)
		if ext != "" {
			base = strings.TrimSuffix(base, ext)
		}
		if s := sanitizeSlug(base); s != "" {
			return s
		}
		return "sqlite"
	}
	if dbName != "" {
		if s := sanitizeSlug(dbName); s != "" {
			return s
		}
	}
	if canonEngine == "redis" {
		return "db0"
	}
	if s := sanitizeSlug(host); s != "" {
		return s
	}
	return canonEngine
}

func sanitizeSlug(raw string) string {
	var b strings.Builder
	lastDash := false
	for _, r := range strings.ToLower(strings.TrimSpace(raw)) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
			lastDash = false
		} else if !lastDash && b.Len() > 0 {
			b.WriteByte('-')
			lastDash = true
		}
	}
	return strings.Trim(b.String(), "-")
}

func titleSlug(slug string) string {
	parts := strings.FieldsFunc(slug, func(r rune) bool {
		return r == '-' || r == '_' || r == ' '
	})
	for i, p := range parts {
		if p != "" {
			parts[i] = strings.ToUpper(p[:1]) + p[1:]
		}
	}
	if len(parts) == 0 {
		return slug
	}
	return strings.Join(parts, " ")
}

func mergeUniqueStrings(base, add []string) []string {
	out := append([]string(nil), base...)
	seen := make(map[string]bool, len(base))
	for _, b := range base {
		seen[b] = true
	}
	for _, a := range add {
		if a != "" && !seen[a] {
			seen[a] = true
			out = append(out, a)
		}
	}
	return out
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}

func planOrUnchanged(action string) string {
	if action == "unchanged" {
		return "unchanged"
	}
	return "planned"
}

func (s *Service) resolveSystemByWorkspace(ctx context.Context, cwd string, gitRemotes []string) *types.System {
	systems, err := s.store.ListSystems(ctx)
	if err != nil {
		return nil
	}
	var pathMatches []types.System
	for _, sys := range systems {
		if matchesWorkspace(cwd, sys.WorkspacePaths) {
			pathMatches = append(pathMatches, sys)
		}
	}
	if len(pathMatches) == 1 {
		match := pathMatches[0]
		return &match
	}
	if len(pathMatches) > 1 {
		return nil
	}
	normRemotes := config.NormalizeGitRemotes(gitRemotes)
	var remoteMatches []types.System
	for _, sys := range systems {
		if matchesGitRemotes(normRemotes, sys.GitRemotes) {
			remoteMatches = append(remoteMatches, sys)
		}
	}
	if len(remoteMatches) == 1 {
		match := remoteMatches[0]
		return &match
	}
	return nil
}

func systemsEqual(a, b types.System) bool {
	a.CreatedAtUTC, a.UpdatedAtUTC = "", ""
	b.CreatedAtUTC, b.UpdatedAtUTC = "", ""
	if a.Tags == nil {
		a.Tags = []string{}
	}
	if b.Tags == nil {
		b.Tags = []string{}
	}
	if a.WorkspacePaths == nil {
		a.WorkspacePaths = []string{}
	}
	if b.WorkspacePaths == nil {
		b.WorkspacePaths = []string{}
	}
	a.GitRemotes = config.NormalizeGitRemotes(a.GitRemotes)
	b.GitRemotes = config.NormalizeGitRemotes(b.GitRemotes)
	return reflect.DeepEqual(a, b)
}

func envsEqual(a, b types.Environment) bool {
	a.CreatedAtUTC, a.UpdatedAtUTC = "", ""
	b.CreatedAtUTC, b.UpdatedAtUTC = "", ""
	return reflect.DeepEqual(a, b)
}

func netsEqual(a, b types.NetworkProfile) bool {
	a.CreatedAtUTC, a.UpdatedAtUTC = "", ""
	b.CreatedAtUTC, b.UpdatedAtUTC = "", ""
	return a == b
}

func credsEqual(a, b types.CredentialProfile) bool {
	a.CreatedAtUTC, a.UpdatedAtUTC, a.HasSecret = "", "", false
	b.CreatedAtUTC, b.UpdatedAtUTC, b.HasSecret = "", "", false
	return a == b
}

func instsEqual(a, b types.Instance) bool {
	a.CreatedAtUTC, a.UpdatedAtUTC, a.Capabilities, a.CapabilitiesDetectedAt = "", "", nil, ""
	b.CreatedAtUTC, b.UpdatedAtUTC, b.Capabilities, b.CapabilitiesDetectedAt = "", "", nil, ""
	if a.Params == nil {
		a.Params = map[string]string{}
	}
	if b.Params == nil {
		b.Params = map[string]string{}
	}
	return reflect.DeepEqual(a, b)
}

func targetsEqual(a, b types.Target) bool {
	a.CreatedAtUTC, a.UpdatedAtUTC = "", ""
	b.CreatedAtUTC, b.UpdatedAtUTC = "", ""
	al := append([]string(nil), a.LinkedSystemIDs...)
	bl := append([]string(nil), b.LinkedSystemIDs...)
	sort.Strings(al)
	sort.Strings(bl)
	a.LinkedSystemIDs = al
	b.LinkedSystemIDs = bl
	return reflect.DeepEqual(a, b)
}

func policiesEqual(a, b types.PolicyRuleSet) bool {
	a.CreatedAtUTC, a.UpdatedAtUTC = "", ""
	b.CreatedAtUTC, b.UpdatedAtUTC = "", ""
	return reflect.DeepEqual(a, b)
}

func patternsEqual(a, b types.RiskPatternRule) bool {
	a.CreatedAtUTC, a.UpdatedAtUTC, a.ScopeLabel = "", "", ""
	b.CreatedAtUTC, b.UpdatedAtUTC, b.ScopeLabel = "", "", ""
	if a.Engines == nil {
		a.Engines = []string{}
	}
	if b.Engines == nil {
		b.Engines = []string{}
	}
	if a.Families == nil {
		a.Families = []types.EngineFamily{}
	}
	if b.Families == nil {
		b.Families = []types.EngineFamily{}
	}
	return reflect.DeepEqual(a, b)
}

var _ = errors.Is
