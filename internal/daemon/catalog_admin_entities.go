package daemon

import (
	"context"
	"fmt"
	"strings"

	"github.com/x0c/agent-dbctl/internal/config"
	"github.com/x0c/agent-dbctl/internal/rbac"
	"github.com/x0c/agent-dbctl/internal/types"
)

// AdminUpsertSystem creates or updates a System idempotently with optional dry-run.
func (s *Service) AdminUpsertSystem(ctx context.Context, actor string, sys types.System, dryRun bool) (AdminMutationResult[types.System], error) {
	actor = s.effectiveActor(ctx, actor)
	if strings.TrimSpace(sys.Slug) == "" {
		return AdminMutationResult[types.System]{}, fmt.Errorf("system slug is required")
	}
	if strings.TrimSpace(sys.Name) == "" {
		sys.Name = titleSlug(sys.Slug)
	}
	if sys.DefaultPolicyID != "" {
		pol, err := s.store.ResolvePolicy(ctx, sys.DefaultPolicyID)
		if err != nil {
			return AdminMutationResult[types.System]{}, err
		}
		sys.DefaultPolicyID = pol.ID
	}

	var existing *types.System
	if sys.ID != "" {
		if cur, err := s.store.ResolveSystem(ctx, sys.ID); err == nil {
			existing = &cur
		}
	} else if cur, err := s.store.ResolveSystem(ctx, sys.Slug); err == nil {
		existing = &cur
		sys.ID = cur.ID
	}
	if s.IsServerMode() {
		scope := rbac.ResourceScope{}
		if existing != nil {
			scope = rbac.ResourceScope{SystemID: existing.ID, SystemSlug: existing.Slug}
		}
		if err := rbac.Authorize(rbac.PrincipalFromContext(ctx), rbac.ActionSystemWrite, scope); err != nil {
			return AdminMutationResult[types.System]{}, err
		}
	}

	if sys.Tags == nil {
		if existing != nil {
			sys.Tags = existing.Tags
		} else {
			sys.Tags = []string{}
		}
	}
	if sys.WorkspacePaths == nil {
		if existing != nil {
			sys.WorkspacePaths = existing.WorkspacePaths
		} else {
			sys.WorkspacePaths = []string{}
		}
	}
	if sys.GitRemotes == nil {
		if existing != nil {
			sys.GitRemotes = config.NormalizeGitRemotes(existing.GitRemotes)
		} else {
			sys.GitRemotes = []string{}
		}
	} else {
		sys.GitRemotes = config.NormalizeGitRemotes(sys.GitRemotes)
	}

	action := "created"
	if existing != nil {
		if systemsEqual(*existing, sys) {
			action = "unchanged"
		} else {
			action = "updated"
		}
	}
	if dryRun {
		return AdminMutationResult[types.System]{
			DryRun: true,
			Status: planOrUnchanged(action),
			Action: action,
			Item:   sys,
		}, nil
	}
	if action == "unchanged" && existing != nil {
		return AdminMutationResult[types.System]{
			DryRun: false,
			Status: "unchanged",
			Action: "unchanged",
			Item:   *existing,
		}, nil
	}
	saved, err := s.store.UpsertSystem(ctx, actor, sys)
	if err != nil {
		return AdminMutationResult[types.System]{}, err
	}
	s.broadcast(Event{Type: "catalog_updated", Data: map[string]string{"kind": "system", "id": saved.ID}})
	return AdminMutationResult[types.System]{
		DryRun: false,
		Status: action,
		Action: action,
		Item:   saved,
	}, nil
}

// AdminDeleteSystem removes a System by ID or slug.
func (s *Service) AdminDeleteSystem(ctx context.Context, actor, idOrSlug string) error {
	cur, err := s.store.ResolveSystem(ctx, idOrSlug)
	if err != nil {
		return err
	}
	if s.IsServerMode() {
		if err := rbac.Authorize(rbac.PrincipalFromContext(ctx), rbac.ActionSystemWrite, rbac.ResourceScope{SystemID: cur.ID, SystemSlug: cur.Slug}); err != nil {
			return err
		}
	}
	if err := s.store.DeleteSystem(ctx, s.effectiveActor(ctx, actor), cur.ID); err != nil {
		return err
	}
	s.broadcast(Event{Type: "catalog_updated", Data: map[string]string{"kind": "system", "id": cur.ID}})
	return nil
}

// AdminUpsertEnvironment creates or updates an Environment idempotently with optional dry-run.
func (s *Service) AdminUpsertEnvironment(ctx context.Context, actor string, env types.Environment, dryRun bool) (AdminMutationResult[types.Environment], error) {
	actor = s.effectiveActor(ctx, actor)
	if s.IsServerMode() {
		if err := rbac.Authorize(rbac.PrincipalFromContext(ctx), rbac.ActionEnvWrite, rbac.ResourceScope{}); err != nil {
			return AdminMutationResult[types.Environment]{}, err
		}
	}
	if strings.TrimSpace(env.Code) == "" {
		return AdminMutationResult[types.Environment]{}, fmt.Errorf("environment code is required")
	}
	if env.DefaultPolicyID != "" {
		pol, err := s.store.ResolvePolicy(ctx, env.DefaultPolicyID)
		if err != nil {
			return AdminMutationResult[types.Environment]{}, err
		}
		env.DefaultPolicyID = pol.ID
	}

	var existing *types.Environment
	if cur, err := s.store.ResolveEnvironment(ctx, env.Code); err == nil {
		existing = &cur
		env.Code = cur.Code
	}
	if env.SafetyTier == "" {
		if existing != nil {
			env.SafetyTier = existing.SafetyTier
		} else {
			env.SafetyTier = types.SafetyTierGuarded
		}
	}
	switch env.SafetyTier {
	case types.SafetyTierYOLO, types.SafetyTierGuarded, types.SafetyTierStrict:
	default:
		return AdminMutationResult[types.Environment]{}, fmt.Errorf("invalid safety_tier %q (expected yolo, guarded, or strict)", env.SafetyTier)
	}
	if len(env.Labels) == 0 {
		if existing != nil && len(existing.Labels) > 0 {
			env.Labels = existing.Labels
		} else {
			env.Labels = map[string]string{"en": env.Code}
		}
	}
	if env.Color == "" {
		if existing != nil && existing.Color != "" {
			env.Color = existing.Color
		} else {
			env.Color = "#6B7280"
		}
	}

	action := "created"
	if existing != nil {
		if envsEqual(*existing, env) {
			action = "unchanged"
		} else {
			action = "updated"
		}
	}
	if dryRun {
		return AdminMutationResult[types.Environment]{
			DryRun: true,
			Status: planOrUnchanged(action),
			Action: action,
			Item:   env,
		}, nil
	}
	if action == "unchanged" && existing != nil {
		return AdminMutationResult[types.Environment]{
			DryRun: false,
			Status: "unchanged",
			Action: "unchanged",
			Item:   *existing,
		}, nil
	}
	saved, err := s.store.UpsertEnvironment(ctx, actor, env)
	if err != nil {
		return AdminMutationResult[types.Environment]{}, err
	}
	s.broadcast(Event{Type: "catalog_updated", Data: map[string]string{"kind": "environment", "code": saved.Code}})
	return AdminMutationResult[types.Environment]{
		DryRun: false,
		Status: action,
		Action: action,
		Item:   saved,
	}, nil
}

// AdminDeleteEnvironment removes an unreferenced Environment tier by code.
func (s *Service) AdminDeleteEnvironment(ctx context.Context, actor, code string) error {
	cur, err := s.store.ResolveEnvironment(ctx, code)
	if err != nil {
		return err
	}
	if s.IsServerMode() {
		if err := rbac.Authorize(rbac.PrincipalFromContext(ctx), rbac.ActionEnvWrite, rbac.ResourceScope{}); err != nil {
			return err
		}
	}
	if err := s.store.DeleteEnvironment(ctx, s.effectiveActor(ctx, actor), cur.Code); err != nil {
		return err
	}
	s.broadcast(Event{Type: "catalog_updated", Data: map[string]string{"kind": "environment", "code": cur.Code}})
	return nil
}

// AdminUpsertNetworkProfile creates or updates a NetworkProfile idempotently with optional dry-run.
func (s *Service) AdminUpsertNetworkProfile(ctx context.Context, actor string, np types.NetworkProfile, dryRun bool) (AdminMutationResult[types.NetworkProfile], error) {
	actor = s.effectiveActor(ctx, actor)
	if strings.TrimSpace(np.Name) == "" {
		return AdminMutationResult[types.NetworkProfile]{}, fmt.Errorf("network profile name is required")
	}
	if np.BastionCredentialID != "" {
		cp, err := s.store.ResolveCredentialProfile(ctx, np.BastionCredentialID)
		if err != nil {
			return AdminMutationResult[types.NetworkProfile]{}, err
		}
		np.BastionCredentialID = cp.ID
	}

	var existing *types.NetworkProfile
	if np.ID != "" {
		if cur, err := s.store.ResolveNetworkProfile(ctx, np.ID); err == nil {
			existing = &cur
		}
	} else if cur, err := s.store.ResolveNetworkProfile(ctx, np.Name); err == nil {
		existing = &cur
		np.ID = cur.ID
	}
	if np.ScopeType == "" && existing != nil {
		np.ScopeType = existing.ScopeType
		np.ScopeID = existing.ScopeID
	}
	if np.ScopeType == "" {
		np.ScopeType = "global"
	}
	if np.ScopeType == "global" && np.ScopeID == "" {
		np.ScopeID = "global"
	}
	if err := s.authorizeScopedWrite(ctx, rbac.ActionNetworkWrite, np.ScopeType, np.ScopeID); err != nil {
		return AdminMutationResult[types.NetworkProfile]{}, err
	}
	if existing != nil && s.IsServerMode() {
		if err := s.authorizeScopedWrite(ctx, rbac.ActionNetworkWrite, existing.ScopeType, existing.ScopeID); err != nil {
			return AdminMutationResult[types.NetworkProfile]{}, err
		}
	}

	if np.Mode == "" {
		if existing != nil {
			np.Mode = existing.Mode
		} else {
			np.Mode = types.NetworkDirect
		}
	}
	switch np.Mode {
	case types.NetworkDirect, types.NetworkSSHTunnel, types.NetworkSOCKS5, types.NetworkHTTPProxy:
	default:
		return AdminMutationResult[types.NetworkProfile]{}, fmt.Errorf("invalid network mode %q (expected direct, ssh_tunnel, socks5, or http_proxy)", np.Mode)
	}
	if err := validateProxyURL(np.ProxyURL, s.IsServerMode()); err != nil {
		return AdminMutationResult[types.NetworkProfile]{}, err
	}
	if np.BastionPort == 0 && np.Mode == types.NetworkSSHTunnel {
		np.BastionPort = 22
	}

	action := "created"
	if existing != nil {
		if netsEqual(*existing, np) {
			action = "unchanged"
		} else {
			action = "updated"
		}
	}
	if dryRun {
		return AdminMutationResult[types.NetworkProfile]{
			DryRun: true,
			Status: planOrUnchanged(action),
			Action: action,
			Item:   np,
		}, nil
	}
	if action == "unchanged" && existing != nil {
		return AdminMutationResult[types.NetworkProfile]{
			DryRun: false,
			Status: "unchanged",
			Action: "unchanged",
			Item:   *existing,
		}, nil
	}
	saved, err := s.store.UpsertNetworkProfile(ctx, actor, np)
	if err != nil {
		return AdminMutationResult[types.NetworkProfile]{}, err
	}
	s.InvalidateCatalogPools("network", saved.ID)
	return AdminMutationResult[types.NetworkProfile]{
		DryRun: false,
		Status: action,
		Action: action,
		Item:   saved,
	}, nil
}

// AdminDeleteNetworkProfile removes a NetworkProfile by ID or name.
func (s *Service) AdminDeleteNetworkProfile(ctx context.Context, actor, idOrName string) error {
	cur, err := s.store.ResolveNetworkProfile(ctx, idOrName)
	if err != nil {
		return err
	}
	if err := s.authorizeScopedWrite(ctx, rbac.ActionNetworkWrite, cur.ScopeType, cur.ScopeID); err != nil {
		return err
	}
	if err := s.store.DeleteNetworkProfile(ctx, s.effectiveActor(ctx, actor), cur.ID); err != nil {
		return err
	}
	s.InvalidateCatalogPools("network", cur.ID)
	return nil
}

// AdminUpsertCredentialProfile creates/updates credential metadata and optionally writes/clears the OS secret.
func (s *Service) AdminUpsertCredentialProfile(ctx context.Context, actor string, req CredentialUpsertRequest) (AdminMutationResult[types.CredentialProfile], error) {
	actor = s.effectiveActor(ctx, actor)
	cp := req.CredentialProfile
	if strings.TrimSpace(cp.Name) == "" {
		return AdminMutationResult[types.CredentialProfile]{}, fmt.Errorf("credential name is required")
	}

	var existing *types.CredentialProfile
	if cp.ID != "" {
		if cur, err := s.store.ResolveCredentialProfile(ctx, cp.ID); err == nil {
			existing = &cur
		}
	} else if cur, err := s.store.ResolveCredentialProfile(ctx, cp.Name); err == nil {
		existing = &cur
		cp.ID = cur.ID
	}
	if cp.ScopeType == "" && existing != nil {
		cp.ScopeType = existing.ScopeType
		cp.ScopeID = existing.ScopeID
	}
	if cp.ScopeType == "" {
		cp.ScopeType = "global"
	}
	if cp.ScopeType == "global" && cp.ScopeID == "" {
		cp.ScopeID = "global"
	}

	if cp.Kind == "" {
		if existing != nil {
			cp.Kind = existing.Kind
		} else {
			cp.Kind = types.CredKeychain
		}
	}
	switch cp.Kind {
	case types.CredKeychain, types.CredEnvRef, types.CredExecProvider:
	default:
		return AdminMutationResult[types.CredentialProfile]{}, fmt.Errorf("invalid credential kind %q (expected keychain, env_ref, or exec_provider)", cp.Kind)
	}
	if cp.AccessLevel == "" {
		if existing != nil {
			cp.AccessLevel = existing.AccessLevel
		} else {
			cp.AccessLevel = types.AccessReadOnly
		}
	}
	switch cp.AccessLevel {
	case types.AccessReadOnly, types.AccessReadWrite:
	default:
		return AdminMutationResult[types.CredentialProfile]{}, fmt.Errorf("invalid access_level %q (expected read_only or read_write)", cp.AccessLevel)
	}
	if cp.Kind == types.CredEnvRef && strings.TrimSpace(cp.EnvVarName) == "" {
		return AdminMutationResult[types.CredentialProfile]{}, fmt.Errorf("env_var_name is required for env_ref credential")
	}
	if cp.Kind == types.CredExecProvider && strings.TrimSpace(cp.ExecCommand) == "" {
		return AdminMutationResult[types.CredentialProfile]{}, fmt.Errorf("exec_command is required for exec_provider credential")
	}
	if err := s.validateServerCred(ctx, cp); err != nil {
		return AdminMutationResult[types.CredentialProfile]{}, err
	}
	if existing != nil && s.IsServerMode() {
		if err := s.authorizeScopedWrite(ctx, rbac.ActionCredentialWrite, existing.ScopeType, existing.ScopeID); err != nil {
			return AdminMutationResult[types.CredentialProfile]{}, err
		}
	}

	metaAction := "created"
	if existing != nil {
		if credsEqual(*existing, cp) {
			metaAction = "unchanged"
		} else {
			metaAction = "updated"
		}
	}
	secretChange := (cp.Kind == types.CredKeychain) && ((req.SecretProvided && req.SecretValue != "") || req.ClearSecret)
	overallAction := metaAction
	if overallAction == "unchanged" && secretChange {
		overallAction = "updated"
	}

	if req.DryRun {
		if existing != nil {
			cp.HasSecret = s.hasCredentialSecret(ctx, *existing)
		}
		if cp.Kind == types.CredKeychain {
			if req.ClearSecret {
				cp.HasSecret = false
			} else if req.SecretProvided && req.SecretValue != "" {
				cp.HasSecret = true
			}
		} else {
			cp.HasSecret = s.hasCredentialSecret(ctx, cp)
		}
		res := AdminMutationResult[types.CredentialProfile]{
			DryRun: true,
			Status: planOrUnchanged(overallAction),
			Action: overallAction,
			Item:   cp,
		}
		if cp.Kind == types.CredKeychain && !cp.HasSecret {
			res.MissingSecrets = []types.MissingSecretInfo{{
				ID:          cp.ID,
				Name:        cp.Name,
				Username:    cp.Username,
				AccessLevel: cp.AccessLevel,
				SetupURL:    s.CredentialSetupURL(cp.ID),
			}}
		}
		return res, nil
	}

	var saved types.CredentialProfile
	if metaAction == "unchanged" && existing != nil {
		saved = *existing
	} else {
		var err error
		saved, err = s.store.UpsertCredentialProfile(ctx, actor, cp)
		if err != nil {
			return AdminMutationResult[types.CredentialProfile]{}, err
		}
	}

	if cp.Kind == types.CredKeychain {
		if req.ClearSecret {
			if err := s.secrets.Delete(ctx, "cred:"+saved.ID); err != nil {
				return AdminMutationResult[types.CredentialProfile]{}, fmt.Errorf("delete secret failed: %w", err)
			}
			_ = s.store.RecordAuditEvent(ctx, actor, "credential_secret.clear", saved.ID, "", map[string]any{"name": saved.Name})
		} else if req.SecretProvided && req.SecretValue != "" {
			if err := s.secrets.Put(ctx, "cred:"+saved.ID, req.SecretValue); err != nil {
				return AdminMutationResult[types.CredentialProfile]{}, fmt.Errorf("save secret failed: %w", err)
			}
			_ = s.store.RecordAuditEvent(ctx, actor, "credential_secret.set", saved.ID, "", map[string]any{"name": saved.Name})
		}
	}

	saved.HasSecret = s.hasCredentialSecret(ctx, saved)
	if overallAction != "unchanged" {
		s.InvalidateCatalogPools("credential", saved.ID)
	}
	res := AdminMutationResult[types.CredentialProfile]{
		DryRun: false,
		Status: overallAction,
		Action: overallAction,
		Item:   saved,
	}
	if saved.Kind == types.CredKeychain && !saved.HasSecret {
		res.MissingSecrets = []types.MissingSecretInfo{{
			ID:          saved.ID,
			Name:        saved.Name,
			Username:    saved.Username,
			AccessLevel: saved.AccessLevel,
			SetupURL:    s.CredentialSetupURL(saved.ID),
		}}
	}
	return res, nil
}

// AdminDeleteCredentialProfile removes a CredentialProfile and its stored secret if unreferenced.
func (s *Service) AdminDeleteCredentialProfile(ctx context.Context, actor, idOrName string) error {
	cur, err := s.store.ResolveCredentialProfile(ctx, idOrName)
	if err != nil {
		return err
	}
	if s.IsServerMode() {
		if err := s.authorizeScopedWrite(ctx, rbac.ActionCredentialWrite, cur.ScopeType, cur.ScopeID); err != nil {
			return err
		}
		if cur.Kind == types.CredExecProvider || cur.Kind == types.CredEnvRef {
			if err := rbac.Authorize(rbac.PrincipalFromContext(ctx), rbac.ActionCredentialExecWrite, rbac.ResourceScope{}); err != nil {
				return err
			}
		}
	}
	if err := s.store.DeleteCredentialProfile(ctx, s.effectiveActor(ctx, actor), cur.ID); err != nil {
		return err
	}
	_ = s.secrets.Delete(ctx, "cred:"+cur.ID)
	s.InvalidateCatalogPools("credential", cur.ID)
	return nil
}
