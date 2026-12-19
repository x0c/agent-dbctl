package daemon

import (
	"context"
	"fmt"
	"strings"

	"github.com/x0c/agent-dbctl/internal/classify"
	"github.com/x0c/agent-dbctl/internal/rbac"
	"github.com/x0c/agent-dbctl/internal/types"
)

// AdminUpsertInstance creates or updates an Instance idempotently with optional dry-run.
func (s *Service) AdminUpsertInstance(ctx context.Context, actor string, inst types.Instance, dryRun bool) (AdminMutationResult[types.Instance], error) {
	actor = s.effectiveActor(ctx, actor)
	if strings.TrimSpace(inst.Name) == "" {
		return AdminMutationResult[types.Instance]{}, fmt.Errorf("instance name is required")
	}
	if inst.NetworkProfileID != "" {
		np, err := s.store.ResolveNetworkProfile(ctx, inst.NetworkProfileID)
		if err != nil {
			return AdminMutationResult[types.Instance]{}, err
		}
		inst.NetworkProfileID = np.ID
	}
	if inst.PrimaryInstanceID != "" {
		prim, err := s.store.ResolveInstance(ctx, inst.PrimaryInstanceID)
		if err != nil {
			return AdminMutationResult[types.Instance]{}, err
		}
		inst.PrimaryInstanceID = prim.ID
	}

	var existing *types.Instance
	if inst.ID != "" {
		if cur, err := s.store.ResolveInstance(ctx, inst.ID); err == nil {
			existing = &cur
		}
	} else if cur, err := s.store.ResolveInstance(ctx, inst.Name); err == nil {
		existing = &cur
		inst.ID = cur.ID
	}
	if inst.ScopeType == "" && existing != nil {
		inst.ScopeType = existing.ScopeType
		inst.ScopeID = existing.ScopeID
	}
	if inst.ScopeType == "" {
		inst.ScopeType = "global"
	}
	if inst.ScopeType == "global" && inst.ScopeID == "" {
		inst.ScopeID = "global"
	}
	if err := s.authorizeScopedWrite(ctx, rbac.ActionInstanceWrite, inst.ScopeType, inst.ScopeID); err != nil {
		return AdminMutationResult[types.Instance]{}, err
	}
	if existing != nil && s.IsServerMode() {
		if err := s.authorizeScopedWrite(ctx, rbac.ActionInstanceWrite, existing.ScopeType, existing.ScopeID); err != nil {
			return AdminMutationResult[types.Instance]{}, err
		}
	}

	if inst.Engine == "" && existing != nil {
		inst.Engine = existing.Engine
	}
	if strings.TrimSpace(inst.Engine) == "" {
		return AdminMutationResult[types.Instance]{}, fmt.Errorf("instance engine is required")
	}
	if _, ok := s.drivers.Get(inst.Engine); !ok {
		return AdminMutationResult[types.Instance]{}, fmt.Errorf("unsupported engine %q (run `driver list` to inspect registered engines)", inst.Engine)
	}
	if s.IsServerMode() && classify.CanonicalEngine(inst.Engine) == "sqlite" && !s.ServerConfig().AllowSQLiteTargets {
		return AdminMutationResult[types.Instance]{}, fmt.Errorf("forbidden: sqlite targets are disabled in server mode")
	}
	if s.IsServerMode() && inst.NetworkProfileID != "" && !rbac.IsPlatformAdmin(rbac.PrincipalFromContext(ctx)) {
		if np, err := s.store.ResolveNetworkProfile(ctx, inst.NetworkProfileID); err == nil {
			if np.ScopeType == "system" && (inst.ScopeType != "system" || inst.ScopeID != np.ScopeID) {
				return AdminMutationResult[types.Instance]{}, fmt.Errorf("forbidden: cannot bind network profile %q across systems", np.Name)
			}
		}
	}
	if inst.Role == "" {
		if existing != nil {
			inst.Role = existing.Role
		} else {
			inst.Role = types.RoleStandalone
		}
	}
	switch inst.Role {
	case types.RoleStandalone, types.RolePrimary, types.RoleReplica:
	default:
		return AdminMutationResult[types.Instance]{}, fmt.Errorf("invalid role %q (expected standalone, primary, or replica)", inst.Role)
	}
	if inst.Port == 0 && classify.CanonicalEngine(inst.Engine) != "sqlite" {
		if existing != nil && existing.Port > 0 {
			inst.Port = existing.Port
		} else {
			inst.Port = DefaultPortForEngine(inst.Engine)
		}
	}
	if inst.Params == nil {
		if existing != nil && existing.Params != nil {
			inst.Params = existing.Params
		} else {
			inst.Params = map[string]string{}
		}
	}

	action := "created"
	if existing != nil {
		if instsEqual(*existing, inst) {
			action = "unchanged"
		} else {
			action = "updated"
		}
	}
	if dryRun {
		return AdminMutationResult[types.Instance]{
			DryRun: true,
			Status: planOrUnchanged(action),
			Action: action,
			Item:   inst,
		}, nil
	}
	if action == "unchanged" && existing != nil {
		return AdminMutationResult[types.Instance]{
			DryRun: false,
			Status: "unchanged",
			Action: "unchanged",
			Item:   *existing,
		}, nil
	}
	saved, err := s.store.UpsertInstance(ctx, actor, inst)
	if err != nil {
		return AdminMutationResult[types.Instance]{}, err
	}
	s.InvalidateCatalogPools("instance", saved.ID)
	return AdminMutationResult[types.Instance]{
		DryRun: false,
		Status: action,
		Action: action,
		Item:   saved,
	}, nil
}

// AdminDeleteInstance removes an Instance by ID or name.
func (s *Service) AdminDeleteInstance(ctx context.Context, actor, idOrName string) error {
	cur, err := s.store.ResolveInstance(ctx, idOrName)
	if err != nil {
		return err
	}
	if err := s.authorizeScopedWrite(ctx, rbac.ActionInstanceWrite, cur.ScopeType, cur.ScopeID); err != nil {
		return err
	}
	if err := s.store.DeleteInstance(ctx, s.effectiveActor(ctx, actor), cur.ID); err != nil {
		return err
	}
	s.InvalidateCatalogPools("instance", cur.ID)
	return nil
}

// AdminTestInstance probes an instance resolved by ID or name and credential ID or name.
func (s *Service) AdminTestInstance(ctx context.Context, instanceRef, credRef, dbName string) (types.PingResult, error) {
	inst, err := s.store.ResolveInstance(ctx, instanceRef)
	if err != nil {
		return types.PingResult{}, err
	}
	credID := ""
	if strings.TrimSpace(credRef) != "" {
		cp, err := s.store.ResolveCredentialProfile(ctx, credRef)
		if err != nil {
			return types.PingResult{}, err
		}
		credID = cp.ID
	}
	return s.PingInstance(ctx, inst.ID, credID, dbName)
}

// AdminDiscoverInstance discovers databases on an instance resolved by ID or name.
func (s *Service) AdminDiscoverInstance(ctx context.Context, instanceRef, credRef, dbName string) (types.Instance, []string, error) {
	inst, err := s.store.ResolveInstance(ctx, instanceRef)
	if err != nil {
		return types.Instance{}, nil, err
	}
	credID := ""
	if strings.TrimSpace(credRef) != "" {
		cp, err := s.store.ResolveCredentialProfile(ctx, credRef)
		if err != nil {
			return types.Instance{}, nil, err
		}
		credID = cp.ID
	}
	dbs, err := s.DiscoverInstance(ctx, inst.ID, credID, dbName)
	return inst, dbs, err
}

// AdminUpsertTarget creates or updates a Target idempotently, accepting IDs or natural keys.
func (s *Service) AdminUpsertTarget(ctx context.Context, actor string, tgt types.Target, dryRun bool) (AdminMutationResult[types.Target], error) {
	actor = s.effectiveActor(ctx, actor)
	var existing *types.Target
	if tgt.ID != "" {
		if cur, err := s.store.ResolveTargetRecord(ctx, tgt.ID); err == nil {
			existing = &cur
		}
	} else if tgt.Ref != "" {
		if cur, err := s.store.ResolveTargetRecord(ctx, tgt.Ref); err == nil {
			existing = &cur
			tgt.ID = cur.ID
		}
	}

	if tgt.OwnerSystemID != "" {
		sys, err := s.store.ResolveSystem(ctx, tgt.OwnerSystemID)
		if err != nil {
			return AdminMutationResult[types.Target]{}, err
		}
		tgt.OwnerSystemID = sys.ID
	} else if existing != nil {
		tgt.OwnerSystemID = existing.OwnerSystemID
	}

	if tgt.LinkedSystemIDs != nil {
		var linked []string
		for _, lid := range tgt.LinkedSystemIDs {
			if strings.TrimSpace(lid) == "" {
				continue
			}
			sys, err := s.store.ResolveSystem(ctx, lid)
			if err != nil {
				return AdminMutationResult[types.Target]{}, err
			}
			linked = append(linked, sys.ID)
		}
		tgt.LinkedSystemIDs = linked
	} else if existing != nil {
		tgt.LinkedSystemIDs = existing.LinkedSystemIDs
	}

	if tgt.EnvironmentCode != "" {
		env, err := s.store.ResolveEnvironment(ctx, tgt.EnvironmentCode)
		if err != nil {
			return AdminMutationResult[types.Target]{}, err
		}
		tgt.EnvironmentCode = env.Code
	} else if existing != nil {
		tgt.EnvironmentCode = existing.EnvironmentCode
	}

	if tgt.InstanceID != "" {
		inst, err := s.store.ResolveInstance(ctx, tgt.InstanceID)
		if err != nil {
			return AdminMutationResult[types.Target]{}, err
		}
		tgt.InstanceID = inst.ID
	} else if existing != nil {
		tgt.InstanceID = existing.InstanceID
	}

	if tgt.ROCredentialID != "" {
		cp, err := s.store.ResolveCredentialProfile(ctx, tgt.ROCredentialID)
		if err != nil {
			return AdminMutationResult[types.Target]{}, err
		}
		tgt.ROCredentialID = cp.ID
	}
	if tgt.RWCredentialID != "" {
		cp, err := s.store.ResolveCredentialProfile(ctx, tgt.RWCredentialID)
		if err != nil {
			return AdminMutationResult[types.Target]{}, err
		}
		tgt.RWCredentialID = cp.ID
	}
	if tgt.PolicyOverrideID != "" {
		pol, err := s.store.ResolvePolicy(ctx, tgt.PolicyOverrideID)
		if err != nil {
			return AdminMutationResult[types.Target]{}, err
		}
		tgt.PolicyOverrideID = pol.ID
	}
	if tgt.Status == "" {
		if existing != nil {
			tgt.Status = existing.Status
		} else {
			tgt.Status = types.TargetActive
		}
	}
	switch tgt.Status {
	case types.TargetActive, types.TargetMaintenance, types.TargetDisabled:
	default:
		return AdminMutationResult[types.Target]{}, fmt.Errorf("invalid target status %q (expected active, maintenance, or disabled)", tgt.Status)
	}
	if s.IsServerMode() {
		if err := rbac.Authorize(rbac.PrincipalFromContext(ctx), rbac.ActionTargetWrite, rbac.ResourceScope{
			SystemID:        tgt.OwnerSystemID,
			LinkedSystemIDs: tgt.LinkedSystemIDs,
			EnvironmentCode: tgt.EnvironmentCode,
		}); err != nil {
			return AdminMutationResult[types.Target]{}, err
		}
		if existing != nil && existing.OwnerSystemID != "" && existing.OwnerSystemID != tgt.OwnerSystemID {
			if err := rbac.Authorize(rbac.PrincipalFromContext(ctx), rbac.ActionTargetWrite, rbac.ResourceScope{
				SystemID:        existing.OwnerSystemID,
				EnvironmentCode: existing.EnvironmentCode,
			}); err != nil {
				return AdminMutationResult[types.Target]{}, err
			}
		}
		if err := s.validateServerTargetBindings(ctx, tgt); err != nil {
			return AdminMutationResult[types.Target]{}, err
		}
	}

	action := "created"
	if existing != nil {
		if targetsEqual(*existing, tgt) {
			action = "unchanged"
		} else {
			action = "updated"
		}
	}
	if dryRun {
		return AdminMutationResult[types.Target]{
			DryRun: true,
			Status: planOrUnchanged(action),
			Action: action,
			Item:   tgt,
		}, nil
	}
	if action == "unchanged" && existing != nil {
		return AdminMutationResult[types.Target]{
			DryRun: false,
			Status: "unchanged",
			Action: "unchanged",
			Item:   *existing,
		}, nil
	}
	saved, err := s.store.UpsertTarget(ctx, actor, tgt)
	if err != nil {
		return AdminMutationResult[types.Target]{}, err
	}
	s.InvalidateCatalogPools("target", saved.ID)
	return AdminMutationResult[types.Target]{
		DryRun: false,
		Status: action,
		Action: action,
		Item:   saved,
	}, nil
}

// AdminDeleteTarget removes a Target by ID, ref, or alias and reports any newly orphaned instances, credentials, or custom environments.
func (s *Service) AdminDeleteTarget(ctx context.Context, actor, idOrRefOrAlias string) (TargetDeleteResult, error) {
	cur, err := s.store.ResolveTargetRecord(ctx, idOrRefOrAlias)
	if err != nil {
		return TargetDeleteResult{}, err
	}
	if s.IsServerMode() {
		if err := rbac.Authorize(rbac.PrincipalFromContext(ctx), rbac.ActionTargetWrite, rbac.ResourceScope{
			SystemID:        cur.OwnerSystemID,
			LinkedSystemIDs: cur.LinkedSystemIDs,
			EnvironmentCode: cur.EnvironmentCode,
		}); err != nil {
			return TargetDeleteResult{}, err
		}
	}
	if err := s.store.DeleteTarget(ctx, s.effectiveActor(ctx, actor), cur.ID); err != nil {
		return TargetDeleteResult{}, err
	}
	s.InvalidateCatalogPools("target", cur.ID)

	orphans := s.findOrphansAfterTargetDelete(ctx, cur)
	res := TargetDeleteResult{
		Deleted: true,
		Target:  firstNonEmpty(cur.Ref, cur.ID),
		Orphans: orphans,
	}
	if len(orphans) > 0 {
		res.Hint = "Target deleted; unreferenced instance, credential, or custom environment assets remain. Run the suggested commands if you want to clean them up."
		for _, o := range orphans {
			res.NextCommands = append(res.NextCommands, o.Command)
		}
	}
	return res, nil
}

func (s *Service) findOrphansAfterTargetDelete(ctx context.Context, deleted types.Target) []OrphanResource {
	targets, err := s.store.ListTargets(ctx)
	if err != nil {
		return nil
	}
	instances, _ := s.store.ListInstances(ctx)
	nets, _ := s.store.ListNetworkProfiles(ctx)

	var orphans []OrphanResource
	if deleted.InstanceID != "" {
		inUse := false
		for _, t := range targets {
			if t.InstanceID == deleted.InstanceID {
				inUse = true
				break
			}
		}
		if !inUse {
			for _, inst := range instances {
				if inst.PrimaryInstanceID == deleted.InstanceID {
					inUse = true
					break
				}
			}
		}
		if !inUse {
			for _, inst := range instances {
				if inst.ID == deleted.InstanceID {
					orphans = append(orphans, OrphanResource{
						Kind:    "instance",
						ID:      inst.ID,
						Name:    inst.Name,
						Command: fmt.Sprintf("agent-dbctl instance delete %s --yes --json", inst.Name),
					})
					break
				}
			}
		}
	}

	seenCred := map[string]bool{}
	for _, cid := range []string{deleted.ROCredentialID, deleted.RWCredentialID} {
		if cid == "" || seenCred[cid] {
			continue
		}
		seenCred[cid] = true
		inUse := false
		for _, t := range targets {
			if t.ROCredentialID == cid || t.RWCredentialID == cid {
				inUse = true
				break
			}
		}
		if !inUse {
			for _, np := range nets {
				if np.BastionCredentialID == cid {
					inUse = true
					break
				}
			}
		}
		if !inUse {
			if cp, cErr := s.store.ResolveCredentialProfile(ctx, cid); cErr == nil {
				orphans = append(orphans, OrphanResource{
					Kind:    "credential",
					ID:      cp.ID,
					Name:    cp.Name,
					Command: fmt.Sprintf("agent-dbctl cred delete %s --yes --json", cp.Name),
				})
			}
		}
	}

	envCode := strings.TrimSpace(deleted.EnvironmentCode)
	if envCode != "" && envCode != "dev" && envCode != "staging" && envCode != "prod" {
		inUse := false
		for _, t := range targets {
			if strings.EqualFold(t.EnvironmentCode, envCode) {
				inUse = true
				break
			}
		}
		if !inUse {
			if envObj, eErr := s.store.ResolveEnvironment(ctx, envCode); eErr == nil {
				orphans = append(orphans, OrphanResource{
					Kind:    "environment",
					ID:      envObj.Code,
					Name:    envObj.Code,
					Command: fmt.Sprintf("agent-dbctl env delete %s --yes --json", envObj.Code),
				})
			}
		}
	}
	return orphans
}
