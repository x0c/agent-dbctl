package daemon

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/x0c/agent-dbctl/internal/approval"
	"github.com/x0c/agent-dbctl/internal/auth"
	"github.com/x0c/agent-dbctl/internal/rbac"
	"github.com/x0c/agent-dbctl/internal/store"
	"github.com/x0c/agent-dbctl/internal/types"
)

func registerServerAdminRoutes(mux *http.ServeMux, svc *Service) {

	// CLI Device Flow info + server-mediated browser confirmation endpoints
	mux.HandleFunc("GET /rpc/v1/auth/oidc", func(w http.ResponseWriter, r *http.Request) {
		cfg := svc.ServerConfig()
		if cfg == nil || !cfg.Auth.OIDC.Enabled || !cfg.Auth.OIDC.DeviceFlowEnabled {
			writeHTTPErr(w, http.StatusNotFound, "OIDC device flow is not enabled on this server")
			return
		}
		writeJSONResp(w, http.StatusOK, map[string]any{
			"issuer_url": cfg.Auth.OIDC.IssuerURL,
			"client_id":  cfg.Auth.OIDC.ClientID,
			"scopes":     cfg.Auth.OIDC.Scopes,
		})
	})

	mux.HandleFunc("POST /rpc/v1/auth/device/start", func(w http.ResponseWriter, r *http.Request) {
		cfg := svc.ServerConfig()
		if cfg == nil {
			writeHTTPErr(w, http.StatusNotFound, "server auth is not configured")
			return
		}
		if svc.oidcClient != nil && cfg.Auth.OIDC.DeviceFlowEnabled {
			dev, err := svc.oidcClient.StartDeviceAuth(r.Context())
			if err != nil {
				writeHTTPErr(w, http.StatusBadGateway, "oidc device authorization failed: "+err.Error())
				return
			}
			completeURI := strings.TrimSpace(dev.VerificationURIComplete)
			if completeURI == "" && dev.VerificationURI != "" && dev.UserCode != "" {
				sep := "?"
				if strings.Contains(dev.VerificationURI, "?") {
					sep = "&"
				}
				completeURI = dev.VerificationURI + sep + "user_code=" + url.QueryEscape(dev.UserCode)
			}
			writeJSONResp(w, http.StatusOK, types.DeviceCodeStartResponse{
				Mode:                    "oidc",
				DeviceCode:              dev.DeviceCode,
				UserCode:                dev.UserCode,
				VerificationURI:         dev.VerificationURI,
				VerificationURIComplete: completeURI,
				ExpiresIn:               dev.ExpiresIn,
				Interval:                dev.Interval,
			})
			return
		}

		devCode, err := auth.RandomHex(32)
		if err != nil {
			writeHTTPErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		userCode, err := auth.GenerateDeviceUserCode()
		if err != nil {
			writeHTTPErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		exp := time.Now().UTC().Add(10 * time.Minute).Format(time.RFC3339Nano)
		if err := svc.Store().CreateCLIDeviceCode(r.Context(), types.CLIDeviceCode{
			DeviceCodeHash: auth.HashToken(devCode),
			UserCode:       userCode,
			Status:         "pending",
			ExpiresAtUTC:   exp,
		}); err != nil {
			writeHTTPErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		pub := strings.TrimRight(cfg.PublicURL, "/")
		verifyURI := pub + "/device"
		writeJSONResp(w, http.StatusOK, types.DeviceCodeStartResponse{
			Mode:                    "local",
			DeviceCode:              devCode,
			UserCode:                userCode,
			VerificationURI:         verifyURI,
			VerificationURIComplete: verifyURI + "?user_code=" + url.QueryEscape(userCode),
			ExpiresIn:               600,
			Interval:                2,
		})
	})

	mux.HandleFunc("POST /rpc/v1/auth/device/poll", func(w http.ResponseWriter, r *http.Request) {
		cfg := svc.ServerConfig()
		if cfg == nil {
			writeHTTPErr(w, http.StatusNotFound, "server auth is not configured")
			return
		}
		var body struct {
			DeviceCode string `json:"device_code"`
		}
		if err := decodeJSONBody(r, &body); err != nil || strings.TrimSpace(body.DeviceCode) == "" {
			writeHTTPErr(w, http.StatusBadRequest, "device_code is required")
			return
		}
		if svc.oidcClient != nil && cfg.Auth.OIDC.DeviceFlowEnabled {
			tr, pErr := svc.oidcClient.PollDeviceToken(r.Context(), strings.TrimSpace(body.DeviceCode))
			if pErr != nil {
				writeJSONResp(w, http.StatusOK, types.DeviceCodePollResponse{
					Status:    "error",
					Error:     "token_poll_failed",
					ErrorDesc: pErr.Error(),
				})
				return
			}
			switch tr.Error {
			case "":
			case "authorization_pending":
				writeJSONResp(w, http.StatusOK, types.DeviceCodePollResponse{Status: "pending"})
				return
			case "slow_down":
				writeJSONResp(w, http.StatusOK, types.DeviceCodePollResponse{Status: "slow_down"})
				return
			case "access_denied":
				writeJSONResp(w, http.StatusOK, types.DeviceCodePollResponse{Status: "denied", Error: tr.Error, ErrorDesc: tr.ErrorDesc})
				return
			case "expired_token":
				writeJSONResp(w, http.StatusOK, types.DeviceCodePollResponse{Status: "expired", Error: tr.Error, ErrorDesc: tr.ErrorDesc})
				return
			default:
				writeJSONResp(w, http.StatusOK, types.DeviceCodePollResponse{Status: "error", Error: tr.Error, ErrorDesc: tr.ErrorDesc})
				return
			}
			rawJWT := strings.TrimSpace(tr.IDToken)
			if rawJWT == "" {
				writeJSONResp(w, http.StatusOK, types.DeviceCodePollResponse{
					Status:    "error",
					Error:     "missing_id_token",
					ErrorDesc: "OIDC device token response omitted id_token",
				})
				return
			}
			_, u, vErr := verifyAndProvisionOIDCUser(r.Context(), svc, rawJWT, "")
			if vErr != nil {
				writeJSONResp(w, http.StatusOK, types.DeviceCodePollResponse{Status: "error", Error: "oidc_verify_failed", ErrorDesc: vErr.Error()})
				return
			}
			tok, mErr := mintCLISessionToken(r.Context(), svc, u, "cli-sso")
			if mErr != nil {
				writeHTTPErr(w, http.StatusInternalServerError, mErr.Error())
				return
			}
			writeJSONResp(w, http.StatusOK, types.DeviceCodePollResponse{Status: "approved", AccessToken: tok, Email: u.Email})
			return
		}

		status, userID, err := svc.Store().PollCLIDeviceCode(r.Context(), auth.HashToken(strings.TrimSpace(body.DeviceCode)))
		if err != nil {
			writeHTTPErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		if status != "approved" {
			writeJSONResp(w, http.StatusOK, types.DeviceCodePollResponse{Status: status})
			return
		}
		u, uErr := svc.Store().GetUserByID(r.Context(), userID)
		if uErr != nil || u.Status != "active" {
			writeJSONResp(w, http.StatusOK, types.DeviceCodePollResponse{Status: "denied", Error: "user_inactive"})
			return
		}
		tok, mErr := mintCLISessionToken(r.Context(), svc, u, "cli-web")
		if mErr != nil {
			writeHTTPErr(w, http.StatusInternalServerError, mErr.Error())
			return
		}
		writeJSONResp(w, http.StatusOK, types.DeviceCodePollResponse{Status: "approved", AccessToken: tok, Email: u.Email})
	})

	mux.HandleFunc("POST /api/v1/auth/device/decide", func(w http.ResponseWriter, r *http.Request) {
		p := rbac.PrincipalFromContext(r.Context())
		if p.Kind != types.PrincipalHuman || p.ID == "" {
			writeHTTPErr(w, http.StatusForbidden, "human web session is required to confirm CLI login")
			return
		}
		var body struct {
			UserCode string `json:"user_code"`
			Decision string `json:"decision"` // approve | reject
		}
		if err := decodeJSONBody(r, &body); err != nil {
			writeHTTPErr(w, http.StatusBadRequest, err.Error())
			return
		}
		approve := strings.EqualFold(strings.TrimSpace(body.Decision), "approve")
		if !approve && !strings.EqualFold(strings.TrimSpace(body.Decision), "reject") {
			writeHTTPErr(w, http.StatusBadRequest, "decision must be approve or reject")
			return
		}
		dc, err := svc.Store().DecideCLIDeviceCode(r.Context(), p.Subject, body.UserCode, p.ID, approve)
		if err != nil {
			writeStoreErr(w, err)
			return
		}
		writeJSONResp(w, http.StatusOK, map[string]any{
			"user_code": dc.UserCode,
			"status":    dc.Status,
		})
	})

	mux.HandleFunc("GET /rpc/v1/whoami", func(w http.ResponseWriter, r *http.Request) {
		writeJSONResp(w, http.StatusOK, rbac.PrincipalFromContext(r.Context()))
	})

	// User & Role management (platform_admin)
	mux.HandleFunc("GET /api/v1/users", func(w http.ResponseWriter, r *http.Request) {
		if !requireHTTPAction(w, r, rbac.ActionUserManage, rbac.ResourceScope{}) {
			return
		}
		users, err := svc.Store().ListUsers(r.Context())
		if err != nil {
			writeHTTPErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		bindings, _ := svc.Store().ListRoleBindings(r.Context(), "")
		writeJSONResp(w, http.StatusOK, map[string]any{"users": users, "role_bindings": bindings})
	})
	mux.HandleFunc("POST /api/v1/users", func(w http.ResponseWriter, r *http.Request) {
		if !requireHTTPAction(w, r, rbac.ActionUserManage, rbac.ResourceScope{}) {
			return
		}
		var body struct {
			Email       string `json:"email"`
			DisplayName string `json:"display_name"`
			Password    string `json:"password"`
		}
		if err := decodeJSONBody(r, &body); err != nil {
			writeHTTPErr(w, http.StatusBadRequest, err.Error())
			return
		}
		hash, err := auth.HashPassword(body.Password)
		if err != nil {
			writeHTTPErr(w, http.StatusBadRequest, err.Error())
			return
		}
		p := rbac.PrincipalFromContext(r.Context())
		saved, err := svc.Store().CreateUser(r.Context(), p.Subject, types.User{
			Email:        body.Email,
			DisplayName:  body.DisplayName,
			PasswordHash: hash,
			Status:       "active",
		})
		if err != nil {
			writeStoreErr(w, err)
			return
		}
		writeJSONResp(w, http.StatusOK, saved)
	})
	mux.HandleFunc("POST /api/v1/users/{id}/status", func(w http.ResponseWriter, r *http.Request) {
		if !requireHTTPAction(w, r, rbac.ActionUserManage, rbac.ResourceScope{}) {
			return
		}
		var body struct {
			Status string `json:"status"`
		}
		if err := decodeJSONBody(r, &body); err != nil {
			writeHTTPErr(w, http.StatusBadRequest, err.Error())
			return
		}
		p := rbac.PrincipalFromContext(r.Context())
		if err := svc.Store().UpdateUserStatus(r.Context(), p.Subject, r.PathValue("id"), body.Status); err != nil {
			writeStoreErr(w, err)
			return
		}
		writeJSONResp(w, http.StatusOK, map[string]bool{"updated": true})
	})

	mux.HandleFunc("POST /api/v1/roles", func(w http.ResponseWriter, r *http.Request) {
		if !requireHTTPAction(w, r, rbac.ActionUserManage, rbac.ResourceScope{}) {
			return
		}
		var body types.RoleBinding
		if err := decodeJSONBody(r, &body); err != nil {
			writeHTTPErr(w, http.StatusBadRequest, err.Error())
			return
		}
		p := rbac.PrincipalFromContext(r.Context())
		saved, err := svc.Store().UpsertRoleBinding(r.Context(), p.Subject, body)
		if err != nil {
			writeStoreErr(w, err)
			return
		}
		writeJSONResp(w, http.StatusOK, saved)
	})
	mux.HandleFunc("DELETE /api/v1/roles/{id}", func(w http.ResponseWriter, r *http.Request) {
		if !requireHTTPAction(w, r, rbac.ActionUserManage, rbac.ResourceScope{}) {
			return
		}
		p := rbac.PrincipalFromContext(r.Context())
		if err := svc.Store().DeleteRoleBinding(r.Context(), p.Subject, r.PathValue("id")); err != nil {
			writeStoreErr(w, err)
			return
		}
		writeJSONResp(w, http.StatusOK, map[string]bool{"deleted": true})
	})

	// Scoped Agent API Token management (Web + authenticated Human CLI)
	handleTokenList := func(w http.ResponseWriter, r *http.Request) {
		p := rbac.PrincipalFromContext(r.Context())
		if err := rbac.Authorize(p, rbac.ActionTokenManage, rbac.ResourceScope{}); err != nil {
			writeHTTPErr(w, http.StatusForbidden, err.Error())
			return
		}
		filterUser := p.ID
		if rbac.IsPlatformAdmin(p) && r.URL.Query().Get("all") == "1" {
			filterUser = ""
		}
		items, err := svc.Store().ListAPITokens(r.Context(), filterUser)
		if err != nil {
			writeHTTPErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSONResp(w, http.StatusOK, map[string]any{"items": items})
	}
	handleTokenCreate := func(w http.ResponseWriter, r *http.Request) {
		p := rbac.PrincipalFromContext(r.Context())
		if err := rbac.Authorize(p, rbac.ActionTokenManage, rbac.ResourceScope{}); err != nil {
			writeHTTPErr(w, http.StatusForbidden, err.Error())
			return
		}
		var body struct {
			Name           string     `json:"name"`
			RoleCeiling    types.Role `json:"role_ceiling"`
			AllowedSystems []string   `json:"allowed_systems"`
			AllowedEnvs    []string   `json:"allowed_envs"`
			ReadOnlyForced bool       `json:"read_only_forced"`
			TTLSeconds     int        `json:"ttl_seconds"`
		}
		if err := decodeJSONBody(r, &body); err != nil {
			writeHTTPErr(w, http.StatusBadRequest, err.Error())
			return
		}
		plain, prefix, hash, err := auth.GenerateAPIToken()
		if err != nil {
			writeHTTPErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		ttlSec := body.TTLSeconds
		if ttlSec <= 0 {
			ttlSec = 30 * 24 * 3600
		}
		exp := time.Now().UTC().Add(time.Duration(ttlSec) * time.Second).Format(time.RFC3339Nano)
		roleCeil := body.RoleCeiling
		if roleCeil == "" {
			roleCeil = types.RoleDeveloper
		}
		saved, err := svc.Store().CreateAPIToken(r.Context(), p.Subject, types.APIToken{
			UserID:         p.ID,
			OwnerEmail:     p.Email,
			Name:           strings.TrimSpace(body.Name),
			TokenPrefix:    prefix,
			TokenHash:      hash,
			PrincipalKind:  types.PrincipalAgentToken,
			RoleCeiling:    roleCeil,
			AllowedSystems: body.AllowedSystems,
			AllowedEnvs:    body.AllowedEnvs,
			ReadOnlyForced: body.ReadOnlyForced,
			ExpiresAtUTC:   exp,
		})
		if err != nil {
			writeStoreErr(w, err)
			return
		}
		writeJSONResp(w, http.StatusOK, types.APITokenCreateResponse{Token: saved, SecretToken: plain})
	}
	handleTokenDelete := func(w http.ResponseWriter, r *http.Request) {
		p := rbac.PrincipalFromContext(r.Context())
		if err := rbac.Authorize(p, rbac.ActionTokenManage, rbac.ResourceScope{}); err != nil {
			writeHTTPErr(w, http.StatusForbidden, err.Error())
			return
		}
		ownerFilter := p.ID
		if rbac.IsPlatformAdmin(p) {
			ownerFilter = ""
		}
		if err := svc.Store().RevokeAPIToken(r.Context(), p.Subject, r.PathValue("id"), ownerFilter); err != nil {
			writeStoreErr(w, err)
			return
		}
		writeJSONResp(w, http.StatusOK, map[string]bool{"revoked": true})
	}
	mux.HandleFunc("GET /api/v1/tokens", handleTokenList)
	mux.HandleFunc("POST /api/v1/tokens", handleTokenCreate)
	mux.HandleFunc("DELETE /api/v1/tokens/{id}", handleTokenDelete)
	mux.HandleFunc("GET /rpc/v1/tokens", handleTokenList)
	mux.HandleFunc("POST /rpc/v1/tokens", handleTokenCreate)
	mux.HandleFunc("DELETE /rpc/v1/tokens/{id}", handleTokenDelete)
	mux.HandleFunc("POST /rpc/v1/auth/logout", func(w http.ResponseWriter, r *http.Request) {
		p := rbac.PrincipalFromContext(r.Context())
		rawTok := extractBearerToken(r)
		if rawTok == "" {
			writeJSONResp(w, http.StatusOK, map[string]bool{"revoked": false})
			return
		}
		tok, _, err := svc.Store().LookupAPITokenByHash(r.Context(), auth.HashToken(rawTok))
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				writeJSONResp(w, http.StatusOK, map[string]bool{"revoked": false})
				return
			}
			writeStoreErr(w, err)
			return
		}
		if err := svc.Store().RevokeAPIToken(r.Context(), p.Subject, tok.ID, ""); err != nil {
			if errors.Is(err, store.ErrNotFound) {
				writeJSONResp(w, http.StatusOK, map[string]bool{"revoked": false})
				return
			}
			writeStoreErr(w, err)
			return
		}
		writeJSONResp(w, http.StatusOK, map[string]bool{"revoked": true})
	})

	// External IM / Ticket Webhook Interactive Callback (HMAC-SHA256 + anti-replay nonce)
	mux.HandleFunc("POST /hooks/v1/approvals/{provider}/callback", func(w http.ResponseWriter, r *http.Request) {
		secret := strings.TrimSpace(os.Getenv(approval.EnvWebhookSecret))
		if secret == "" {
			writeHTTPErr(w, http.StatusForbidden, "webhook callback secret is not configured")
			return
		}
		tsRaw := strings.TrimSpace(r.Header.Get("X-Agent-DBCTL-Timestamp"))
		sigRaw := strings.TrimSpace(r.Header.Get("X-Agent-DBCTL-Signature"))
		tsVal, err := time.Parse(time.RFC3339, tsRaw)
		if err != nil || time.Since(tsVal).Abs() > 5*time.Minute {
			writeHTTPErr(w, http.StatusUnauthorized, "missing or expired callback timestamp")
			return
		}
		var bodyBytes []byte
		bodyBytes, err = ioReadLimited(r.Body, 1<<20)
		if err != nil {
			writeHTTPErr(w, http.StatusBadRequest, err.Error())
			return
		}
		mac := hmac.New(sha256.New, []byte(secret))
		_, _ = mac.Write([]byte(tsRaw + "." + string(bodyBytes)))
		expectedSig := "sha256=" + hex.EncodeToString(mac.Sum(nil))
		if !auth.ConstantTimeEqual(sigRaw, expectedSig) {
			writeHTTPErr(w, http.StatusUnauthorized, "invalid callback signature")
			return
		}
		var payload struct {
			EventID       string `json:"event_id"`
			ApprovalID    string `json:"approval_id"`
			Decision      string `json:"decision"` // approve | reject
			ReviewerEmail string `json:"reviewer_email"`
			Note          string `json:"note"`
		}
		if err := json.Unmarshal(bodyBytes, &payload); err != nil {
			writeHTTPErr(w, http.StatusBadRequest, err.Error())
			return
		}
		if payload.EventID == "" || payload.ApprovalID == "" {
			writeHTTPErr(w, http.StatusBadRequest, "event_id and approval_id are required")
			return
		}
		exp := time.Now().UTC().Add(15 * time.Minute).Format(time.RFC3339Nano)
		if err := svc.Store().CheckAndStoreWebhookNonce(r.Context(), r.PathValue("provider"), payload.EventID, exp); err != nil {
			writeHTTPErr(w, http.StatusConflict, err.Error())
			return
		}
		u, err := svc.Store().GetUserByEmail(r.Context(), payload.ReviewerEmail)
		if err != nil || u.Status != "active" {
			writeHTTPErr(w, http.StatusForbidden, "reviewer_email is not an active internal user")
			return
		}
		bindings, _ := svc.Store().ListRoleBindings(r.Context(), u.ID)
		revPrincipal := types.Principal{
			Kind:        types.PrincipalHuman,
			ID:          u.ID,
			Subject:     "user:" + u.Email,
			Email:       u.Email,
			DisplayName: u.DisplayName,
			Roles:       bindings,
		}
		approve := strings.EqualFold(payload.Decision, "approve") || strings.EqualFold(payload.Decision, "approved")
		app, err := svc.ResolveApproval(rbac.WithPrincipal(r.Context(), revPrincipal), payload.ApprovalID, approve, revPrincipal.Subject, payload.Note, "", true)
		if err != nil {
			writeStoreErr(w, err)
			return
		}
		writeJSONResp(w, http.StatusOK, app)
	})
}
