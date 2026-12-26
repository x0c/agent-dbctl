package daemon

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/x0c/agent-dbctl/internal/auth"
	"github.com/x0c/agent-dbctl/internal/config"
	"github.com/x0c/agent-dbctl/internal/rbac"
	"github.com/x0c/agent-dbctl/internal/types"
	"github.com/x0c/agent-dbctl/internal/webui"
)

type serverSurface struct {
	kind            string // full | approval_only
	publicURL       string
	allowedHosts    []string
	allowLocalLogin bool
}

func fullSurfaceForConfig(cfg *config.ServerConfig) serverSurface {
	if cfg == nil {
		return serverSurface{kind: "full", allowLocalLogin: true}
	}
	return serverSurface{
		kind:            "full",
		publicURL:       strings.TrimRight(cfg.PublicURL, "/"),
		allowedHosts:    cfg.EffectiveAllowedHosts(),
		allowLocalLogin: cfg.Auth.LocalLoginEnabled,
	}
}

func approvalSurfaceForConfig(cfg *config.ServerConfig) serverSurface {
	if cfg == nil {
		return serverSurface{kind: "approval_only"}
	}
	return serverSurface{
		kind:            "approval_only",
		publicURL:       strings.TrimRight(cfg.ApprovalSurface.PublicURL, "/"),
		allowedHosts:    cfg.ApprovalSurface.EffectiveAllowedHosts(),
		allowLocalLogin: cfg.ApprovalSurface.AllowLocalLogin && cfg.Auth.LocalLoginEnabled,
	}
}

// NewRemoteServerHandler mounts /api/v1/*, /rpc/v1/*, /hooks/v1/*, and the embedded SPA behind ServerSecurityMiddleware.
func NewRemoteServerHandler(svc *Service) http.Handler {
	surface := fullSurfaceForConfig(svc.ServerConfig())
	mux := http.NewServeMux()
	registerWebAPIRoutes(mux, svc)
	registerSurfaceAuthRoutes(mux, svc, surface)
	registerServerAdminRoutes(mux, svc)
	registerRPCRoutes(mux, svc, nil)
	return observabilityMiddleware(svc, surface.kind, serverSecurityMiddlewareForSurface(svc, surface, mux))
}

// NewApprovalOnlyServerHandler mounts an isolated surface exposing strictly human approval UI and APIs.
func NewApprovalOnlyServerHandler(svc *Service) http.Handler {
	surface := approvalSurfaceForConfig(svc.ServerConfig())
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		writeJSONResp(w, http.StatusOK, map[string]string{"status": "running", "surface": "approval_only"})
	})
	registerSurfaceAuthRoutes(mux, svc, surface)

	mux.HandleFunc("GET /api/v1/bootstrap", func(w http.ResponseWriter, r *http.Request) {
		cat, err := svc.BuildDisplayCatalog(r.Context())
		if err != nil {
			writeHTTPErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		sec, err := svc.Store().GetGlobalSecurityConfig(r.Context())
		if err != nil {
			writeHTTPErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		p := rbac.PrincipalFromContext(r.Context())
		pending, _ := svc.Store().ListApprovals(r.Context(), string(types.ApprovalPending), 200)
		pending = filterApprovalsForPrincipal(r.Context(), svc, p, pending)
		csrf := ""
		if c, err := r.Cookie(uiSessionCookieName); err == nil && c != nil && c.Value != "" {
			csrf = serverCSRFForSession(svc, auth.HashToken(c.Value))
		}
		authInfo := publicAuthInfoForSurface(svc, surface, true)
		minimalCat := types.DisplayCatalog{
			CatalogVersion:    cat.CatalogVersion,
			Environments:      cat.Environments,
			OperationStatuses: cat.OperationStatuses,
			RiskLevels:        cat.RiskLevels,
			Engines:           cat.Engines,
		}
		writeJSONResp(w, http.StatusOK, map[string]any{
			"mode":          types.ModeServer,
			"surface":       "approval_only",
			"authenticated": true,
			"auth_methods":  authInfo.AuthMethods,
			"oidc_enabled":  authInfo.OIDCEnabled,
			"local_enabled": authInfo.LocalEnabled,
			"identity": map[string]any{
				"version": svc.Identity().Version,
				"mode":    types.ModeServer,
			},
			"display_catalog": minimalCat,
			"global_security": map[string]any{
				"prod_read_only_freeze": sec.ProdReadOnlyFreeze,
			},
			"pending_approval_count": len(pending),
			"ui_csrf_token":          csrf,
			"current_user": types.AuthBootstrapUser{
				ID:              p.ID,
				Email:           p.Email,
				DisplayName:     p.DisplayName,
				Roles:           p.Roles,
				IsPlatformAdmin: false,
				CanManageUsers:  false,
				CanEditSecurity: false,
			},
		})
	})

	mux.HandleFunc("GET /api/v1/events", func(w http.ResponseWriter, r *http.Request) {
		flusher, ok := w.(http.Flusher)
		if !ok {
			http.Error(w, "streaming unsupported", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Connection", "keep-alive")
		sub := svc.subscribeSSE(rbac.PrincipalFromContext(r.Context()))
		defer svc.unsubscribeSSE(sub)

		_, _ = fmt.Fprintf(w, "event: ready\ndata: {}\n\n")
		flusher.Flush()

		keepAlive := time.NewTicker(20 * time.Second)
		defer keepAlive.Stop()
		for {
			select {
			case <-r.Context().Done():
				return
			case <-svc.Done():
				return
			case <-keepAlive.C:
				_, _ = fmt.Fprintf(w, ": ping\n\n")
				flusher.Flush()
			case ev, open := <-sub.ch:
				if !open {
					return
				}
				if ev.Type != "approval_created" && ev.Type != "approval_resolved" && ev.Type != "operation_updated" {
					continue
				}
				payload, _ := json.Marshal(ev.Data)
				_, _ = fmt.Fprintf(w, "event: %s\ndata: %s\n\n", ev.Type, payload)
				flusher.Flush()
			}
		}
	})

	mux.HandleFunc("GET /api/v1/approvals", func(w http.ResponseWriter, r *http.Request) {
		status := r.URL.Query().Get("status")
		items, err := svc.Store().ListApprovals(r.Context(), status, 200)
		if err != nil {
			writeHTTPErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		items = filterApprovalsForPrincipal(r.Context(), svc, rbac.PrincipalFromContext(r.Context()), items)
		writeJSONResp(w, http.StatusOK, map[string]any{"items": items})
	})
	mux.HandleFunc("GET /api/v1/approvals/{id}", func(w http.ResponseWriter, r *http.Request) {
		app, _, err := svc.Store().GetApproval(r.Context(), r.PathValue("id"))
		if err != nil {
			writeStoreErr(w, err)
			return
		}
		p := rbac.PrincipalFromContext(r.Context())
		if len(filterApprovalsForPrincipal(r.Context(), svc, p, []types.ApprovalRequest{app})) == 0 {
			writeHTTPErr(w, http.StatusForbidden, "forbidden: approval is outside your authorized scope")
			return
		}
		writeJSONResp(w, http.StatusOK, app)
	})
	mux.HandleFunc("POST /api/v1/approvals/{id}/approve", func(w http.ResponseWriter, r *http.Request) {
		handleApprovalDecision(w, r, svc, true)
	})
	mux.HandleFunc("POST /api/v1/approvals/{id}/reject", func(w http.ResponseWriter, r *http.Request) {
		handleApprovalDecision(w, r, svc, false)
	})

	spaHandler := webui.Handler()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			http.NotFound(w, r)
			return
		}
		if !isAllowedApprovalPagePath(r.URL.Path) {
			http.NotFound(w, r)
			return
		}
		spaHandler.ServeHTTP(w, r)
	})

	return observabilityMiddleware(svc, surface.kind, serverSecurityMiddlewareForSurface(svc, surface, mux))
}

func registerSurfaceAuthRoutes(mux *http.ServeMux, svc *Service, surface serverSurface) {
	passwordGuard := newPasswordLoginGuard()
	sanitizeTarget := sanitizeReturnTo
	if surface.kind == "approval_only" {
		sanitizeTarget = sanitizeApprovalReturnTo
	}

	mux.HandleFunc("GET /api/v1/auth/config", func(w http.ResponseWriter, r *http.Request) {
		p, ok := resolveRequestPrincipal(r, svc)
		info := publicAuthInfoForSurface(svc, surface, ok && p.Kind == types.PrincipalHuman)
		writeJSONResp(w, http.StatusOK, info)
	})

	if surface.allowLocalLogin {
		mux.HandleFunc("POST /api/v1/auth/login", func(w http.ResponseWriter, r *http.Request) {
			cfg := svc.ServerConfig()
			if cfg == nil || !surface.allowLocalLogin {
				writeHTTPErr(w, http.StatusForbidden, "local password login is disabled")
				return
			}
			if !passwordGuard.allow(loginPeerIP(r, cfg), time.Now()) {
				w.Header().Set("Retry-After", "60")
				writeHTTPErr(w, http.StatusTooManyRequests, "too many sign-in attempts; retry in one minute")
				return
			}
			var body struct {
				Email    string `json:"email"`
				Password string `json:"password"`
			}
			r.Body = http.MaxBytesReader(w, r.Body, 8<<10)
			if err := decodeJSONBody(r, &body); err != nil {
				writeHTTPErr(w, http.StatusBadRequest, err.Error())
				return
			}
			if !passwordGuard.tryVerify() {
				w.Header().Set("Retry-After", "1")
				writeHTTPErr(w, http.StatusTooManyRequests, "sign-in is busy; try again shortly")
				return
			}
			defer passwordGuard.endVerify()
			u, err := svc.Store().GetUserByEmail(r.Context(), body.Email)
			eligible := err == nil && u.Status == "active" && u.PasswordHash != ""
			hash := dummyLoginPasswordHash
			if eligible {
				hash = u.PasswordHash
			}
			if !auth.VerifyPassword(hash, body.Password) || !eligible {
				writeHTTPErr(w, http.StatusUnauthorized, "invalid email or password")
				return
			}
			csrf, err := issueWebSessionCookieForSurface(w, r, svc, surface.publicURL, u)
			if err != nil {
				writeHTTPErr(w, http.StatusInternalServerError, err.Error())
				return
			}
			_ = svc.Store().RecordAuditEvent(r.Context(), "user:"+u.Email, "auth.login", u.ID, "", map[string]any{"method": "local_password", "surface": surface.kind})
			writeJSONResp(w, http.StatusOK, map[string]any{
				"authenticated": true,
				"ui_csrf_token": csrf,
			})
		})
	}

	mux.HandleFunc("POST /api/v1/auth/logout", func(w http.ResponseWriter, r *http.Request) {
		if cookie, err := r.Cookie(uiSessionCookieName); err == nil && cookie != nil && cookie.Value != "" {
			_ = svc.Store().DeleteWebSession(r.Context(), auth.HashToken(cookie.Value))
		}
		clearWebSessionCookieForSurface(w, surface.publicURL)
		writeJSONResp(w, http.StatusOK, map[string]bool{"logged_out": true})
	})

	mux.HandleFunc("GET /api/v1/auth/oidc/login", func(w http.ResponseWriter, r *http.Request) {
		if svc.oidcClient == nil {
			writeHTTPErr(w, http.StatusNotFound, "OIDC is not enabled")
			return
		}
		returnTo := sanitizeTarget(r.URL.Query().Get("return_to"))
		stateRaw, err := auth.RandomHex(24)
		if err != nil {
			writeHTTPErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		nonce, err := auth.RandomHex(16)
		if err != nil {
			writeHTTPErr(w, http.StatusInternalServerError, "could not start sign-in")
			return
		}
		browserKey := readOIDCBrowserKeyForURL(r, surface.publicURL)
		if browserKey == "" {
			browserKey, err = auth.RandomHex(32)
			if err != nil {
				writeHTTPErr(w, http.StatusInternalServerError, "could not start sign-in")
				return
			}
		}
		verifier, challenge, err := auth.GeneratePKCE()
		if err != nil {
			writeHTTPErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		exp := time.Now().UTC().Add(oidcBrowserTTL).Format(time.RFC3339Nano)
		if err := svc.Store().CreateOIDCAuthState(r.Context(), types.OIDCAuthState{
			StateHash:    oidcBrowserStateHash(stateRaw, browserKey),
			Nonce:        nonce,
			PKCEVerifier: verifier,
			ReturnTo:     returnTo,
			ExpiresAtUTC: exp,
		}); err != nil {
			writeHTTPErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		redirectURI := strings.TrimRight(surface.publicURL, "/") + "/api/v1/auth/oidc/callback"
		authURL, err := svc.oidcClient.AuthCodeURL(r.Context(), redirectURI, stateRaw, nonce, challenge)
		if err != nil {
			writeHTTPErr(w, http.StatusBadGateway, "oidc discovery failed: "+err.Error())
			return
		}
		setOIDCBrowserKeyForURL(w, surface.publicURL, browserKey)
		http.Redirect(w, r, authURL, http.StatusFound)
	})

	mux.HandleFunc("GET /api/v1/auth/oidc/callback", func(w http.ResponseWriter, r *http.Request) {
		if svc.oidcClient == nil {
			writeHTTPErr(w, http.StatusNotFound, "OIDC is not enabled")
			return
		}
		q := r.URL.Query()
		stateRaw, code, oidcErr := q.Get("state"), q.Get("code"), q.Get("error")
		browserKey := readOIDCBrowserKeyForURL(r, surface.publicURL)
		if browserKey == "" || !isHexToken(stateRaw, 24) || (code == "" && oidcErr == "") {
			writeHTTPErr(w, http.StatusForbidden, "invalid or expired OIDC sign-in; start sign-in again")
			return
		}
		if iss := q.Get("iss"); iss != "" && iss != svc.oidcClient.IssuerURL {
			writeHTTPErr(w, http.StatusForbidden, "unexpected OIDC issuer")
			return
		}
		st, err := svc.Store().ConsumeOIDCAuthState(r.Context(), oidcBrowserStateHash(stateRaw, browserKey))
		if err != nil {
			writeHTTPErr(w, http.StatusForbidden, "invalid or expired OIDC sign-in; start sign-in again")
			return
		}
		if oidcErr != "" {
			http.Redirect(w, r, appendQueryParam(sanitizeTarget(st.ReturnTo), "error", "Sign-in was not completed."), http.StatusFound)
			return
		}
		redirectURI := strings.TrimRight(surface.publicURL, "/") + "/api/v1/auth/oidc/callback"
		tokResp, err := svc.oidcClient.ExchangeCode(r.Context(), code, redirectURI, st.PKCEVerifier)
		if err != nil || tokResp.Error != "" {
			writeHTTPErr(w, http.StatusBadGateway, "OIDC token exchange failed")
			return
		}
		claims, u, err := verifyAndProvisionOIDCUser(r.Context(), svc, tokResp.IDToken, st.Nonce)
		if err != nil {
			writeHTTPErr(w, http.StatusUnauthorized, err.Error())
			return
		}
		_ = claims
		if _, err := issueWebSessionCookieForSurface(w, r, svc, surface.publicURL, u); err != nil {
			writeHTTPErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		http.Redirect(w, r, sanitizeTarget(st.ReturnTo), http.StatusFound)
	})
}
