package daemon

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/x0c/agent-dbctl/internal/auth"
	"github.com/x0c/agent-dbctl/internal/config"
	"github.com/x0c/agent-dbctl/internal/rbac"
	"github.com/x0c/agent-dbctl/internal/types"
)

func publicAuthInfo(svc *Service, authenticated bool) types.PublicAuthInfo {
	return publicAuthInfoForSurface(svc, fullSurfaceForConfig(svc.ServerConfig()), authenticated)
}

func publicAuthInfoForSurface(svc *Service, surface serverSurface, authenticated bool) types.PublicAuthInfo {
	cfg := svc.ServerConfig()
	if cfg == nil {
		return types.PublicAuthInfo{
			Mode:          types.ModeLocal,
			Surface:       surface.kind,
			Authenticated: true,
			Version:       svc.Identity().Version,
		}
	}
	var methods []string
	if cfg.Auth.OIDC.Enabled {
		methods = append(methods, "oidc")
	}
	if surface.allowLocalLogin {
		methods = append(methods, "local_password")
	}
	return types.PublicAuthInfo{
		Mode:          types.ModeServer,
		Surface:       surface.kind,
		Authenticated: authenticated,
		AuthMethods:   methods,
		OIDCEnabled:   cfg.Auth.OIDC.Enabled,
		LocalEnabled:  surface.allowLocalLogin,
		Version:       svc.Identity().Version,
	}
}

func serverCSRFForSession(svc *Service, sessIDHash string) string {
	key := svc.uiSessionToken
	if cfg := svc.ServerConfig(); cfg != nil && cfg.Secrets.MasterKey != "" {
		key = cfg.Secrets.MasterKey
	}
	mac := hmac.New(sha256.New, []byte("agent-dbctl-csrf:"+key))
	_, _ = mac.Write([]byte(sessIDHash))
	return hex.EncodeToString(mac.Sum(nil))
}

func issueWebSessionCookie(w http.ResponseWriter, r *http.Request, svc *Service, u types.User) (string, error) {
	pubURL := ""
	if cfg := svc.ServerConfig(); cfg != nil {
		pubURL = cfg.PublicURL
	}
	return issueWebSessionCookieForSurface(w, r, svc, pubURL, u)
}

func issueWebSessionCookieForSurface(w http.ResponseWriter, r *http.Request, svc *Service, publicURL string, u types.User) (string, error) {
	sessTok, err := auth.RandomHex(32)
	if err != nil {
		return "", err
	}
	idHash := auth.HashToken(sessTok)
	csrfTok := serverCSRFForSession(svc, idHash)
	ttl := 24 * time.Hour
	if cfg := svc.ServerConfig(); cfg != nil && cfg.Auth.SessionTTLHours > 0 {
		ttl = time.Duration(cfg.Auth.SessionTTLHours) * time.Hour
	}
	exp := time.Now().UTC().Add(ttl).Format(time.RFC3339Nano)
	if err := svc.Store().CreateWebSession(r.Context(), types.WebSession{
		IDHash:        idHash,
		UserID:        u.ID,
		CSRFTokenHash: auth.HashToken(csrfTok),
		ExpiresAtUTC:  exp,
	}); err != nil {
		return "", err
	}
	http.SetCookie(w, &http.Cookie{
		Name:     uiSessionCookieName,
		Value:    sessTok,
		Path:     "/",
		HttpOnly: true,
		Secure:   urlUsesHTTPS(publicURL),
		SameSite: http.SameSiteLaxMode,
		Expires:  time.Now().UTC().Add(ttl),
	})
	return csrfTok, nil
}

func clearWebSessionCookieForSurface(w http.ResponseWriter, publicURL string) {
	http.SetCookie(w, &http.Cookie{
		Name:     uiSessionCookieName,
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		Secure:   urlUsesHTTPS(publicURL),
		SameSite: http.SameSiteLaxMode,
		MaxAge:   -1,
	})
}

func grantConfiguredOIDCAdmin(ctx context.Context, svc *Service, user types.User) error {
	cfg := svc.ServerConfig()
	if cfg == nil || !slices.Contains(cfg.Auth.OIDC.AdminSubjects, user.OIDCSubject) {
		return nil
	}
	_, err := svc.Store().UpsertRoleBinding(ctx, "oidc-sync", types.RoleBinding{
		UserID:    user.ID,
		Role:      types.RolePlatformAdmin,
		ScopeType: types.ScopeGlobal,
		CreatedBy: "oidc-sync",
	})
	return err
}

func verifyAndProvisionOIDCUser(ctx context.Context, svc *Service, rawIDToken, expectedNonce string) (auth.IDTokenClaims, types.User, error) {
	if svc == nil || svc.oidcClient == nil {
		return auth.IDTokenClaims{}, types.User{}, fmt.Errorf("OIDC is not enabled")
	}
	claims, err := svc.oidcClient.VerifyJWT(ctx, rawIDToken, expectedNonce)
	if err != nil {
		return auth.IDTokenClaims{}, types.User{}, fmt.Errorf("verify oidc id_token: %w", err)
	}
	if strings.TrimSpace(claims.Email) == "" {
		return auth.IDTokenClaims{}, types.User{}, fmt.Errorf("oidc token missing email claim")
	}
	if claims.EmailVerified == nil || !*claims.EmailVerified {
		return auth.IDTokenClaims{}, types.User{}, fmt.Errorf("OIDC email address must be verified")
	}
	u, _, err := svc.Store().UpsertOIDCUser(ctx, svc.oidcClient.IssuerURL, claims.Subject, claims.Email, claims.Name)
	if err != nil {
		return auth.IDTokenClaims{}, types.User{}, err
	}
	if u.Status != "active" {
		return auth.IDTokenClaims{}, types.User{}, fmt.Errorf("user account is disabled")
	}
	if err := grantConfiguredOIDCAdmin(ctx, svc, u); err != nil {
		return auth.IDTokenClaims{}, types.User{}, fmt.Errorf("assign configured OIDC roles: %w", err)
	}
	return claims, u, nil
}

func mintCLISessionToken(ctx context.Context, svc *Service, u types.User, prefixLabel string) (string, error) {
	plain, prefix, hash, err := auth.GenerateAPIToken()
	if err != nil {
		return "", err
	}
	suffix, _ := auth.RandomHex(3)
	exp := time.Now().UTC().Add(30 * 24 * time.Hour).Format(time.RFC3339Nano)
	_, err = svc.Store().CreateAPIToken(ctx, "user:"+u.Email, types.APIToken{
		UserID:        u.ID,
		OwnerEmail:    u.Email,
		Name:          fmt.Sprintf("%s-%s-%s", prefixLabel, time.Now().UTC().Format("20060102"), suffix),
		TokenPrefix:   prefix,
		TokenHash:     hash,
		PrincipalKind: types.PrincipalHuman,
		ExpiresAtUTC:  exp,
	})
	if err != nil {
		return "", err
	}
	return plain, nil
}

func sanitizeReturnTo(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || !strings.HasPrefix(trimmed, "/") || strings.HasPrefix(trimmed, "//") || strings.HasPrefix(trimmed, "/\\") {
		return "/"
	}
	if strings.HasPrefix(trimmed, "/api/") || strings.HasPrefix(trimmed, "/rpc/") {
		return "/"
	}
	return trimmed
}

func sanitizeApprovalReturnTo(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || !strings.HasPrefix(trimmed, "/") || strings.HasPrefix(trimmed, "//") || strings.HasPrefix(trimmed, "/\\") {
		return "/"
	}
	u, err := url.Parse(trimmed)
	if err != nil || u.Scheme != "" || u.Host != "" {
		return "/"
	}
	if u.Path == "/" || u.Path == "/approvals" || isSingleApprovalPath(u.Path) {
		return u.Path
	}
	return "/"
}

func isSingleApprovalPath(p string) bool {
	if !strings.HasPrefix(p, "/approvals/") {
		return false
	}
	rest := strings.TrimPrefix(p, "/approvals/")
	return rest != "" && !strings.Contains(rest, "/") && rest != "." && rest != ".."
}

func isAllowedApprovalPagePath(p string) bool {
	switch p {
	case "/", "/approvals", "/favicon.ico", "/favicon.svg", "/favicon.png", "/apple-touch-icon.png", "/apple-touch-icon-precomposed.png":
		return true
	}
	if strings.HasPrefix(p, "/assets/") && !strings.Contains(p, "..") {
		return true
	}
	return isSingleApprovalPath(p)
}

func appendQueryParam(rawPath, key, val string) string {
	u, err := url.Parse(rawPath)
	if err != nil {
		return "/?" + url.QueryEscape(key) + "=" + url.QueryEscape(val)
	}
	q := u.Query()
	q.Set(key, val)
	u.RawQuery = q.Encode()
	return u.String()
}

func extractBearerToken(r *http.Request) string {
	hdr := strings.TrimSpace(r.Header.Get("Authorization"))
	if !strings.HasPrefix(strings.ToLower(hdr), "bearer ") {
		return ""
	}
	return strings.TrimSpace(hdr[7:])
}

// ServerSecurityMiddleware enforces Host allowlists, AuthN (Bearer token or DB Web session), and CSRF for server mode.
func ServerSecurityMiddleware(svc *Service, next http.Handler) http.Handler {
	return serverSecurityMiddlewareForSurface(svc, fullSurfaceForConfig(svc.ServerConfig()), next)
}

func serverSecurityMiddlewareForSurface(svc *Service, surface serverSurface, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cfg := svc.ServerConfig()
		setServerSecurityHeadersForURL(w.Header(), r.URL.Path, surface.publicURL)
		effectiveHost := effectiveRequestHost(r, cfg)
		if !isAllowedHostList(effectiveHost, surface.allowedHosts, cfg == nil) {
			writeHTTPErr(w, http.StatusForbidden, "host not in server allowed_hosts")
			return
		}

		path := r.URL.Path
		if path == "/healthz" || (surface.kind == "full" && strings.HasPrefix(path, "/hooks/v1/")) {
			next.ServeHTTP(w, r)
			return
		}
		if path == "/api/v1/auth/config" || path == "/api/v1/auth/login" || path == "/api/v1/auth/logout" ||
			path == "/api/v1/auth/oidc/login" || path == "/api/v1/auth/oidc/callback" ||
			(surface.kind == "full" && (path == "/rpc/v1/auth/oidc" || path == "/rpc/v1/auth/device/start" || path == "/rpc/v1/auth/device/poll")) {
			if path == "/api/v1/auth/login" || path == "/api/v1/auth/logout" {
				if !isSameOriginForPublicURL(r, surface.publicURL) {
					writeHTTPErr(w, http.StatusForbidden, "cross-origin auth mutation blocked")
					return
				}
			}
			next.ServeHTTP(w, r)
			return
		}

		if surface.kind == "full" && strings.HasPrefix(path, "/rpc/v1/") {
			p, ok := resolveBearerPrincipal(r, svc)
			if !ok {
				writeJSONResp(w, http.StatusUnauthorized, LookupError{
					Code:    types.ErrCodeAuthRequired,
					Message: "authentication required; run agent-dbctl login or supply AGENT_DBCTL_TOKEN",
				})
				return
			}
			next.ServeHTTP(w, r.WithContext(rbac.WithPrincipal(r.Context(), p)))
			return
		}

		if strings.HasPrefix(path, "/api/v1/") {
			p, sess, ok := resolveWebPrincipalAndSession(r, svc)
			if path == "/api/v1/bootstrap" {
				if !ok {
					writeJSONResp(w, http.StatusUnauthorized, map[string]any{
						"error":     "authentication required",
						"auth_info": publicAuthInfoForSurface(svc, surface, false),
					})
					return
				}
				next.ServeHTTP(w, r.WithContext(rbac.WithPrincipal(r.Context(), p)))
				return
			}
			if !ok {
				writeHTTPErr(w, http.StatusUnauthorized, "authentication required")
				return
			}
			if r.Method != http.MethodGet && r.Method != http.MethodHead && r.Method != http.MethodOptions {
				if !isSameOriginForPublicURL(r, surface.publicURL) {
					writeHTTPErr(w, http.StatusForbidden, "cross-origin mutation blocked")
					return
				}
				csrf := strings.TrimSpace(r.Header.Get(uiCSRFHeaderName))
				expected := serverCSRFForSession(svc, sess.IDHash)
				if csrf == "" || !auth.ConstantTimeEqual(csrf, expected) {
					writeHTTPErr(w, http.StatusForbidden, "missing or invalid CSRF token")
					return
				}
			}
			next.ServeHTTP(w, r.WithContext(rbac.WithPrincipal(r.Context(), p)))
			return
		}

		// Static SPA fallback
		next.ServeHTTP(w, r)
	})
}

func resolveRequestPrincipal(r *http.Request, svc *Service) (types.Principal, bool) {
	if p, ok := resolveBearerPrincipal(r, svc); ok {
		return p, true
	}
	p, _, ok := resolveWebPrincipalAndSession(r, svc)
	return p, ok
}

func (s *Service) touchAPITokenLastUsedAsync(tokenID string) {
	s.goBackground(func(rootCtx context.Context) {
		ctx, cancel := context.WithTimeout(rootCtx, 5*time.Second)
		defer cancel()
		s.store.TouchAPITokenLastUsed(ctx, tokenID)
	})
}

func resolveBearerPrincipal(r *http.Request, svc *Service) (types.Principal, bool) {
	hdr := strings.TrimSpace(r.Header.Get("Authorization"))
	if !strings.HasPrefix(strings.ToLower(hdr), "bearer ") {
		return types.Principal{}, false
	}
	rawTok := strings.TrimSpace(hdr[7:])
	if rawTok == "" {
		return types.Principal{}, false
	}

	// 1. Check scoped API Token (adb_live_...)
	tok, u, err := svc.Store().LookupAPITokenByHash(r.Context(), auth.HashToken(rawTok))
	if err == nil {
		if u.Status != "active" || tok.RevokedAtUTC != "" {
			return types.Principal{}, false
		}
		if tok.ExpiresAtUTC != "" {
			if exp, ok := parseISO8601(tok.ExpiresAtUTC); ok && time.Now().UTC().After(exp) {
				return types.Principal{}, false
			}
		}
		bindings, _ := svc.Store().ListRoleBindings(r.Context(), u.ID)
		svc.touchAPITokenLastUsedAsync(tok.ID)
		if tok.PrincipalKind == types.PrincipalHuman {
			return types.Principal{
				Kind:        types.PrincipalHuman,
				ID:          u.ID,
				Subject:     "user:" + u.Email,
				OwnerUserID: u.ID,
				Email:       u.Email,
				DisplayName: u.DisplayName,
				Roles:       bindings,
			}, true
		}
		return types.Principal{
			Kind:           types.PrincipalAgentToken,
			ID:             tok.ID,
			Subject:        fmt.Sprintf("agent:%s:%s", u.Email, tok.Name),
			OwnerUserID:    u.ID,
			Email:          u.Email,
			DisplayName:    tok.Name,
			Roles:          bindings,
			RoleCeiling:    tok.RoleCeiling,
			AllowedSystems: tok.AllowedSystems,
			AllowedEnvs:    tok.AllowedEnvs,
			ReadOnlyForced: tok.ReadOnlyForced,
		}, true
	}

	// 2. Check OIDC JWT from Device Flow / SSO client
	if svc.oidcClient != nil && strings.Count(rawTok, ".") == 2 {
		_, u, vErr := verifyAndProvisionOIDCUser(r.Context(), svc, rawTok, "")
		if vErr != nil {
			return types.Principal{}, false
		}
		bindings, _ := svc.Store().ListRoleBindings(r.Context(), u.ID)
		return types.Principal{
			Kind:        types.PrincipalHuman,
			ID:          u.ID,
			Subject:     "user:" + u.Email,
			Email:       u.Email,
			DisplayName: u.DisplayName,
			Roles:       bindings,
		}, true
	}

	return types.Principal{}, false
}

func resolveWebPrincipalAndSession(r *http.Request, svc *Service) (types.Principal, types.WebSession, bool) {
	cookie, err := r.Cookie(uiSessionCookieName)
	if err != nil || cookie == nil || cookie.Value == "" {
		return types.Principal{}, types.WebSession{}, false
	}
	sess, u, err := svc.Store().GetWebSessionByHash(r.Context(), auth.HashToken(cookie.Value))
	if err != nil || u.Status != "active" {
		return types.Principal{}, types.WebSession{}, false
	}
	bindings, _ := svc.Store().ListRoleBindings(r.Context(), u.ID)
	return types.Principal{
		Kind:        types.PrincipalHuman,
		ID:          u.ID,
		Subject:     "user:" + u.Email,
		Email:       u.Email,
		DisplayName: u.DisplayName,
		Roles:       bindings,
	}, sess, true
}

func effectiveRequestHost(r *http.Request, cfg *config.ServerConfig) string {
	if cfg != nil && cfg.TrustProxyHeaders && isTrustedProxyAddr(r.RemoteAddr, cfg.TrustedProxyCIDRs) {
		if xfh := strings.TrimSpace(r.Header.Get("X-Forwarded-Host")); xfh != "" {
			if idx := strings.IndexByte(xfh, ','); idx >= 0 {
				xfh = strings.TrimSpace(xfh[:idx])
			}
			return xfh
		}
	}
	return strings.TrimSpace(r.Host)
}

func isTrustedProxyAddr(remoteAddr string, cidrs []string) bool {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		host = remoteAddr
	}
	ip := net.ParseIP(strings.Trim(host, "[]"))
	if ip == nil {
		return false
	}
	if len(cidrs) == 0 {
		return ip.IsLoopback()
	}
	for _, raw := range cidrs {
		if _, n, err := net.ParseCIDR(raw); err == nil && n.Contains(ip) {
			return true
		}
	}
	return false
}

func isAllowedServerHost(host string, cfg *config.ServerConfig) bool {
	if cfg == nil {
		return isLoopbackHostHeader(host)
	}
	return isAllowedHostList(host, cfg.EffectiveAllowedHosts(), false)
}

func isAllowedHostList(host string, allowedHosts []string, allowLoopbackFallback bool) bool {
	if allowLoopbackFallback {
		return isLoopbackHostHeader(host)
	}
	trimmed := strings.ToLower(strings.TrimSpace(host))
	if trimmed == "" {
		return false
	}
	bareHost := trimmed
	if h, _, err := net.SplitHostPort(trimmed); err == nil {
		bareHost = h
	}
	for _, allowed := range allowedHosts {
		if trimmed == allowed || bareHost == allowed {
			return true
		}
	}
	return false
}

func isSameOriginServerRequest(r *http.Request, cfg *config.ServerConfig) bool {
	if cfg == nil {
		return isSameOriginRequest(r)
	}
	return isSameOriginForPublicURL(r, cfg.PublicURL)
}

func isSameOriginForPublicURL(r *http.Request, publicURL string) bool {
	if strings.TrimSpace(publicURL) == "" {
		return isSameOriginRequest(r)
	}
	pubURL, err := url.Parse(publicURL)
	if err != nil || pubURL.Host == "" {
		return isSameOriginRequest(r)
	}
	origin := strings.TrimSpace(r.Header.Get("Origin"))
	if origin != "" && origin != "null" {
		u, err := url.Parse(origin)
		if err != nil {
			return false
		}
		return strings.EqualFold(u.Scheme, pubURL.Scheme) && strings.EqualFold(u.Host, pubURL.Host)
	}
	if sfs := strings.TrimSpace(r.Header.Get("Sec-Fetch-Site")); sfs != "" {
		return strings.EqualFold(sfs, "same-origin")
	}
	if ref := strings.TrimSpace(r.Header.Get("Referer")); ref != "" {
		u, err := url.Parse(ref)
		if err != nil {
			return false
		}
		return strings.EqualFold(u.Scheme, pubURL.Scheme) && strings.EqualFold(u.Host, pubURL.Host)
	}
	return false
}

func requireHTTPAction(w http.ResponseWriter, r *http.Request, action rbac.Action, scope rbac.ResourceScope) bool {
	p := rbac.PrincipalFromContext(r.Context())
	if err := rbac.Authorize(p, action, scope); err != nil {
		writeHTTPErr(w, http.StatusForbidden, err.Error())
		return false
	}
	return true
}

func parseISO8601(raw string) (time.Time, bool) {
	if t, err := time.Parse(time.RFC3339Nano, raw); err == nil {
		return t.UTC(), true
	}
	if t, err := time.Parse(time.RFC3339, raw); err == nil {
		return t.UTC(), true
	}
	return time.Time{}, false
}

func ioReadLimited(r interface{ Read([]byte) (int, error) }, max int64) ([]byte, error) {
	buf := make([]byte, 0, 1024)
	tmp := make([]byte, 1024)
	var total int64
	for {
		n, err := r.Read(tmp)
		if n > 0 {
			total += int64(n)
			if total > max {
				return nil, fmt.Errorf("request body exceeded %d bytes", max)
			}
			buf = append(buf, tmp[:n]...)
		}
		if err != nil {
			if err.Error() == "EOF" {
				break
			}
			return buf, err
		}
	}
	return buf, nil
}
