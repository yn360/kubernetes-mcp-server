package http

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/containers/kubernetes-mcp-server/pkg/config"
	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
	"k8s.io/klog/v2"
)

// OAuthProxy implements OAuth proxy mode: the MCP server acts as its own
// OAuth authorization server, proxying the flow through the upstream OIDC
// provider (Keycloak) using the server's own pre-registered credentials.
//
// Flow:
//
//	Client → POST /oauth/register       → returns fixed client credentials
//	Client → GET  /oauth/authorize      → redirect to upstream OIDC provider
//	Upstream → GET /oauth/callback      → redirect back to client with code
//	Client → POST /oauth/token          → exchange code via upstream, return token
type OAuthProxy struct {
	clientID     string
	clientSecret string
	serverURL    string // e.g. https://k8s-mcp.example.com (no trailing slash)
	oidcProvider *oidc.Provider
	hmacKey      []byte // sha256(clientSecret)
}

// proxyStatePayload is the signed state parameter passed through the upstream
// OIDC provider during the authorization code flow.
type proxyStatePayload struct {
	RedirectURI string `json:"r"`
	ClientState string `json:"s"`
	Exp         int64  `json:"e"` // Unix timestamp — now + 10 minutes
}

// NewOAuthProxy creates an OAuthProxy from the static config and OIDC provider.
// oidcProvider must be non-nil when oauth proxy mode is active.
func NewOAuthProxy(cfg *config.StaticConfig, oidcProvider *oidc.Provider) (*OAuthProxy, error) {
	if oidcProvider == nil {
		return nil, fmt.Errorf("oauth proxy mode requires an OIDC provider (authorization_url must be set)")
	}
	if cfg.OAuthProxyClientSecret == "" {
		return nil, fmt.Errorf("oauth proxy mode requires oauth_proxy_client_secret")
	}
	serverURL := strings.TrimSuffix(cfg.ServerURL, "/")
	if serverURL == "" {
		return nil, fmt.Errorf("oauth proxy mode requires server_url")
	}
	sum := sha256.Sum256([]byte(cfg.OAuthProxyClientSecret))
	return &OAuthProxy{
		clientID:     cfg.OAuthProxyClientID,
		clientSecret: cfg.OAuthProxyClientSecret,
		serverURL:    serverURL,
		oidcProvider: oidcProvider,
		hmacKey:      sum[:],
	}, nil
}

// signState encodes {redirectURI, clientState, exp} as a tamper-proof state value.
// Format: base64url(json_payload) + "." + base64url(HMAC-SHA256(key, base64url(json_payload)))
func (p *OAuthProxy) signState(redirectURI, clientState string) (string, error) {
	payload := proxyStatePayload{
		RedirectURI: redirectURI,
		ClientState: clientState,
		Exp:         time.Now().Add(10 * time.Minute).Unix(),
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return "", err
	}
	encoded := base64.RawURLEncoding.EncodeToString(raw)
	mac := hmac.New(sha256.New, p.hmacKey)
	mac.Write([]byte(encoded))
	sig := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	return encoded + "." + sig, nil
}

// verifyState decodes and verifies a state value produced by signState.
func (p *OAuthProxy) verifyState(state string) (*proxyStatePayload, error) {
	idx := strings.LastIndex(state, ".")
	if idx < 0 {
		return nil, fmt.Errorf("invalid state format")
	}
	encoded := state[:idx]
	sig := state[idx+1:]

	mac := hmac.New(sha256.New, p.hmacKey)
	mac.Write([]byte(encoded))
	expectedSig := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	if !hmac.Equal([]byte(sig), []byte(expectedSig)) {
		return nil, fmt.Errorf("state signature mismatch")
	}

	raw, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil {
		return nil, fmt.Errorf("failed to decode state: %w", err)
	}
	var payload proxyStatePayload
	if err := json.Unmarshal(raw, &payload); err != nil {
		return nil, fmt.Errorf("failed to unmarshal state: %w", err)
	}
	if time.Now().Unix() > payload.Exp {
		return nil, fmt.Errorf("state expired")
	}
	return &payload, nil
}

// HandleRegister handles POST /oauth/register.
// It returns fixed client credentials. redirect_uris from the request body are
// echoed back as required by RFC 7591 — Claude Code validates their presence.
func (p *OAuthProxy) HandleRegister(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	// Parse request body to extract redirect_uris (must be echoed back per RFC 7591)
	var req struct {
		RedirectURIs []string `json:"redirect_uris"`
	}
	_ = json.NewDecoder(r.Body).Decode(&req)

	resp := map[string]interface{}{
		"client_id":                  p.clientID,
		"client_secret":              p.clientSecret,
		"client_id_issued_at":        time.Now().Unix(),
		"client_secret_expires_at":   0,
		"grant_types":                []string{"authorization_code"},
		"response_types":             []string{"code"},
		"token_endpoint_auth_method": "client_secret_post",
		"redirect_uris":              req.RedirectURIs,
	}
	body, err := json.Marshal(resp)
	if err != nil {
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	withCORSHeaders(w)
	w.WriteHeader(http.StatusCreated)
	_, _ = w.Write(body)
}

// HandleAuthorize handles GET /oauth/authorize.
// It builds the upstream Keycloak authorization URL, encodes the client's
// redirect_uri and state into a signed server-side state, and redirects.
// PKCE params (code_challenge, code_challenge_method) are forwarded to Keycloak.
func (p *OAuthProxy) HandleAuthorize(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	q := r.URL.Query()
	clientRedirectURI := q.Get("redirect_uri")
	clientState := q.Get("state")
	codeChallenge := q.Get("code_challenge")
	codeChallengeMethod := q.Get("code_challenge_method")

	if clientRedirectURI == "" {
		http.Error(w, "redirect_uri is required", http.StatusBadRequest)
		return
	}
	// Validate redirect_uri is a valid URL
	if _, err := url.ParseRequestURI(clientRedirectURI); err != nil {
		http.Error(w, "invalid redirect_uri", http.StatusBadRequest)
		return
	}

	serverState, err := p.signState(clientRedirectURI, clientState)
	if err != nil {
		klog.V(1).Infof("OAuth proxy: failed to sign state: %v", err)
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return
	}

	cfg := &oauth2.Config{
		ClientID:    p.clientID,
		RedirectURL: p.serverURL + "/oauth/callback",
		Endpoint:    p.oidcProvider.Endpoint(),
		Scopes:      []string{oidc.ScopeOpenID},
	}

	var authOpts []oauth2.AuthCodeOption
	if codeChallenge != "" {
		authOpts = append(authOpts, oauth2.SetAuthURLParam("code_challenge", codeChallenge))
	}
	if codeChallengeMethod != "" {
		authOpts = append(authOpts, oauth2.SetAuthURLParam("code_challenge_method", codeChallengeMethod))
	}

	authURL := cfg.AuthCodeURL(serverState, authOpts...)
	http.Redirect(w, r, authURL, http.StatusFound)
}

// HandleCallback handles GET /oauth/callback.
// It verifies the signed server state from Keycloak, extracts the original
// client redirect_uri and state, and redirects the client back with the code.
func (p *OAuthProxy) HandleCallback(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	q := r.URL.Query()
	code := q.Get("code")
	serverState := q.Get("state")
	upstreamError := q.Get("error")

	if upstreamError != "" {
		klog.V(1).Infof("OAuth proxy: upstream error in callback: %s %s", upstreamError, q.Get("error_description"))
		http.Error(w, "Authorization failed: "+upstreamError, http.StatusBadRequest)
		return
	}
	if code == "" {
		http.Error(w, "missing code", http.StatusBadRequest)
		return
	}

	payload, err := p.verifyState(serverState)
	if err != nil {
		klog.V(1).Infof("OAuth proxy: invalid callback state: %v", err)
		http.Error(w, "Invalid or expired state", http.StatusBadRequest)
		return
	}

	redirectTo, err := url.Parse(payload.RedirectURI)
	if err != nil {
		http.Error(w, "invalid redirect_uri in state", http.StatusBadRequest)
		return
	}
	rq := redirectTo.Query()
	rq.Set("code", code)
	if payload.ClientState != "" {
		rq.Set("state", payload.ClientState)
	}
	redirectTo.RawQuery = rq.Encode()
	http.Redirect(w, r, redirectTo.String(), http.StatusFound)
}

// HandleToken handles POST /oauth/token.
// It exchanges the authorization code with the upstream Keycloak using the
// server's own credentials, passing the client's code_verifier for PKCE.
func (p *OAuthProxy) HandleToken(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "failed to parse form", http.StatusBadRequest)
		return
	}

	code := r.FormValue("code")
	codeVerifier := r.FormValue("code_verifier")

	if code == "" {
		http.Error(w, "code is required", http.StatusBadRequest)
		return
	}

	cfg := &oauth2.Config{
		ClientID:     p.clientID,
		ClientSecret: p.clientSecret,
		RedirectURL:  p.serverURL + "/oauth/callback",
		Endpoint:     p.oidcProvider.Endpoint(),
	}

	var exchangeOpts []oauth2.AuthCodeOption
	if codeVerifier != "" {
		exchangeOpts = append(exchangeOpts, oauth2.SetAuthURLParam("code_verifier", codeVerifier))
	}

	token, err := cfg.Exchange(r.Context(), code, exchangeOpts...)
	if err != nil {
		klog.V(1).Infof("OAuth proxy: token exchange failed: %v", err)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"error":"invalid_grant","error_description":"token exchange failed"}`))
		return
	}

	resp := map[string]interface{}{
		"access_token":  token.AccessToken,
		"token_type":    token.TokenType,
		"expires_in":    int64(time.Until(token.Expiry).Seconds()),
	}
	if token.RefreshToken != "" {
		resp["refresh_token"] = token.RefreshToken
	}
	if idToken, ok := token.Extra("id_token").(string); ok && idToken != "" {
		resp["id_token"] = idToken
	}

	body, err := json.Marshal(resp)
	if err != nil {
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	w.Header().Set("Access-Control-Allow-Origin", "*")
	w.Header().Set("Access-Control-Allow-Methods", "POST, OPTIONS")
	w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(body)
}
