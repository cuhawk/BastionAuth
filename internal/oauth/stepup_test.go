package oauth

import (
	"encoding/json"
	"errors"
	"html"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/cuhawk/BastionAuth/internal/dpop"
	"github.com/cuhawk/BastionAuth/internal/exchange"
	"github.com/cuhawk/BastionAuth/internal/stepup"
	"github.com/cuhawk/BastionAuth/internal/store"
	"github.com/cuhawk/BastionAuth/internal/testutil"
	"github.com/go-jose/go-jose/v4"
)

func TestStepUpAuthorizationAndTokenLifecycle(t *testing.T) {
	const tenant, audience = "tenant", "https://resource.example/purchase"
	const verifier = "01234567890123456789012345678901234567890123456789"
	keys := testutil.NewKeys()
	jwks := keys.JWKS()
	defer jwks.Close()
	mem := store.NewMemory()
	proofs := dpop.Verifier{Store: mem}
	proofSigner := testutil.NewKeys().Signer("dpop+jwt", true)
	signer := keys.Signer("at+jwt", false)
	jarKey := jose.JSONWebKey{Key: keys.Public, KeyID: "registered", Use: "sig"}
	jarSigner := jwtSigner(t, jose.EdDSA, keys.Private, jarKey.KeyID, "oauth-authz-req+jwt")
	s := Server{
		Tenant: tenant, Origin: testOrigin, Audience: audience, Store: mem, DPoP: proofs,
		ACRValuesSupported: []string{"aal1", "aal2", "aal3"},
		Clients: map[string]Client{
			"signed":   {Redirects: []string{testRedirect}, Scopes: []string{"purchase"}, JWTKeys: []jose.JSONWebKey{jarKey}},
			"resource": {SecretDigest: store.Digest("secret")},
		},
		ResourceServers: map[string][]string{"resource": {audience}},
		Exchange:        exchange.Service{Issuer: exchange.Issuer{Name: testIssuer, Signer: signer}},
		Sessions:        exchange.Verifier{Keys: &exchange.JWKS{URL: jwks.URL}, Issuer: "identity", Audience: "session"},
	}
	handler := s.Handler()
	now := time.Now()
	authTime := now.Add(-10 * time.Second).Unix()
	session := func(acr string, at any) string {
		return testutil.Signed(signer, map[string]any{"iss": "identity", "aud": "session", "sub": "user", "tenant_id": tenant,
			"exp": now.Add(5 * time.Minute).Unix(), "acr": acr, "auth_time": at})
	}
	validSession := session("aal3", authTime)
	send := func(h http.Handler, method, path string, form url.Values, session string) *httptest.ResponseRecorder {
		var body *strings.Reader
		if method == http.MethodGet {
			if len(form) > 0 {
				path += "?" + form.Encode()
			}
			body = strings.NewReader("")
		} else {
			body = strings.NewReader(form.Encode())
		}
		r := httptest.NewRequest(method, testOrigin+path, body)
		if method == http.MethodPost {
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			r.Header.Set("Origin", testOrigin)
		}
		if path == "/oauth/token" {
			r.Header.Set("DPoP", testutil.Proof(proofSigner, method, testOrigin+path, "", store.Secret(), time.Now()))
		}
		if path == "/oauth/introspect" {
			r.SetBasicAuth("resource", "secret")
		}
		if session != "" {
			r.AddCookie(&http.Cookie{Name: "__Host-bastion_session", Value: session})
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	form := func() url.Values {
		return url.Values{"client_id": {"signed"}, "redirect_uri": {testRedirect}, "response_type": {"code"},
			"scope": {"purchase"}, "state": {"original state"}, "code_challenge_method": {"S256"},
			"code_challenge": {store.Digest(verifier)}, "acr_values": {"aal2 aal3"}, "max_age": {"120"}}
	}
	checkRedirect := func(t *testing.T, w *httptest.ResponseRecorder, intendedError string) string {
		t.Helper()
		location, err := url.Parse(w.Header().Get("Location"))
		if err != nil || w.Code != http.StatusSeeOther || location.Scheme+"://"+location.Host+location.Path != testRedirect ||
			location.Query().Get("state") != "original state" || location.Query().Get("error") != intendedError {
			t.Fatalf("redirect status %d, location %q, body %s", w.Code, w.Header().Get("Location"), w.Body)
		}
		code := location.Query().Get("code")
		if (code == "") != (intendedError != "") {
			t.Fatalf("unexpected authorization code in redirect with error %q", intendedError)
		}
		return code
	}

	t.Run("unmet authentication requirements", func(t *testing.T) {
		for _, c := range []string{
			session("aal1", authTime), session("", authTime), session("aal3", now.Add(-3*time.Minute).Unix()),
			session("aal3", now.Add(time.Minute).Unix()), session("aal3", nil),
		} {
			checkRedirect(t, send(handler, http.MethodGet, "/oauth/authorize", form(), c), "unmet_authentication_requirements")
		}
		p := form()
		p.Set("max_age", "0")
		checkRedirect(t, send(handler, http.MethodGet, "/oauth/authorize", p, session("aal3", now.Unix())), "unmet_authentication_requirements")
	})

	t.Run("malformed parameters", func(t *testing.T) {
		for _, pair := range [][2]string{
			{"max_age", "-1"}, {"max_age", "+1"}, {"max_age", "0.1"}, {"max_age", "9223372036854775808"},
			{"max_age", ""}, {"acr_values", ""}, {"acr_values", "aal2  aal3"}, {"acr_values", "aal2\naal3"},
		} {
			p := form()
			p.Set(pair[0], pair[1])
			for _, route := range [][2]string{{http.MethodGet, "/oauth/authorize"}, {http.MethodPost, "/oauth/par"}} {
				w := send(handler, route[0], route[1], p, validSession)
				if w.Code != http.StatusBadRequest || w.Header().Get("Location") != "" {
					t.Fatalf("accepted %s=%q on %s: %d %s", pair[0], pair[1], route[1], w.Code, w.Body)
				}
			}
		}
	})

	t.Run("disabled configuration", func(t *testing.T) {
		legacy := s
		legacy.ACRValuesSupported = nil
		h := legacy.Handler()
		w := send(h, http.MethodGet, "/.well-known/oauth-authorization-server", nil, "")
		if w.Code != http.StatusOK || strings.Contains(w.Body.String(), "acr_values_supported") {
			t.Fatalf("unexpected legacy metadata: %d %s", w.Code, w.Body)
		}
		w = send(h, http.MethodGet, "/oauth/authorize", form(), session("aal1", nil))
		if w.Code != http.StatusOK || strings.Contains(w.Body.String(), "max_age") || strings.Contains(w.Body.String(), "acr_values") {
			t.Fatalf("legacy consent: %d %s", w.Code, w.Body)
		}
	})

	t.Run("enabled metadata", func(t *testing.T) {
		w := send(handler, http.MethodGet, "/.well-known/oauth-authorization-server", nil, "")
		if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"acr_values_supported":["aal1","aal2","aal3"]`) {
			t.Fatalf("unexpected step-up metadata: %d %s", w.Code, w.Body)
		}
	})

	for _, kind := range []string{"direct", "PAR", "JAR"} {
		t.Run(kind, func(t *testing.T) {
			params := form()
			switch kind {
			case "PAR":
				w := send(handler, http.MethodPost, "/oauth/par", params, "")
				var ref struct {
					URI string `json:"request_uri"`
				}
				if w.Code != http.StatusCreated || json.Unmarshal(w.Body.Bytes(), &ref) != nil || ref.URI == "" {
					t.Fatalf("PAR: %d %s", w.Code, w.Body)
				}
				params = url.Values{"client_id": {"signed"}, "request_uri": {ref.URI}}
			case "JAR":
				claims := jwtFixture()
				for key, v := range params {
					claims[key] = v[0]
				}
				claims["max_age"] = 120
				params = url.Values{"client_id": {"signed"}, "request": {testutil.Signed(jarSigner, claims)}}
			}
			w := send(handler, http.MethodGet, "/oauth/authorize", params, validSession)
			if w.Code != http.StatusOK {
				t.Fatalf("consent page: %d %s", w.Code, w.Body)
			}
			inputs := regexp.MustCompile(`name="([^"]+)" value="([^"]*)"`)
			consent := url.Values{}
			for _, input := range inputs.FindAllStringSubmatch(w.Body.String(), -1) {
				consent.Set(input[1], html.UnescapeString(input[2]))
			}
			if consent.Get("acr_values") != "aal2 aal3" || consent.Get("max_age") != "120" {
				t.Fatalf("step-up parameters lost in %s consent", kind)
			}
			consent.Set("decision", "approve")
			consent.Set("max_age", "9999")
			if w := send(handler, http.MethodPost, "/oauth/authorize", consent, validSession); w.Code != http.StatusBadRequest {
				t.Fatalf("modified freshness policy accepted: %d %s", w.Code, w.Body)
			}
			consent.Set("max_age", "120")
			code := checkRedirect(t, send(handler, http.MethodPost, "/oauth/authorize", consent, validSession), "")
			type tokenPair struct {
				Access  string `json:"access_token"`
				Refresh string `json:"refresh_token"`
			}
			issue := func(p url.Values) tokenPair {
				t.Helper()
				p.Set("client_id", "signed")
				w := send(handler, http.MethodPost, "/oauth/token", p, "")
				var result tokenPair
				if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &result) != nil || result.Access == "" || result.Refresh == "" {
					t.Fatalf("token response: %d %s", w.Code, w.Body)
				}
				return result
			}
			original := issue(url.Values{"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {testRedirect}, "code_verifier": {verifier}})
			rotated := issue(url.Values{"grant_type": {"refresh_token"}, "refresh_token": {original.Refresh}})
			tokens := exchange.Verifier{Keys: &exchange.JWKS{URL: jwks.URL}, Issuer: testIssuer, Audience: audience}
			verify := func(r *http.Request) (stepup.Claims, error) {
				raw, ok := strings.CutPrefix(r.Header.Get("Authorization"), "DPoP ")
				if !ok || len(r.Header.Values("Authorization")) != 1 || len(r.Header.Values("DPoP")) != 1 {
					return stepup.Claims{}, errors.New("missing token or proof")
				}
				c, err := proofs.VerifyAccess(r.Context(), tokens, tenant, raw, r.Header.Get("DPoP"), r.Method, audience)
				return stepup.Claims{Authentication: c.Authentication, Scope: c.Scope}, err
			}
			for _, access := range []string{original.Access, rotated.Access} {
				w := send(handler, http.MethodPost, "/oauth/introspect", url.Values{"token": {access}}, "")
				var info struct {
					stepup.Authentication
					Active bool
				}
				if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &info) != nil || !info.Active ||
					info.ACR != "aal3" || info.AuthTime == nil || *info.AuthTime != authTime {
					t.Fatalf("introspection claims: %d %s", w.Code, w.Body)
				}
				for _, tc := range []struct {
					maxAge int64
					status int
				}{{120, http.StatusNoContent}, {1, http.StatusUnauthorized}} {
					r := httptest.NewRequest(http.MethodGet, audience, nil)
					r.Header.Set("Authorization", "DPoP "+access)
					r.Header.Set("DPoP", testutil.Proof(proofSigner, r.Method, audience, access, store.Secret(), time.Now()))
					endpoint := stepup.RequireStepUp(stepup.Requirement{MinACR: "aal2", MaxAge: &tc.maxAge, Scope: "purchase", DPoP: true},
						verify, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
							w.WriteHeader(http.StatusNoContent)
						}))
					w := httptest.NewRecorder()
					endpoint.ServeHTTP(w, r)
					if w.Code != tc.status || (tc.status == http.StatusUnauthorized &&
						!strings.HasPrefix(w.Header().Get("WWW-Authenticate"), `DPoP error="insufficient_user_authentication"`)) {
						t.Fatalf("protected resource: %d %s", w.Code, w.Header().Get("WWW-Authenticate"))
					}
				}
			}
		})
	}
}
