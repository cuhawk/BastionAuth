package stepup

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

func seconds(v int64) *int64 { return &v }

func TestEvaluate(t *testing.T) {
	now := time.Unix(1700000000, 0)
	policy := Requirement{MinACR: "aal2", MaxAge: seconds(60), Scope: "read write", Realm: "payments"}
	for _, tc := range []struct {
		name, acr, scope string
		authTime         *int64
		status           int
		errorCode        string
	}{
		{"missing ACR", "", "read write", seconds(now.Unix()), 401, insufficientAuthentication},
		{"weak ACR", "aal1", "read write", seconds(now.Unix()), 401, insufficientAuthentication},
		{"unknown ACR", "aal4", "read write", seconds(now.Unix()), 401, insufficientAuthentication},
		{"missing auth time", "aal2", "read write", nil, 401, insufficientAuthentication},
		{"stale by one second", "aal2", "read write", seconds(now.Unix() - 61), 401, insufficientAuthentication},
		{"negative auth time", "aal2", "read write", seconds(-1), 401, insufficientAuthentication},
		{"future beyond skew", "aal2", "read write", seconds(now.Unix() + 6), 401, insufficientAuthentication},
		{"future within skew", "aal2", "read write", seconds(now.Unix() + 5), 200, ""},
		{"exact max age", "aal2", "read write", seconds(now.Unix() - 60), 200, ""},
		{"stronger ACR", "aal3", "write read extra", seconds(now.Unix()), 200, ""},
		{"missing scope", "aal3", "readonly write", seconds(now.Unix()), 403, insufficientScope},
		{"authentication takes precedence", "aal1", "read", seconds(now.Unix()), 401, insufficientAuthentication},
	} {
		t.Run(tc.name, func(t *testing.T) {
			result := policy.Evaluate(Claims{Authentication{tc.acr, tc.authTime}, tc.scope}, now)
			if result.Status != tc.status || (tc.errorCode != "" && !strings.Contains(result.Challenge, `error="`+tc.errorCode+`"`)) {
				t.Fatalf("unexpected decision: %+v", result)
			}
			if tc.status == http.StatusForbidden && (strings.Contains(result.Challenge, "acr_values") ||
				strings.Contains(result.Challenge, "max_age") || !strings.Contains(result.Challenge, `scope="read write"`)) {
				t.Fatalf("unexpected scope challenge: %s", result.Challenge)
			}
		})
	}
}

func TestChallengeSyntax(t *testing.T) {
	now := time.Unix(1700000000, 0)
	policy := Requirement{
		MinACR: `urn:auth:"two"\prefix`, MaxAge: seconds(25), Scope: "write",
		Realm: "accounts\"\\production\r\nInjected: yes\x00\x7f",
	}
	policy.ACRRank = map[string]int{"urn:auth:one": 1, policy.MinACR: 2, "urn:auth:three": 3, "urn:auth:alt": 3, "invalid\nvalue": 4}
	result := policy.Evaluate(Claims{}, now)
	want := `Bearer realm="accounts\"\\productionInjected: yes", error="insufficient_user_authentication", error_description="Stronger or more recent authentication is required", acr_values="urn:auth:\"two\"\\prefix urn:auth:alt urn:auth:three", max_age=25, scope="write"`
	if result.Status != http.StatusUnauthorized || result.Challenge != want {
		t.Fatalf("challenge = %q, want %q", result.Challenge, want)
	}
	for _, acr := range []string{"urn:auth:three", policy.MinACR} {
		if result := policy.Evaluate(Claims{Authentication{acr, seconds(now.Unix())}, "write"}, now); result.Status != http.StatusOK {
			t.Fatalf("custom ranked ACR %q failed: %+v", acr, result)
		}
	}
	policy = Requirement{MaxAge: seconds(0)}
	if result := policy.Evaluate(Claims{}, now); result.Challenge !=
		`Bearer error="insufficient_user_authentication", error_description="Stronger or more recent authentication is required", max_age=0` {
		t.Fatalf("absent parameters appeared in the challenge: %s", result.Challenge)
	}
	if !Fresh(seconds(now.Unix()), 0, now) || Fresh(seconds(now.Unix()-1), 0, now) ||
		Fresh(seconds(now.Unix()), -1, now) {
		t.Fatal("incorrect zero or negative max_age behavior")
	}
}

func TestRequireStepUp(t *testing.T) {
	rank := map[string]int{"aal1": 1, "aal2": 2, "aal3": 3}
	policy := Requirement{MinACR: "aal2", ACRRank: rank, MaxAge: seconds(60), Scope: "purchase", Realm: "checkout"}
	handler := RequireStepUp(policy, func(r *http.Request) (Claims, error) {
		authTime := time.Now().Unix()
		switch r.Header.Get("Authorization") {
		case "Bearer valid":
			return Claims{Authentication{"aal3", &authTime}, "purchase"}, nil
		case "Bearer weak":
			return Claims{Authentication{"aal1", &authTime}, "purchase"}, nil
		case "Bearer limited":
			return Claims{Authentication{"aal3", &authTime}, "read"}, nil
		default:
			return Claims{}, errors.New("verification failed")
		}
	}, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	cases := []struct {
		name, credential, challenge string
		status                      int
	}{
		{"accepted", "Bearer valid", "", 204},
		{"step up", "Bearer weak", `error="insufficient_user_authentication"`, 401},
		{"scope", "Bearer limited", `error="insufficient_scope"`, 403},
		{"invalid token", "Bearer invalid", `Bearer realm="checkout", error="invalid_token"`, 401},
		{"missing token", "", `Bearer realm="checkout"`, 401},
	}
	var wg sync.WaitGroup
	wg.Go(func() {
		for i := 0; i < 100; i++ {
			rank["aal3"] = i
			*policy.MaxAge = int64(i)
		}
	})
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var requests sync.WaitGroup
			for i := 0; i < 32; i++ {
				requests.Go(func() {
					req := httptest.NewRequest(http.MethodGet, "/transfer", nil)
					if tc.credential != "" {
						req.Header.Set("Authorization", tc.credential)
					}
					w := httptest.NewRecorder()
					handler.ServeHTTP(w, req)
					header := w.Header().Get("WWW-Authenticate")
					if w.Code != tc.status || (tc.challenge == "" && header != "") || !strings.Contains(header, tc.challenge) {
						t.Errorf("got status %d and challenge %q", w.Code, header)
					}
					if tc.status >= 400 && w.Header().Get("Cache-Control") != "no-store" {
						t.Error("challenge response was cacheable")
					}
				})
			}
			requests.Wait()
		})
	}
	wg.Wait()
}
