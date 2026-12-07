// Package stepup evaluates authentication requirements for OAuth protected resources.
package stepup

import (
	"maps"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
)

const (
	insufficientAuthentication = "insufficient_user_authentication"
	insufficientScope          = "insufficient_scope"
)

// Authentication records the context and time of the original user authentication.
type Authentication struct {
	ACR      string `json:"acr,omitempty"`
	AuthTime *int64 `json:"auth_time,omitempty"`
}

// Claims comes from an authenticated access token or a trusted introspection response.
type Claims struct {
	Authentication
	Scope string
}

// Requirement is a protected route's authentication and authorization policy.
// A nil ACRRank orders aal1, aal2 and aal3. Other unranked values match exactly.
// MaxAge is in seconds. Nil disables the freshness check and zero allows zero elapsed seconds.
// DPoP selects the DPoP challenge scheme for sender-constrained access tokens.
type Requirement struct {
	MinACR  string
	ACRRank map[string]int
	MaxAge  *int64
	Scope   string
	Realm   string
	DPoP    bool
}

type Decision struct {
	Status    int
	Challenge string
}

var defaultRank = map[string]int{"aal1": 1, "aal2": 2, "aal3": 3}

// ValidACR checks whether an ACR can be represented as one value in acr_values.
func ValidACR(acr string) bool {
	return acr != "" && strings.IndexFunc(acr, func(r rune) bool {
		return unicode.IsSpace(r) || unicode.IsControl(r)
	}) == -1
}

// Fresh compares whole Unix seconds. It tolerates up to five seconds of future
// clock skew, without extending the allowed age of a past authentication.
func Fresh(authTime *int64, maxAge int64, now time.Time) bool {
	if authTime == nil || *authTime < 0 || maxAge < 0 || now.Unix() < 0 {
		return false
	}
	age := now.Unix() - *authTime
	return age >= -5 && age <= maxAge
}

func (r Requirement) acceptsACR(acr string) bool {
	if !ValidACR(acr) || !ValidACR(r.MinACR) {
		return false
	}
	if acr == r.MinACR {
		return true
	}
	rank := r.ACRRank
	if rank == nil {
		rank = defaultRank
	}
	minimum, hasMinimum := rank[r.MinACR]
	value, hasValue := rank[acr]
	return hasMinimum && hasValue && value >= minimum
}

func (r Requirement) acceptableACRs() string {
	if !ValidACR(r.MinACR) {
		return ""
	}
	rank := r.ACRRank
	if rank == nil {
		rank = defaultRank
	}
	values := []string{r.MinACR}
	var alternatives []string
	for acr := range rank {
		if acr != r.MinACR && r.acceptsACR(acr) {
			alternatives = append(alternatives, acr)
		}
	}
	slices.SortFunc(alternatives, func(a, b string) int {
		if rank[a] < rank[b] {
			return -1
		}
		if rank[a] > rank[b] {
			return 1
		}
		return strings.Compare(a, b)
	})
	return strings.Join(append(values, alternatives...), " ")
}

// Evaluate gives authentication requirements precedence over scope checks.
func (r Requirement) Evaluate(claims Claims, now time.Time) Decision {
	var missingScope bool
	granted := strings.Split(claims.Scope, " ")
	for _, scope := range strings.Fields(r.Scope) {
		if !slices.Contains(granted, scope) {
			missingScope = true
			break
		}
	}
	if (r.MinACR != "" && !r.acceptsACR(claims.ACR)) ||
		(r.MaxAge != nil && !Fresh(claims.AuthTime, *r.MaxAge, now)) {
		return Decision{Status: http.StatusUnauthorized, Challenge: r.challenge(insufficientAuthentication, missingScope)}
	}
	if missingScope {
		return Decision{Status: http.StatusForbidden, Challenge: r.challenge(insufficientScope, true)}
	}
	return Decision{Status: http.StatusOK}
}

func (r Requirement) challenge(code string, includeScope bool) string {
	scheme := "Bearer"
	if r.DPoP {
		scheme = "DPoP"
	}
	var params []string
	add := func(key, value string) {
		value = strings.Map(func(c rune) rune {
			if c < ' ' || c == 0x7f {
				return -1
			}
			return c
		}, value)
		if value != "" {
			escaped := strings.NewReplacer("\\", "\\\\", "\"", "\\\"").Replace(value)
			params = append(params, key+`="`+escaped+`"`)
		}
	}
	add("realm", r.Realm)
	add("error", code)
	switch code {
	case insufficientAuthentication:
		add("error_description", "Stronger or more recent authentication is required")
		add("acr_values", r.acceptableACRs())
		if r.MaxAge != nil && *r.MaxAge >= 0 {
			params = append(params, "max_age="+strconv.FormatInt(*r.MaxAge, 10))
		}
	case insufficientScope:
		add("error_description", "The access token has insufficient scope")
	}
	if includeScope {
		add("scope", strings.Join(strings.Fields(r.Scope), " "))
	}
	if len(params) == 0 {
		return scheme
	}
	return scheme + " " + strings.Join(params, ", ")
}

// RequireStepUp authenticates the request through verify before applying the
// route policy. verify must enforce signature or introspection validity, issuer,
// audience, expiration, revocation and any token binding required by the resource.
func RequireStepUp(r Requirement, verify func(*http.Request) (Claims, error), next http.Handler) http.Handler {
	r.ACRRank = maps.Clone(r.ACRRank)
	if r.MaxAge != nil {
		maxAge := *r.MaxAge
		r.MaxAge = &maxAge
	}
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		claims, err := verify(req)
		if err != nil {
			w.Header().Set("Cache-Control", "no-store")
			code := ""
			if req.Header.Get("Authorization") != "" {
				code = "invalid_token"
			}
			w.Header().Add("WWW-Authenticate", r.challenge(code, false))
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		decision := r.Evaluate(claims, time.Now())
		if decision.Status != http.StatusOK {
			w.Header().Set("Cache-Control", "no-store")
			w.Header().Add("WWW-Authenticate", decision.Challenge)
			w.WriteHeader(decision.Status)
			return
		}
		next.ServeHTTP(w, req)
	})
}
