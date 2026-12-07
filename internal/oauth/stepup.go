package oauth

import (
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/cuhawk/BastionAuth/internal/stepup"
)

var stepUpFields = []string{"acr_values", "max_age"}

func (s Server) authorizationFields() []string {
	if len(s.ACRValuesSupported) == 0 {
		return authorizationFields
	}
	return slices.Concat(authorizationFields, stepUpFields)
}

type authenticationRequirements struct {
	acrs   []string
	maxAge *int64
}

func (s Server) authenticationRequirements(p url.Values) (req authenticationRequirements, valid bool) {
	if len(s.ACRValuesSupported) == 0 {
		return req, true
	}
	if p.Has("acr_values") {
		req.acrs = strings.Split(p.Get("acr_values"), " ")
		for _, acr := range req.acrs {
			if !stepup.ValidACR(acr) {
				return req, false
			}
		}
	}
	if p.Has("max_age") {
		raw := p.Get("max_age")
		if raw == "" || strings.IndexFunc(raw, func(c rune) bool { return c < '0' || c > '9' }) >= 0 {
			return req, false
		}
		age, err := strconv.ParseInt(raw, 10, 64)
		if err != nil {
			return req, false
		}
		req.maxAge = &age
	}
	return req, true
}

func (r authenticationRequirements) satisfied(auth stepup.Authentication, now time.Time) bool {
	// A session timestamp alone cannot prove the active prompt required by max_age=0.
	return (len(r.acrs) == 0 || slices.Contains(r.acrs, auth.ACR)) &&
		(r.maxAge == nil || (*r.maxAge > 0 && stepup.Fresh(auth.AuthTime, *r.maxAge, now)))
}

func (s Server) verifiedAuthentication(auth stepup.Authentication, now time.Time) stepup.Authentication {
	if len(s.ACRValuesSupported) == 0 {
		return stepup.Authentication{}
	}
	if !slices.Contains(s.ACRValuesSupported, auth.ACR) {
		auth.ACR = ""
	}
	if !stepup.Fresh(auth.AuthTime, now.Unix(), now) {
		auth.AuthTime = nil
	}
	return auth
}

// authorizationRedirect is only called after validateAuthorization checks the exact callback.
func authorizationRedirect(w http.ResponseWriter, r *http.Request, p, result url.Values) {
	redirect, err := url.Parse(p.Get("redirect_uri"))
	if err != nil {
		failure(w, http.StatusBadRequest, "invalid_request")
		return
	}
	result.Set("state", p.Get("state"))
	if redirect.RawQuery != "" {
		redirect.RawQuery += "&"
	}
	redirect.RawQuery += result.Encode()
	http.Redirect(w, r, redirect.String(), http.StatusSeeOther)
}
