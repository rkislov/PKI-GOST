package server

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

// A successful OIDC callback is not enough: browser form posts must still
// include the correct Origin and pass the server's strict CSRF check.
func TestBrowserFormOrigin(t *testing.T) {
	const origin = "https://issue.example.test:18444"
	s := &Server{settings: Config{Origin: origin, ApplicantGroup: "requesters", OperatorGroup: "operators"}}
	response := httptest.NewRecorder()
	s.Handler().ServeHTTP(response, httptest.NewRequest(http.MethodGet, origin+"/style.css", nil))
	if got := response.Header().Get("Referrer-Policy"); got != "same-origin" {
		t.Fatalf("referrer policy %q can break browser form submission", got)
	}
	handler := s.web(func(w http.ResponseWriter, _ *http.Request, _ principal) { w.WriteHeader(http.StatusNoContent) }, true)
	for _, tc := range []struct {
		source string
		want   int
	}{{origin, 204}, {"", 403}, {"null", 403}, {"https://elsewhere.test", 403}, {"https://issue.example.test", 403}} {
		req := httptest.NewRequest(http.MethodPost, origin+"/crl", nil)
		req.Header.Set("X-CUS-User", "operator")
		req.Header.Set("X-CUS-Groups", "operators")
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Origin", tc.source)
		rec := httptest.NewRecorder()
		handler(rec, req)
		if rec.Code != tc.want {
			t.Errorf("origin %q: got %d want %d", tc.source, rec.Code, tc.want)
		}
	}
}
