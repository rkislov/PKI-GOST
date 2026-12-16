package server

import (
	"encoding/base64"
	"errors"
	"io"
	"mime"
	"net/http"
	"net/url"
	"strings"

	"golang.org/x/crypto/ocsp"
)

func checkOCSPURL(raw string) error {
	if raw == "" {
		return nil
	}
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" || (u.Scheme != "https" && u.Scheme != "http") || u.User != nil || u.Path != "/ocsp" || u.RawQuery != "" || u.Fragment != "" || u.ForceQuery || u.String() != raw {
		return errors.New("ocsp_url должен быть абсолютным HTTP(S) URL с путём /ocsp")
	}
	return nil
}

func (s *Server) ocsp(w http.ResponseWriter, r *http.Request) {
	const max = 16 << 10
	var b []byte
	var err error
	switch r.Method {
	case http.MethodGet:
		raw := strings.TrimPrefix(r.URL.Path, "/ocsp/")
		if len(raw) <= max*2 {
			b, err = base64.StdEncoding.DecodeString(raw)
		}
	case http.MethodPost:
		media, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if media != "application/ocsp-request" {
			w.WriteHeader(http.StatusUnsupportedMediaType)
			return
		}
		if r.URL.Path == "/ocsp" {
			b, err = io.ReadAll(http.MaxBytesReader(w, r.Body, max))
		}
	default:
		w.Header().Set("Allow", "GET, POST")
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Content-Type", "application/ocsp-response")
	if err != nil || len(b) == 0 || len(b) > max || r.URL.RawQuery != "" {
		w.Write(ocsp.MalformedRequestErrorResponse)
		return
	}
	s.mu.Lock()
	result := ocsp.TryLaterErrorResponse
	if s.verifyRoot() == nil {
		result, err = s.store.OCSPResponse(b)
	}
	s.mu.Unlock()
	if err != nil {
		s.logger.Error("OCSP signing", "error", err)
		result = ocsp.InternalErrorErrorResponse
	}
	_, _ = w.Write(result)
}
