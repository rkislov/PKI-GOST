package server

import (
	"context"
	"github.com/rkislov/PKI-GOST/internal/directory"
	"net/http"
	"slices"
	"time"
)

type publicationStatus struct {
	State    string
	Number   int64
	Verified string
}

// Caller holds the store lock, or is initializing the server.
func (s *Server) queuePublication() {
	if s.publish == nil || !s.directory.Enabled() {
		return
	}
	s.publication.State = "queued"
	select {
	case s.publish <- struct{}{}:
	default:
	}
}

func (s *Server) refreshAndQueue() error {
	if err := s.store.RefreshCRL(); err != nil {
		return err
	}
	s.queuePublication()
	return nil
}

func (s *Server) publishForm(w http.ResponseWriter, r *http.Request, p principal) {
	if !s.directory.Enabled() {
		http.NotFound(w, r)
		return
	}
	s.queuePublication()
	s.finish(w, r, p, "queue-publication", s.settings.Directory.PublicationID, nil)
}

// RunPublication serializes retries. Restart recovers from the locally signed
// list, so no additional persistent queue or private key export is needed.
func (s *Server) RunPublication(ctx context.Context) {
	if s.publish == nil {
		return
	}
	ticker := time.NewTicker(5 * time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		case <-s.publish:
		}
		if ctx.Err() != nil {
			return
		}
		s.access.RLock()
		if !s.directory.Enabled() {
			s.access.RUnlock()
			continue
		}
		s.mu.Lock()
		ca := s.store.Authority()
		data := slices.Clone(ca.CRL)
		s.publication.State = "running"
		s.mu.Unlock()
		err := s.directory.Publish(s.issuer, data)
		if err != nil {
			s.logger.Error("directory publication failed", "number", ca.CRLNumber, "error", err)
		}
		s.mu.Lock()
		if err == nil {
			s.publication = publicationStatus{"verified", ca.CRLNumber, time.Now().UTC().Format("2006-01-02 15:04:05 UTC")}
		} else {
			s.publication.State = "error"
		}
		if len(s.publish) > 0 {
			s.publication.State = "queued"
		}
		s.mu.Unlock()
		s.access.RUnlock()
	}
}

func (s *Server) inventory(w http.ResponseWriter, r *http.Request, _ principal) {
	if s.directory == nil {
		http.NotFound(w, r)
		return
	}
	inv, err := s.directory.Inspect()
	if err != nil {
		s.logger.Error("directory inspection failed", "error", err)
		http.Error(w, "не удалось прочитать структуру каталога", http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	nodes, pg := paginate(r, "nodes", inv.Nodes)
	inv.Nodes = nodes
	if err := page.ExecuteTemplate(w, "inventory", struct {
		directory.Inventory
		NodePage pagination
	}{inv, pg}); err != nil {
		s.logger.Error("render inventory", "error", err)
	}
}
