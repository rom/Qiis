// Package web serves an embedded single-page GUI and a small JSON API that
// drives the same scanner the CLI uses.
package web

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/rom/qiis/internal/iis"
	"github.com/rom/qiis/internal/portspec"
	"github.com/rom/qiis/internal/scanner"
	"github.com/rom/qiis/internal/target"
	"github.com/rom/qiis/internal/version"
)

// maxHistory is the number of past scans the server retains in memory.
const maxHistory = 50

// Server hosts the GUI and API.
type Server struct {
	base scanner.Options // base options (timeout, UA, proxy, etc.)
	auth string          // "user:pass" or ""
	hist *history        // in-memory history of completed scans
}

// NewServer builds a Server from base scan options.
func NewServer(base scanner.Options, auth string) *Server {
	return &Server{base: base, auth: auth, hist: &history{}}
}

// SetHistoryFile enables disk persistence of scan history at path and loads any
// existing history from it. Call before serving. A missing file is fine; a
// corrupt file returns an error.
func (s *Server) SetHistoryFile(path string) error {
	s.hist.file = path
	return s.hist.load()
}

// Handler returns the HTTP handler (mux).
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/", s.withAuth(s.handleIndex))
	mux.HandleFunc("/api/version", s.withAuth(s.handleVersion))
	mux.HandleFunc("/api/scan", s.withAuth(s.handleScan))
	mux.HandleFunc("/api/history", s.withAuth(s.handleHistoryList))
	mux.HandleFunc("/api/history/item", s.withAuth(s.handleHistoryItem))
	mux.HandleFunc("/api/history/clear", s.withAuth(s.handleHistoryClear))
	return mux
}

// history is a bounded, concurrency-safe ring of completed scans (newest last).
// When file is non-empty, the ring is persisted to disk after every change so
// it survives server restarts.
type history struct {
	mu      sync.Mutex
	entries []*histEntry
	nextID  int
	file    string // persistence path ("" = memory only)
}

type histEntry struct {
	ID     string              `json:"id"`
	At     time.Time           `json:"at"`
	Result *scanner.ScanResult `json:"result"`
}

// histSummary is the lightweight view returned by the list endpoint.
type histSummary struct {
	ID      string          `json:"id"`
	At      time.Time       `json:"at"`
	Mode    string          `json:"mode"`
	Targets []string        `json:"targets"`
	Summary scanner.Summary `json:"summary"`
}

func (h *history) add(res *scanner.ScanResult) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.nextID++
	h.entries = append(h.entries, &histEntry{
		ID:     strconv.Itoa(h.nextID),
		At:     time.Now(),
		Result: res,
	})
	if len(h.entries) > maxHistory {
		h.entries = h.entries[len(h.entries)-maxHistory:]
	}
	h.persistLocked()
}

// list returns summaries, newest first.
func (h *history) list() []histSummary {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := make([]histSummary, 0, len(h.entries))
	for i := len(h.entries) - 1; i >= 0; i-- {
		e := h.entries[i]
		out = append(out, histSummary{
			ID:      e.ID,
			At:      e.At,
			Mode:    e.Result.Meta.Mode,
			Targets: e.Result.Meta.Targets,
			Summary: e.Result.Summary,
		})
	}
	return out
}

func (h *history) get(id string) *scanner.ScanResult {
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, e := range h.entries {
		if e.ID == id {
			return e.Result
		}
	}
	return nil
}

func (h *history) clear() {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.entries = nil
	h.persistLocked()
}

// persistLocked writes the current entries to h.file atomically. The caller
// must hold h.mu. A nil file or a write error is non-fatal (history stays in
// memory); the error is returned for logging by the caller where it matters.
func (h *history) persistLocked() {
	if h.file == "" {
		return
	}
	data, err := json.MarshalIndent(h.entries, "", "  ")
	if err != nil {
		return
	}
	tmp := h.file + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return
	}
	_ = os.Rename(tmp, h.file)
}

// load reads persisted history from h.file, if it exists, trims to the cap, and
// sets nextID past the highest stored id. A missing file is not an error.
func (h *history) load() error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.file == "" {
		return nil
	}
	data, err := os.ReadFile(h.file)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	var entries []*histEntry
	if err := json.Unmarshal(data, &entries); err != nil {
		return fmt.Errorf("history file %s: %w", h.file, err)
	}
	// Drop any malformed entries and find the highest numeric id.
	clean := entries[:0]
	for _, e := range entries {
		if e == nil || e.Result == nil {
			continue
		}
		clean = append(clean, e)
		if n, err := strconv.Atoi(e.ID); err == nil && n > h.nextID {
			h.nextID = n
		}
	}
	if len(clean) > maxHistory {
		clean = clean[len(clean)-maxHistory:]
	}
	h.entries = clean
	return nil
}

func (s *Server) withAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if s.auth != "" {
			u, p, ok := r.BasicAuth()
			want := strings.SplitN(s.auth, ":", 2)
			if !ok || len(want) != 2 ||
				subtle.ConstantTimeCompare([]byte(u), []byte(want[0])) != 1 ||
				subtle.ConstantTimeCompare([]byte(p), []byte(want[1])) != 1 {
				w.Header().Set("WWW-Authenticate", `Basic realm="qiis"`)
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
		}
		next(w, r)
	}
}

func (s *Server) handleIndex(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write([]byte(indexHTML))
}

func (s *Server) handleVersion(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, map[string]string{"tool": version.Name, "version": version.Version})
}

type scanRequest struct {
	Targets  string `json:"targets"`
	Mode     string `json:"mode"`
	Ports    string `json:"ports"`
	TLS      string `json:"tls"`
	Follow   bool   `json:"follow"`
	Insecure bool   `json:"insecure"`
	// Feature toggles (default on). Pointers so an omitted field keeps the
	// server-side default rather than being read as false.
	Behavior  *bool `json:"behavior,omitempty"`
	Vulns     *bool `json:"vulns,omitempty"`
	AppDetect *bool `json:"app_detect,omitempty"`
}

func (s *Server) handleScan(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST only", http.StatusMethodNotAllowed)
		return
	}
	var req scanRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		http.Error(w, "bad request: "+err.Error(), http.StatusBadRequest)
		return
	}

	tokens := splitTargets(req.Targets)
	if len(tokens) == 0 {
		http.Error(w, "no targets", http.StatusBadRequest)
		return
	}
	if len(tokens) > 256 {
		http.Error(w, "too many targets (max 256 via the web API)", http.StatusBadRequest)
		return
	}

	eps, perr := target.ParseList(tokens)
	if len(eps) == 0 {
		msg := "no valid targets"
		if len(perr) > 0 {
			msg = perr[0].Error()
		}
		http.Error(w, msg, http.StatusBadRequest)
		return
	}

	opts := s.base
	// Deep mode is the default; only an explicit "detect" opts out.
	if req.Mode == string(scanner.ModeDetect) {
		opts.Mode = scanner.ModeDetect
	} else {
		opts.Mode = scanner.ModeDeep
	}
	if req.TLS != "" {
		opts.TLS = req.TLS
	}
	opts.Follow = req.Follow
	opts.Insecure = req.Insecure
	if req.Ports != "" {
		if ps, err := portspec.Parse(req.Ports); err == nil {
			opts.Ports = ps
		}
	}

	// Start from the full feature set (so a single override does not zero the
	// rest) and apply any explicit toggles from the request.
	feats := s.base.Features
	if feats == (iis.Features{}) {
		feats = iis.DefaultFeatures()
	}
	if req.Behavior != nil {
		feats.BehaviorProbes = *req.Behavior
	}
	if req.Vulns != nil {
		feats.Vulns = *req.Vulns
	}
	if req.AppDetect != nil {
		feats.AppDetect = *req.AppDetect
	}
	opts.Features = feats

	sc, err := scanner.New(opts)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Minute)
	defer cancel()
	res, err := sc.Run(ctx, eps, tokens)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	s.hist.add(res)
	writeJSON(w, res)
}

func (s *Server) handleHistoryList(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, s.hist.list())
}

func (s *Server) handleHistoryItem(w http.ResponseWriter, r *http.Request) {
	id := r.URL.Query().Get("id")
	res := s.hist.get(id)
	if res == nil {
		http.Error(w, "no such scan", http.StatusNotFound)
		return
	}
	writeJSON(w, res)
}

func (s *Server) handleHistoryClear(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST only", http.StatusMethodNotAllowed)
		return
	}
	s.hist.clear()
	writeJSON(w, map[string]string{"status": "cleared"})
}

func splitTargets(s string) []string {
	f := func(r rune) bool { return r == '\n' || r == '\r' || r == ',' || r == ' ' || r == '\t' }
	var out []string
	for _, t := range strings.FieldsFunc(s, f) {
		t = strings.TrimSpace(t)
		if t != "" {
			out = append(out, t)
		}
	}
	return out
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	_ = enc.Encode(v)
}
