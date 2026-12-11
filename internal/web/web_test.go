package web

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"

	"github.com/rom/qiis/internal/scanner"
)

func fakeResult(mode string, targets []string, iis int) *scanner.ScanResult {
	return &scanner.ScanResult{
		Meta:    scanner.Meta{Mode: mode, Targets: targets},
		Summary: scanner.Summary{IISServices: iis, Findings: iis * 2},
	}
}

func TestHistoryStore(t *testing.T) {
	h := &history{}
	if len(h.list()) != 0 {
		t.Fatal("new history should be empty")
	}
	h.add(fakeResult("detect", []string{"a"}, 0))
	h.add(fakeResult("deep", []string{"b"}, 1))

	list := h.list()
	if len(list) != 2 {
		t.Fatalf("len=%d want 2", len(list))
	}
	// Newest first.
	if list[0].Mode != "deep" || list[1].Mode != "detect" {
		t.Fatalf("order wrong: %v", list)
	}
	// get by id.
	if r := h.get(list[0].ID); r == nil || r.Meta.Mode != "deep" {
		t.Fatalf("get returned %v", r)
	}
	if h.get("nope") != nil {
		t.Fatal("get of missing id should be nil")
	}
	h.clear()
	if len(h.list()) != 0 {
		t.Fatal("clear should empty history")
	}
}

func TestHistoryCap(t *testing.T) {
	h := &history{}
	for i := 0; i < maxHistory+10; i++ {
		h.add(fakeResult("deep", []string{strconv.Itoa(i)}, 0))
	}
	if got := len(h.list()); got != maxHistory {
		t.Fatalf("len=%d want %d", got, maxHistory)
	}
	// The newest entry must be the last one added.
	if h.list()[0].Targets[0] != strconv.Itoa(maxHistory+9) {
		t.Fatalf("newest=%v", h.list()[0].Targets)
	}
}

func TestHistoryPersistence(t *testing.T) {
	dir := t.TempDir()
	path := dir + "/hist.json"

	h1 := &history{file: path}
	if err := h1.load(); err != nil {
		t.Fatalf("load empty: %v", err)
	}
	h1.add(fakeResult("deep", []string{"a.example"}, 2))
	h1.add(fakeResult("detect", []string{"b.example"}, 0))

	// A fresh history pointed at the same file must see both, newest first,
	// and continue ids without collision.
	h2 := &history{file: path}
	if err := h2.load(); err != nil {
		t.Fatalf("load: %v", err)
	}
	list := h2.list()
	if len(list) != 2 {
		t.Fatalf("loaded %d entries want 2", len(list))
	}
	if list[0].Targets[0] != "b.example" || list[0].Summary.IISServices != 0 {
		t.Fatalf("newest wrong: %+v", list[0])
	}
	if r := h2.get(list[1].ID); r == nil || r.Summary.IISServices != 2 {
		t.Fatalf("get oldest: %+v", r)
	}
	h2.add(fakeResult("deep", []string{"c.example"}, 1))
	if ids := map[string]bool{}; func() bool {
		for _, e := range h2.list() {
			if ids[e.ID] {
				return true
			}
			ids[e.ID] = true
		}
		return false
	}() {
		t.Fatal("duplicate ids after reload+add")
	}

	// Clear persists an empty file.
	h2.clear()
	h3 := &history{file: path}
	if err := h3.load(); err != nil {
		t.Fatal(err)
	}
	if len(h3.list()) != 0 {
		t.Fatal("cleared history should persist as empty")
	}
}

func TestHistoryHandlers(t *testing.T) {
	s := NewServer(scanner.Options{}, "")
	s.hist.add(fakeResult("deep", []string{"example.com"}, 3))
	id := s.hist.list()[0].ID

	// list
	rec := httptest.NewRecorder()
	s.handleHistoryList(rec, httptest.NewRequest(http.MethodGet, "/api/history", nil))
	if rec.Code != 200 {
		t.Fatalf("list code=%d", rec.Code)
	}
	var list []histSummary
	if err := json.Unmarshal(rec.Body.Bytes(), &list); err != nil || len(list) != 1 {
		t.Fatalf("list decode err=%v n=%d", err, len(list))
	}

	// item
	rec = httptest.NewRecorder()
	s.handleHistoryItem(rec, httptest.NewRequest(http.MethodGet, "/api/history/item?id="+id, nil))
	if rec.Code != 200 {
		t.Fatalf("item code=%d", rec.Code)
	}
	var got scanner.ScanResult
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil || got.Summary.IISServices != 3 {
		t.Fatalf("item decode err=%v iis=%d", err, got.Summary.IISServices)
	}

	// item not found
	rec = httptest.NewRecorder()
	s.handleHistoryItem(rec, httptest.NewRequest(http.MethodGet, "/api/history/item?id=zzz", nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("missing item code=%d want 404", rec.Code)
	}

	// clear (POST only)
	rec = httptest.NewRecorder()
	s.handleHistoryClear(rec, httptest.NewRequest(http.MethodGet, "/api/history/clear", nil))
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("clear GET code=%d want 405", rec.Code)
	}
	rec = httptest.NewRecorder()
	s.handleHistoryClear(rec, httptest.NewRequest(http.MethodPost, "/api/history/clear", nil))
	if rec.Code != 200 || len(s.hist.list()) != 0 {
		t.Fatalf("clear code=%d n=%d", rec.Code, len(s.hist.list()))
	}
}
