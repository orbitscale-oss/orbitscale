package deepaudit

import (
	"cmp"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strconv"
	"testing"
	"time"
)

func TestTaskEventQueryClampsAliasesAndOffset(t *testing.T) {
	q := parseTaskEventQuery(url.Values{
		"after":  []string{"42"},
		"before": []string{"90"},
		"limit":  []string{"2000"},
		"offset": []string{"7"},
	})
	values := q.singleValues()
	if values.Get("after_sequence") != "42" {
		t.Fatalf("after alias not mapped: %v", values)
	}
	if values.Get("before_sequence") != "90" {
		t.Fatalf("before alias not mapped: %v", values)
	}
	if values.Get("limit") != "1000" {
		t.Fatalf("limit not clamped: %v", values)
	}
	if _, exists := values["offset"]; exists {
		t.Fatalf("offset leaked upstream: %v", values)
	}
	if q.offset != 7 || q.limit != 2000 {
		t.Fatalf("parsed query=%+v", q)
	}

	small := parseTaskEventQuery(url.Values{"limit": []string{"0"}})
	if got := small.singleValues().Get("limit"); got != "1" {
		t.Fatalf("non-positive limit clamp=%q", got)
	}
}

func TestListTaskEventsClampsAndPaginatesWithoutDroppingTies(t *testing.T) {
	rows := make([]map[string]any, 0, 1602)
	for i := 1; i <= 1601; i++ {
		rows = append(rows, map[string]any{
			"id":         fmt.Sprintf("event-%d", i),
			"task_id":    "task-1",
			"event_type": "tool_result",
			"sequence":   i,
		})
	}
	// Two events share the page boundary sequence.
	rows = append(rows, map[string]any{
		"id":         "event-1000b",
		"task_id":    "task-1",
		"event_type": "tool_result",
		"sequence":   1000,
	})
	slices.SortStableFunc(rows, func(a, b map[string]any) int {
		return cmp.Compare(a["sequence"].(int), b["sequence"].(int))
	})

	var requests int
	var sawLargeLimit bool
	var sawOffset bool
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/agent-tasks/task-1/events/list" {
			http.NotFound(w, r)
			return
		}
		if r.Header.Get("Authorization") != "Bearer test-token" {
			http.Error(w, `{"detail":"unauthorized"}`, http.StatusUnauthorized)
			return
		}
		requests++
		limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
		if limit <= 0 {
			limit = 500
		}
		if limit > MaxTaskEventLimit {
			sawLargeLimit = true
			http.Error(w, `{"detail":"Input should be less than or equal to 1000"}`, http.StatusUnprocessableEntity)
			return
		}
		if r.URL.Query().Has("offset") {
			sawOffset = true
		}
		after, _ := strconv.Atoi(r.URL.Query().Get("after_sequence"))
		filtered := make([]map[string]any, 0)
		for _, row := range rows {
			if row["sequence"].(int) > after {
				filtered = append(filtered, row)
			}
		}
		if len(filtered) > limit {
			filtered = filtered[:limit]
		}
		_ = json.NewEncoder(w).Encode(filtered)
	}))
	defer upstream.Close()

	client := New(Config{BaseURL: upstream.URL, Token: "test-token", Timeout: 10 * time.Second})
	raw, err := client.ListTaskEvents(t.Context(), "task-1", url.Values{
		"limit":  []string{"1500"},
		"offset": []string{""},
	})
	if err != nil {
		t.Fatal(err)
	}
	out := taskEventRows(raw)
	if len(out) != 1500 {
		t.Fatalf("events=%d want 1500 (requests=%d)", len(out), requests)
	}
	if sawLargeLimit {
		t.Fatal("client sent limit above 1000 upstream")
	}
	if sawOffset {
		t.Fatal("client sent unsupported offset upstream")
	}
	ids := map[string]bool{}
	for _, item := range out {
		row := item.(map[string]any)
		ids[row["id"].(string)] = true
	}
	if len(ids) != 1500 {
		t.Fatalf("duplicate or missing ids: %d", len(ids))
	}
	if !ids["event-1"] || !ids["event-1000b"] {
		t.Fatalf("unexpected range rows: first=%v last=%v", out[0], out[len(out)-1])
	}

	// A request beyond the available rows includes both boundary tie rows.
	allRaw, err := client.ListTaskEvents(t.Context(), "task-1", url.Values{
		"limit": []string{"2000"},
	})
	if err != nil {
		t.Fatal(err)
	}
	all := taskEventRows(allRaw)
	if len(all) != len(rows) {
		t.Fatalf("all events=%d want %d", len(all), len(rows))
	}
	allIDs := map[string]bool{}
	for _, item := range all {
		allIDs[item.(map[string]any)["id"].(string)] = true
	}
	if !allIDs["event-1000"] || !allIDs["event-1000b"] {
		t.Fatalf("boundary tie dropped: %v", allIDs)
	}
	if requests < 2 {
		t.Fatalf("expected multiple upstream requests, got %d", requests)
	}
}

func TestListTaskEventsSmallRequestStaysSinglePage(t *testing.T) {
	var requests int
	var gotAfter, gotLimit string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		gotAfter = r.URL.Query().Get("after_sequence")
		gotLimit = r.URL.Query().Get("limit")
		_ = json.NewEncoder(w).Encode([]map[string]any{{
			"id": "e1", "task_id": "task-1", "event_type": "tool_call", "sequence": 11,
		}})
	}))
	defer upstream.Close()

	client := New(Config{BaseURL: upstream.URL, Token: "test-token", Timeout: 10 * time.Second})
	if _, err := client.ListTaskEvents(t.Context(), "task-1", url.Values{
		"after": []string{"10"},
		"limit": []string{"25"},
	}); err != nil {
		t.Fatal(err)
	}
	if requests != 1 {
		t.Fatalf("requests=%d want 1", requests)
	}
	if gotAfter != "10" || gotLimit != "25" {
		t.Fatalf("upstream query after=%q limit=%q", gotAfter, gotLimit)
	}
}
