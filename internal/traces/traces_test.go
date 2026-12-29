package traces

import (
	"strings"
	"testing"
)

func TestEventsFromMapsNormalizesFields(t *testing.T) {
	rows := []map[string]any{
		nil,
		{
			"type": "tool", "role": "worker", "message": "scan",
			"success": false, "seq": 7,
		},
		{
			"kind": "assistant", "content": "summary", "detail": "detail",
			"tool_name": "http", "call_id": "call-1",
		},
	}
	events := EventsFromMaps(rows, "agent", "event")
	if len(events) != 2 {
		t.Fatalf("events=%d", len(events))
	}
	if events[0].Kind != "tool" || !events[0].IsError || events[0].Raw == nil {
		t.Fatalf("first event=%+v", events[0])
	}
	if events[1].Tool != "http" || events[1].ToolUseID != "call-1" || events[1].Text != "detail" {
		t.Fatalf("second event=%+v", events[1])
	}
}

func TestMapSliceAndToMap(t *testing.T) {
	rows := MapSlice(map[string]any{"data": "not-a-list"})
	if rows != nil {
		t.Fatalf("rows=%v", rows)
	}
	input := []any{map[string]any{"a": 1}, "ignored", map[string]any{"b": 2}}
	rows = MapSlice(input)
	if len(rows) != 2 {
		t.Fatalf("rows=%v", rows)
	}
	if got := ToMap(struct {
		Name string `json:"name"`
	}{Name: "x"}); got["name"] != "x" {
		t.Fatalf("to map=%v", got)
	}
	if got := MapSlice([]map[string]any{{"k": "v"}}); len(got) != 1 || got[0]["k"] != "v" {
		t.Fatalf("typed map slice=%v", got)
	}
}

func TestStripJSONNULPreservesEscapedBackslash(t *testing.T) {
	raw := []byte(`{"text":"zero\u0000nul","literal":"\\u0000","raw":"\x00"}`)
	out := string(stripJSONNUL(raw))
	if strings.Contains(out, `\u0000nul`) {
		t.Fatalf("escaped NUL was retained: %s", out)
	}
	if !strings.Contains(out, `"literal":"\\u0000"`) {
		t.Fatalf("literal backslash-u sequence was changed: %s", out)
	}
}
