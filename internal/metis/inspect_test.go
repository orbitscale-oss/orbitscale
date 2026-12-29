package metis

import (
	"encoding/json"
	"strings"
	"testing"
)

func parseTraceLinesForTest(t *testing.T, lines ...string) ([]Event, Usage, bool) {
	t.Helper()
	events := []Event{}
	usage := Usage{Models: map[string]any{}}
	usageSeen := false
	parser := newTraceParser("", "run-1", func(_ string, _ string, event Event) {
		events = append(events, event)
	}, &usage, &usageSeen, "")
	for _, line := range lines {
		var record map[string]any
		dec := json.NewDecoder(strings.NewReader(line))
		dec.UseNumber()
		if err := dec.Decode(&record); err != nil {
			t.Fatalf("decode fixture record: %v", err)
		}
		parser.parseRecord(record)
	}
	return events, usage, usageSeen
}

func TestTraceParserExtractsChatOpenAIReasoningAndText(t *testing.T) {
	events, _, _ := parseTraceLinesForTest(t,
		`{"record":"span.start","record_id":"s1","span_id":"llm-1","ts":"2026-01-01T00:00:00Z","kind":"llm.call","name":"ChatOpenAI","attributes":{"messages":[]}}`,
		`{"record":"span.end","record_id":"e1","span_id":"llm-1","ts":"2026-01-01T00:00:02Z","kind":"llm.call","name":"ChatOpenAI","status":"ok","attributes":{"model":"test-model","response":{"generations":[[{"message":{"content":[{"type":"reasoning","summary":[{"type":"summary_text","text":"Inspect the parser first.\nKeep the full reasoning."}]},{"type":"output_text","text":"Here is the assistant summary."},{"type":"text","text":"Second text block."}]}}]]},"usage":{"input_tokens":10,"output_tokens":5,"total_tokens":15}}}}`,
	)
	if len(events) != 3 {
		t.Fatalf("events=%+v", events)
	}
	if events[0].Kind != "thinking" || events[0].Message != "Inspect the parser first.\nKeep the full reasoning." {
		t.Fatalf("thinking event=%+v", events[0])
	}
	if events[1].Kind != "text" || events[1].Message != "Here is the assistant summary." {
		t.Fatalf("output_text event=%+v", events[1])
	}
	if events[2].Kind != "text" || events[2].Message != "Second text block." {
		t.Fatalf("text event=%+v", events[2])
	}
	for _, event := range events {
		if event.Tool != "" {
			t.Fatalf("unexpected tool on llm event: %+v", event)
		}
	}
}

func TestTraceParserPairsToolSpanArgsAndOutput(t *testing.T) {
	events, _, _ := parseTraceLinesForTest(t,
		`{"record":"span.start","record_id":"t1","span_id":"tool-1","ts":"2026-01-01T00:00:03Z","kind":"tool","name":"grep","attributes":{"arguments":{"pattern":"needle","path":"src"}}}`,
		`{"record":"span.end","record_id":"t2","span_id":"tool-1","ts":"2026-01-01T00:00:04Z","kind":"tool","name":"grep","status":"ok","duration_ms":12.5,"attributes":{"output":"src/main.go:7:needle","output_bytes":22}}`,
	)
	if len(events) != 2 {
		t.Fatalf("events=%+v", events)
	}
	use, result := events[0], events[1]
	if use.Kind != "tool_use" || use.Tool != "grep" {
		t.Fatalf("tool_use=%+v", use)
	}
	if !strings.Contains(use.Message, "needle") || !strings.Contains(use.Message, "src") {
		t.Fatalf("tool_use message=%q", use.Message)
	}
	if result.Kind != "tool_result" || result.Tool != "grep" || result.IsError {
		t.Fatalf("tool_result=%+v", result)
	}
	if result.Message != "src/main.go:7:needle" {
		t.Fatalf("tool_result message=%q", result.Message)
	}
	if _, ok := result.Data["arguments"]; !ok {
		t.Fatalf("tool_result missing paired arguments: %+v", result.Data)
	}
}

func TestTraceParserSkipsNoiseAndPreservesUsage(t *testing.T) {
	events, usage, usageSeen := parseTraceLinesForTest(t,
		`{"record":"event","record_id":"u1","ts":"2026-01-01T00:00:01Z","name":"usage","attributes":{"model":"m","input_tokens":10,"output_tokens":5,"total_tokens":15}}`,
		`{"record":"event","record_id":"u2","ts":"2026-01-01T00:00:02Z","name":"usage","attributes":{"model":"m","input_tokens":4,"output_tokens":2,"total_tokens":6}}`,
		`{"record":"event","record_id":"m1","ts":"2026-01-01T00:00:03Z","name":"model.round","attributes":{"round":1,"response":{"content":[{"type":"reasoning","summary":[{"text":"duplicate reasoning"}]}]}}}`,
		`{"record":"event","record_id":"p1","ts":"2026-01-01T00:00:04Z","name":"progress","attributes":{"event":"review_result","stage":"review","node":"simple_llm_review"}}`,
		`{"record":"event","record_id":"p2","ts":"2026-01-01T00:00:05Z","name":"progress","attributes":{"event":"review_result","stage":"review","node":"simple_llm_review"}}`,
		`{"record":"event","record_id":"d1","ts":"2026-01-01T00:00:06Z","name":"debug","attributes":{"message":"internal debug"}}`,
		`{"record":"event","record_id":"x1","ts":"2026-01-01T00:00:07Z","name":"execution.topology","attributes":{}}`,
		`{"record":"span.start","record_id":"w1","span_id":"wf-1","ts":"2026-01-01T00:00:08Z","kind":"workflow","name":"simple_llm_review","attributes":{}}`,
		`{"record":"span.end","record_id":"w2","span_id":"wf-1","ts":"2026-01-01T00:00:09Z","kind":"workflow","name":"simple_llm_review","status":"ok","attributes":{}}`,
	)
	if len(events) != 0 {
		t.Fatalf("expected noise to be skipped, got %+v", events)
	}
	if !usageSeen || usage.InputTokens != 14 || usage.OutputTokens != 7 || usage.TotalTokens != 21 || usage.Requests != 2 {
		t.Fatalf("usage=%+v seen=%v", usage, usageSeen)
	}
}

func TestTraceParserKeepsErrorsAndFinalResult(t *testing.T) {
	events, _, _ := parseTraceLinesForTest(t,
		`{"record":"span.start","record_id":"s1","span_id":"a1","ts":"2026-01-01T00:00:00Z","kind":"attempt","name":"Review graph:1","attributes":{}}`,
		`{"record":"span.end","record_id":"e1","span_id":"a1","ts":"2026-01-01T00:00:01Z","kind":"attempt","name":"Review graph:1","status":"error","error":{"type":"RuntimeError","message":"rate limited"},"attributes":{}}`,
		`{"record":"event","record_id":"d1","ts":"2026-01-01T00:00:02Z","name":"decision","explanation":"Final result ready","attributes":{}}`,
	)
	if len(events) != 2 {
		t.Fatalf("events=%+v", events)
	}
	if events[0].Kind != "error" || !events[0].IsError || !strings.Contains(events[0].Message, "rate limited") {
		t.Fatalf("error event=%+v", events[0])
	}
	if events[1].Kind != "result" || events[1].Message != "Final result ready" {
		t.Fatalf("result event=%+v", events[1])
	}
}
