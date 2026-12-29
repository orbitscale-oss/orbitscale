import test from "node:test";
import assert from "node:assert/strict";
import {
  clampDeepauditEventLimit,
  deepauditEvent,
  fetchAllDeepauditEvents,
  type DeepauditEventRow,
} from "./deepaudit-events.ts";

test("clampDeepauditEventLimit stays within the upstream page ceiling", () => {
  assert.equal(clampDeepauditEventLimit(2000), 1000);
  assert.equal(clampDeepauditEventLimit(1000), 1000);
  assert.equal(clampDeepauditEventLimit(25), 25);
  assert.equal(clampDeepauditEventLimit(0), 1);
  assert.equal(clampDeepauditEventLimit(-5), 1);
  assert.equal(clampDeepauditEventLimit("abc", 1000), 1000);
});

test("deepauditEvent maps thinking, tool calls, tool results and durations", () => {
  const thinking = deepauditEvent({
    id: "e-thinking",
    event_type: "thinking",
    phase: "architect",
    agent_id: "architect-1",
    agent_role: "architect",
    sequence: 9,
    message: "short preview",
    payload: { channel: "reasoning", content: "Full model reasoning content." },
    timestamp: "2026-01-01T00:00:00Z",
  }, 0);
  assert.equal(thinking.session, "architect");
  assert.equal(thinking.event.kind, "thinking");
  assert.equal(thinking.event.label, "Reasoning");
  assert.equal(thinking.event.text, "Full model reasoning content.");
  assert.equal(thinking.event.agentName, "architect-1");
  assert.equal(thinking.event.key, "e-thinking");
  assert.equal(thinking.event.ts, "2026-01-01T00:00:00Z");

  const call = deepauditEvent({
    id: "e-call",
    event_type: "tool_call",
    phase: "architect",
    sequence: 10,
    message: "read_code",
    tool_name: "read_code",
    payload: { arguments: { file_path: "src/server.rs", start_line: 100, end_line: 200 } },
  }, 1);
  assert.equal(call.event.kind, "tool_use");
  assert.equal(call.event.label, "Tool call");
  assert.equal(call.event.tool, "read_code");
  assert.match(call.event.text, /src\/server\.rs/);
  assert.match(call.event.text, /start_line/);

  const result = deepauditEvent({
    id: "e-result",
    event_type: "tool_result",
    phase: "architect",
    sequence: 11,
    message: "read_code",
    tool_name: "read_code",
    tool_output: "100| fn handler() {}",
    tool_duration_ms: 597,
    payload: { is_error: false, duration_ms: 597, output: "100| fn handler() {}" },
  }, 2);
  assert.equal(result.event.kind, "tool_result");
  assert.equal(result.event.label, "Tool result");
  assert.equal(result.event.tool, "read_code");
  assert.equal(result.event.text, "100| fn handler() {}");
  assert.equal(result.event.durationMs, 597);
  assert.equal(result.event.isError, false);

  const toolError = deepauditEvent({
    id: "e-error",
    event_type: "tool_result",
    sequence: 12,
    message: "sandbox_exec",
    tool_name: "sandbox_exec",
    payload: { is_error: true, duration_ms: 1200, output: "Process exited with code 1" },
  }, 3);
  assert.equal(toolError.event.label, "Tool error");
  assert.equal(toolError.event.isError, true);
  assert.equal(toolError.event.durationMs, 1200);
  assert.match(toolError.event.text, /Process exited with code 1/);
});

test("deepauditEvent maps warnings, artifacts, slices and agent events", () => {
  const warning = deepauditEvent({
    id: "w1",
    event_type: "warning",
    phase: "baseline",
    message: "Using latest sandbox image. Pull the native image.",
  }, 0);
  assert.equal(warning.event.kind, "warning");
  assert.equal(warning.event.label, "Warning");
  assert.match(warning.event.text, /sandbox image/);

  const artifact = deepauditEvent({
    id: "a1",
    event_type: "artifact_submitted",
    phase: "architect",
    message: "submit_artifact",
    payload: {
      artifact_type: "architecture_plan",
      artifact: { artifact_type: "architecture_plan", summary: "Mapped the whole repository." },
    },
  }, 1);
  assert.equal(artifact.event.kind, "artifact");
  assert.equal(artifact.event.label, "Artifact: Architecture plan");
  assert.equal(artifact.event.text, "Mapped the whole repository.");

  const slice = deepauditEvent({
    id: "s1",
    event_type: "slice_update",
    phase: "hunting",
    message: "binary cache keys",
    payload: {
      slice_id: "S6-binary-cache-keys",
      priority: "P0",
      title: "binary cache keys",
      target_files: ["src/lib.rs", "src/multipart.rs"],
    },
  }, 2);
  assert.equal(slice.event.kind, "artifact");
  assert.equal(slice.event.label, "Slice update");
  assert.match(slice.event.text, /\[P0\] binary cache keys/);
  assert.match(slice.event.text, /src\/lib\.rs/);

  const agentStart = deepauditEvent({
    id: "as1",
    event_type: "agent_start",
    phase: "architect",
    agent_id: "architect-1",
    message: "Architect",
  }, 3);
  assert.equal(agentStart.event.kind, "agent");
  assert.equal(agentStart.event.label, "Agent start");
  assert.equal(agentStart.event.text, "Architect");

  const agentError = deepauditEvent({
    id: "ae1",
    event_type: "agent_error",
    phase: "hunting",
    agent_id: "hunter-1",
    message: "API rate limit exceeded",
    payload: { status: "failed" },
  }, 4);
  assert.equal(agentError.event.kind, "error");
  assert.equal(agentError.event.label, "Agent error");
  assert.equal(agentError.event.isError, true);
  assert.match(agentError.event.text, /rate limit/);

  const complete = deepauditEvent({
    id: "tc1",
    event_type: "task_complete",
    phase: "reporting",
    message: "3/17 slices completed, 0 findings accepted.",
    payload: { status: "partial", coverage: { slices_completed: 3, slices_total: 17 } },
  }, 5);
  assert.equal(complete.event.kind, "result");
  assert.equal(complete.event.label, "Task complete");
  assert.match(complete.event.text, /3\/17 slices completed/);
  assert.match(complete.event.text, /Slices: 3\/17/);
});

test("fetchAllDeepauditEvents paginates with clamping and dedupes overlap", async () => {
  const source: DeepauditEventRow[] = Array.from({ length: 5 }, (_, index) => ({
    id: `event-${index + 1}`,
    event_type: "thinking",
    sequence: index + 1,
  }));
  const calls: Array<{ after_sequence: number; limit: number }> = [];
  const page = await fetchAllDeepauditEvents(async (opts) => {
    calls.push(opts);
    const rows = source.filter((row) => Number(row.sequence) > opts.after_sequence).slice(0, opts.limit);
    return { data: rows, total: source.length };
  }, 2);

  assert.deepEqual(page.data.map((row) => row.id), ["event-1", "event-2", "event-3", "event-4", "event-5"]);
  assert.equal(page.total, 5);
  assert.ok(calls.length >= 3);
  assert.ok(calls.every((call) => call.limit <= 1000));
  assert.equal(new Set(page.data.map((row) => row.id)).size, page.data.length);
});

test("fetchAllDeepauditEvents requests the maximum page size when no limit is given", async () => {
  const source: DeepauditEventRow[] = Array.from({ length: 1001 }, (_, index) => ({
    id: `e-${index + 1}`,
    sequence: index + 1,
  }));
  const calls: Array<{ after_sequence: number; limit: number }> = [];
  const page = await fetchAllDeepauditEvents(async (opts) => {
    calls.push(opts);
    const rows = source.filter((row) => Number(row.sequence) > opts.after_sequence).slice(0, opts.limit);
    return { data: rows };
  });
  assert.equal(page.data.length, 1001);
  assert.equal(page.data[0].id, "e-1");
  assert.equal(page.data[1000].id, "e-1001");
  assert.equal(calls[0].limit, 1000);
  assert.ok(calls.every((call) => call.limit <= 1000));
});
