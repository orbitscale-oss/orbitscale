import test from "node:test";
import assert from "node:assert/strict";
import { buildPentagiEvents, formatToolCallArgs, sortPentagiRuns, stripAnsi } from "./pentagi-events.ts";

test("sortPentagiRuns puts running workers ahead of done and queued workers", () => {
  const sorted = sortPentagiRuns([
    { id: 297, status: "created", title: "Queued 1" },
    { id: 298, status: "created", title: "Queued 2" },
    { id: 295, status: "finished", title: "Done" },
    { id: 294, status: "failed", title: "Failed" },
    { id: 296, status: "running", title: "Active" },
  ]);
  assert.deepEqual(sorted.map((r) => r.id), [296, 294, 295, 297, 298]);
});

test("formatToolCallArgs unwraps terminal command JSON and strips ANSI", () => {
  const formatted = formatToolCallArgs("terminal", JSON.stringify({
    cwd: "/work/osint",
    detach: false,
    input: "ls -la\r\n",
  }));
  assert.equal(formatted, "# /work/osint\n$ ls -la");
  assert.equal(stripAnsi("\u001b[92mhello\r\nworld\u001b[0m"), "hello\nworld");
});

test("buildPentagiEvents pairs msglog and toolcall without duplicating PTY termlogs", () => {
  const events = buildPentagiEvents([
    {
      kind: "message",
      id: 10251,
      subtask_id: 296,
      type: "terminal",
      created_at: "2026-12-27T05:01:07.341Z",
      thinking: "Need to verify artifacts before finishing.",
      message: "Verifying collected artifacts.",
      result: "=== artifacts ===\r\n./a.json",
    },
    {
      kind: "toolcall",
      id: 10266,
      subtask_id: 296,
      name: "terminal",
      status: "finished",
      duration_seconds: 0.42,
      created_at: "2026-12-27T05:01:07.346Z",
      args: JSON.stringify({ cwd: "/work", input: "find . -type f" }),
      result: "=== artifacts ===\r\n./a.json",
    },
    {
      kind: "terminal",
      id: 17902,
      subtask_id: 296,
      type: "stdout",
      created_at: "2026-12-27T05:01:07.417Z",
      text: "\u001b[92m=== artifacts ===\r\n./a.json",
    },
    {
      kind: "terminal",
      id: 17903,
      subtask_id: 296,
      type: "stdout",
      created_at: "2026-12-27T05:01:30.000Z",
      text: "\u001b[92mlive streaming line",
    },
  ]);

  assert.deepEqual(
    events.map((e) => [e.kind, e.label]),
    [
      ["thinking", "Thinking"],
      ["text", "Step"],
      ["tool_use", "Tool call"],
      ["tool_result", "Tool output"],
      ["tool_result", "Terminal output"],
    ],
  );
  assert.equal(events[1].text, "Verifying collected artifacts.");
  assert.equal(events[2].durationMs, 420);
  assert.equal(events[2].text, "# /work\n$ find . -type f");
  assert.equal(events[3].text, "=== artifacts ===\n./a.json");
  assert.equal(events[4].text, "live streaming line");
});

test("buildPentagiEvents shows queued brief when empty and finished deliverable when present", () => {
  const queued = buildPentagiEvents([], {
    subtask: { id: 297, status: "created", description: "Validate scope and egress." },
  });
  assert.equal(queued.length, 1);
  assert.equal(queued[0].label, "Queued objective");
  assert.equal(queued[0].text, "Validate scope and egress.");

  const finished = buildPentagiEvents([], {
    subtask: { id: 224, status: "finished", description: "Map host", result: "## Complete\nAll mapped." },
  });
  assert.equal(finished.length, 2);
  assert.equal(finished[1].kind, "result");
  assert.equal(finished[1].label, "Subtask deliverable");
});
