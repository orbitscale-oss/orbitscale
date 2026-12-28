import test from "node:test";
import assert from "node:assert/strict";
import { parsePrettyText } from "./pretty-text.ts";

test("JSON command arguments become a multiline code block", () => {
  const raw = JSON.stringify({
    command: "cat > recon/spider_mpa.py <<'EOF'\n#!/usr/bin/env python3\nprint('ok')\nEOF\npython3 recon/spider_mpa.py recon",
  });
  const parsed = parsePrettyText(raw);
  assert.equal(parsed.kind, "structured");
  if (parsed.kind !== "structured") return;
  assert.equal(parsed.blocks.length, 1);
  const block = parsed.blocks[0];
  assert.equal(block.kind, "code");
  if (block.kind !== "code") return;
  assert.equal(block.label, "command");
  assert.match(block.code, /spider_mpa\.py/);
  assert.match(block.code, /print\('ok'\)/);
  assert.equal(block.code.includes("\\n"), false);
});

test("code key plus metadata keeps field and code blocks", () => {
  const raw = JSON.stringify({ command: "ls -la\npwd", timeout: 30, path: "/tmp" });
  const parsed = parsePrettyText(raw);
  assert.equal(parsed.kind, "structured");
  if (parsed.kind !== "structured") return;
  assert.deepEqual(parsed.blocks.map((block) => block.kind), ["code", "field", "field"]);
  const code = parsed.blocks[0];
  assert.equal(code.kind, "code");
  if (code.kind === "code") assert.equal(code.code, "ls -la\npwd");
});

test("marked fenced code and generic JSON are recognized", () => {
  const fenced = parsePrettyText("```python\nprint('hi')\n```");
  assert.deepEqual(fenced, { kind: "code", blocks: [{ label: "python", code: "print('hi')" }] });
  const json = parsePrettyText('{"path":"/","method":"GET"}');
  assert.equal(json.kind, "json");
  if (json.kind === "json") assert.deepEqual(json.value, { path: "/", method: "GET" });
});
