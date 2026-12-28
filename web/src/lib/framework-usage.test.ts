import assert from "node:assert/strict";
import test from "node:test";
import { isTerminalFrameworkStatus, totalFrameworkTokens } from "./framework-usage.ts";

test("ARTEX total counters produce the shared ledger total", () => {
  assert.equal(totalFrameworkTokens({
    total: {
      input_tokens: 9_934_187,
      output_tokens: 346_355,
      cache_read_tokens: 8_134_400,
      cache_write_tokens: 0,
    },
  }), 10_280_542);
});

test("direct and explicit token totals are supported", () => {
  assert.equal(totalFrameworkTokens({ input_tokens: 12, output_tokens: 3 }), 15);
  assert.equal(totalFrameworkTokens({ total_tokens: 21, input_tokens: 12 }), 21);
  assert.equal(totalFrameworkTokens({}), undefined);
});

test("timed out and interrupted framework tasks are terminal", () => {
  assert.equal(isTerminalFrameworkStatus("timed_out"), true);
  assert.equal(isTerminalFrameworkStatus("interrupted"), true);
  assert.equal(isTerminalFrameworkStatus("budget_exceeded"), true);
  assert.equal(isTerminalFrameworkStatus("paused"), false);
});
