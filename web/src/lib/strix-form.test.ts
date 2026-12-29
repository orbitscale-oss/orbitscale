import test from "node:test";
import assert from "node:assert/strict";
import { compactWorkspaceFiles, optionalInteger, optionalNumber, splitLines, splitList } from "./strix-form.ts";

test("splitList and splitLines dedupe and ignore comments", () => {
  assert.deepEqual(splitList("idor, xss\nidor, api"), ["idor", "xss", "api"]);
  assert.deepEqual(splitLines("# comment\nhttps://example.test\n\nhttps://api.example.test\nhttps://example.test"), [
    "https://example.test",
    "https://api.example.test",
  ]);
});

test("optional numeric helpers preserve optional unlimited semantics", () => {
  assert.equal(optionalNumber(""), undefined);
  assert.equal(optionalNumber("0"), 0);
  assert.equal(optionalInteger("100001"), 100001);
  assert.throws(() => optionalInteger("1.5"));
  assert.throws(() => optionalNumber("nope"));
});

test("compactWorkspaceFiles drops empty paths and retains large contents", () => {
  const content = "x".repeat(3 * 1024 * 1024);
  const files = compactWorkspaceFiles([
    { path: " specs/openapi.yaml ", content },
    { path: "  ", content: "ignored" },
  ]);
  assert.equal(files.length, 1);
  assert.equal(files[0].path, "specs/openapi.yaml");
  assert.equal(files[0].content.length, content.length);
});
