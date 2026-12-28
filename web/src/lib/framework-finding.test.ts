import test from "node:test";
import assert from "node:assert/strict";
import { findingDisplayTitle } from "./framework-finding.ts";

test("findingDisplayTitle prefers explicit titles and falls back to ARTEX vulnclass", () => {
  assert.equal(findingDisplayTitle({ name: "Explicit title", vulnclass: "ignored" }), "Explicit title");
  assert.equal(
    findingDisplayTitle({ vulnclass: "rate-limit bypass / quota keyed on raw path" }),
    "rate-limit bypass / quota keyed on raw path",
  );
  assert.equal(
    findingDisplayTitle({ vulnclass: "security_misconfiguration_third_party_script_csp" }),
    "Security misconfiguration third party script csp",
  );
  assert.equal(findingDisplayTitle({ vuln_class: "information_disclosure" }), "Information disclosure");
  assert.equal(
    findingDisplayTitle({ summary: "First sentence explains the issue. More detail follows." }),
    "First sentence explains the issue.",
  );
  assert.equal(findingDisplayTitle({}), "Finding");
});
