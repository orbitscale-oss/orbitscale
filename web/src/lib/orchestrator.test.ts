import test from "node:test";
import assert from "node:assert/strict";
import {
  humanizeOrchestratorValue,
  inferRepoNameFromURL,
  normalizeRepositoryOptions,
  orchestratorFrameworkLabel,
  orchestratorRunSummaryNumber,
  orchestratorRunTone,
  orchestratorStageLabel,
  orchestratorValidationTone,
  orchestratorVerdictTone,
} from "./orchestrator.ts";

test("orchestrator status tones map terminal and active states", () => {
  assert.equal(orchestratorRunTone("completed"), "success");
  assert.equal(orchestratorRunTone("running"), "warning");
  assert.equal(orchestratorRunTone("failed"), "danger");
  assert.equal(orchestratorRunTone("cancelled"), "neutral");
  assert.equal(orchestratorValidationTone("confirmed"), "success");
  assert.equal(orchestratorValidationTone("needs_review"), "warning");
  assert.equal(orchestratorVerdictTone("inconclusive"), "danger");
});

test("orchestrator labels and summary values are presentation-safe", () => {
  assert.equal(orchestratorStageLabel("validate"), "Live validation");
  assert.equal(orchestratorStageLabel("custom_stage"), "custom stage");
  assert.equal(orchestratorFrameworkLabel("deepsec"), "DeepSec");
  assert.equal(humanizeOrchestratorValue("needs_review"), "needs review");
  assert.equal(orchestratorRunSummaryNumber({ summary: { leads: 7 } }, "leads"), 7);
  assert.equal(orchestratorRunSummaryNumber({}, "leads"), 0);
});

test("normalizeRepositoryOptions prefers repo names over UUIDs and disambiguates duplicates", () => {
  const opts = normalizeRepositoryOptions([
    { id: "11111111-aaaa-bbbb-cccc-111111111111", project_id: "proj-aaaa1111", name: "unbound" },
    { id: "22222222-aaaa-bbbb-cccc-222222222222", project_id: "proj-bbbb2222", name: "churn" },
    { id: "33333333-aaaa-bbbb-cccc-333333333333", project_id: "proj-cccc3333", name: "unbound" },
    "plain-repo",
  ]);
  assert.deepEqual(opts, [
    { value: "proj-aaaa1111", label: "unbound (proj-aaa)" },
    { value: "proj-bbbb2222", label: "churn" },
    { value: "proj-cccc3333", label: "unbound (proj-ccc)" },
    { value: "plain-repo", label: "plain-repo" },
  ]);
  assert.equal(inferRepoNameFromURL("https://github.com/NLnetLabs/unbound.git"), "unbound");
  assert.equal(inferRepoNameFromURL("git@github.com:orbitscale-oss/churn.git"), "churn");
});
