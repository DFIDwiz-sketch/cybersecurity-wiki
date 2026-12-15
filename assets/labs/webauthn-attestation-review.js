"use strict";

// Fictional normalized registration records. This does not implement WebAuthn.
const baseline = {
  scope: "workforce-lab", policy: "managed", ceremony: "passed",
  statement: "chain-valid", metadata: "approved"
};

const attempts = [
  { ...baseline, id: "R01", expected: "registered-attested" },
  { ...baseline, id: "R02", policy: "public", statement: "none",
    metadata: "not-used", expected: "registered-without-provenance" },
  { ...baseline, id: "R03", statement: "self-valid",
    metadata: "not-used", expected: "denied-provenance-required" },
  { ...baseline, id: "R04", statement: "untrusted", metadata: "not-used",
    expected: "denied-untrusted-statement" },
  { ...baseline, id: "R05", metadata: "stale", expected: "defer-for-metadata" },
  { ...baseline, id: "R06", metadata: "compromise-in-scope",
    expected: "denied-status-policy" },
  { ...baseline, id: "R07", ceremony: "failed-origin", expected: "denied-ceremony" },
  { ...baseline, id: "R08", expected: "eligible-commit-unconfirmed" }
];

const bindings = [
  { scope: "workforce-lab", id: "R01", outcome: "committed" },
  { scope: "workforce-lab", id: "R02", outcome: "committed" },
  { scope: "other-lab", id: "R08", outcome: "committed" }
];

function review(attempt, bindingLog) {
  if (attempt.ceremony !== "passed") return "denied-ceremony";

  const independentStatement = attempt.statement === "chain-valid";
  const noProvenance = ["none", "self-valid"].includes(attempt.statement);
  if (!independentStatement && !noProvenance) return "denied-untrusted-statement";
  if (attempt.policy === "managed" && !independentStatement) {
    return "denied-provenance-required";
  }
  if (independentStatement) {
    if (attempt.metadata === "compromise-in-scope") return "denied-status-policy";
    if (attempt.metadata !== "approved") return "defer-for-metadata";
  }

  const committed = bindingLog.some(record =>
    record.scope === attempt.scope && record.id === attempt.id &&
    record.outcome === "committed"
  );
  if (!committed) return "eligible-commit-unconfirmed";
  return independentStatement ? "registered-attested" : "registered-without-provenance";
}

for (const attempt of attempts) {
  const result = review(attempt, bindings);
  if (result !== attempt.expected) {
    throw new Error(attempt.id + ": expected " + attempt.expected + ", got " + result);
  }
  console.log(attempt.id + " " + result);
}
console.log("Passed " + attempts.length + " fictional enrollment cases.");
