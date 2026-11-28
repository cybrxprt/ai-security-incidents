import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { execFileSync } from "node:child_process";
import { computeStats, loadAllIncidents, queryIncidents, validateIncidentRecord } from "../src/validator.mjs";

const ROOT = path.resolve(import.meta.dirname, "..");

test("all 15 incident records pass schema and uniqueness checks", () => {
  const { records, errors } = loadAllIncidents(ROOT);
  assert.deepEqual(errors, []);
  assert.equal(records.length, 15);
});

test("validator rejects malformed incident records", () => {
  const errs = validateIncidentRecord({ id: "BAD", year: 2010, defenses: [] }, "bad.json");
  assert.ok(errs.length >= 4);
});

test("queryIncidents filters by category, OWASP ID, and search term", () => {
  const { records } = loadAllIncidents(ROOT);
  const mcp = queryIncidents(records, { category: "mcp" });
  assert.equal(mcp.length, 3);
  const llm01 = queryIncidents(records, { owasp: "LLM01" });
  assert.ok(llm01.length >= 4);
  const redis = queryIncidents(records, { search: "Redis" });
  assert.equal(redis.length, 1);
});

test("compiled data/incidents.json matches validated records and CLI works", () => {
  const bin = path.join(ROOT, "bin/ai-incidents.mjs");
  execFileSync("node", [bin, "validate"]);
  const statsOut = execFileSync("node", [bin, "stats", "--format", "json"], { encoding: "utf8" });
  const parsedStats = JSON.parse(statsOut);
  assert.equal(parsedStats.total, 15);

  const built = JSON.parse(fs.readFileSync(path.join(ROOT, "data/incidents.json"), "utf8"));
  assert.equal(built.count, 15);
  assert.equal(built.incidents.length, 15);
  assert.equal(computeStats(built.incidents).total, 15);
});
