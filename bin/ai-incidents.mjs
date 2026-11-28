#!/usr/bin/env node
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { computeStats, loadAllIncidents, queryIncidents } from "../src/validator.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, "..");
const pkg = JSON.parse(fs.readFileSync(path.join(ROOT, "package.json"), "utf8"));

function printHelp() {
  console.log(`ai-incidents v${pkg.version} (cybrxprt)
Validate, query, and build the cybrxprt AI Security Incidents dataset.

Usage:
  ai-incidents validate
  ai-incidents build
  ai-incidents stats [--format table|json]
  ai-incidents query [--owasp LLM01] [--atlas AML.T0051] [--category llm|rag|mcp|infra] [--search term] [--format table|json]
`);
}

function parseFlags(args) {
  const opts = { format: "table" };
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (a === "--owasp" && args[i + 1]) opts.owasp = args[++i];
    else if (a === "--atlas" && args[i + 1]) opts.atlas = args[++i];
    else if (a === "--category" && args[i + 1]) opts.category = args[++i];
    else if (a === "--severity" && args[i + 1]) opts.severity = args[++i];
    else if (a === "--search" && args[i + 1]) opts.search = args[++i];
    else if (a === "--format" && args[i + 1]) opts.format = args[++i];
  }
  return opts;
}

const args = process.argv.slice(2);
const sub = args[0];

if (!sub || sub === "-h" || sub === "--help") {
  printHelp();
  process.exit(0);
}

const { records, errors } = loadAllIncidents(ROOT);

if (sub === "validate") {
  if (errors.length > 0) {
    console.error("Validation failed:");
    for (const e of errors) console.error(`  - ${e}`);
    process.exit(1);
  }
  console.log(`PASS: ${records.length} AI security incident records validated cleanly.`);
  process.exit(0);
}

if (sub === "build") {
  if (errors.length > 0) {
    console.error("Cannot build dataset due to validation errors:", errors);
    process.exit(1);
  }
  const outDir = path.join(ROOT, "data");
  fs.mkdirSync(outDir, { recursive: true });
  const payload = {
    dataset: "cybrxprt-ai-security-incidents",
    version: pkg.version,
    count: records.length,
    incidents: records,
  };
  fs.writeFileSync(path.join(outDir, "incidents.json"), JSON.stringify(payload, null, 2) + "\n", "utf8");
  console.log(`Built data/incidents.json with ${records.length} validated records.`);
  process.exit(0);
}

const flags = parseFlags(args.slice(1));

if (sub === "stats") {
  const st = computeStats(records);
  if (flags.format === "json") {
    console.log(JSON.stringify(st, null, 2));
  } else {
    console.log(`cybrxprt AI Security Incidents: ${st.total} total`);
    console.log("By Category:", JSON.stringify(st.byCategory));
    console.log("By Severity:", JSON.stringify(st.bySeverity));
    console.log("By OWASP:", JSON.stringify(st.byOwasp));
  }
  process.exit(0);
}

if (sub === "query") {
  const matched = queryIncidents(records, flags);
  if (flags.format === "json") {
    console.log(JSON.stringify(matched, null, 2));
  } else {
    console.log(`Matched ${matched.length} of ${records.length} incidents:`);
    for (const r of matched) {
      console.log(`- [${r.severity.toUpperCase()}] ${r.id} (${r.year}) ${r.title} | ${r.owasp} | ${r.atlas}`);
    }
  }
  process.exit(0);
}

console.error(`Unknown subcommand: ${sub}`);
printHelp();
process.exit(2);
