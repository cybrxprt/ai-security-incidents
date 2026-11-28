import fs from "node:fs";
import path from "node:path";

const VALID_CATEGORIES = new Set(["llm", "rag", "mcp", "infra"]);
const VALID_SEVERITIES = new Set(["critical", "high", "medium", "low"]);
const ID_RE = /^AISEC-\d{4}-\d{3}$/;
const OWASP_RE = /^LLM(0[1-9]|10)\b/;
const ATLAS_RE = /^AML\.T\d{4}(\.\d{3})?$/;

export function validateIncidentRecord(rec, fileName = "record.json") {
  const errors = [];
  if (!rec || typeof rec !== "object") {
    return [`${fileName}: must be a JSON object`];
  }
  const req = [
    "id",
    "title",
    "year",
    "category",
    "owasp",
    "atlas",
    "severity",
    "affectedSurface",
    "summary",
    "rootCause",
    "defenses",
  ];
  for (const field of req) {
    if (rec[field] === undefined || rec[field] === null || rec[field] === "") {
      errors.push(`${fileName}: missing required field '${field}'`);
    }
  }
  if (rec.id && !ID_RE.test(rec.id)) errors.push(`${fileName}: invalid id '${rec.id}' (expected AISEC-YYYY-NNN)`);
  if (!Number.isInteger(rec.year) || rec.year < 2020 || rec.year > 2030) {
    errors.push(`${fileName}: year must be integer 2020..2030`);
  }
  if (rec.category && !VALID_CATEGORIES.has(rec.category)) {
    errors.push(`${fileName}: invalid category '${rec.category}'`);
  }
  if (rec.severity && !VALID_SEVERITIES.has(rec.severity)) {
    errors.push(`${fileName}: invalid severity '${rec.severity}'`);
  }
  if (rec.owasp && !OWASP_RE.test(rec.owasp)) {
    errors.push(`${fileName}: owasp must start with LLM01..LLM10`);
  }
  if (rec.atlas && !ATLAS_RE.test(rec.atlas)) {
    errors.push(`${fileName}: atlas must match AML.TXXXX`);
  }
  if (!Array.isArray(rec.defenses) || rec.defenses.length === 0) {
    errors.push(`${fileName}: defenses must be a non-empty array`);
  }
  return errors;
}

export function loadAllIncidents(rootDir) {
  const dir = path.join(rootDir, "incidents");
  if (!fs.existsSync(dir)) throw new Error(`Incidents directory missing: ${dir}`);
  const files = fs
    .readdirSync(dir)
    .filter((f) => f.endsWith(".json"))
    .sort();

  const records = [];
  const errors = [];
  const seenIds = new Set();

  for (const f of files) {
    const full = path.join(dir, f);
    try {
      const rec = JSON.parse(fs.readFileSync(full, "utf8"));
      const errs = validateIncidentRecord(rec, f);
      errors.push(...errs);
      if (rec.id) {
        if (seenIds.has(rec.id)) errors.push(`${f}: duplicate incident id '${rec.id}'`);
        seenIds.add(rec.id);
      }
      records.push(rec);
    } catch (err) {
      errors.push(`${f}: invalid JSON (${err.message})`);
    }
  }

  return { records, errors };
}

export function queryIncidents(records, filters = {}) {
  return records.filter((r) => {
    if (filters.owasp && !r.owasp.toLowerCase().includes(filters.owasp.toLowerCase())) return false;
    if (filters.atlas && r.atlas.toLowerCase() !== filters.atlas.toLowerCase()) return false;
    if (filters.category && r.category.toLowerCase() !== filters.category.toLowerCase()) return false;
    if (filters.severity && r.severity.toLowerCase() !== filters.severity.toLowerCase()) return false;
    if (filters.search) {
      const q = filters.search.toLowerCase();
      const hay = `${r.id} ${r.title} ${r.summary} ${r.rootCause} ${r.affectedSurface}`.toLowerCase();
      if (!hay.includes(q)) return false;
    }
    return true;
  });
}

export function computeStats(records) {
  const countBy = (key) => {
    const out = {};
    for (const r of records) {
      const val = String(r[key]);
      out[val] = (out[val] || 0) + 1;
    }
    return out;
  };
  return {
    total: records.length,
    byCategory: countBy("category"),
    bySeverity: countBy("severity"),
    byOwasp: countBy("owasp"),
  };
}
