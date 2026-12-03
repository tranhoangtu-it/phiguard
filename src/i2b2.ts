import { deriveShiftDays, shiftIsoDate } from "./date-shift.js";
import { getLineAndColumn, maskPhiValue, scanAndDeidentifyText } from "./detectors.js";
import type {
  DeidentifyMode,
  JurisdictionProfile,
  PhiCategory,
  PhiFinding,
  Severity,
} from "./types.js";
import type { TokenVault } from "./vault.js";

export interface I2b2ProcessOptions {
  subjectId?: string;
  shiftDays?: number;
  referenceYear?: number;
  capAgeOver89?: boolean;
}

interface I2b2Context {
  source: string;
  profile: JurisdictionProfile;
  mode: DeidentifyMode;
  vault: TokenVault;
  shiftDays: number;
  referenceYear: number;
  capAgeOver89: boolean;
  findings: PhiFinding[];
  sensitiveTokens: Set<string>;
}

const REG_REF = "HIPAA §164.514(b) / i2b2 Patient Data Object (PDO) XML Standard";

function isAlreadyMasked(value: string): boolean {
  const trimmed = value.trim();
  if (!trimmed) return true;
  if (/^90\+$/.test(trimmed)) return true;
  if (/^(?:1900-01-01|19000101|1900)$/.test(trimmed)) return true;
  return /^\[(?:REDACTED(?:_[A-Z0-9_]+)?|[A-Z_]+_[A-Za-z0-9]+)\]$/.test(trimmed);
}

function addI2b2Finding(
  ctx: I2b2Context,
  offset: number,
  params: {
    ruleId: string;
    ruleName: string;
    category: PhiCategory;
    severity: Severity;
    value: string;
    replacement: string;
    fieldPath?: string;
  },
): void {
  const clean = params.value.trim();
  if (!clean) return;
  const { line, column } = getLineAndColumn(ctx.source, Math.max(0, offset));
  ctx.findings.push({
    ruleId: params.ruleId,
    ruleName: params.ruleName,
    category: params.category,
    severity: params.severity,
    regulationRef: REG_REF,
    line,
    column,
    start: Math.max(0, offset),
    end: Math.max(0, offset) + clean.length,
    maskedValue: maskPhiValue(clean),
    replacement: params.replacement,
    ...(params.fieldPath ? { fieldPath: params.fieldPath } : {}),
  });
}

function escapeRegExp(s: string): string {
  return s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function recordSensitiveToken(ctx: I2b2Context, value: string, splitWords = true): void {
  const trimmed = value.trim();
  if (!trimmed || trimmed.length < 3 || isAlreadyMasked(trimmed)) return;
  ctx.sensitiveTokens.add(trimmed);
  if (!splitWords) return;
  for (const part of trimmed.split(/[\s,;()]+/)) {
    const clean = part.trim();
    if (
      clean.length >= 4 &&
      /[A-Za-z]/.test(clean) &&
      !/^(?:dr|mr|ms|mrs|prof|clinic|center|hospital|institute|general|floor)$/i.test(clean)
    ) {
      ctx.sensitiveTokens.add(clean);
    }
  }
}

function transformPhiToken(
  ctx: I2b2Context,
  offset: number,
  rawValue: string,
  category: PhiCategory,
  severity: Severity,
  ruleId: string,
  ruleName: string,
  fieldPath: string,
): string {
  const trimmed = rawValue.trim();
  if (!trimmed || isAlreadyMasked(trimmed)) return rawValue;
  recordSensitiveToken(
    ctx,
    trimmed,
    category === "PATIENT_NAME" || category === "PRACTITIONER_NAME",
  );
  const replacement = ctx.vault.getToken(category, trimmed, ctx.mode);
  addI2b2Finding(ctx, offset, {
    ruleId,
    ruleName,
    category,
    severity,
    value: trimmed,
    replacement,
    fieldPath,
  });
  return rawValue.replace(trimmed, replacement);
}

function transformI2b2DateValue(
  ctx: I2b2Context,
  offset: number,
  rawValue: string,
  isBirthDate: boolean,
  fieldPath: string,
): string {
  const trimmed = rawValue.trim();
  if (!trimmed || isAlreadyMasked(trimmed)) return rawValue;
  const shiftCfg = {
    shiftDays: ctx.shiftDays,
    referenceYear: ctx.referenceYear,
    capAgeOver89: ctx.capAgeOver89,
  };
  const isoMatch = trimmed.match(/^(\d{4})-(\d{2})-(\d{2})(.*)$/);
  let replacement: string;
  if (isoMatch) {
    if (ctx.mode === "date-shift") {
      replacement = `${shiftIsoDate(`${isoMatch[1]}-${isoMatch[2]}-${isoMatch[3]}`, shiftCfg, isBirthDate)}${isoMatch[4]}`;
    } else if (isBirthDate) {
      replacement = "1900-01-01";
    } else {
      replacement = ctx.vault.getToken("DATE", trimmed, ctx.mode);
    }
  } else {
    replacement = isBirthDate ? "1900-01-01" : ctx.vault.getToken("DATE", trimmed, ctx.mode);
  }
  addI2b2Finding(ctx, offset, {
    ruleId: isBirthDate ? "i2b2-birth-date" : "i2b2-event-date",
    ruleName: isBirthDate ? "i2b2 Birth Date" : "i2b2 Clinical Date",
    category: isBirthDate ? "DOB" : "DATE",
    severity: isBirthDate ? "critical" : "high",
    value: trimmed,
    replacement,
    fieldPath,
  });
  return rawValue.replace(trimmed, replacement);
}

function transformAgeParam(ctx: I2b2Context, offset: number, rawValue: string): string {
  const trimmed = rawValue.trim();
  const num = Number(trimmed);
  if (!Number.isFinite(num) || num <= 89 || !ctx.capAgeOver89) return rawValue;
  const replacement = "90+";
  addI2b2Finding(ctx, offset, {
    ruleId: "i2b2-age-over-89",
    ruleName: "HIPAA Safe Harbor Age > 89 Cap",
    category: "DOB",
    severity: "high",
    value: trimmed,
    replacement,
    fieldPath: "param[@column=age_in_years_num]",
  });
  return rawValue.replace(trimmed, replacement);
}

function scrubCrossFieldTokens(
  ctx: I2b2Context,
  text: string,
  baseOffset: number,
  tagHint: string,
): string {
  const scanned = scanAndDeidentifyText(text, {
    profile: ctx.profile,
    mode: ctx.mode,
    vault: ctx.vault,
    shiftDays: ctx.shiftDays,
    referenceYear: ctx.referenceYear,
    capAgeOver89: ctx.capAgeOver89,
  });
  let updated = scanned.output;
  for (const f of scanned.findings) {
    addI2b2Finding(ctx, baseOffset + f.start, {
      ruleId: `i2b2-${f.ruleId}`,
      ruleName: `i2b2 ${f.ruleName}`,
      category: f.category,
      severity: f.severity,
      value: text.slice(f.start, f.end),
      replacement: f.replacement ?? "[REDACTED]",
      fieldPath: tagHint,
    });
  }
  const sortedTokens = [...ctx.sensitiveTokens]
    .filter((tok) => tok.length >= 3 && !isAlreadyMasked(tok))
    .sort((a, b) => b.length - a.length);
  for (const tok of sortedTokens) {
    const re = new RegExp(`(?<![A-Za-z0-9_-])${escapeRegExp(tok)}(?![A-Za-z0-9_-])`, "gi");
    updated = updated.replace(re, (matched, matchOffset: number) => {
      if (isAlreadyMasked(matched)) return matched;
      const rep = ctx.vault.getToken("PATIENT_NAME", matched, ctx.mode);
      addI2b2Finding(ctx, baseOffset + matchOffset, {
        ruleId: "i2b2-cross-field-leak",
        ruleName: "i2b2 Cross-Field PII Propagation",
        category: "PATIENT_NAME",
        severity: "high",
        value: matched,
        replacement: rep,
        fieldPath: tagHint,
      });
      return rep;
    });
  }
  return updated;
}

/**
 * Detects whether text represents an i2b2 Patient Data Object (PDO) XML payload.
 */
export function isI2b2PdoXml(text: string): boolean {
  const hasRoot = /<(?:[a-zA-Z0-9_-]+:)?patient_data\b/i.test(text);
  const hasSet =
    /<(?:[a-zA-Z0-9_-]+:)?(?:patient_set|observation_set|pid_set|event_set|visit_set)\b/i.test(
      text,
    );
  return hasRoot && hasSet;
}

const HARVEST_TAG_RE =
  /<([a-zA-Z0-9_-]+:)?(patient_id|patient_ide|encounter_ide|event_id|observer_cd|name_char|location_cd)\b([^>]*)>([^<]+)<\/\1?\2>/gi;

const PARAM_COLUMN_RE =
  /<([a-zA-Z0-9_-]+:)?param\b([^>]*\bcolumn=["']([^"']+)["'][^>]*)>([^<]+)<\/\1?param>/gi;

const SIMPLE_ELEMENT_RE =
  /<([a-zA-Z0-9_-]+:)?(patient_id|patient_ide|encounter_ide|event_id|observer_cd|name_char|location_cd|start_date|end_date|update_date|download_date|import_date|observation_blob|tval_char)\b([^>]*)>([\s\S]*?)<\/\1?\2>/gi;

/**
 * De-identifies i2b2 Patient Data Object (PDO) XML clinical data warehouse exports while preserving LOINC/ICD10 concept_cd & numeric lab results.
 */
export function processI2b2PdoXml(
  input: string,
  profile: JurisdictionProfile,
  mode: DeidentifyMode,
  secret: string | undefined,
  vault: TokenVault,
  options: I2b2ProcessOptions = {},
): { output: string; findings: PhiFinding[] } {
  const referenceYear = options.referenceYear ?? new Date().getUTCFullYear();
  const capAgeOver89 = options.capAgeOver89 ?? true;
  const subjectId = options.subjectId ?? "i2b2-subject";
  const shiftDays =
    options.shiftDays ?? deriveShiftDays(secret ?? "phiguard-default-secret", subjectId);

  if (mode === "date-shift") {
    vault.recordDateShift(subjectId, shiftDays);
  }

  const ctx: I2b2Context = {
    source: input,
    profile,
    mode,
    vault,
    shiftDays,
    referenceYear,
    capAgeOver89,
    findings: [],
    sensitiveTokens: new Set<string>(),
  };

  // Pass 1: Harvest direct patient/visit/provider tokens for cross-field blob scrubbing.
  for (const match of input.matchAll(HARVEST_TAG_RE)) {
    const tag = (match[2] ?? "").toLowerCase();
    const val = match[4]?.trim();
    if (val) {
      recordSensitiveToken(ctx, val, tag === "name_char");
    }
  }
  for (const match of input.matchAll(PARAM_COLUMN_RE)) {
    const col = (match[3] ?? "").toLowerCase();
    const val = (match[4] ?? "").trim();
    if (
      val &&
      (col.includes("name") || col.includes("mrn") || col === "zip_cd" || col === "phone")
    ) {
      recordSensitiveToken(ctx, val, col.includes("name"));
    }
  }

  // Pass 2: Scrub <param column="..."> demographic elements cleanly.
  let out = input.replace(
    PARAM_COLUMN_RE,
    (
      _full,
      nsRaw: string | undefined,
      attrsRaw: string | undefined,
      colRaw: string | undefined,
      innerRaw: string | undefined,
      offset: number,
    ) => {
      const ns = nsRaw ?? "";
      const attrs = attrsRaw ?? "";
      const columnName = colRaw ?? "";
      const inner = innerRaw ?? "";
      const col = columnName.toLowerCase();
      let newInner = inner;
      if (col === "birth_date" || col === "dob" || col === "death_date") {
        newInner = transformI2b2DateValue(
          ctx,
          offset,
          inner,
          col !== "death_date",
          `param[@column=${col}]`,
        );
      } else if (col === "age_in_years_num" || col === "age") {
        newInner = transformAgeParam(ctx, offset, inner);
      } else if (col === "zip_cd" || col === "postal_code") {
        newInner = transformPhiToken(
          ctx,
          offset,
          inner,
          "ZIP_POSTAL",
          "high",
          "i2b2-param-zip",
          "i2b2 Patient ZIP",
          "param[@column=zip_cd]",
        );
      } else if (
        col.includes("name") ||
        col.includes("mrn") ||
        col.includes("ssn") ||
        col.includes("phone") ||
        col.includes("email") ||
        col.includes("address")
      ) {
        newInner = transformPhiToken(
          ctx,
          offset,
          inner,
          col.includes("ssn") ? "SSN" : col.includes("mrn") ? "MRN" : "PATIENT_NAME",
          "critical",
          `i2b2-param-${col}`,
          `i2b2 Sensitive Param (${col})`,
          `param[@column=${col}]`,
        );
      }
      return `<${ns}param${attrs}>${newInner}</${ns}param>`;
    },
  );

  // Pass 3: Scrub identifiers, dates, observers, locations & observation_blob narrative text.
  out = out.replace(
    SIMPLE_ELEMENT_RE,
    (
      _full,
      nsRaw: string | undefined,
      tagRaw: string | undefined,
      attrsRaw: string | undefined,
      innerRaw: string | undefined,
      offset: number,
    ) => {
      const ns = nsRaw ?? "";
      const tag = tagRaw ?? "";
      const attrs = attrsRaw ?? "";
      const inner = innerRaw ?? "";
      const lowerTag = tag.toLowerCase();
      let newInner = inner;
      if (lowerTag === "patient_id" || lowerTag === "patient_ide") {
        newInner = transformPhiToken(
          ctx,
          offset,
          inner,
          "MRN",
          "critical",
          `i2b2-${lowerTag}`,
          `i2b2 Patient Identifier (${lowerTag})`,
          lowerTag,
        );
      } else if (lowerTag === "encounter_ide" || lowerTag === "event_id") {
        newInner = transformPhiToken(
          ctx,
          offset,
          inner,
          "ACCOUNT",
          "high",
          `i2b2-${lowerTag}`,
          `i2b2 Encounter Identifier (${lowerTag})`,
          lowerTag,
        );
      } else if (lowerTag === "observer_cd" || lowerTag === "name_char") {
        newInner = transformPhiToken(
          ctx,
          offset,
          inner,
          "PRACTITIONER_NAME",
          "high",
          `i2b2-${lowerTag}`,
          `i2b2 Observer Identifier (${lowerTag})`,
          lowerTag,
        );
      } else if (lowerTag === "location_cd") {
        newInner = transformPhiToken(
          ctx,
          offset,
          inner,
          "FACILITY_NAME",
          "medium",
          "i2b2-location-cd",
          "i2b2 Facility Location Code",
          "location_cd",
        );
      } else if (lowerTag.endsWith("_date")) {
        newInner = transformI2b2DateValue(ctx, offset, inner, false, lowerTag);
      } else if (lowerTag === "observation_blob" || lowerTag === "tval_char") {
        newInner = scrubCrossFieldTokens(ctx, inner, offset, lowerTag);
      }
      return `<${ns}${tag}${attrs}>${newInner}</${ns}${tag}>`;
    },
  );

  return { output: out, findings: ctx.findings };
}

export const SAMPLE_I2B2_PDO_XML = `<?xml version="1.0" encoding="UTF-8"?>
<pdo:patient_data xmlns:pdo="http://www.i2b2.org/xsd/hive/pdo/1.1/">
  <patient_set>
    <patient>
      <patient_id source="HOSP_MAIN">MRN-9928471</patient_id>
      <param column="birth_date">1932-04-19</param>
      <param column="age_in_years_num">94</param>
      <param column="sex_cd">F</param>
      <param column="zip_cd">02115</param>
      <param column="patient_name">Vance, Elena</param>
    </patient>
  </patient_set>
  <visit_set>
    <event>
      <event_id source="HOSP_MAIN">ENC-88412</event_id>
      <patient_id source="HOSP_MAIN">MRN-9928471</patient_id>
      <start_date>2025-03-14T09:15:00Z</start_date>
      <end_date>2025-03-16T14:30:00Z</end_date>
      <location_cd>Mass General Brigham Floor 7</location_cd>
    </event>
  </visit_set>
  <observer_set>
    <observer>
      <observer_cd>NPI:1457392810</observer_cd>
      <name_char>Dr. Marcus Bell</name_char>
    </observer>
  </observer_set>
  <observation_set>
    <observation>
      <event_id source="HOSP_MAIN">ENC-88412</event_id>
      <patient_id source="HOSP_MAIN">MRN-9928471</patient_id>
      <concept_cd>LOINC:2339-0</concept_cd>
      <observer_cd>NPI:1457392810</observer_cd>
      <start_date>2025-03-14T10:00:00Z</start_date>
      <valuetype_cd>N</valuetype_cd>
      <nval_num>118.4</nval_num>
      <units_cd>mg/dL</units_cd>
      <observation_blob>Elena Vance (MRN-9928471) seen by Dr. Marcus Bell during encounter ENC-88412; glucose 118.4 mg/dL stable.</observation_blob>
    </observation>
  </observation_set>
</pdo:patient_data>
`;
