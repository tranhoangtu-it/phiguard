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

export interface RedcapProcessOptions {
  subjectId?: string;
  shiftDays?: number;
  referenceYear?: number;
  capAgeOver89?: boolean;
}

type RedcapFieldRole =
  | "record-id"
  | "mrn"
  | "ssn"
  | "person-name"
  | "email"
  | "phone"
  | "address"
  | "postal"
  | "birth-date"
  | "clinical-date"
  | "age"
  | "free-text"
  | "preserve";

interface PropagatedReplacement {
  raw: string;
  replacement: string;
}

interface RedcapContext {
  sourceText: string;
  profile: JurisdictionProfile;
  mode: DeidentifyMode;
  secret: string;
  defaultShiftDays: number;
  referenceYear: number;
  capAgeOver89: boolean;
  vault: TokenVault;
  findings: PhiFinding[];
  knownBySubject: Map<string, PropagatedReplacement[]>;
}

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function isAlreadyRedactedValue(value: string): boolean {
  const trimmed = value.trim();
  return !trimmed || /^\[[A-Z0-9_]+\](?:\.[A-Za-z0-9.]+)?$/.test(trimmed);
}

function isRedactedDateValue(value: string): boolean {
  const trimmed = value.trim();
  return (
    isAlreadyRedactedValue(trimmed) ||
    /^\d{4}$/.test(trimmed) ||
    /^1900-01-01(?:T00:00:00Z)?$/.test(trimmed)
  );
}

function locateJsonTokenOffset(
  sourceText: string,
  rawValue: string,
): { start: number; end: number } {
  const quoted = JSON.stringify(rawValue);
  const qIdx = sourceText.indexOf(quoted);
  if (qIdx !== -1) {
    return { start: qIdx, end: qIdx + quoted.length };
  }
  const rawIdx = sourceText.indexOf(rawValue);
  if (rawIdx !== -1) {
    return { start: rawIdx, end: rawIdx + rawValue.length };
  }
  return { start: 0, end: 0 };
}

function pushFinding(
  ctx: RedcapContext,
  opts: {
    ruleId: string;
    ruleName: string;
    category: PhiCategory;
    severity: Severity;
    rawValue: string;
    replacement: string;
    fieldPath: string;
  },
): void {
  const { start, end } = locateJsonTokenOffset(ctx.sourceText, opts.rawValue);
  const { line, column } = getLineAndColumn(ctx.sourceText, start);
  ctx.findings.push({
    ruleId: opts.ruleId,
    ruleName: opts.ruleName,
    category: opts.category,
    severity: opts.severity,
    regulationRef: "HIPAA §164.514(b)(2) · REDCap Clinical Export",
    line,
    column,
    start,
    end,
    maskedValue: maskPhiValue(opts.rawValue),
    replacement: opts.replacement,
    fieldPath: opts.fieldPath,
  });
}

function classifyRedcapField(rawField: string): RedcapFieldRole {
  const field = rawField.trim().toLowerCase();
  if (
    !field ||
    field === "redcap_event_name" ||
    field === "redcap_repeat_instrument" ||
    field === "redcap_repeat_instance" ||
    field === "redcap_data_access_group" ||
    field === "redcap_survey_identifier" ||
    field.endsWith("_complete")
  ) {
    return "preserve";
  }
  if (field === "record_id" || field === "record" || field === "participant_id") {
    return "record-id";
  }
  if (field === "mrn" || field === "patient_id" || field === "subject_id" || field === "chart_id") {
    return "mrn";
  }
  if (field === "ssn" || field === "social_security_number") {
    return "ssn";
  }
  if (
    field === "first_name" ||
    field === "last_name" ||
    field === "full_name" ||
    field === "patient_name" ||
    field === "participant_name" ||
    field === "investigator_name" ||
    field === "coordinator_name" ||
    field === "clinician_name" ||
    field === "name"
  ) {
    return "person-name";
  }
  if (field.includes("email")) {
    return "email";
  }
  if (field.includes("phone") || field === "tel" || field === "mobile") {
    return "phone";
  }
  if (field === "zip" || field === "zipcode" || field === "postal_code" || field === "postcode") {
    return "postal";
  }
  if (field === "address" || field === "street" || field === "street_address" || field === "city") {
    return "address";
  }
  if (
    field === "dob" ||
    field === "birth_date" ||
    field === "date_of_birth" ||
    field === "brthdtc"
  ) {
    return "birth-date";
  }
  if (
    field === "date" ||
    field.endsWith("_date") ||
    field.endsWith("_dt") ||
    field.endsWith("_dtc") ||
    field.startsWith("date_")
  ) {
    return "clinical-date";
  }
  if (field === "age" || field === "age_years" || field === "patient_age") {
    return "age";
  }
  if (
    field.includes("note") ||
    field.includes("comment") ||
    field.includes("narrative") ||
    field === "clinical_summary" ||
    field === "remarks"
  ) {
    return "free-text";
  }
  return "preserve";
}

function transformTokenField(
  value: unknown,
  fieldPath: string,
  category: PhiCategory,
  ruleId: string,
  ruleName: string,
  ctx: RedcapContext,
): unknown {
  if (typeof value !== "string" || isAlreadyRedactedValue(value)) {
    return value;
  }
  const replacement = ctx.vault.getToken(category, value.trim(), ctx.mode);
  pushFinding(ctx, {
    ruleId,
    ruleName,
    category,
    severity: category === "MRN" || category === "SSN" ? "critical" : "high",
    rawValue: value,
    replacement,
    fieldPath,
  });
  return replacement;
}

function transformDateField(
  value: unknown,
  fieldPath: string,
  isBirthDate: boolean,
  rowShiftDays: number,
  ctx: RedcapContext,
): unknown {
  if (typeof value !== "string" || isRedactedDateValue(value)) {
    return value;
  }
  const trimmed = value.trim();
  const match = trimmed.match(/^(\d{4}-\d{2}-\d{2})(.*)$/);
  const partialYm = trimmed.match(/^(\d{4})-(\d{2})$/);
  const ruleId = isBirthDate ? "redcap-birth-date" : "redcap-clinical-date";
  const ruleName = isBirthDate ? "REDCap Birth Date" : "REDCap Clinical Event Date";
  const category: PhiCategory = isBirthDate ? "DOB" : "DATE";

  let replacement: string;
  if (match) {
    const datePart = match[1] ?? "";
    const suffix = match[2] ?? "";
    if (ctx.mode === "pseudonymize") {
      replacement = ctx.vault.getToken(category, trimmed, ctx.mode);
    } else if (ctx.mode === "redact") {
      const year = Number(datePart.slice(0, 4));
      if (
        isBirthDate &&
        ctx.capAgeOver89 &&
        Number.isFinite(year) &&
        ctx.referenceYear - year > 89
      ) {
        replacement = "1900-01-01";
      } else {
        replacement = datePart.slice(0, 4);
      }
    } else {
      const shifted = shiftIsoDate(
        datePart,
        {
          shiftDays: rowShiftDays,
          referenceYear: ctx.referenceYear,
          capAgeOver89: ctx.capAgeOver89,
        },
        isBirthDate,
      );
      if (isBirthDate && (shifted === "1900" || shifted === "1900-01-01")) {
        replacement = "1900-01-01";
      } else {
        replacement = `${shifted}${suffix}`;
      }
    }
  } else if (partialYm) {
    const year = Number(partialYm[1]);
    if (ctx.mode === "pseudonymize") {
      replacement = ctx.vault.getToken(category, trimmed, ctx.mode);
    } else if (
      isBirthDate &&
      ctx.capAgeOver89 &&
      Number.isFinite(year) &&
      ctx.referenceYear - year > 89
    ) {
      replacement = "1900";
    } else {
      replacement = String(year);
    }
  } else {
    return value;
  }

  pushFinding(ctx, {
    ruleId,
    ruleName,
    category,
    severity: isBirthDate ? "critical" : "medium",
    rawValue: trimmed,
    replacement,
    fieldPath,
  });
  return replacement;
}

function recordKnownValue(
  ctx: RedcapContext,
  subjectKey: string,
  raw: string,
  replacement: string,
): void {
  const trimmed = raw.trim();
  if (trimmed.length < 3 || isAlreadyRedactedValue(trimmed) || trimmed === replacement) {
    return;
  }
  const list = ctx.knownBySubject.get(subjectKey) ?? [];
  if (!list.some((item) => item.raw === trimmed)) {
    list.push({ raw: trimmed, replacement });
    ctx.knownBySubject.set(subjectKey, list);
  }
}

function escapeRegExp(text: string): string {
  return text.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function applyPropagatedReplacements(
  text: string,
  subjectKey: string,
  fieldPath: string,
  ctx: RedcapContext,
): string {
  const known = [...(ctx.knownBySubject.get(subjectKey) ?? [])].sort(
    (a, b) => b.raw.length - a.raw.length,
  );
  let out = text;
  for (const item of known) {
    const escaped = escapeRegExp(item.raw);
    const re = new RegExp(`(?<![A-Za-z0-9])${escaped}(?![A-Za-z0-9])`, "g");
    if (re.test(out)) {
      out = out.replace(re, item.replacement);
      pushFinding(ctx, {
        ruleId: "redcap-cross-field-phi",
        ruleName: "REDCap Cross-Field Propagated PHI",
        category: "PATIENT_NAME",
        severity: "high",
        rawValue: item.raw,
        replacement: item.replacement,
        fieldPath,
      });
    }
  }
  return out;
}

function transformFreeTextField(
  value: unknown,
  fieldPath: string,
  subjectKey: string,
  rowShiftDays: number,
  ctx: RedcapContext,
): unknown {
  if (typeof value !== "string" || isAlreadyRedactedValue(value)) {
    return value;
  }
  const res = scanAndDeidentifyText(
    value,
    {
      profile: ctx.profile,
      mode: ctx.mode,
      vault: ctx.vault,
      shiftDays: rowShiftDays,
      referenceYear: ctx.referenceYear,
      capAgeOver89: ctx.capAgeOver89,
    },
    fieldPath,
  );
  for (const f of res.findings) {
    ctx.findings.push(f);
  }
  return applyPropagatedReplacements(res.output, subjectKey, fieldPath, ctx);
}

function transformRedcapValueByRole(
  role: RedcapFieldRole,
  value: unknown,
  fieldPath: string,
  subjectKey: string,
  rowShiftDays: number,
  ctx: RedcapContext,
): unknown {
  if (role === "record-id") {
    const rep = transformTokenField(
      value,
      fieldPath,
      "MRN",
      "redcap-record-id",
      "REDCap Participant Record ID",
      ctx,
    );
    if (typeof value === "string" && typeof rep === "string") {
      recordKnownValue(ctx, subjectKey, value, rep);
    }
    return rep;
  }
  if (role === "mrn") {
    const rep = transformTokenField(
      value,
      fieldPath,
      "MRN",
      "redcap-mrn",
      "REDCap Medical Record Number",
      ctx,
    );
    if (typeof value === "string" && typeof rep === "string") {
      recordKnownValue(ctx, subjectKey, value, rep);
    }
    return rep;
  }
  if (role === "ssn") {
    const rep = transformTokenField(
      value,
      fieldPath,
      "SSN",
      "redcap-ssn",
      "REDCap National Identifier / SSN",
      ctx,
    );
    if (typeof value === "string" && typeof rep === "string") {
      recordKnownValue(ctx, subjectKey, value, rep);
    }
    return rep;
  }
  if (role === "person-name") {
    const isStaff = /investigator|coordinator|clinician/i.test(fieldPath);
    const rep = transformTokenField(
      value,
      fieldPath,
      isStaff ? "PRACTITIONER_NAME" : "PATIENT_NAME",
      "redcap-person-name",
      "REDCap Participant or Staff Name",
      ctx,
    );
    if (typeof value === "string" && typeof rep === "string") {
      recordKnownValue(ctx, subjectKey, value, rep);
    }
    return rep;
  }
  if (role === "email") {
    const rep = transformTokenField(
      value,
      fieldPath,
      "EMAIL",
      "redcap-email",
      "REDCap Email Address",
      ctx,
    );
    if (typeof value === "string" && typeof rep === "string") {
      recordKnownValue(ctx, subjectKey, value, rep);
    }
    return rep;
  }
  if (role === "phone") {
    const rep = transformTokenField(
      value,
      fieldPath,
      "PHONE",
      "redcap-phone",
      "REDCap Telephone Number",
      ctx,
    );
    if (typeof value === "string" && typeof rep === "string") {
      recordKnownValue(ctx, subjectKey, value, rep);
    }
    return rep;
  }
  if (role === "address") {
    const rep = transformTokenField(
      value,
      fieldPath,
      "ADDRESS",
      "redcap-address",
      "REDCap Street/City Address",
      ctx,
    );
    if (typeof value === "string" && typeof rep === "string") {
      recordKnownValue(ctx, subjectKey, value, rep);
    }
    return rep;
  }
  if (role === "postal") {
    const rep = transformTokenField(
      value,
      fieldPath,
      "ZIP_POSTAL",
      "redcap-postal",
      "REDCap Postal Code",
      ctx,
    );
    if (typeof value === "string" && typeof rep === "string") {
      recordKnownValue(ctx, subjectKey, value, rep);
    }
    return rep;
  }
  if (role === "birth-date" || role === "clinical-date") {
    return transformDateField(value, fieldPath, role === "birth-date", rowShiftDays, ctx);
  }
  if (role === "age") {
    if (ctx.capAgeOver89) {
      if (typeof value === "number" && Number.isFinite(value) && value > 89) {
        pushFinding(ctx, {
          ruleId: "redcap-age-over-89",
          ruleName: "REDCap Age > 89 Safe Harbor Cap",
          category: "DOB",
          severity: "high",
          rawValue: String(value),
          replacement: "90",
          fieldPath,
        });
        return 90;
      }
      if (typeof value === "string" && /^\d+$/.test(value.trim()) && Number(value.trim()) > 89) {
        pushFinding(ctx, {
          ruleId: "redcap-age-over-89",
          ruleName: "REDCap Age > 89 Safe Harbor Cap",
          category: "DOB",
          severity: "high",
          rawValue: value.trim(),
          replacement: "90",
          fieldPath,
        });
        return "90";
      }
    }
    return value;
  }
  if (role === "free-text") {
    return transformFreeTextField(value, fieldPath, subjectKey, rowShiftDays, ctx);
  }
  return value;
}

function hasRedcapRowSignature(row: Record<string, unknown>): boolean {
  const keys = Object.keys(row);
  if (
    keys.includes("redcap_event_name") ||
    keys.includes("redcap_repeat_instrument") ||
    keys.includes("redcap_data_access_group")
  ) {
    return true;
  }
  if (typeof row.record === "string" && typeof row.field_name === "string" && "value" in row) {
    return true;
  }
  if (typeof row.record_id === "string" && keys.some((k) => k.endsWith("_complete"))) {
    return true;
  }
  return false;
}

/**
 * Detects REDCap JSON API exports (both flat record arrays and EAV record arrays).
 */
export function isRedcapJson(content: string): boolean {
  const trimmed = content.trim();
  if (!trimmed.startsWith("[")) {
    return false;
  }
  try {
    const parsed = JSON.parse(trimmed) as unknown;
    if (!Array.isArray(parsed) || parsed.length === 0) {
      return false;
    }
    const first = parsed[0];
    return isPlainRecord(first) && hasRedcapRowSignature(first);
  } catch {
    return false;
  }
}

/**
 * De-identifies REDCap JSON clinical research exports while preserving REDCap event/repeat
 * topology, completion status, and numeric clinical endpoints.
 */
export function processRedcapJson(
  content: string,
  profile: JurisdictionProfile,
  mode: DeidentifyMode,
  secret: string,
  vault: TokenVault,
  options: RedcapProcessOptions = {},
): { output: string; findings: PhiFinding[] } {
  const referenceYear = options.referenceYear ?? new Date().getUTCFullYear();
  const capAgeOver89 = options.capAgeOver89 ?? true;
  const defaultShiftDays =
    options.shiftDays ?? deriveShiftDays(secret, options.subjectId ?? "redcap");

  const ctx: RedcapContext = {
    sourceText: content,
    profile,
    mode,
    secret,
    defaultShiftDays,
    referenceYear,
    capAgeOver89,
    vault,
    findings: [],
    knownBySubject: new Map(),
  };

  let parsed: unknown;
  try {
    parsed = JSON.parse(content);
  } catch {
    return { output: content, findings: [] };
  }

  if (!Array.isArray(parsed)) {
    return { output: content, findings: [] };
  }

  // Pass 1: transform direct/date/age fields across all rows to populate per-subject known tokens
  const pendingFreeText: Array<{
    outRow: Record<string, unknown>;
    key: string;
    val: unknown;
    fieldPath: string;
    subjectKey: string;
    rowShiftDays: number;
  }> = [];

  const transformed = parsed.map((entry, idx) => {
    if (!isPlainRecord(entry)) {
      return entry;
    }

    const recordKeyRaw =
      typeof entry.record_id === "string"
        ? entry.record_id.trim()
        : typeof entry.record === "string"
          ? entry.record.trim()
          : "";
    const subjectKey = recordKeyRaw || `record-${idx}`;
    const rowShiftDays =
      options.shiftDays ??
      (recordKeyRaw && !isAlreadyRedactedValue(recordKeyRaw)
        ? deriveShiftDays(secret, recordKeyRaw)
        : defaultShiftDays);

    if (mode === "date-shift") {
      vault.recordDateShift(subjectKey, rowShiftDays);
    }

    // REDCap EAV long format: { record, field_name, value, ... }
    if (
      typeof entry.record === "string" &&
      typeof entry.field_name === "string" &&
      "value" in entry
    ) {
      const outRow: Record<string, unknown> = { ...entry };
      outRow.record = transformRedcapValueByRole(
        "record-id",
        entry.record,
        `[${idx}].record`,
        subjectKey,
        rowShiftDays,
        ctx,
      );
      const role = classifyRedcapField(entry.field_name);
      if (role === "free-text") {
        pendingFreeText.push({
          outRow,
          key: "value",
          val: entry.value,
          fieldPath: `[${idx}].value(${entry.field_name})`,
          subjectKey,
          rowShiftDays,
        });
      } else if (role !== "preserve") {
        outRow.value = transformRedcapValueByRole(
          role,
          entry.value,
          `[${idx}].value(${entry.field_name})`,
          subjectKey,
          rowShiftDays,
          ctx,
        );
      }
      return outRow;
    }

    // REDCap Flat wide format
    const outRow: Record<string, unknown> = {};
    for (const [key, val] of Object.entries(entry)) {
      const role = classifyRedcapField(key);
      if (role === "preserve") {
        outRow[key] = val;
      } else if (role === "free-text") {
        outRow[key] = val;
        pendingFreeText.push({
          outRow,
          key,
          val,
          fieldPath: `[${idx}].${key}`,
          subjectKey,
          rowShiftDays,
        });
      } else {
        outRow[key] = transformRedcapValueByRole(
          role,
          val,
          `[${idx}].${key}`,
          subjectKey,
          rowShiftDays,
          ctx,
        );
      }
    }
    return outRow;
  });

  // Pass 2: scrub narrative free-text fields with known per-subject PHI + regex detectors
  for (const item of pendingFreeText) {
    item.outRow[item.key] = transformFreeTextField(
      item.val,
      item.fieldPath,
      item.subjectKey,
      item.rowShiftDays,
      ctx,
    );
  }

  return {
    output: JSON.stringify(transformed, null, 2),
    findings: ctx.findings,
  };
}

export const SAMPLE_REDCAP_EXPORT = JSON.stringify(
  [
    {
      record_id: "REDCAP-SUBJ-402",
      redcap_event_name: "baseline_arm_1",
      redcap_data_access_group: "site_north",
      first_name: "Evelyn",
      last_name: "Harper",
      mrn: "MRN-774920",
      dob: "1933-04-19",
      age_years: 93,
      email: "evelyn.harper@example.org",
      phone: "206-555-0184",
      street: "810 Pine Street",
      city: "Seattle",
      zip: "98101",
      consent_date: "2026-03-01",
      systolic_bp: 138,
      hba1c_pct: 6.4,
      clinical_notes:
        "Enrolled Evelyn Harper (MRN: MRN-774920) on 2026-03-01 at Harbor Clinical Site.",
      demographics_complete: "2",
    },
    {
      record_id: "REDCAP-SUBJ-402",
      redcap_event_name: "week4_arm_1",
      redcap_repeat_instrument: "lab_followup",
      redcap_repeat_instance: 1,
      visit_date: "2026-03-29",
      systolic_bp: 126,
      hba1c_pct: 6.1,
      lab_followup_complete: "2",
    },
  ],
  null,
  2,
);
