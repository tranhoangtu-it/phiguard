import { generalizeHipaaZip } from "./checksums.js";
import { deriveShiftDays, shiftCompactDate, shiftIsoDate } from "./date-shift.js";
import { getLineAndColumn, maskPhiValue, scanAndDeidentifyText } from "./detectors.js";
import type {
  DeidentifyMode,
  JurisdictionProfile,
  PhiCategory,
  PhiFinding,
  Severity,
} from "./types.js";
import type { TokenVault } from "./vault.js";

export interface E2bProcessOptions {
  subjectId?: string;
  shiftDays?: number;
  referenceYear?: number;
  capAgeOver89?: boolean;
}

interface E2bFieldSpec {
  ruleId: string;
  ruleName: string;
  category: PhiCategory;
  severity: Severity;
  regulationRef: string;
  kind: "dob" | "date" | "zip" | "token" | "narrative" | "age";
}

interface E2bXmlEdit {
  start: number;
  end: number;
  replacement: string;
  finding: PhiFinding;
}

const E2B_PATIENT_NAME_TAGS = new Set([
  "patientinitial",
  "patientgivenname",
  "patientfamilyname",
  "patientlastname",
  "parentgivenname",
  "parentfamilyname",
]);

const E2B_MRN_TAGS = new Set([
  "patientgpmedicalrecordnumb",
  "patientspecialistrecordnumb",
  "patienthospitalrecordnumb",
  "patientinvestigationnumb",
  "parentmedicalrecordnumb",
]);

const E2B_PRACTITIONER_NAME_TAGS = new Set([
  "reportergivename",
  "reportergivenname",
  "reporterfamilyname",
  "sendergivename",
  "senderfamilyname",
  "literaturereference",
]);

const E2B_FACILITY_TAGS = new Set([
  "reporterorganization",
  "reporterdepartment",
  "senderorganization",
  "senderdepartment",
]);

const E2B_ADDRESS_TAGS = new Set([
  "reporterstreet",
  "reportercity",
  "reporterstate",
  "senderstreetaddress",
  "sendercity",
  "senderstate",
]);

const E2B_POSTCODE_TAGS = new Set(["reporterpostcode", "senderpostcode"]);
const E2B_PHONE_TAGS = new Set(["reportertel", "reporterfax", "sendertel", "senderfax"]);
const E2B_EMAIL_TAGS = new Set(["reporteremail", "senderemailaddress"]);
const E2B_ACCOUNT_TAGS = new Set([
  "safetyreportid",
  "companynumb",
  "worldwideuniquecaseidentificationnumber",
  "authoritynumb",
  "senderidentifier",
  "messagenumb",
]);
const E2B_DOB_TAGS = new Set(["patientbirthdate", "parentbirthdate"]);
const E2B_DATE_TAGS = new Set([
  "messagedate",
  "receiptdate",
  "receivedate",
  "transmissiondate",
  "reactionstartdate",
  "reactionenddate",
  "drugstartdate",
  "drugenddate",
  "patientdeathdate",
  "patientlastmenstrualdate",
]);
const E2B_NARRATIVE_TAGS = new Set([
  "narrativeincludeclinical",
  "sendercomment",
  "reportercomments",
]);

function escapeXmlText(value: string): string {
  return value.replaceAll("&", "&amp;").replaceAll("<", "&lt;").replaceAll(">", "&gt;");
}

function unescapeXmlText(value: string): string {
  return value
    .replaceAll("&lt;", "<")
    .replaceAll("&gt;", ">")
    .replaceAll("&quot;", '"')
    .replaceAll("&apos;", "'")
    .replaceAll("&amp;", "&");
}

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function isAlreadyRedactedValue(value: string): boolean {
  const trimmed = value.trim();
  if (!trimmed) return true;
  return (
    /^\[[A-Z0-9_]+\]$/.test(trimmed) ||
    trimmed === "1900-01-01" ||
    trimmed === "19000101" ||
    trimmed === "1900" ||
    trimmed === "90+" ||
    trimmed === "00000"
  );
}

function classifyE2bField(tagName: string): E2bFieldSpec | null {
  const key = tagName.toLowerCase();
  if (E2B_DOB_TAGS.has(key)) {
    return {
      ruleId: "e2b-patient-dob",
      ruleName: "ICH E2B Patient Birth Date",
      category: "DOB",
      severity: "critical",
      regulationRef: "45 CFR §164.514(b)(2)(i)(C) / ICH E2B",
      kind: "dob",
    };
  }
  if (key === "patientonsetage") {
    return {
      ruleId: "e2b-patient-age-over-89",
      ruleName: "ICH E2B Patient Age Over 89",
      category: "DOB",
      severity: "high",
      regulationRef: "45 CFR §164.514(b)(2)(i)(C)",
      kind: "age",
    };
  }
  if (E2B_DATE_TAGS.has(key)) {
    return {
      ruleId: "e2b-clinical-date",
      ruleName: "ICH E2B Clinical / Report Date",
      category: "DATE",
      severity: "high",
      regulationRef: "45 CFR §164.514(b)(2)(i)(C) / ICH E2B",
      kind: "date",
    };
  }
  if (E2B_MRN_TAGS.has(key)) {
    return {
      ruleId: "e2b-patient-mrn",
      ruleName: "ICH E2B Patient Medical Record Number",
      category: "MRN",
      severity: "critical",
      regulationRef: "45 CFR §164.514(b)(2)(i)(H) / ICH E2B",
      kind: "token",
    };
  }
  if (E2B_PATIENT_NAME_TAGS.has(key)) {
    return {
      ruleId: "e2b-patient-name",
      ruleName: "ICH E2B Patient Initials / Name",
      category: "PATIENT_NAME",
      severity: "critical",
      regulationRef: "45 CFR §164.514(b)(2)(i)(A) / ICH E2B",
      kind: "token",
    };
  }
  if (E2B_PRACTITIONER_NAME_TAGS.has(key)) {
    return {
      ruleId: "e2b-reporter-name",
      ruleName: "ICH E2B Reporter / Sender Name",
      category: "PRACTITIONER_NAME",
      severity: "high",
      regulationRef: "45 CFR §164.514(b)(2)(i)(A) / ICH E2B",
      kind: "token",
    };
  }
  if (E2B_FACILITY_TAGS.has(key)) {
    return {
      ruleId: "e2b-facility-org",
      ruleName: "ICH E2B Reporter / Sender Organization",
      category: "FACILITY_NAME",
      severity: "medium",
      regulationRef: "45 CFR §164.514(b)(2)(i)(B) / ICH E2B",
      kind: "token",
    };
  }
  if (E2B_POSTCODE_TAGS.has(key)) {
    return {
      ruleId: "e2b-postal-code",
      ruleName: "ICH E2B Reporter / Sender Postal Code",
      category: "ZIP_POSTAL",
      severity: "high",
      regulationRef: "45 CFR §164.514(b)(2)(i)(B) / ICH E2B",
      kind: "zip",
    };
  }
  if (E2B_ADDRESS_TAGS.has(key)) {
    return {
      ruleId: "e2b-address",
      ruleName: "ICH E2B Street / City Address",
      category: "ADDRESS",
      severity: "high",
      regulationRef: "45 CFR §164.514(b)(2)(i)(B) / ICH E2B",
      kind: "token",
    };
  }
  if (E2B_PHONE_TAGS.has(key)) {
    return {
      ruleId: "e2b-phone",
      ruleName: "ICH E2B Telephone / Fax Number",
      category: "PHONE",
      severity: "high",
      regulationRef: "45 CFR §164.514(b)(2)(i)(D) / ICH E2B",
      kind: "token",
    };
  }
  if (E2B_EMAIL_TAGS.has(key)) {
    return {
      ruleId: "e2b-email",
      ruleName: "ICH E2B Reporter / Sender Email",
      category: "EMAIL",
      severity: "high",
      regulationRef: "45 CFR §164.514(b)(2)(i)(F) / ICH E2B",
      kind: "token",
    };
  }
  if (E2B_ACCOUNT_TAGS.has(key)) {
    return {
      ruleId: "e2b-safety-report-id",
      ruleName: "ICH E2B Case / Message Identifier",
      category: "ACCOUNT",
      severity: "high",
      regulationRef: "45 CFR §164.514(b)(2)(i)(R) / ICH E2B",
      kind: "token",
    };
  }
  if (E2B_NARRATIVE_TAGS.has(key)) {
    return {
      ruleId: "e2b-narrative",
      ruleName: "ICH E2B Clinical Case Narrative",
      category: "PATIENT_NAME",
      severity: "high",
      regulationRef: "45 CFR §164.514(b)(2) / ICH E2B",
      kind: "narrative",
    };
  }
  return null;
}

function transformE2bDate(
  rawValue: string,
  mode: DeidentifyMode,
  shiftDays: number,
  referenceYear: number,
  capAgeOver89: boolean,
  isBirthDate: boolean,
  vault: TokenVault,
): string {
  const trimmed = rawValue.trim();
  const isCompact = /^\d{8}(?:\d{4,6})?$/.test(trimmed);

  if (mode === "redact") {
    if (isBirthDate) {
      const birthYear = Number(trimmed.slice(0, 4));
      if (capAgeOver89 && Number.isFinite(birthYear) && referenceYear - birthYear > 89) {
        return isCompact ? "19000101" : "1900-01-01";
      }
      return "[REDACTED_DOB]";
    }
    return /^\d{4}/.test(trimmed) ? trimmed.slice(0, 4) : "[REDACTED_DATE]";
  }

  if (mode === "pseudonymize") {
    return vault.getToken(isBirthDate ? "DOB" : "DATE", trimmed, mode);
  }

  if (isCompact) {
    return shiftCompactDate(trimmed, { shiftDays, referenceYear, capAgeOver89 }, isBirthDate);
  }
  return shiftIsoDate(trimmed, { shiftDays, referenceYear, capAgeOver89 }, isBirthDate);
}

function hasE2bJsonShape(value: unknown): boolean {
  if (!isPlainRecord(value)) return false;
  if (isPlainRecord(value.ichicsr) || isPlainRecord(value.safetyreport)) {
    return true;
  }
  if (
    typeof value.safetyreportid === "string" &&
    (isPlainRecord(value.patient) || Array.isArray(value.reaction) || Array.isArray(value.drug))
  ) {
    return true;
  }
  return false;
}

/**
 * Checks whether a payload is an ICH E2B(R2/R3) Individual Case Safety Report (XML or JSON).
 */
export function isE2bSafetyReport(input: string): boolean {
  const trimmed = input.trim();
  if (!trimmed) return false;

  if (trimmed.startsWith("<")) {
    const lower = trimmed.toLowerCase();
    return (
      lower.includes("<ichicsr") ||
      (lower.includes("<safetyreport") &&
        (lower.includes("<patient>") ||
          lower.includes("<patientinitial>") ||
          lower.includes("<reaction>") ||
          lower.includes("<drug>"))) ||
      (lower.includes("mcci_in200100uv01") &&
        (lower.includes("safetyreport") || lower.includes("narrativeincludeclinical")))
    );
  }

  if (trimmed.startsWith("{")) {
    try {
      const parsed = JSON.parse(trimmed) as unknown;
      return hasE2bJsonShape(parsed);
    } catch {
      return false;
    }
  }

  return false;
}

function extractXmlTagText(xml: string, tagName: string): string | undefined {
  const m = xml.match(new RegExp(`<${tagName}\\b[^>]*>([^<]+)<\\/${tagName}>`, "i"));
  return m?.[1]?.trim();
}

function extractJsonSubjectKey(record: Record<string, unknown>, fallback?: string): string {
  const root = isPlainRecord(record.ichicsr)
    ? record.ichicsr
    : isPlainRecord(record.safetyreport)
      ? record.safetyreport
      : record;
  const direct = root.safetyreportid;
  if (typeof direct === "string" && direct.trim()) return direct.trim();
  const reports = root.safetyreport;
  const firstReport = Array.isArray(reports) ? reports[0] : reports;
  if (isPlainRecord(firstReport) && typeof firstReport.safetyreportid === "string") {
    return firstReport.safetyreportid.trim();
  }
  return fallback ?? "e2b-subject";
}

function transformSingleScalarField(
  spec: E2bFieldSpec,
  rawValue: string,
  fieldPath: string,
  onsetAgeUnit: string | undefined,
  sourceText: string,
  offsetStart: number,
  offsetEnd: number,
  profile: JurisdictionProfile,
  mode: DeidentifyMode,
  shiftDays: number,
  referenceYear: number,
  capAgeOver89: boolean,
  vault: TokenVault,
): { replacement: string; findings: PhiFinding[] } {
  const trimmed = rawValue.trim();
  if (!trimmed || isAlreadyRedactedValue(trimmed)) {
    return { replacement: rawValue, findings: [] };
  }

  const findings: PhiFinding[] = [];
  const { line, column } = getLineAndColumn(sourceText, offsetStart);

  if (spec.kind === "narrative") {
    const res = scanAndDeidentifyText(rawValue, {
      profile,
      mode,
      vault,
      shiftDays,
      referenceYear,
      capAgeOver89,
    });
    for (const f of res.findings) {
      findings.push({
        ...f,
        start: offsetStart + f.start,
        end: offsetStart + f.end,
        fieldPath,
      });
    }
    return { replacement: res.output, findings };
  }

  if (spec.kind === "age") {
    const ageNum = Number(trimmed);
    const isYearsUnit =
      !onsetAgeUnit || onsetAgeUnit === "801" || onsetAgeUnit.toLowerCase() === "a";
    if (!capAgeOver89 || !isYearsUnit || !Number.isFinite(ageNum) || ageNum <= 89) {
      return { replacement: rawValue, findings: [] };
    }
    const replacement = mode === "pseudonymize" ? vault.getToken("DOB", trimmed, mode) : "90+";
    findings.push({
      ruleId: spec.ruleId,
      ruleName: spec.ruleName,
      category: spec.category,
      severity: spec.severity,
      regulationRef: spec.regulationRef,
      line,
      column,
      start: offsetStart,
      end: offsetEnd,
      maskedValue: maskPhiValue(trimmed),
      replacement,
      fieldPath,
    });
    return { replacement, findings };
  }

  let replacement = rawValue;
  if (spec.kind === "dob" || spec.kind === "date") {
    if (mode === "redact" && spec.kind === "date" && /^\d{4}$/.test(trimmed)) {
      return { replacement: rawValue, findings: [] };
    }
    replacement = transformE2bDate(
      trimmed,
      mode,
      shiftDays,
      referenceYear,
      capAgeOver89,
      spec.kind === "dob",
      vault,
    );
  } else if (spec.kind === "zip") {
    if (mode === "pseudonymize") {
      replacement = vault.getToken("ZIP_POSTAL", trimmed, mode);
    } else if (/^\d{3}00$/.test(trimmed)) {
      return { replacement: rawValue, findings: [] };
    } else {
      const generalized = generalizeHipaaZip(trimmed);
      replacement = generalized === trimmed ? "[REDACTED_ZIP]" : generalized;
    }
  } else {
    replacement =
      mode === "redact"
        ? `[REDACTED_${spec.category}]`
        : vault.getToken(spec.category, trimmed, mode);
  }

  if (replacement === rawValue) {
    return { replacement: rawValue, findings: [] };
  }

  findings.push({
    ruleId: spec.ruleId,
    ruleName: spec.ruleName,
    category: spec.category,
    severity: spec.severity,
    regulationRef: spec.regulationRef,
    line,
    column,
    start: offsetStart,
    end: offsetEnd,
    maskedValue: maskPhiValue(trimmed),
    replacement,
    fieldPath,
  });
  return { replacement, findings };
}

function processE2bXml(
  input: string,
  profile: JurisdictionProfile,
  mode: DeidentifyMode,
  secret: string,
  vault: TokenVault,
  options: E2bProcessOptions,
): { output: string; findings: PhiFinding[] } {
  const subjectKey =
    extractXmlTagText(input, "safetyreportid") ??
    extractXmlTagText(input, "patientinitial") ??
    options.subjectId ??
    "e2b-subject";
  const shiftDays = options.shiftDays ?? deriveShiftDays(secret, subjectKey);
  const referenceYear = options.referenceYear ?? new Date().getUTCFullYear();
  const capAgeOver89 = options.capAgeOver89 ?? true;
  if (mode === "date-shift") {
    vault.recordDateShift(subjectKey, shiftDays);
  }

  const onsetAgeUnit = extractXmlTagText(input, "patientonsetageunit");
  const leafRegex = /<([A-Za-z_][A-Za-z0-9_:-]*)(?:\s[^>]*)?>([^<]+)<\/\1>/g;
  const edits: E2bXmlEdit[] = [];

  for (;;) {
    const match = leafRegex.exec(input);
    if (!match) break;
    const tag = match[1] ?? "";
    const rawInner = match[2] ?? "";
    const spec = classifyE2bField(tag);
    if (!spec) continue;

    const full = match[0] ?? "";
    const openEnd = full.indexOf(">") + 1;
    const innerStart = match.index + openEnd;
    const innerEnd = innerStart + rawInner.length;
    const decoded = unescapeXmlText(rawInner);

    const res = transformSingleScalarField(
      spec,
      decoded,
      `//${tag}`,
      onsetAgeUnit,
      input,
      innerStart,
      innerEnd,
      profile,
      mode,
      shiftDays,
      referenceYear,
      capAgeOver89,
      vault,
    );

    if (res.findings.length === 0 || res.replacement === decoded) {
      continue;
    }

    const encodedReplacement =
      spec.kind === "narrative" ? escapeXmlText(res.replacement) : escapeXmlText(res.replacement);
    edits.push({
      start: innerStart,
      end: innerEnd,
      replacement: encodedReplacement,
      finding: res.findings[0] as PhiFinding,
    });
    for (let i = 1; i < res.findings.length; i += 1) {
      edits.push({
        start: innerEnd,
        end: innerEnd,
        replacement: "",
        finding: res.findings[i] as PhiFinding,
      });
    }
  }

  let output = input;
  const spansToApply = edits
    .filter((e) => e.start < e.end && e.replacement !== "")
    .sort((a, b) => b.start - a.start);
  for (const edit of spansToApply) {
    output = `${output.slice(0, edit.start)}${edit.replacement}${output.slice(edit.end)}`;
  }

  const findings = edits.map((e) => e.finding).sort((a, b) => a.start - b.start);
  return { output, findings };
}

function locateJsonField(
  sourceText: string,
  key: string,
  value: string,
): { start: number; end: number } {
  const keyNeedle = `"${key}"`;
  const valNeedle = JSON.stringify(value);
  let cursor = 0;
  while (cursor < sourceText.length) {
    const keyIdx = sourceText.indexOf(keyNeedle, cursor);
    if (keyIdx === -1) break;
    const valIdx = sourceText.indexOf(valNeedle, keyIdx + keyNeedle.length);
    if (valIdx !== -1 && valIdx - keyIdx < 240) {
      return { start: valIdx, end: valIdx + valNeedle.length };
    }
    cursor = keyIdx + keyNeedle.length;
  }
  const idx = sourceText.indexOf(value);
  if (idx !== -1) {
    return { start: idx, end: idx + value.length };
  }
  return { start: 0, end: 0 };
}

function walkE2bJsonNode(
  node: unknown,
  nodePath: string,
  sourceText: string,
  profile: JurisdictionProfile,
  mode: DeidentifyMode,
  shiftDays: number,
  referenceYear: number,
  capAgeOver89: boolean,
  vault: TokenVault,
  findings: PhiFinding[],
): unknown {
  if (Array.isArray(node)) {
    return node.map((item, idx) =>
      walkE2bJsonNode(
        item,
        `${nodePath}[${idx}]`,
        sourceText,
        profile,
        mode,
        shiftDays,
        referenceYear,
        capAgeOver89,
        vault,
        findings,
      ),
    );
  }

  if (!isPlainRecord(node)) {
    return node;
  }

  const onsetAgeUnit =
    typeof node.patientonsetageunit === "string"
      ? node.patientonsetageunit
      : typeof node.patientonsetageunit === "number"
        ? String(node.patientonsetageunit)
        : undefined;

  const out: Record<string, unknown> = {};
  for (const [key, val] of Object.entries(node)) {
    const spec = classifyE2bField(key);
    const childPath = `${nodePath}.${key}`;
    if (spec && (typeof val === "string" || typeof val === "number")) {
      const rawStr = String(val);
      const { start, end } = locateJsonField(sourceText, key, rawStr);
      const res = transformSingleScalarField(
        spec,
        rawStr,
        childPath,
        onsetAgeUnit,
        sourceText,
        start,
        end,
        profile,
        mode,
        shiftDays,
        referenceYear,
        capAgeOver89,
        vault,
      );
      findings.push(...res.findings);
      if (typeof val === "number" && /^\d+$/.test(res.replacement)) {
        out[key] = Number(res.replacement);
      } else {
        out[key] = res.replacement;
      }
      continue;
    }

    out[key] = walkE2bJsonNode(
      val,
      childPath,
      sourceText,
      profile,
      mode,
      shiftDays,
      referenceYear,
      capAgeOver89,
      vault,
      findings,
    );
  }
  return out;
}

/**
 * De-identifies ICH E2B(R2/R3) Individual Case Safety Reports (XML or JSON) while preserving
 * MedDRA reaction codes, WHO Drug medicinal products, dosages, and clinical onset-to-report intervals.
 */
export function processE2bSafetyReport(
  input: string,
  profile: JurisdictionProfile,
  mode: DeidentifyMode,
  secret: string,
  vault: TokenVault,
  options: E2bProcessOptions = {},
): { output: string; findings: PhiFinding[] } {
  const trimmed = input.trim();
  if (!trimmed) {
    return { output: input, findings: [] };
  }

  if (trimmed.startsWith("<")) {
    return processE2bXml(input, profile, mode, secret, vault, options);
  }

  const parsed = JSON.parse(trimmed) as unknown;
  if (!isPlainRecord(parsed)) {
    return { output: input, findings: [] };
  }

  const subjectKey = extractJsonSubjectKey(parsed, options.subjectId);
  const shiftDays = options.shiftDays ?? deriveShiftDays(secret, subjectKey);
  const referenceYear = options.referenceYear ?? new Date().getUTCFullYear();
  const capAgeOver89 = options.capAgeOver89 ?? true;
  if (mode === "date-shift") {
    vault.recordDateShift(subjectKey, shiftDays);
  }

  const findings: PhiFinding[] = [];
  const transformed = walkE2bJsonNode(
    parsed,
    "$",
    input,
    profile,
    mode,
    shiftDays,
    referenceYear,
    capAgeOver89,
    vault,
    findings,
  );
  return { output: JSON.stringify(transformed, null, 2), findings };
}

export const SAMPLE_E2B_ICSR = `<?xml version="1.0" encoding="UTF-8"?>
<ichicsr lang="en">
  <ichicsrmessageheader>
    <messagetype>ichicsr</messagetype>
    <messageformatversion>2.1</messageformatversion>
    <messagenumb>US-FDA-2026-009481</messagenumb>
    <messagedate>20260418</messagedate>
  </ichicsrmessageheader>
  <safetyreport>
    <safetyreportid>US-ACME-2026-88412</safetyreportid>
    <companynumb>US-ACME-2026-88412</companynumb>
    <receiptdate>20260418</receiptdate>
    <serious>1</serious>
    <seriousnesshospitalization>1</seriousnesshospitalization>
    <primarysource>
      <reportergivename>Dr. Hannah</reportergivename>
      <reporterfamilyname>Lin</reporterfamilyname>
      <reporterorganization>Bayview Pharmacovigilance Center</reporterorganization>
      <reporterstreet>742 Evergreen Terrace</reporterstreet>
      <reportercity>San Francisco</reportercity>
      <reporterpostcode>94107</reporterpostcode>
      <reportertel>415-555-0192</reportertel>
      <reporteremail>hannah.lin@bayview-pv.example.org</reporteremail>
    </primarysource>
    <patient>
      <patientinitial>E.V.</patientinitial>
      <patientgpmedicalrecordnumb>MRN-992184</patientgpmedicalrecordnumb>
      <patientbirthdate>19320518</patientbirthdate>
      <patientonsetage>94</patientonsetage>
      <patientonsetageunit>801</patientonsetageunit>
      <patientsex>2</patientsex>
      <reaction>
        <primarysourcereaction>Anaphylactic shock shortly after infusion</primarysourcereaction>
        <reactionmeddraversionllt>27.0</reactionmeddraversionllt>
        <reactionmeddrapt>10002272</reactionmeddrapt>
        <reactionstartdate>20260415</reactionstartdate>
      </reaction>
      <drug>
        <drugcharacterization>1</drugcharacterization>
        <medicinalproduct>CEFTAZIDIME</medicinalproduct>
        <drugdosagetext>2 g IV q8h</drugdosagetext>
        <drugstartdate>20260415</drugstartdate>
      </drug>
      <summary>
        <narrativeincludeclinical>Patient: Eleanor Vance (SSN 123-45-6789, tel 415-555-0192) developed anaphylactic shock 15 minutes post-infusion; treated with epinephrine and stabilized.</narrativeincludeclinical>
      </summary>
    </patient>
  </safetyreport>
</ichicsr>`;
