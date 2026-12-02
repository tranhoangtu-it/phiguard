import { generalizeHipaaZip } from "./checksums.js";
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

export interface OpenEhrProcessOptions {
  subjectId?: string;
  shiftDays?: number;
  referenceYear?: number;
  capAgeOver89?: boolean;
}

const STRUCTURAL_KEYS = new Set([
  "_type",
  "archetype_node_id",
  "archetype_details",
  "template_id",
  "defining_code",
  "terminology_id",
  "code_string",
  "units",
  "normal_range",
  "language",
  "encoding",
  "territory",
  "setting",
  "category",
  "rm_version",
  "math_function",
  "width",
]);

const TIME_NODE_KEYS = new Set(["start_time", "end_time", "time", "origin"]);

const BIRTH_ELEMENT_RE = /\b(birth|dob|born|date of birth|birthdate)\b|ng[àa]y\s*sinh|生年月日/i;
const POSTAL_ELEMENT_RE = /\b(zip|postal|postcode)\b|m[ãa]\s*b[ưu]u|郵便番号/i;
const ADDRESS_ELEMENT_RE =
  /\b(street|address|addr|city|suburb|district|residence)\b|đ[ịi]a\s*ch[ỉi]|住所/i;

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function isAlreadyRedactedToken(value: string): boolean {
  const trimmed = value.trim();
  return !trimmed || /^\[[A-Z0-9_]+\]$/.test(trimmed);
}

function isYearOnlyDate(value: string): boolean {
  return /^\d{4}$/.test(value.trim());
}

function isGeneralizedHipaaZip(value: string): boolean {
  const trimmed = value.trim();
  return isAlreadyRedactedToken(trimmed) || trimmed === "00000" || /^\d{3}00$/.test(trimmed);
}

function isOpenEhrRecord(value: unknown): boolean {
  if (!isPlainRecord(value)) return false;
  if (typeof value.resourceType === "string") return false;
  const rmType = typeof value._type === "string" ? value._type : "";
  if (rmType === "COMPOSITION" || rmType === "EHR_STATUS" || rmType === "EHR") {
    return true;
  }
  const archId = typeof value.archetype_node_id === "string" ? value.archetype_node_id : "";
  if (archId.startsWith("openEHR-EHR-")) {
    return true;
  }
  if (isPlainRecord(value.archetype_details)) {
    return true;
  }
  return false;
}

function locateFieldOffset(
  sourceText: string,
  fieldKey: string,
  rawValue: string,
): { start: number; end: number } {
  const quotedPattern = `"${fieldKey}"`;
  const needle = JSON.stringify(rawValue);
  let searchFrom = 0;
  while (searchFrom < sourceText.length) {
    const keyIdx = sourceText.indexOf(quotedPattern, searchFrom);
    if (keyIdx === -1) break;
    const valIdx = sourceText.indexOf(needle, keyIdx + quotedPattern.length);
    if (valIdx !== -1 && valIdx - keyIdx < 240) {
      return { start: valIdx, end: valIdx + needle.length };
    }
    searchFrom = keyIdx + quotedPattern.length;
  }
  const fallbackIdx = sourceText.indexOf(rawValue);
  if (fallbackIdx !== -1) {
    return { start: fallbackIdx, end: fallbackIdx + rawValue.length };
  }
  return { start: 0, end: 0 };
}

function pushOpenEhrFinding(
  findings: PhiFinding[],
  sourceText: string,
  opts: {
    ruleId: string;
    ruleName: string;
    category: PhiCategory;
    severity: Severity;
    regulationRef: string;
    rawValue: string;
    replacement: string;
    fieldPath: string;
  },
): void {
  const keyName =
    opts.fieldPath
      .split(".")
      .pop()
      ?.replace(/\[\d+\]$/, "") ?? "value";
  const { start, end } = locateFieldOffset(sourceText, keyName, opts.rawValue);
  const { line, column } = getLineAndColumn(sourceText, start);
  findings.push({
    ruleId: opts.ruleId,
    ruleName: opts.ruleName,
    category: opts.category,
    severity: opts.severity,
    regulationRef: opts.regulationRef,
    line,
    column,
    start,
    end,
    maskedValue: maskPhiValue(opts.rawValue),
    replacement: opts.replacement,
    fieldPath: opts.fieldPath,
  });
}

function transformIsoDateOrDatetime(
  raw: string,
  mode: DeidentifyMode,
  shiftDays: number,
  referenceYear: number,
  capAgeOver89: boolean,
  isBirthDate: boolean,
  vault: TokenVault,
): string {
  const trimmed = raw.trim();
  const m = trimmed.match(/^(\d{4}-\d{2}-\d{2})(.*)$/);
  if (!m) {
    return vault.getToken(isBirthDate ? "DOB" : "DATE", trimmed, mode);
  }
  const datePart = m[1] ?? "";
  const suffix = m[2] ?? "";

  if (mode === "redact") {
    const birthYear = Number(datePart.slice(0, 4));
    if (
      isBirthDate &&
      capAgeOver89 &&
      Number.isFinite(birthYear) &&
      referenceYear - birthYear > 89
    ) {
      return "1900-01-01";
    }
    return datePart.slice(0, 4);
  }

  if (mode === "pseudonymize") {
    return vault.getToken(isBirthDate ? "DOB" : "DATE", trimmed, mode);
  }

  const shifted = shiftIsoDate(datePart, { shiftDays, referenceYear, capAgeOver89 }, isBirthDate);
  if (isBirthDate && (shifted === "1900" || shifted === "1900-01-01")) {
    return "1900-01-01";
  }
  return `${shifted}${suffix}`;
}

function extractSubjectKey(record: Record<string, unknown>, fallback?: string): string {
  const ehrId = isPlainRecord(record.ehr_id) ? record.ehr_id.value : undefined;
  if (typeof ehrId === "string" && ehrId.trim()) return ehrId.trim();
  if (isPlainRecord(record.subject)) {
    const ext = record.subject.external_ref;
    if (isPlainRecord(ext) && isPlainRecord(ext.id) && typeof ext.id.value === "string") {
      return ext.id.value.trim();
    }
  }
  if (isPlainRecord(record.uid) && typeof record.uid.value === "string") {
    return record.uid.value.trim();
  }
  return fallback ?? "openehr-subject";
}

function getElementLabel(node: Record<string, unknown>): string {
  if (isPlainRecord(node.name) && typeof node.name.value === "string") {
    return node.name.value;
  }
  return "";
}

function scrubStringField(
  value: string,
  fieldPath: string,
  sourceText: string,
  opts: {
    ruleId: string;
    ruleName: string;
    category: PhiCategory;
    severity: Severity;
    regulationRef: string;
  },
  mode: DeidentifyMode,
  vault: TokenVault,
  findings: PhiFinding[],
): string {
  const trimmed = value.trim();
  if (isAlreadyRedactedToken(trimmed)) {
    return value;
  }
  const replacement =
    mode === "redact"
      ? `[REDACTED_${opts.category}]`
      : vault.getToken(opts.category, trimmed, mode);
  pushOpenEhrFinding(findings, sourceText, {
    ...opts,
    rawValue: trimmed,
    replacement,
    fieldPath,
  });
  return replacement;
}

interface WalkCtx {
  sourceText: string;
  profile: JurisdictionProfile;
  mode: DeidentifyMode;
  shiftDays: number;
  referenceYear: number;
  capAgeOver89: boolean;
  vault: TokenVault;
  findings: PhiFinding[];
}

function walkOpenEhrNode(
  node: unknown,
  nodePath: string,
  keyName: string,
  elementLabelHint: string,
  ctx: WalkCtx,
): unknown {
  if (Array.isArray(node)) {
    return node.map((item, idx) =>
      walkOpenEhrNode(item, `${nodePath}[${idx}]`, keyName, elementLabelHint, ctx),
    );
  }
  if (!isPlainRecord(node)) {
    return node;
  }

  const rmType = typeof node._type === "string" ? node._type : "";
  const ownLabel = getElementLabel(node) || elementLabelHint;
  const out: Record<string, unknown> = {};

  if (rmType === "DV_DATE" || rmType === "DV_DATE_TIME" || TIME_NODE_KEYS.has(keyName)) {
    for (const [k, v] of Object.entries(node)) {
      if (
        k === "value" &&
        typeof v === "string" &&
        !isAlreadyRedactedToken(v) &&
        !isYearOnlyDate(v) &&
        v.trim() !== "1900-01-01"
      ) {
        const isBirth = BIRTH_ELEMENT_RE.test(ownLabel) || BIRTH_ELEMENT_RE.test(nodePath);
        const replacement = transformIsoDateOrDatetime(
          v,
          ctx.mode,
          ctx.shiftDays,
          ctx.referenceYear,
          ctx.capAgeOver89,
          isBirth,
          ctx.vault,
        );
        out[k] = replacement;
        pushOpenEhrFinding(ctx.findings, ctx.sourceText, {
          ruleId: isBirth ? "hipaa-dob" : "openehr-rm-date",
          ruleName: isBirth ? "openEHR Date of Birth" : `openEHR RM Timestamp (${keyName})`,
          category: isBirth ? "DOB" : "DATE",
          severity: isBirth ? "high" : "medium",
          regulationRef: "45 CFR §164.514(b)(2)(i)(C)",
          rawValue: v.trim(),
          replacement,
          fieldPath: `${nodePath}.value`,
        });
      } else {
        out[k] = walkOpenEhrNode(v, `${nodePath}.${k}`, k, ownLabel, ctx);
      }
    }
    return out;
  }

  if (rmType === "PARTY_IDENTIFIED" || rmType === "PARTY_RELATED") {
    const isPatientParty = nodePath.includes(".subject") || nodePath.endsWith("subject");
    for (const [k, v] of Object.entries(node)) {
      if (k === "name" && typeof v === "string") {
        out[k] = scrubStringField(
          v,
          `${nodePath}.name`,
          ctx.sourceText,
          {
            ruleId: isPatientParty ? "openehr-subject-name" : "openehr-party-name",
            ruleName: isPatientParty
              ? "openEHR Subject Party Name"
              : "openEHR Party Identified Name",
            category: isPatientParty ? "PATIENT_NAME" : "PRACTITIONER_NAME",
            severity: "high",
            regulationRef: "45 CFR §164.514(b)(2)(i)(A)",
          },
          ctx.mode,
          ctx.vault,
          ctx.findings,
        );
      } else if (k === "external_ref" && isPlainRecord(v) && isPlainRecord(v.id)) {
        const idObj = { ...v.id };
        if (typeof idObj.value === "string") {
          idObj.value = scrubStringField(
            idObj.value,
            `${nodePath}.external_ref.id.value`,
            ctx.sourceText,
            {
              ruleId: "openehr-external-ref-id",
              ruleName: "openEHR PARTY_REF External Identifier",
              category: "MRN",
              severity: "critical",
              regulationRef: "45 CFR §164.514(b)(2)(i)(H)",
            },
            ctx.mode,
            ctx.vault,
            ctx.findings,
          );
        }
        out[k] = { ...v, id: idObj };
      } else {
        out[k] = walkOpenEhrNode(v, `${nodePath}.${k}`, k, ownLabel, ctx);
      }
    }
    return out;
  }

  if (rmType === "DV_IDENTIFIER") {
    for (const [k, v] of Object.entries(node)) {
      if (k === "id" && typeof v === "string") {
        out[k] = scrubStringField(
          v,
          `${nodePath}.id`,
          ctx.sourceText,
          {
            ruleId: "openehr-dv-identifier",
            ruleName: "openEHR DV_IDENTIFIER Clinical ID",
            category: "MRN",
            severity: "critical",
            regulationRef: "45 CFR §164.514(b)(2)(i)(H)",
          },
          ctx.mode,
          ctx.vault,
          ctx.findings,
        );
      } else {
        out[k] = walkOpenEhrNode(v, `${nodePath}.${k}`, k, ownLabel, ctx);
      }
    }
    return out;
  }

  if (rmType === "PARTY_SELF") {
    for (const [k, v] of Object.entries(node)) {
      if (k === "external_ref" && isPlainRecord(v) && isPlainRecord(v.id)) {
        const idObj = { ...v.id };
        if (typeof idObj.value === "string") {
          idObj.value = scrubStringField(
            idObj.value,
            `${nodePath}.external_ref.id.value`,
            ctx.sourceText,
            {
              ruleId: "openehr-subject-ref-id",
              ruleName: "openEHR Subject External Identifier",
              category: "MRN",
              severity: "critical",
              regulationRef: "45 CFR §164.514(b)(2)(i)(H)",
            },
            ctx.mode,
            ctx.vault,
            ctx.findings,
          );
        }
        out[k] = { ...v, id: idObj };
      } else {
        out[k] = walkOpenEhrNode(v, `${nodePath}.${k}`, k, ownLabel, ctx);
      }
    }
    return out;
  }

  for (const [k, v] of Object.entries(node)) {
    if (STRUCTURAL_KEYS.has(k)) {
      out[k] = v;
      continue;
    }

    if (k === "ehr_id" && isPlainRecord(v) && typeof v.value === "string") {
      out[k] = {
        ...v,
        value: scrubStringField(
          v.value,
          `${nodePath}.ehr_id.value`,
          ctx.sourceText,
          {
            ruleId: "openehr-ehr-id",
            ruleName: "openEHR EHR Root Identifier",
            category: "MRN",
            severity: "critical",
            regulationRef: "45 CFR §164.514(b)(2)(i)(H)",
          },
          ctx.mode,
          ctx.vault,
          ctx.findings,
        ),
      };
      continue;
    }

    if (
      k === "value" &&
      typeof v === "string" &&
      (rmType === "DV_TEXT" || rmType === "DV_PARSABLE" || rmType === "DV_CODED_TEXT")
    ) {
      if (rmType === "DV_TEXT" && keyName === "value" && POSTAL_ELEMENT_RE.test(ownLabel)) {
        if (!isGeneralizedHipaaZip(v)) {
          const replacement =
            ctx.mode === "redact" ? "[REDACTED_ZIP]" : generalizeHipaaZip(v.trim());
          out[k] = replacement;
          pushOpenEhrFinding(ctx.findings, ctx.sourceText, {
            ruleId: "openehr-address-zip",
            ruleName: "openEHR Demographic Postal Code",
            category: "ZIP_POSTAL",
            severity: "high",
            regulationRef: "45 CFR §164.514(b)(2)(i)(B)",
            rawValue: v.trim(),
            replacement,
            fieldPath: `${nodePath}.value`,
          });
          continue;
        }
      }

      if (rmType === "DV_TEXT" && keyName === "value" && ADDRESS_ELEMENT_RE.test(ownLabel)) {
        out[k] = scrubStringField(
          v,
          `${nodePath}.value`,
          ctx.sourceText,
          {
            ruleId: "openehr-address-line",
            ruleName: "openEHR Demographic Street/City Address",
            category: "ADDRESS",
            severity: "high",
            regulationRef: "45 CFR §164.514(b)(2)(i)(B)",
          },
          ctx.mode,
          ctx.vault,
          ctx.findings,
        );
        continue;
      }

      const scanned = scanAndDeidentifyText(
        v,
        {
          profile: ctx.profile,
          mode: ctx.mode,
          vault: ctx.vault,
          shiftDays: ctx.shiftDays,
          referenceYear: ctx.referenceYear,
          capAgeOver89: ctx.capAgeOver89,
        },
        `${nodePath}.value`,
      );
      out[k] = scanned.output;
      ctx.findings.push(...scanned.findings);
      continue;
    }

    out[k] = walkOpenEhrNode(v, `${nodePath}.${k}`, k, ownLabel, ctx);
  }

  return out;
}

/**
 * Checks whether input is an openEHR RM v1.1 Canonical JSON COMPOSITION / EHR_STATUS payload
 * or an array of openEHR RM objects.
 */
export function isOpenEhrComposition(input: string): boolean {
  const trimmed = input.trim();
  if (!trimmed || (!trimmed.startsWith("{") && !trimmed.startsWith("["))) {
    return false;
  }
  try {
    const parsed = JSON.parse(trimmed) as unknown;
    if (Array.isArray(parsed)) {
      return parsed.length > 0 && parsed.every((item) => isOpenEhrRecord(item));
    }
    return isOpenEhrRecord(parsed);
  } catch {
    return false;
  }
}

/**
 * De-identifies openEHR RM Canonical JSON compositions while preserving archetype_node_id,
 * template_id, SNOMED/LOINC defining_code entries, and DV_QUANTITY measurements.
 */
export function processOpenEhrComposition(
  input: string,
  profile: JurisdictionProfile,
  mode: DeidentifyMode,
  secret: string,
  vault: TokenVault,
  options: OpenEhrProcessOptions = {},
): { output: string; findings: PhiFinding[] } {
  const trimmed = input.trim();
  if (!trimmed) {
    return { output: input, findings: [] };
  }

  const parsed = JSON.parse(trimmed) as unknown;
  const findings: PhiFinding[] = [];
  const referenceYear = options.referenceYear ?? new Date().getUTCFullYear();
  const capAgeOver89 = options.capAgeOver89 ?? true;

  if (Array.isArray(parsed)) {
    const transformed = parsed.map((item, idx) => {
      if (!isPlainRecord(item)) return item;
      const subjectKey = extractSubjectKey(item, options.subjectId);
      const shiftDays = options.shiftDays ?? deriveShiftDays(secret, subjectKey);
      if (mode === "date-shift") {
        vault.recordDateShift(subjectKey, shiftDays);
      }
      return walkOpenEhrNode(item, `$[${idx}]`, "", "", {
        sourceText: input,
        profile,
        mode,
        shiftDays,
        referenceYear,
        capAgeOver89,
        vault,
        findings,
      });
    });
    return { output: JSON.stringify(transformed, null, 2), findings };
  }

  if (isPlainRecord(parsed)) {
    const subjectKey = extractSubjectKey(parsed, options.subjectId);
    const shiftDays = options.shiftDays ?? deriveShiftDays(secret, subjectKey);
    if (mode === "date-shift") {
      vault.recordDateShift(subjectKey, shiftDays);
    }
    const transformed = walkOpenEhrNode(parsed, "$", "", "", {
      sourceText: input,
      profile,
      mode,
      shiftDays,
      referenceYear,
      capAgeOver89,
      vault,
      findings,
    });
    return { output: JSON.stringify(transformed, null, 2), findings };
  }

  return { output: input, findings };
}

export const SAMPLE_OPENEHR_COMPOSITION = JSON.stringify(
  {
    _type: "COMPOSITION",
    archetype_node_id: "openEHR-EHR-COMPOSITION.encounter.v1",
    name: { _type: "DV_TEXT", value: "Outpatient Progress Note" },
    archetype_details: {
      archetype_id: { value: "openEHR-EHR-COMPOSITION.encounter.v1" },
      template_id: { value: "openehr_outpatient_encounter_v1" },
      rm_version: "1.1.0",
    },
    composer: {
      _type: "PARTY_IDENTIFIED",
      name: "Dr. Nguyen Hoang",
      identifiers: [
        {
          _type: "DV_IDENTIFIER",
          issuer: "VNM_MOH",
          assigner: "VNM_MOH",
          id: "NPI-1234567893",
          type: "NPI",
        },
      ],
    },
    context: {
      _type: "EVENT_CONTEXT",
      start_time: { _type: "DV_DATE_TIME", value: "2026-04-12T09:30:00Z" },
      end_time: { _type: "DV_DATE_TIME", value: "2026-04-12T10:15:00Z" },
      setting: {
        _type: "DV_CODED_TEXT",
        value: "secondary medical care",
        defining_code: {
          terminology_id: { value: "openehr" },
          code_string: "232",
        },
      },
      other_context: {
        _type: "ITEM_TREE",
        archetype_node_id: "at0001",
        items: [
          {
            _type: "ELEMENT",
            archetype_node_id: "at0002",
            name: { _type: "DV_TEXT", value: "Patient Date of Birth" },
            value: { _type: "DV_DATE", value: "1933-05-18" },
          },
          {
            _type: "ELEMENT",
            archetype_node_id: "at0003",
            name: { _type: "DV_TEXT", value: "Street Address" },
            value: { _type: "DV_TEXT", value: "742 Evergreen Terrace" },
          },
          {
            _type: "ELEMENT",
            archetype_node_id: "at0004",
            name: { _type: "DV_TEXT", value: "Postal Code" },
            value: { _type: "DV_TEXT", value: "94107" },
          },
        ],
      },
    },
    content: [
      {
        _type: "OBSERVATION",
        archetype_node_id: "openEHR-EHR-OBSERVATION.blood_pressure.v2",
        name: { _type: "DV_TEXT", value: "Blood Pressure" },
        data: {
          _type: "HISTORY",
          origin: { _type: "DV_DATE_TIME", value: "2026-04-12T09:30:00Z" },
          events: [
            {
              _type: "POINT_EVENT",
              time: { _type: "DV_DATE_TIME", value: "2026-04-12T09:35:00Z" },
              data: {
                _type: "ITEM_TREE",
                items: [
                  {
                    _type: "ELEMENT",
                    archetype_node_id: "at0004",
                    name: { _type: "DV_TEXT", value: "Systolic" },
                    value: { _type: "DV_QUANTITY", magnitude: 128, units: "mm[Hg]" },
                  },
                  {
                    _type: "ELEMENT",
                    archetype_node_id: "at0005",
                    name: { _type: "DV_TEXT", value: "Clinical Note" },
                    value: {
                      _type: "DV_TEXT",
                      value:
                        "Patient: Eleanor Vance (SSN 123-45-6789, tel 415-555-0192) stable; follow up in 2 weeks.",
                    },
                  },
                ],
              },
            },
          ],
        },
      },
    ],
  },
  null,
  2,
);
