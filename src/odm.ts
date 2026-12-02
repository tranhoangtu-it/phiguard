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

interface OdmSpanEdit {
  start: number;
  end: number;
  replacement: string;
  ruleId: string;
  ruleName: string;
  category: PhiCategory;
  severity: Severity;
  regulationRef: string;
  value: string;
  fieldPath: string;
}

export interface OdmProcessOptions {
  subjectId?: string;
  shiftDays?: number;
  referenceYear?: number;
  capAgeOver89?: boolean;
}

function escapeRegExpLiteral(value: string): string {
  return value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function escapeXmlText(value: string): string {
  return value.replaceAll("&", "&amp;").replaceAll("<", "&lt;").replaceAll(">", "&gt;");
}

function escapeXmlAttr(value: string): string {
  return escapeXmlText(value).replaceAll('"', "&quot;");
}

function isAlreadyRedacted(value: string): boolean {
  const trimmed = value.trim();
  if (!trimmed) return true;
  return (
    /^\[[A-Z0-9_]+\]$/.test(trimmed) ||
    trimmed === "1900-01-01" ||
    trimmed === "1900" ||
    trimmed === "00000" ||
    /^SUBJ_[A-Za-z0-9_-]+$/.test(trimmed)
  );
}

function addNonOverlappingSpan(spans: OdmSpanEdit[], edit: OdmSpanEdit): void {
  if (!edit.value.trim() || edit.replacement === edit.value) return;
  const overlaps = spans.some((s) => edit.start < s.end && edit.end > s.start);
  if (!overlaps) {
    spans.push(edit);
  }
}

function shiftOdmDateValue(
  raw: string,
  shiftDays: number,
  referenceYear: number,
  capAgeOver89: boolean,
  isBirthDate: boolean,
  mode: DeidentifyMode,
  vault: TokenVault,
): string {
  const trimmed = raw.trim();
  const isCompact = /^\d{8}(?:\d{4,6})?$/.test(trimmed);

  if (mode === "redact") {
    if (isBirthDate) {
      const birthYear = Number(trimmed.slice(0, 4));
      if (capAgeOver89 && Number.isFinite(birthYear) && referenceYear - birthYear > 89) {
        return isCompact ? "19000101" : "1900-01-01";
      }
      return "[REDACTED_DOB]";
    }
    return trimmed.length >= 4 && /^\d{4}/.test(trimmed) ? trimmed.slice(0, 4) : "[REDACTED_DATE]";
  }

  if (mode === "pseudonymize") {
    return vault.getToken(isBirthDate ? "DOB" : "DATE", trimmed, mode);
  }

  if (isCompact) {
    return shiftCompactDate(trimmed, { shiftDays, referenceYear, capAgeOver89 }, isBirthDate);
  }
  return shiftIsoDate(trimmed, { shiftDays, referenceYear, capAgeOver89 }, isBirthDate);
}

interface OidClassification {
  ruleId: string;
  ruleName: string;
  category: PhiCategory;
  severity: Severity;
  regulationRef: string;
  kind: "dob" | "date" | "zip" | "token" | "narrative";
}

function classifyOdmItemOid(itemOid: string): OidClassification | null {
  const upper = itemOid.toUpperCase();
  const tokens = upper.split(/[^A-Z0-9]+/).filter(Boolean);
  const has = (...candidates: string[]) => candidates.some((c) => tokens.includes(c));

  if (
    has("DOB", "BRTHDTC", "BIRTHDATE", "BIRTHDT", "BRTHDT", "DM_BRTHDTC") ||
    upper.includes("BIRTH") ||
    upper.includes("BRTHDT")
  ) {
    return {
      ruleId: "odm-subject-dob",
      ruleName: "CDISC ODM Subject Birth Date",
      category: "DOB",
      severity: "critical",
      regulationRef: "45 CFR §164.514(b)(2)(i)(C)",
      kind: "dob",
    };
  }

  if (
    has("SSN", "SOCSEC", "CCCD", "MYNUMBER") ||
    upper.endsWith("SSN") ||
    upper.includes("SOCSEC")
  ) {
    return {
      ruleId: "odm-subject-ssn",
      ruleName: "CDISC ODM National Identifier / SSN",
      category: "SSN",
      severity: "critical",
      regulationRef: "45 CFR §164.514(b)(2)(i)(G)",
      kind: "token",
    };
  }

  if (has("ZIP", "POSTAL", "ZIPCODE", "POSTALCODE") || upper.endsWith("ZIP")) {
    return {
      ruleId: "odm-subject-zip",
      ruleName: "CDISC ODM Subject Postal / ZIP Code",
      category: "ZIP_POSTAL",
      severity: "high",
      regulationRef: "45 CFR §164.514(b)(2)(i)(B)",
      kind: "zip",
    };
  }

  if (has("EMAIL", "MAIL") || upper.includes("EMAIL")) {
    return {
      ruleId: "odm-subject-email",
      ruleName: "CDISC ODM Subject Email",
      category: "EMAIL",
      severity: "high",
      regulationRef: "45 CFR §164.514(b)(2)(i)(F)",
      kind: "token",
    };
  }

  if (has("PHONE", "TEL", "MOBILE", "FAX", "CONTACTPHONE") || upper.includes("PHONE")) {
    return {
      ruleId: "odm-subject-phone",
      ruleName: "CDISC ODM Subject Telephone",
      category: "PHONE",
      severity: "high",
      regulationRef: "45 CFR §164.514(b)(2)(i)(D)",
      kind: "token",
    };
  }

  if (
    has("MRN", "SUBJID", "USUBJID", "PATID", "MEDREC", "CHARTID") ||
    upper.endsWith("MRN") ||
    upper.endsWith("SUBJID")
  ) {
    return {
      ruleId: "odm-subject-mrn",
      ruleName: "CDISC ODM Subject Identifier / MRN",
      category: "MRN",
      severity: "critical",
      regulationRef: "45 CFR §164.514(b)(2)(i)(H)",
      kind: "token",
    };
  }

  if (has("INVID", "INVNAME", "SITEPI", "INVESTIGATOR", "PHYSICIAN")) {
    return {
      ruleId: "odm-investigator-name",
      ruleName: "CDISC ODM Investigator / Practitioner Name",
      category: "PRACTITIONER_NAME",
      severity: "medium",
      regulationRef: "45 CFR §164.514(b)(2)(i)(A)",
      kind: "token",
    };
  }

  if (
    has("PATIENTNAME", "PATNAME", "FULLNAME", "FNAME", "LNAME", "FIRSTNAME", "LASTNAME", "NAME") ||
    upper.endsWith("_NAME") ||
    upper.endsWith(".NAME")
  ) {
    return {
      ruleId: "odm-subject-name",
      ruleName: "CDISC ODM Subject Name",
      category: "PATIENT_NAME",
      severity: "critical",
      regulationRef: "45 CFR §164.514(b)(2)(i)(A)",
      kind: "token",
    };
  }

  if (
    has("ADDR", "ADDRESS", "STREET", "CITY", "SITEADDR") ||
    upper.includes("ADDRESS") ||
    upper.includes("STREET")
  ) {
    return {
      ruleId: "odm-subject-address",
      ruleName: "CDISC ODM Subject Street / City Address",
      category: "ADDRESS",
      severity: "high",
      regulationRef: "45 CFR §164.514(b)(2)(i)(B)",
      kind: "token",
    };
  }

  if (
    has("DTC", "DT", "DATE", "VISITDT", "VISITDATE", "RFSTDTC", "RFENDTC", "AESTDTC", "AEENDTC") ||
    upper.endsWith("DTC") ||
    upper.endsWith("_DT") ||
    upper.endsWith(".DT") ||
    upper.endsWith("DATE")
  ) {
    return {
      ruleId: "odm-clinical-date",
      ruleName: "CDISC ODM Subject Visit / Event Date",
      category: "DATE",
      severity: "high",
      regulationRef: "45 CFR §164.514(b)(2)(i)(C)",
      kind: "date",
    };
  }

  if (
    has("COMMENT", "COMMENTS", "NARRATIVE", "NOTE", "NOTES", "MEMO", "DESCRIPTION", "TEXT") ||
    upper.includes("COMMENT") ||
    upper.includes("NARRATIVE")
  ) {
    return {
      ruleId: "odm-narrative-comment",
      ruleName: "CDISC ODM Narrative / Comment",
      category: "PATIENT_NAME",
      severity: "high",
      regulationRef: "45 CFR §164.514(b)(2)(i)(A)",
      kind: "narrative",
    };
  }

  return null;
}

/**
 * Detects CDISC ODM-XML 1.3 clinical trial / EDC exports (`<ODM>` / `<ClinicalData>` / `<SubjectData>`).
 */
export function isCdiscOdmXml(input: string): boolean {
  const trimmed = input.trimStart();
  if (!trimmed.startsWith("<")) return false;
  if (!/<(?:[A-Za-z0-9_-]+:)?ODM\b/i.test(trimmed)) return false;
  return (
    trimmed.includes("cdisc.org/ns/odm") ||
    (/<(?:[A-Za-z0-9_-]+:)?ClinicalData\b/i.test(trimmed) &&
      /<(?:[A-Za-z0-9_-]+:)?SubjectData\b/i.test(trimmed))
  );
}

/**
 * Audits and de-identifies CDISC ODM-XML 1.3 payloads while preserving OIDs, XML tags, and clinical endpoints.
 */
export function processCdiscOdmXml(
  input: string,
  profile: JurisdictionProfile,
  mode: DeidentifyMode,
  secret: string,
  vault: TokenVault,
  options: OdmProcessOptions = {},
): { output: string; findings: PhiFinding[] } {
  const referenceYear = options.referenceYear ?? new Date().getUTCFullYear();
  const capAgeOver89 = options.capAgeOver89 ?? true;
  const defaultShiftDays =
    options.shiftDays ?? deriveShiftDays(secret, options.subjectId ?? "odm-default-subject");

  const spans: OdmSpanEdit[] = [];
  const patientNames = new Set<string>();

  interface SubjectRange {
    start: number;
    end: number;
    shiftDays: number;
  }
  const subjectRanges: SubjectRange[] = [];

  // 1. Inspect <SubjectData SubjectKey="..."> blocks and derive per-subject shift offsets
  const subjectRe = /<((?:[A-Za-z0-9_-]+:)?SubjectData)\b([^>]*)>([\s\S]*?)<\/\1>/gi;
  for (let m = subjectRe.exec(input); m !== null; m = subjectRe.exec(input)) {
    const attrs = m[2] ?? "";
    const openTagStart = m.index;
    const blockEnd = m.index + m[0].length;
    const keyMatch = attrs.match(/\bSubjectKey\s*=\s*"([^"]*)"/i);
    let subjShift = defaultShiftDays;
    if (keyMatch) {
      const subjKey = (keyMatch[1] ?? "").trim();
      if (subjKey && !isAlreadyRedacted(subjKey)) {
        subjShift = options.shiftDays ?? deriveShiftDays(secret, `odm:${subjKey}`);
        if (mode === "date-shift") {
          vault.recordDateShift(subjKey, subjShift);
        }
        const replacement = vault.getToken("MRN", subjKey, mode);
        const attrRel = attrs.indexOf(keyMatch[0]);
        const valRel = keyMatch[0].indexOf(`"${keyMatch[1]}"`);
        if (attrRel !== -1 && valRel !== -1) {
          const tagPrefixLen = 1 + (m[1]?.length ?? 0);
          const absValStart = openTagStart + tagPrefixLen + attrRel + valRel + 1;
          const absValEnd = absValStart + (keyMatch[1]?.length ?? 0);
          addNonOverlappingSpan(spans, {
            start: absValStart,
            end: absValEnd,
            replacement: escapeXmlAttr(replacement),
            ruleId: "odm-subject-key",
            ruleName: "CDISC ODM SubjectData SubjectKey",
            category: "MRN",
            severity: "critical",
            regulationRef: "45 CFR §164.514(b)(2)(i)(H)",
            value: subjKey,
            fieldPath: "ODM.ClinicalData.SubjectData.@SubjectKey",
          });
        }
      }
    }
    subjectRanges.push({ start: openTagStart, end: blockEnd, shiftDays: subjShift });
  }

  function shiftForPosition(pos: number): number {
    for (const r of subjectRanges) {
      if (pos >= r.start && pos < r.end) return r.shiftDays;
    }
    return defaultShiftDays;
  }

  // First pass: collect patient names for free-text narrative scrubbing
  const itemPassRe =
    /<(?:[A-Za-z0-9_-]+:)?ItemData(?:String|Date|Datetime|PartialDate|PartialDatetime)?\b([^>]*)(?:\/>|>([\s\S]*?)<\/(?:[A-Za-z0-9_-]+:)?ItemData(?:String|Date|Datetime|PartialDate|PartialDatetime)?>)/gi;
  const itemMatches: Array<{
    fullStart: number;
    attrs: string;
    attrsStart: number;
    innerText: string;
    innerStart: number;
    selfClosing: boolean;
  }> = [];

  for (let m = itemPassRe.exec(input); m !== null; m = itemPassRe.exec(input)) {
    const rawTag = m[0] ?? "";
    const openEnd = rawTag.indexOf(">");
    const tagHeader = openEnd !== -1 ? rawTag.slice(0, openEnd) : rawTag;
    const nameEndMatch = tagHeader.match(/^<[A-Za-z0-9_:-]+/);
    const prefixLen = nameEndMatch ? nameEndMatch[0].length : 0;
    const attrs = m[1] ?? "";
    const attrsStart = m.index + prefixLen;
    const selfClosing = rawTag.trimEnd().endsWith("/>");
    const innerText = m[2] ?? "";
    const innerStart = openEnd !== -1 ? m.index + openEnd + 1 : m.index;

    itemMatches.push({
      fullStart: m.index,
      attrs,
      attrsStart,
      innerText,
      innerStart,
      selfClosing,
    });

    const oidMatch = attrs.match(/\bItemOID\s*=\s*"([^"]*)"/i);
    if (!oidMatch) continue;
    const spec = classifyOdmItemOid(oidMatch[1] ?? "");
    if (!spec || spec.category !== "PATIENT_NAME" || spec.kind === "narrative") continue;
    const valAttrMatch = attrs.match(/\bValue\s*=\s*"([^"]*)"/i);
    const valText = (valAttrMatch ? valAttrMatch[1] : innerText) ?? "";
    const trimmedVal = valText.trim();
    if (trimmedVal.length >= 2 && !isAlreadyRedacted(trimmedVal)) {
      patientNames.add(trimmedVal);
      for (const part of trimmedVal.split(/[\s,^]+/)) {
        if (part.trim().length >= 3) patientNames.add(part.trim());
      }
    }
  }

  function scrubFreeTextSpan(
    rawText: string,
    absStart: number,
    fieldPath: string,
    shiftDays: number,
  ): void {
    for (const phrase of [...patientNames].sort((a, b) => b.length - a.length)) {
      const pRe = new RegExp(`\\b${escapeRegExpLiteral(phrase)}\\b`, "gi");
      for (let pm = pRe.exec(rawText); pm !== null; pm = pRe.exec(rawText)) {
        const val = pm[0];
        if (isAlreadyRedacted(val)) continue;
        const replacement = vault.getToken("PATIENT_NAME", val, mode);
        addNonOverlappingSpan(spans, {
          start: absStart + pm.index,
          end: absStart + pm.index + val.length,
          replacement: escapeXmlText(replacement),
          ruleId: "odm-narrative-patient-name",
          ruleName: "CDISC ODM Narrative Patient Name",
          category: "PATIENT_NAME",
          severity: "critical",
          regulationRef: "45 CFR §164.514(b)(2)(i)(A)",
          value: val,
          fieldPath,
        });
      }
    }

    const detected = scanAndDeidentifyText(
      rawText,
      { profile, mode, vault, shiftDays, referenceYear, capAgeOver89 },
      fieldPath,
    );
    for (const f of detected.findings) {
      const rawSlice = rawText.slice(f.start, f.end);
      if (isAlreadyRedacted(rawSlice)) continue;
      addNonOverlappingSpan(spans, {
        start: absStart + f.start,
        end: absStart + f.end,
        replacement: escapeXmlText(f.replacement ?? vault.getToken(f.category, rawSlice, mode)),
        ruleId: f.ruleId,
        ruleName: f.ruleName,
        category: f.category,
        severity: f.severity,
        regulationRef: f.regulationRef,
        value: rawSlice,
        fieldPath: f.fieldPath ?? fieldPath,
      });
    }
  }

  // 2. Process all <ItemData*> occurrences
  for (const item of itemMatches) {
    const oidMatch = item.attrs.match(/\bItemOID\s*=\s*"([^"]*)"/i);
    if (!oidMatch) continue;
    const itemOid = oidMatch[1] ?? "";
    const spec = classifyOdmItemOid(itemOid);
    if (!spec) continue;

    const shiftDays = shiftForPosition(item.fullStart);
    const valAttrMatch = item.attrs.match(/\bValue\s*=\s*"([^"]*)"/i);

    let valRaw = "";
    let valAbsStart = -1;
    let isAttribute = false;

    if (valAttrMatch) {
      valRaw = valAttrMatch[1] ?? "";
      const attrRel = item.attrs.indexOf(valAttrMatch[0]);
      const quoteRel = valAttrMatch[0].indexOf(`"${valRaw}"`);
      if (attrRel !== -1 && quoteRel !== -1) {
        valAbsStart = item.attrsStart + attrRel + quoteRel + 1;
        isAttribute = true;
      }
    } else if (!item.selfClosing && item.innerText.trim().length > 0) {
      const trimmed = item.innerText.trim();
      const rel = item.innerText.indexOf(trimmed);
      valRaw = trimmed;
      valAbsStart = item.innerStart + Math.max(0, rel);
      isAttribute = false;
    }

    if (valAbsStart === -1 || !valRaw.trim() || isAlreadyRedacted(valRaw)) continue;
    const trimmed = valRaw.trim();
    const trimShift = valRaw.indexOf(trimmed);
    const fieldPath = `ODM.ItemData[@ItemOID="${itemOid}"]`;

    if (spec.kind === "narrative") {
      scrubFreeTextSpan(valRaw, valAbsStart, fieldPath, shiftDays);
      continue;
    }

    let replacement: string;
    if (spec.kind === "dob") {
      replacement = shiftOdmDateValue(
        trimmed,
        shiftDays,
        referenceYear,
        capAgeOver89,
        true,
        mode,
        vault,
      );
    } else if (spec.kind === "date") {
      replacement = shiftOdmDateValue(
        trimmed,
        shiftDays,
        referenceYear,
        capAgeOver89,
        false,
        mode,
        vault,
      );
    } else if (spec.kind === "zip") {
      replacement =
        mode === "redact" || mode === "date-shift"
          ? generalizeHipaaZip(trimmed)
          : vault.getToken("ZIP_POSTAL", trimmed, mode);
    } else {
      replacement = vault.getToken(spec.category, trimmed, mode);
    }

    if (replacement === trimmed) continue;
    const formatted = isAttribute ? escapeXmlAttr(replacement) : escapeXmlText(replacement);
    addNonOverlappingSpan(spans, {
      start: valAbsStart + Math.max(0, trimShift),
      end: valAbsStart + Math.max(0, trimShift) + trimmed.length,
      replacement: formatted,
      ruleId: spec.ruleId,
      ruleName: spec.ruleName,
      category: spec.category,
      severity: spec.severity,
      regulationRef: spec.regulationRef,
      value: trimmed,
      fieldPath,
    });
  }

  // 3. Scrub free-text inside <Annotation><Comment>...</Comment></Annotation>
  const commentTagRe = /<((?:[A-Za-z0-9_-]+:)?Comment)\b([^>]*)>([\s\S]*?)<\/\1>/gi;
  for (let cm = commentTagRe.exec(input); cm !== null; cm = commentTagRe.exec(input)) {
    const innerStart = cm.index + cm[0].indexOf(">") + 1;
    const body = cm[3] ?? "";
    if (!body.trim()) continue;
    scrubFreeTextSpan(body, innerStart, "ODM.Annotation.Comment", shiftForPosition(cm.index));
  }

  spans.sort((a, b) => a.start - b.start);

  const findings: PhiFinding[] = [];
  const parts: string[] = [];
  let cursor = 0;

  for (const sp of spans) {
    parts.push(input.slice(cursor, sp.start));
    parts.push(sp.replacement);
    cursor = sp.end;
    const { line, column } = getLineAndColumn(input, sp.start);
    findings.push({
      ruleId: sp.ruleId,
      ruleName: sp.ruleName,
      category: sp.category,
      severity: sp.severity,
      regulationRef: sp.regulationRef,
      line,
      column,
      start: sp.start,
      end: sp.end,
      maskedValue: maskPhiValue(sp.value),
      replacement: sp.replacement,
      fieldPath: sp.fieldPath,
    });
  }

  parts.push(input.slice(cursor));
  return {
    output: parts.join(""),
    findings,
  };
}
