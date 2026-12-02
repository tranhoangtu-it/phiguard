import { generalizeHipaaZip, isValidNpi, isValidSsn } from "./checksums.js";
import { deriveShiftDays, shiftCompactDate } from "./date-shift.js";
import { getLineAndColumn, maskPhiValue, scanAndDeidentifyText } from "./detectors.js";
import type {
  DeidentifyMode,
  JurisdictionProfile,
  PhiCategory,
  PhiFinding,
  Severity,
} from "./types.js";
import type { TokenVault } from "./vault.js";

interface CdaSpanEdit {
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

const CDA_ELEMENT_RULES: ReadonlyArray<{
  tag: string;
  ruleId: string;
  ruleName: string;
  category: PhiCategory;
  severity: Severity;
  regulationRef: string;
  isZip?: boolean;
}> = [
  {
    tag: "given",
    ruleId: "cda-name-given",
    ruleName: "HL7 CDA <given> Name",
    category: "PATIENT_NAME",
    severity: "critical",
    regulationRef: "45 CFR §164.514(b)(2)(i)(A)",
  },
  {
    tag: "family",
    ruleId: "cda-name-family",
    ruleName: "HL7 CDA <family> Name",
    category: "PATIENT_NAME",
    severity: "critical",
    regulationRef: "45 CFR §164.514(b)(2)(i)(A)",
  },
  {
    tag: "prefix",
    ruleId: "cda-name-prefix",
    ruleName: "HL7 CDA <prefix> Name",
    category: "PRACTITIONER_NAME",
    severity: "low",
    regulationRef: "45 CFR §164.514(b)(2)(i)(A)",
  },
  {
    tag: "suffix",
    ruleId: "cda-name-suffix",
    ruleName: "HL7 CDA <suffix> Name",
    category: "PATIENT_NAME",
    severity: "low",
    regulationRef: "45 CFR §164.514(b)(2)(i)(A)",
  },
  {
    tag: "streetAddressLine",
    ruleId: "cda-addr-street",
    ruleName: "HL7 CDA <streetAddressLine>",
    category: "ADDRESS",
    severity: "high",
    regulationRef: "45 CFR §164.514(b)(2)(i)(B)",
  },
  {
    tag: "city",
    ruleId: "cda-addr-city",
    ruleName: "HL7 CDA <city>",
    category: "ADDRESS",
    severity: "medium",
    regulationRef: "45 CFR §164.514(b)(2)(i)(B)",
  },
  {
    tag: "county",
    ruleId: "cda-addr-county",
    ruleName: "HL7 CDA <county>",
    category: "ADDRESS",
    severity: "medium",
    regulationRef: "45 CFR §164.514(b)(2)(i)(B)",
  },
  {
    tag: "postalCode",
    ruleId: "cda-addr-zip",
    ruleName: "HL7 CDA <postalCode>",
    category: "ZIP_POSTAL",
    severity: "high",
    regulationRef: "45 CFR §164.514(b)(2)(i)(B)",
    isZip: true,
  },
];

const CDA_ELEMENT_RULE_MAP = new Map(CDA_ELEMENT_RULES.map((r) => [r.tag, r]));

const CDA_TIME_TAGS = ["birthTime", "effectiveTime", "low", "high"] as const;

function isPlaceholderValue(value: string): boolean {
  const trimmed = value.trim();
  return trimmed.length === 0 || /^\[[A-Z0-9_]+\]$/.test(trimmed);
}

/**
 * Returns true when input looks like an HL7 CDA R2 / C-CDA XML document (`<ClinicalDocument>`).
 */
export function isCdaXml(input: string): boolean {
  const trimmed = input.trimStart();
  if (!trimmed.startsWith("<")) return false;
  return (
    /<(?:[A-Za-z0-9_-]+:)?ClinicalDocument\b/.test(trimmed) || trimmed.includes("urn:hl7-org:v3")
  );
}

function extractCdaSubjectId(xml: string): string | undefined {
  const match = xml.match(
    /<(?:[A-Za-z0-9_-]+:)?recordTarget\b[\s\S]*?<(?:[A-Za-z0-9_-]+:)?patientRole\b[\s\S]*?<(?:[A-Za-z0-9_-]+:)?id\b[^>]*\bextension=(["'])([^"']+)\1/i,
  );
  const val = match?.[2]?.trim();
  return val && !isPlaceholderValue(val) ? val : undefined;
}

function classifyCdaIdContext(
  prefixWindow: string,
  rootOid: string,
  value: string,
): {
  category: PhiCategory;
  severity: Severity;
  role: string;
} {
  if (rootOid === "2.16.840.1.113883.4.1" || isValidSsn(value)) {
    return { category: "SSN", severity: "critical", role: "ssn" };
  }
  if (rootOid === "2.16.840.1.113883.4.6" || isValidNpi(value)) {
    return { category: "NPI", severity: "high", role: "npi" };
  }
  const lastPatientRole = Math.max(
    prefixWindow.lastIndexOf("<patientRole"),
    prefixWindow.lastIndexOf(":patientRole"),
  );
  const lastAuthor = Math.max(
    prefixWindow.lastIndexOf("<assignedAuthor"),
    prefixWindow.lastIndexOf(":assignedAuthor"),
    prefixWindow.lastIndexOf("<assignedEntity"),
    prefixWindow.lastIndexOf(":assignedEntity"),
  );
  if (lastPatientRole > lastAuthor) {
    return { category: "MRN", severity: "critical", role: "patient" };
  }
  return { category: "ACCOUNT", severity: "medium", role: "document" };
}

function transformCdaTimeValue(
  raw: string,
  mode: DeidentifyMode,
  shiftDays: number,
  referenceYear: number,
  capAgeOver89: boolean,
  isBirthDate: boolean,
): string {
  const clean = raw.trim();
  if (!clean) return clean;
  // Preserve YYYYMMDD[HHMM[SS][+/-ZZZZ]] timezone suffix if present
  const m = clean.match(/^(\d{4})(\d{2})?(\d{2})?(\d*)([+-]\d{4}|Z)?$/);
  if (!m) {
    return mode === "date-shift" ? clean : "[REDACTED_DATE]";
  }
  const yearStr = m[1] ?? "";
  const monthStr = m[2] ?? "";
  const dayStr = m[3] ?? "";
  const digitsTail = m[4] ?? "";
  const tzSuffix = m[5] ?? "";
  const yearNum = Number(yearStr);

  if (mode === "date-shift" && monthStr && dayStr) {
    const core = `${yearStr}${monthStr}${dayStr}${digitsTail}`;
    const shifted = shiftCompactDate(core, { shiftDays, referenceYear, capAgeOver89 }, isBirthDate);
    return `${shifted}${tzSuffix}`;
  }
  if (isBirthDate && capAgeOver89 && referenceYear - yearNum > 89) {
    return "1900";
  }
  return mode === "date-shift" ? clean : yearStr;
}

function addNonOverlappingSpan(spans: CdaSpanEdit[], candidate: CdaSpanEdit): void {
  if (candidate.start >= candidate.end) return;
  if (spans.some((s) => candidate.start < s.end && candidate.end > s.start)) return;
  spans.push(candidate);
}

function findAttributeValueSpan(
  fullTag: string,
  attrName: string,
): { offsetInTag: number; value: string } | undefined {
  const regex = new RegExp(`\\b${attrName}\\s*=\\s*(["'])([^"']+)\\1`);
  const m = fullTag.match(regex);
  if (!m || m.index === undefined) return undefined;
  const quote = m[1];
  const value = m[2];
  if (!quote || value === undefined) return undefined;
  const qIdx = m[0].indexOf(quote);
  if (qIdx === -1) return undefined;
  return { offsetInTag: m.index + qIdx + 1, value };
}

function escapeRegExpLiteral(value: string): string {
  return value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function collectKnownPatientPhrases(xml: string): string[] {
  const phrases: string[] = [];
  const nameBlockRegex = /<(?:[A-Za-z0-9_-]+:)?name\b[^>]*>([\s\S]*?)<\/(?:[A-Za-z0-9_-]+:)?name>/g;
  for (let m = nameBlockRegex.exec(xml); m !== null; m = nameBlockRegex.exec(xml)) {
    const block = m[1] ?? "";
    const given = block.match(/<(?:[A-Za-z0-9_-]+:)?given\b[^>]*>([^<]+)<\//)?.[1]?.trim();
    const family = block.match(/<(?:[A-Za-z0-9_-]+:)?family\b[^>]*>([^<]+)<\//)?.[1]?.trim();
    if (given && family) {
      phrases.push(`${given} ${family}`);
    }
    if (given && given.length >= 3) phrases.push(given);
    if (family && family.length >= 3) phrases.push(family);
  }
  return [...new Set(phrases)].sort((a, b) => b.length - a.length);
}

/**
 * De-identifies HL7 C-CDA / CDA R2 XML clinical documents (`<ClinicalDocument>`) with zero external XML parser dependencies,
 * scrubbing `<id extension>`, `<name>`/`<addr>`/`<telecom>` elements, `<birthTime>`/`<effectiveTime>` attributes, and `<text>` narrative blocks
 * while preserving template OIDs, coded LOINC/SNOMED elements, and numeric observation values.
 */
export function processCdaXml(
  input: string,
  profile: JurisdictionProfile,
  mode: DeidentifyMode,
  secret: string,
  vault: TokenVault,
  options: {
    subjectId?: string;
    shiftDays?: number;
    referenceYear?: number;
    capAgeOver89?: boolean;
  },
): { output: string; findings: PhiFinding[] } {
  const referenceYear = options.referenceYear ?? new Date().getUTCFullYear();
  const capAgeOver89 = options.capAgeOver89 ?? true;
  const subjectId = options.subjectId ?? extractCdaSubjectId(input) ?? "default-subject";
  const shiftDays = options.shiftDays ?? deriveShiftDays(secret, subjectId);

  if (mode === "date-shift") {
    vault.recordDateShift(subjectId, shiftDays);
  }

  const spans: CdaSpanEdit[] = [];

  // 1. De-identify `<id ... extension="..."/>` elements (never touches `<templateId>`)
  const idRegex = /<(?:[A-Za-z0-9_-]+:)?id\b[^>]*>/g;
  for (let m = idRegex.exec(input); m !== null; m = idRegex.exec(input)) {
    const fullTag = m[0];
    if (/\bnullFlavor\s*=/.test(fullTag)) continue;
    const extAttr = findAttributeValueSpan(fullTag, "extension");
    if (!extAttr) continue;
    const val = extAttr.value;
    if (isPlaceholderValue(val)) continue;

    const rootMatch = fullTag.match(/\broot\s*=\s*(["'])([^"']+)\1/);
    const rootOid = rootMatch?.[2]?.trim() ?? "";
    const prefixStart = Math.max(0, m.index - 400);
    const { category, severity, role } = classifyCdaIdContext(
      input.slice(prefixStart, m.index),
      rootOid,
      val,
    );
    const replacement = vault.getToken(category, val, mode);
    if (replacement === val) continue;

    addNonOverlappingSpan(spans, {
      start: m.index + extAttr.offsetInTag,
      end: m.index + extAttr.offsetInTag + val.length,
      replacement,
      ruleId: `cda-id-${role}`,
      ruleName: `HL7 CDA <id> (${role})`,
      category,
      severity,
      regulationRef: "45 CFR §164.514(b)(2)(i)(H)/(R)",
      value: val,
      fieldPath: `ClinicalDocument.id[@extension:${role}]`,
    });
  }

  // 2. De-identify `<telecom value="tel:...|mailto:..."/>` attributes
  const telecomRegex = /<(?:[A-Za-z0-9_-]+:)?telecom\b[^>]*>/g;
  for (let m = telecomRegex.exec(input); m !== null; m = telecomRegex.exec(input)) {
    const fullTag = m[0];
    const valAttr = findAttributeValueSpan(fullTag, "value");
    if (!valAttr) continue;
    const rawAttr = valAttr.value;
    if (isPlaceholderValue(rawAttr)) continue;

    const isEmail = rawAttr.toLowerCase().startsWith("mailto:") || rawAttr.includes("@");
    const scheme = rawAttr.match(/^(tel:|mailto:|fax:)/i)?.[1] ?? "";
    const core = rawAttr.slice(scheme.length).trim();
    if (isPlaceholderValue(core)) continue;

    const category: PhiCategory = isEmail ? "EMAIL" : "PHONE";
    const replacement = `${scheme}${vault.getToken(category, core, mode)}`;
    if (replacement === rawAttr) continue;

    addNonOverlappingSpan(spans, {
      start: m.index + valAttr.offsetInTag,
      end: m.index + valAttr.offsetInTag + rawAttr.length,
      replacement,
      ruleId: isEmail ? "cda-telecom-email" : "cda-telecom-phone",
      ruleName: isEmail ? "HL7 CDA <telecom> Email" : "HL7 CDA <telecom> Phone",
      category,
      severity: "high",
      regulationRef: "45 CFR §164.514(b)(2)(i)(D)/(F)",
      value: rawAttr,
      fieldPath: "ClinicalDocument.telecom[@value]",
    });
  }

  // 3. De-identify `<birthTime>`, `<effectiveTime>`, `<low>`, `<high>` attributes (`value="..."`)
  const timeTagUnion = CDA_TIME_TAGS.join("|");
  const timeRegex = new RegExp(`<(?:[A-Za-z0-9_-]+:)?(${timeTagUnion})\\b[^>]*>`, "g");
  for (let m = timeRegex.exec(input); m !== null; m = timeRegex.exec(input)) {
    const tagName = m[1] ?? "effectiveTime";
    const fullTag = m[0];
    if (/\bnullFlavor\s*=/.test(fullTag)) continue;
    const valAttr = findAttributeValueSpan(fullTag, "value");
    if (!valAttr) continue;
    const rawDate = valAttr.value;
    if (isPlaceholderValue(rawDate) || /^1900(?:0101)?$/.test(rawDate.trim())) continue;

    const isBirthDate = tagName === "birthTime";
    const replacement = transformCdaTimeValue(
      rawDate,
      mode,
      shiftDays,
      referenceYear,
      capAgeOver89,
      isBirthDate,
    );
    if (replacement === rawDate) continue;

    addNonOverlappingSpan(spans, {
      start: m.index + valAttr.offsetInTag,
      end: m.index + valAttr.offsetInTag + rawDate.length,
      replacement,
      ruleId: isBirthDate ? "cda-birth-time" : "cda-effective-time",
      ruleName: `HL7 CDA <${tagName}>`,
      category: isBirthDate ? "DOB" : "DATE",
      severity: isBirthDate ? "high" : "low",
      regulationRef: "45 CFR §164.514(b)(2)(i)(C)",
      value: rawDate,
      fieldPath: `ClinicalDocument.${tagName}[@value]`,
    });
  }

  // 4. De-identify element text for names and postal addresses
  const elemUnion = CDA_ELEMENT_RULES.map((r) => r.tag).join("|");
  const elemRegex = new RegExp(
    `<(?:([A-Za-z0-9_-]+):)?(${elemUnion})(?:\\s[^>]*)?>([^<]+)</(?:\\1:)?\\2>`,
    "g",
  );
  for (let m = elemRegex.exec(input); m !== null; m = elemRegex.exec(input)) {
    const tagName = m[2] ?? "";
    const inner = m[3] ?? "";
    const trimmed = inner.trim();
    if (isPlaceholderValue(trimmed)) continue;

    const spec = CDA_ELEMENT_RULE_MAP.get(tagName);
    if (!spec) continue;

    const replacement =
      spec.isZip && (mode === "redact" || mode === "date-shift")
        ? generalizeHipaaZip(trimmed)
        : vault.getToken(spec.category, trimmed, mode);
    if (replacement === trimmed) continue;

    const innerStart = m.index + m[0].indexOf(">") + 1;
    const trimmedOffset = inner.indexOf(trimmed);
    addNonOverlappingSpan(spans, {
      start: innerStart + trimmedOffset,
      end: innerStart + trimmedOffset + trimmed.length,
      replacement,
      ruleId: spec.ruleId,
      ruleName: spec.ruleName,
      category: spec.category,
      severity: spec.severity,
      regulationRef: spec.regulationRef,
      value: trimmed,
      fieldPath: `ClinicalDocument.${tagName}`,
    });
  }

  // 5. Scrub free-text `<text>` section narrative blocks (preserving child XML tags safely)
  const knownPhrases = collectKnownPatientPhrases(input);
  const phraseRegex =
    knownPhrases.length > 0
      ? new RegExp(`\\b(${knownPhrases.map(escapeRegExpLiteral).join("|")})\\b`, "g")
      : undefined;
  const narrativeBlockRegex =
    /<(?:[A-Za-z0-9_-]+:)?text\b[^>]*>([\s\S]*?)<\/(?:[A-Za-z0-9_-]+:)?text>/g;
  for (let m = narrativeBlockRegex.exec(input); m !== null; m = narrativeBlockRegex.exec(input)) {
    const blockBody = m[1] ?? "";
    const bodyStart = m.index + m[0].indexOf(">") + 1;
    // Scan plain text segments outside XML tags inside `<text>`
    const textNodeRegex = /(^|>)([^<>]+)(?=<|$)/g;
    for (
      let tMatch = textNodeRegex.exec(blockBody);
      tMatch !== null;
      tMatch = textNodeRegex.exec(blockBody)
    ) {
      const textSegment = tMatch[2] ?? "";
      if (!textSegment.trim()) continue;
      const segStart = bodyStart + tMatch.index + (tMatch[1]?.length ?? 0);
      const scanned = scanAndDeidentifyText(
        textSegment,
        {
          profile,
          mode,
          vault,
          shiftDays,
          referenceYear,
          capAgeOver89,
        },
        "ClinicalDocument.section.text",
      );
      for (const f of scanned.findings) {
        addNonOverlappingSpan(spans, {
          start: segStart + f.start,
          end: segStart + f.end,
          replacement: f.replacement ?? "[REDACTED]",
          ruleId: f.ruleId,
          ruleName: f.ruleName,
          category: f.category,
          severity: f.severity,
          regulationRef: f.regulationRef,
          value: textSegment.slice(f.start, f.end),
          fieldPath: "ClinicalDocument.section.text",
        });
      }

      if (phraseRegex) {
        phraseRegex.lastIndex = 0;
        for (
          let pMatch = phraseRegex.exec(textSegment);
          pMatch !== null;
          pMatch = phraseRegex.exec(textSegment)
        ) {
          const phrase = pMatch[1] ?? "";
          if (!phrase || isPlaceholderValue(phrase)) continue;
          const absStart = segStart + pMatch.index;
          const absEnd = absStart + phrase.length;
          addNonOverlappingSpan(spans, {
            start: absStart,
            end: absEnd,
            replacement: vault.getToken("PATIENT_NAME", phrase, mode),
            ruleId: "cda-narrative-known-name",
            ruleName: "HL7 CDA Narrative Known Name",
            category: "PATIENT_NAME",
            severity: "critical",
            regulationRef: "45 CFR §164.514(b)(2)(i)(A)",
            value: phrase,
            fieldPath: "ClinicalDocument.section.text",
          });
        }
      }
    }
  }

  spans.sort((a, b) => a.start - b.start);

  const findings: PhiFinding[] = [];
  const chunks: string[] = [];
  let cursor = 0;

  for (const edit of spans) {
    chunks.push(input.slice(cursor, edit.start));
    chunks.push(edit.replacement);
    cursor = edit.end;

    const { line, column } = getLineAndColumn(input, edit.start);
    findings.push({
      ruleId: edit.ruleId,
      ruleName: edit.ruleName,
      category: edit.category,
      severity: edit.severity,
      regulationRef: edit.regulationRef,
      line,
      column,
      start: edit.start,
      end: edit.end,
      maskedValue: maskPhiValue(edit.value),
      replacement: edit.replacement,
      fieldPath: edit.fieldPath,
    });
  }
  chunks.push(input.slice(cursor));

  return {
    output: chunks.join(""),
    findings,
  };
}
