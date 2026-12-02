import { base64ToUtf8, utf8ToBase64 } from "./crypto-lite.js";
import { deriveShiftDays, shiftCompactDate } from "./date-shift.js";
import { getLineAndColumn, maskPhiValue } from "./detectors.js";
import type { DeidentifyMode, PhiCategory, PhiFinding } from "./types.js";
import type { TokenVault } from "./vault.js";

interface VnXmlTagRule {
  tag: string;
  category: PhiCategory;
  severity: PhiFinding["severity"];
  isDate?: boolean;
  isBirthDate?: boolean;
}

// Sensitive XML elements in Vietnam Ministry of Health QD 130/QD-BYT & QD 4750/QD-BYT (XML1 - XML15)
const VN_XML4750_TAG_RULES: VnXmlTagRule[] = [
  { tag: "MA_LK", category: "MRN", severity: "critical" },
  { tag: "MA_BN", category: "MRN", severity: "critical" },
  { tag: "HO_TEN", category: "PATIENT_NAME", severity: "critical" },
  { tag: "NGAY_SINH", category: "DOB", severity: "high", isDate: true, isBirthDate: true },
  { tag: "DIA_CHI", category: "ADDRESS", severity: "high" },
  { tag: "MA_THE_BHYT", category: "BHYT", severity: "critical" },
  { tag: "MA_THE", category: "BHYT", severity: "critical" },
  { tag: "SO_CCCD", category: "CCCD", severity: "critical" },
  { tag: "DIEN_THOAI", category: "PHONE", severity: "high" },
  { tag: "HO_TEN_CHA", category: "PATIENT_NAME", severity: "high" },
  { tag: "HO_TEN_ME", category: "PATIENT_NAME", severity: "high" },
  { tag: "NGUOI_GIAM_HO", category: "PATIENT_NAME", severity: "high" },
  { tag: "TEN_BAC_SI", category: "PRACTITIONER_NAME", severity: "medium" },
  { tag: "HO_TEN_BS", category: "PRACTITIONER_NAME", severity: "medium" },
  { tag: "MA_BAC_SI", category: "PRACTITIONER_NAME", severity: "medium" },
  { tag: "MACCHN", category: "NPI", severity: "medium" },
  { tag: "SO_GIAYCHUNGNHAN", category: "ACCOUNT", severity: "medium" },
  { tag: "NGAY_VAO", category: "DATE", severity: "medium", isDate: true },
  { tag: "NGAY_RA", category: "DATE", severity: "medium", isDate: true },
  { tag: "NGAY_YL", category: "DATE", severity: "low", isDate: true },
  { tag: "NGAY_KQ", category: "DATE", severity: "low", isDate: true },
  { tag: "NGAY_TAI_KHAM", category: "DATE", severity: "low", isDate: true },
];

const TAG_RULE_MAP = new Map<string, VnXmlTagRule>(VN_XML4750_TAG_RULES.map((r) => [r.tag, r]));

function transformXmlDate(
  raw: string,
  mode: DeidentifyMode,
  shiftDays: number,
  referenceYear: number,
  capAgeOver89: boolean,
  isBirthDate: boolean,
): string {
  const clean = raw.trim();
  if (mode === "date-shift" && /^\d{8,14}$/.test(clean)) {
    return shiftCompactDate(clean, { shiftDays, referenceYear, capAgeOver89 }, isBirthDate);
  }
  const yr = clean.slice(0, 4);
  if (/^\d{4}/.test(yr)) {
    if (isBirthDate && capAgeOver89 && referenceYear - Number(yr) > 89) {
      return "19000101";
    }
    return `${yr}0101`;
  }
  return "[REDACTED_DATE]";
}

function scrubFlatXmlTags(
  xml: string,
  mode: DeidentifyMode,
  vault: TokenVault,
  shiftDays: number,
  referenceYear: number,
  capAgeOver89: boolean,
  fieldPrefix: string,
): { output: string; findings: PhiFinding[] } {
  const findings: PhiFinding[] = [];
  const tagNames = VN_XML4750_TAG_RULES.map((r) => r.tag).join("|");
  const tagRegex = new RegExp(`<(${tagNames})>([^<]+)</\\1>`, "g");

  const output = xml.replace(
    tagRegex,
    (full, tagName: string, innerValue: string, offset: number) => {
      const trimmed = innerValue.trim();
      if (!trimmed || /^\[[A-Z0-9_]+\]$/.test(trimmed)) {
        return full;
      }

      const rule = TAG_RULE_MAP.get(tagName);
      if (!rule) return full;

      const replacement = rule.isDate
        ? transformXmlDate(
            trimmed,
            mode,
            shiftDays,
            referenceYear,
            capAgeOver89,
            Boolean(rule.isBirthDate),
          )
        : vault.getToken(rule.category, trimmed, mode);

      if (replacement === trimmed) {
        return full;
      }

      const { line, column } = getLineAndColumn(xml, offset);
      findings.push({
        ruleId: `vn-xml-${tagName.toLowerCase()}`,
        ruleName: `Vietnam BHYT XML <${tagName}>`,
        category: rule.category,
        severity: rule.severity,
        regulationRef: "QĐ 130/QĐ-BYT & QĐ 4750/QĐ-BYT",
        line,
        column,
        start: offset,
        end: offset + full.length,
        maskedValue: maskPhiValue(trimmed),
        replacement,
        fieldPath: `${fieldPrefix}<${tagName}>`,
      });

      return `<${tagName}>${replacement}</${tagName}>`;
    },
  );

  return { output, findings };
}

/**
 * De-identifies Vietnam MOH QD 130 / QD 4750 BHYT XML (`XML1`-`XML15`), including automatically
 * decoding, scrubbing, and re-encoding Base64-wrapped `<NOIDUNGFILE>` blocks in `GIAMDINHHS` envelopes.
 */
export function processVnXml4750(
  xmlContent: string,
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
  const maBnMatch = xmlContent.match(/<MA_BN>([^<]+)<\/MA_BN>/);
  const subjectSeed = options.subjectId ?? maBnMatch?.[1]?.trim() ?? "vn-bhyt-subject";
  const shiftDays = options.shiftDays ?? deriveShiftDays(secret, subjectSeed);
  const referenceYear = options.referenceYear ?? new Date().getUTCFullYear();
  const capAgeOver89 = options.capAgeOver89 ?? true;
  if (mode === "date-shift") {
    vault.recordDateShift(subjectSeed, shiftDays);
  }

  const allFindings: PhiFinding[] = [];

  // Step 1: Decode, de-identify, and re-encode any Base64 `<NOIDUNGFILE>` blocks first
  const withScrubbedBase64 = xmlContent.replace(
    /<NOIDUNGFILE>([\s\S]*?)<\/NOIDUNGFILE>/g,
    (full, b64Body: string, offset: number) => {
      const cleanB64 = b64Body.trim();
      if (!cleanB64) return full;
      let decodedXml: string;
      try {
        decodedXml = base64ToUtf8(cleanB64);
      } catch {
        return full;
      }
      if (!decodedXml.includes("<")) {
        return full;
      }

      const inner = scrubFlatXmlTags(
        decodedXml,
        mode,
        vault,
        shiftDays,
        referenceYear,
        capAgeOver89,
        "NOIDUNGFILE/",
      );
      if (inner.findings.length === 0) {
        return full;
      }

      const { line, column } = getLineAndColumn(xmlContent, offset);
      for (const f of inner.findings) {
        allFindings.push({ ...f, line, column });
      }
      const reencoded = utf8ToBase64(inner.output);
      return `<NOIDUNGFILE>${reencoded}</NOIDUNGFILE>`;
    },
  );

  // Step 2: Scrub any plain XML tags at top level
  const outer = scrubFlatXmlTags(
    withScrubbedBase64,
    mode,
    vault,
    shiftDays,
    referenceYear,
    capAgeOver89,
    "XML/",
  );
  allFindings.push(...outer.findings);

  return {
    output: outer.output,
    findings: allFindings,
  };
}
