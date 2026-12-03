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

export interface MzXmlProcessOptions {
  subjectId?: string;
  shiftDays?: number;
  referenceYear?: number;
  capAgeOver89?: boolean;
}

interface MzXmlContext {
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

const REG_REF =
  "HIPAA §164.514(b) / ISB Sashimi mzXML (.mzXML) Mass Spectrometry Proteomics De-identification";

function isAlreadyMasked(value: string): boolean {
  const t = value.trim();
  return (
    t === "" ||
    t === "[REDACTED]" ||
    /^\[REDACTED(?:_[A-Z0-9_]+)?\]$/i.test(t) ||
    /^\[[A-Z0-9_]+:[a-f0-9]+\]$/i.test(t) ||
    /^90\+$/.test(t) ||
    /^1900(?:-01-01(?:T00:00:00Z?)?|0101)$/.test(t) ||
    /^\/redacted\//i.test(t)
  );
}

function escapeRegExp(s: string): string {
  return s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function addMzXmlFinding(
  ctx: MzXmlContext,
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
  const pos = getLineAndColumn(ctx.source, Math.max(0, offset));
  ctx.findings.push({
    ruleId: params.ruleId,
    ruleName: params.ruleName,
    category: params.category,
    severity: params.severity,
    regulationRef: REG_REF,
    maskedValue: maskPhiValue(clean),
    replacement: params.replacement,
    start: Math.max(0, offset),
    end: Math.max(0, offset) + clean.length,
    line: pos.line,
    column: pos.column,
    ...(params.fieldPath ? { fieldPath: params.fieldPath } : {}),
  });
}

function recordSensitiveToken(ctx: MzXmlContext, value: string, splitWords = true): void {
  const trimmed = value.trim();
  if (!trimmed || trimmed.length < 3 || isAlreadyMasked(trimmed)) return;
  ctx.sensitiveTokens.add(trimmed);
  if (!splitWords) return;
  for (const part of trimmed.split(/[\s,;()]+/)) {
    const clean = part.trim();
    if (
      clean.length >= 4 &&
      /[A-Za-z]/.test(clean) &&
      !/^(?:dr|mr|ms|mrs|prof|core|lab|clinic|center|hospital|institute|general|proteomics|precision)$/i.test(
        clean,
      )
    ) {
      ctx.sensitiveTokens.add(clean);
    }
  }
}

function maskStructuredDate(ctx: MzXmlContext, raw: string, isDob: boolean): string {
  const shiftCfg = {
    shiftDays: ctx.shiftDays,
    referenceYear: ctx.referenceYear,
    capAgeOver89: ctx.capAgeOver89,
  };
  const isoMatch = raw.match(/^(\d{4}-\d{2}-\d{2})(T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z?)?$/);
  if (isoMatch?.[1]) {
    if (ctx.mode === "date-shift") {
      const shifted = shiftIsoDate(isoMatch[1], shiftCfg, isDob);
      return `${shifted}${isoMatch[2] ? "T00:00:00" : ""}`;
    }
    if (isDob) return "1900-01-01";
    return isoMatch[2] ? "1900-01-01T00:00:00" : ctx.vault.getToken("DATE", raw, ctx.mode);
  }
  const compact = raw.match(/^(\d{4})(\d{2})(\d{2})$/);
  if (compact) {
    if (ctx.mode === "date-shift") {
      return shiftCompactDate(compact[0], shiftCfg, isDob);
    }
    return isDob ? "19000101" : ctx.vault.getToken("DATE", raw, ctx.mode);
  }
  return ctx.vault.getToken("DATE", raw, ctx.mode);
}

function scrubLocalPath(raw: string): string | null {
  const t = raw.trim();
  if (/^\/redacted\//i.test(t)) return null;
  if (!/^(?:file:\/\/\/|[A-Za-z]:\\|\/(?:Users|home|var|data|Volumes|mnt)\/)/i.test(t)) {
    return null;
  }
  return "/redacted/cohort.raw";
}

/**
 * Checks whether input text is an ISB / Sashimi mzXML (.mzXML) LC-MS/MS proteomics XML document.
 */
export function isMzXml(text: string): boolean {
  const trimmed = text.trimStart();
  if (!trimmed.startsWith("<")) return false;
  return /<mzXML\b/i.test(trimmed) && (/<msRun\b/i.test(trimmed) || /<scan\b/i.test(trimmed));
}

/**
 * Scans and de-identifies ISB Sashimi mzXML (.mzXML) files while preserving <scan>, <precursorMz>, and Base64 <peaks> spectral binaries.
 */
export function processMzXml(
  input: string,
  profile: JurisdictionProfile,
  mode: DeidentifyMode,
  secret: string,
  vault: TokenVault,
  options: MzXmlProcessOptions = {},
): { output: string; findings: PhiFinding[] } {
  const ctx: MzXmlContext = {
    source: input,
    profile,
    mode,
    vault,
    shiftDays: options.shiftDays ?? deriveShiftDays(options.subjectId ?? "mzxml-subject", secret),
    referenceYear: options.referenceYear ?? new Date().getUTCFullYear(),
    capAgeOver89: options.capAgeOver89 ?? true,
    findings: [],
    sensitiveTokens: new Set<string>(),
  };

  let out = input;

  // 1. Scrub <parentFile fileName="..."/> and path attributes
  out = out.replace(
    /(\bfileName=["'])([^"']+)(["'])/gi,
    (full, pre: string, val: string, suf: string, offset: number) => {
      const scrubbed = scrubLocalPath(val);
      if (!scrubbed) return full;
      addMzXmlFinding(ctx, offset + pre.length, {
        ruleId: "mzxml-local-file-path",
        ruleName: "mzXML Workstation File Path",
        category: "ADDRESS",
        severity: "medium",
        value: val,
        replacement: scrubbed,
        fieldPath: "parentFile/@fileName",
      });
      return `${pre}${scrubbed}${suf}`;
    },
  );

  // 2. Scrub <dataProcessing time="..."/> / <msRun startTime="..." endTime="...">
  out = out.replace(
    /(\b(?:time|startTime|endTime)=["'])([^"']+)(["'])/gi,
    (full, pre: string, val: string, suf: string, offset: number) => {
      if (isAlreadyMasked(val) || /^PT/i.test(val.trim())) return full;
      const replacement = maskStructuredDate(ctx, val, false);
      addMzXmlFinding(ctx, offset + pre.length, {
        ruleId: "mzxml-acquisition-time",
        ruleName: "mzXML Acquisition Timestamp",
        category: "DATE",
        severity: "medium",
        value: val,
        replacement,
        fieldPath: "msRun/@startTime",
      });
      return `${pre}${replacement}${suf}`;
    },
  );

  // 3. Scrub <operator first="..." last="..." email="..." phone="..." URI="..." institution="..."/>
  out = out.replace(/<operator\b[^>]*\/?>/gi, (tag, offset: number) => {
    let updated = tag;
    for (const attr of ["first", "last", "email", "phone", "URI", "institution"] as const) {
      const re = new RegExp(`(\\b${attr}=["'])([^"']+)(["'])`, "i");
      const m = updated.match(re);
      if (m?.[1] && m[2] && m[3] && !isAlreadyMasked(m[2])) {
        const val = m[2];
        const category: PhiCategory =
          attr === "email"
            ? "EMAIL"
            : attr === "phone"
              ? "PHONE"
              : attr === "institution"
                ? "FACILITY_NAME"
                : "PRACTITIONER_NAME";
        recordSensitiveToken(ctx, val, attr !== "email" && attr !== "phone");
        const replacement = ctx.vault.getToken(category, val, ctx.mode);
        addMzXmlFinding(ctx, offset, {
          ruleId: `mzxml-operator-${attr.toLowerCase()}`,
          ruleName: `mzXML Operator ${attr}`,
          category,
          severity: "high",
          value: val,
          replacement,
          fieldPath: `msInstrument/operator/@${attr}`,
        });
        updated = updated.replace(re, `$1${replacement}$3`);
      }
    }
    return updated;
  });

  // 4. Scrub <comment>...</comment> structured and narrative PHI + >89 age cap
  out = out.replace(
    /(<comment\b[^>]*>)([\s\S]*?)(<\/comment>)/gi,
    (full, openTag: string, body: string, closeTag: string, offset: number) => {
      const trimmed = body.trim();
      if (!trimmed || isAlreadyMasked(trimmed)) return full;

      let replacement = body;
      const kv = trimmed.match(/^([A-Za-z][A-Za-z0-9_ ]+)\s*[:=]\s*(.+)$/);
      if (kv?.[1] && kv[2]) {
        const key = kv[1].trim().toLowerCase();
        const val = kv[2].trim();
        if (isAlreadyMasked(val)) return full;

        if (/age/.test(key)) {
          const age = Number.parseFloat(val);
          if (Number.isFinite(age) && age > 89 && ctx.capAgeOver89) {
            replacement = `${kv[1].trim()}: 90+`;
            addMzXmlFinding(ctx, offset + openTag.length, {
              ruleId: "mzxml-age-over-89",
              ruleName: "mzXML Subject Age > 89 (HIPAA Safe Harbor)",
              category: "DOB",
              severity: "critical",
              value: val,
              replacement: "90+",
              fieldPath: `comment/${key}`,
            });
          }
        } else if (/dob|birth/.test(key)) {
          const masked = maskStructuredDate(ctx, val, true);
          replacement = `${kv[1].trim()}: ${masked}`;
          addMzXmlFinding(ctx, offset + openTag.length, {
            ruleId: "mzxml-birth-date",
            ruleName: "mzXML Patient Birth Date",
            category: "DOB",
            severity: "critical",
            value: val,
            replacement: masked,
            fieldPath: `comment/${key}`,
          });
        } else if (/mrn|patient_?id|subject_?id|accession/.test(key)) {
          recordSensitiveToken(ctx, val, false);
          const masked = ctx.vault.getToken("MRN", val, ctx.mode);
          replacement = `${kv[1].trim()}: ${masked}`;
          addMzXmlFinding(ctx, offset + openTag.length, {
            ruleId: "mzxml-patient-id",
            ruleName: "mzXML Patient Identifier / MRN",
            category: "MRN",
            severity: "critical",
            value: val,
            replacement: masked,
            fieldPath: `comment/${key}`,
          });
        } else if (/^(?:patient|patient_name|subject)$/.test(key)) {
          recordSensitiveToken(ctx, val, true);
          const masked = ctx.vault.getToken("PATIENT_NAME", val, ctx.mode);
          replacement = `${kv[1].trim()}: ${masked}`;
          addMzXmlFinding(ctx, offset + openTag.length, {
            ruleId: "mzxml-patient-name",
            ruleName: "mzXML Patient Name",
            category: "PATIENT_NAME",
            severity: "critical",
            value: val,
            replacement: masked,
            fieldPath: `comment/${key}`,
          });
        } else {
          const textRes = scanAndDeidentifyText(trimmed, ctx, `comment/${key}`);
          if (textRes.findings.length > 0 && textRes.output !== trimmed) {
            replacement = textRes.output;
            for (const f of textRes.findings) {
              addMzXmlFinding(ctx, offset + openTag.length, {
                ruleId: `mzxml-${f.ruleId}`,
                ruleName: `mzXML comment (${f.ruleName})`,
                category: f.category,
                severity: f.severity,
                value: val,
                replacement,
                fieldPath: `comment/${key}`,
              });
            }
          }
        }
      } else {
        const textRes = scanAndDeidentifyText(trimmed, ctx, "comment");
        if (textRes.findings.length > 0 && textRes.output !== trimmed) {
          replacement = textRes.output;
          for (const f of textRes.findings) {
            addMzXmlFinding(ctx, offset + openTag.length, {
              ruleId: `mzxml-${f.ruleId}`,
              ruleName: `mzXML comment (${f.ruleName})`,
              category: f.category,
              severity: f.severity,
              value: trimmed,
              replacement,
              fieldPath: "comment",
            });
          }
        }
      }

      return `${openTag}${replacement}${closeTag}`;
    },
  );

  // 5. Cross-field PII propagation across parentFile/operator/comment blocks (never touching <peaks> or <precursorMz>)
  if (ctx.sensitiveTokens.size > 0) {
    const ordered = Array.from(ctx.sensitiveTokens).sort((a, b) => b.length - a.length);
    out = out.replace(
      /(<(?:parentFile|operator|software)\b[^>]*>|<comment\b[^>]*>[\s\S]*?<\/comment>)/gi,
      (seg, _full, segOffset: number) => {
        let nextSeg = seg;
        for (const tok of ordered) {
          const escaped = escapeRegExp(tok);
          const re = new RegExp(`(?<![A-Za-z0-9-])${escaped}(?![A-Za-z0-9-])`, "gi");
          nextSeg = nextSeg.replace(re, (match) => {
            if (isAlreadyMasked(match)) return match;
            const replacement = ctx.vault.getToken("PATIENT_NAME", match, ctx.mode);
            addMzXmlFinding(ctx, segOffset, {
              ruleId: "mzxml-cross-field-leak",
              ruleName: "mzXML Cross-Field PII Token Leak",
              category: "PATIENT_NAME",
              severity: "high",
              value: match,
              replacement,
              fieldPath: "parentFile/comment",
            });
            return replacement;
          });
        }
        return nextSeg;
      },
    );
  }

  return { output: out, findings: ctx.findings };
}

export const SAMPLE_MZXML = [
  '<?xml version="1.0" encoding="UTF-8"?>',
  '<mzXML xmlns="http://sashimi.sourceforge.net/schema_revision/mzXML_3.2">',
  '  <msRun scanCount="1" startTime="2025-04-12T10:15:00Z" endTime="2025-04-12T10:45:00Z">',
  '    <parentFile fileName="file:///C:/Users/mbell/LCMS/Elena_Vance_MRN-884120.raw" fileType="RAWData" fileSha1="da39a3ee5e6b4b0d3255bfef95601890afd80709"/>',
  "    <msInstrument>",
  '      <msManufacturer category="msManufacturer" value="Thermo Scientific"/>',
  '      <msModel category="msModel" value="Orbitrap Exploris 480"/>',
  '      <software type="acquisition" name="Xcalibur_Elena_Vance_CSF" version="4.5"/>',
  '      <operator first="Marcus" last="Bell" email="m.bell@nordicproteomics.org" phone="555-019-2834" institution="Nordic Precision Proteomics Core"/>',
  "    </msInstrument>",
  "    <comment>Patient: Elena Vance</comment>",
  "    <comment>MRN: MRN-884120</comment>",
  "    <comment>DOB: 1933-05-14</comment>",
  "    <comment>Age: 93</comment>",
  '    <scan num="1420" msLevel="2" peaksCount="2" polarity="+" retentionTime="PT1842.5S" basePeakMz="548.2941" basePeakIntensity="9410.2">',
  '      <precursorMz precursorIntensity="48200.0" precursorCharge="3" activationMethod="HCD">1219.5521</precursorMz>',
  '      <peaks precision="32" byteOrder="network" pairOrder="m/z-int">Q84rSUQAAABDxO06RBMAAA==</peaks>',
  "    </scan>",
  "  </msRun>",
  "</mzXML>",
  "",
].join("\n");
