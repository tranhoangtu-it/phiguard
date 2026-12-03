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

export interface MzMlProcessOptions {
  subjectId?: string;
  shiftDays?: number;
  referenceYear?: number;
  capAgeOver89?: boolean;
}

interface MzMlContext {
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

const REG_REF = "HIPAA §164.514(b) / HUPO-PSI mzML Mass Spectrometry Proteomics De-identification";

const CONTACT_CV_RULES: Array<{
  re: RegExp;
  category: PhiCategory;
  ruleId: string;
  ruleName: string;
  severity: Severity;
}> = [
  {
    re: /^contact email$/i,
    category: "EMAIL",
    ruleId: "mzml-contact-email",
    ruleName: "mzML Contact Email",
    severity: "high",
  },
  {
    re: /^contact phone$/i,
    category: "PHONE",
    ruleId: "mzml-contact-phone",
    ruleName: "mzML Contact Phone",
    severity: "high",
  },
  {
    re: /^contact address$/i,
    category: "ADDRESS",
    ruleId: "mzml-contact-address",
    ruleName: "mzML Contact Address",
    severity: "high",
  },
  {
    re: /^contact URL$/i,
    category: "URL",
    ruleId: "mzml-contact-url",
    ruleName: "mzML Contact URL",
    severity: "medium",
  },
  {
    re: /^contact name$/i,
    category: "PRACTITIONER_NAME",
    ruleId: "mzml-contact-name",
    ruleName: "mzML Contact Person Name",
    severity: "high",
  },
  {
    re: /^contact affiliation$/i,
    category: "FACILITY_NAME",
    ruleId: "mzml-contact-affiliation",
    ruleName: "mzML Contact Affiliation",
    severity: "medium",
  },
];

function isAlreadyMasked(value: string): boolean {
  const t = value.trim();
  return (
    t === "" ||
    t === "[REDACTED]" ||
    /^\[[A-Z0-9_]+:[a-f0-9]+\]$/i.test(t) ||
    /^90\+$/.test(t) ||
    /^1900(?:-01-01(?:T00:00:00Z?)?|0101)$/.test(t) ||
    /^\/redacted\//.test(t)
  );
}

function escapeRegExp(s: string): string {
  return s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function addMzMlFinding(
  ctx: MzMlContext,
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

function recordSensitiveToken(ctx: MzMlContext, value: string, splitWords = true): void {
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

function maskStructuredDate(ctx: MzMlContext, raw: string, isDob: boolean): string {
  const shiftCfg = {
    shiftDays: ctx.shiftDays,
    referenceYear: ctx.referenceYear,
    capAgeOver89: ctx.capAgeOver89,
  };
  const isoMatch = raw.match(/^(\d{4}-\d{2}-\d{2})(T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z?)?$/);
  if (isoMatch?.[1]) {
    if (ctx.mode === "date-shift") {
      const shifted = shiftIsoDate(isoMatch[1], shiftCfg, isDob);
      return `${shifted}${isoMatch[2] ? "T00:00:00Z" : ""}`;
    }
    if (isDob) return "1900-01-01";
    return isoMatch[2] ? "1900-01-01T00:00:00Z" : ctx.vault.getToken("DATE", raw, ctx.mode);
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
  if (/^\/redacted\//i.test(raw.trim())) return null;
  if (!/^(?:file:\/\/\/|[A-Za-z]:\\|\/(?:Users|home|var|data|Volumes|mnt)\/)/i.test(raw.trim())) {
    return null;
  }
  const clean = raw.replace(/^file:\/\//i, "");
  const parts = clean.split(/[\\/]+/).filter(Boolean);
  const basename = parts[parts.length - 1] ?? "instrument.raw";
  return `/redacted/${basename}`;
}

/**
 * Checks whether ASCII/UTF-8 text is a HUPO-PSI mzML mass spectrometry XML document.
 */
export function isMzMlXml(text: string): boolean {
  const trimmed = text.trim();
  if (!trimmed.startsWith("<")) return false;
  return (
    /<mzML\b/i.test(trimmed) &&
    (/<fileDescription\b/i.test(trimmed) ||
      /<sourceFileList\b/i.test(trimmed) ||
      /<run\b/i.test(trimmed) ||
      /<spectrumList\b/i.test(trimmed))
  );
}

/**
 * Scans and de-identifies HUPO-PSI mzML (.mzML) proteomics/metabolomics XML while preserving ms levels, m/z metrics, and spectral binaries.
 */
export function processMzMlXml(
  input: string,
  profile: JurisdictionProfile,
  mode: DeidentifyMode,
  secret: string,
  vault: TokenVault,
  options: MzMlProcessOptions = {},
): { output: string; findings: PhiFinding[] } {
  const ctx: MzMlContext = {
    source: input,
    profile,
    mode,
    vault,
    shiftDays: options.shiftDays ?? deriveShiftDays(options.subjectId ?? "mzml-subject", secret),
    referenceYear: options.referenceYear ?? new Date().getUTCFullYear(),
    capAgeOver89: options.capAgeOver89 ?? true,
    findings: [],
    sensitiveTokens: new Set<string>(),
  };

  let out = input;

  // 1. Scrub acquisition timestamp on <run ... startTimeStamp="...">
  out = out.replace(
    /(<run\b[^>]*\bstartTimeStamp=["'])([^"']+)(["'])/gi,
    (full, pre: string, val: string, suf: string, offset: number) => {
      if (isAlreadyMasked(val)) return full;
      const replacement = maskStructuredDate(ctx, val, false);
      addMzMlFinding(ctx, offset + pre.length, {
        ruleId: "mzml-run-timestamp",
        ruleName: "mzML Run Acquisition Timestamp",
        category: "DATE",
        severity: "medium",
        value: val,
        replacement,
        fieldPath: "mzML/run/@startTimeStamp",
      });
      return `${pre}${replacement}${suf}`;
    },
  );

  // 2. Scrub <contact> blocks & contact CV params (name, affiliation, email, phone, address, URL)
  out = out.replace(/<contact\b[\s\S]*?<\/contact>/gi, (contactBlock, contactOffset: number) =>
    contactBlock.replace(/<(?:cvParam|userParam)\b[^>]*>/gi, (paramTag, tagOffset: number) => {
      const nameMatch = paramTag.match(/\bname=["']([^"']+)["']/i);
      const valMatch = paramTag.match(/\bvalue=["']([^"']+)["']/i);
      const paramName = nameMatch?.[1]?.trim() ?? "";
      const paramVal = valMatch?.[1]?.trim() ?? "";
      if (!paramVal || isAlreadyMasked(paramVal)) return paramTag;

      const spec = CONTACT_CV_RULES.find((r) => r.re.test(paramName));
      if (!spec) return paramTag;

      recordSensitiveToken(
        ctx,
        paramVal,
        spec.category === "PRACTITIONER_NAME" || spec.category === "FACILITY_NAME",
      );
      const replacement = ctx.vault.getToken(spec.category, paramVal, ctx.mode);
      addMzMlFinding(ctx, contactOffset + tagOffset, {
        ruleId: spec.ruleId,
        ruleName: spec.ruleName,
        category: spec.category,
        severity: spec.severity,
        value: paramVal,
        replacement,
        fieldPath: `fileDescription/contact/${paramName}`,
      });
      return paramTag.replace(/(\bvalue=["'])([^"']+)(["'])/i, `$1${replacement}$3`);
    }),
  );

  // 3. Scrub workstation paths in <sourceFile location="...">
  out = out.replace(
    /(<sourceFile\b[^>]*\blocation=["'])([^"']+)(["'])/gi,
    (full, pre: string, locVal: string, suf: string, offset: number) => {
      const scrubbed = scrubLocalPath(locVal);
      if (!scrubbed) return full;
      addMzMlFinding(ctx, offset + pre.length, {
        ruleId: "mzml-local-file-path",
        ruleName: "mzML Workstation File Path",
        category: "ADDRESS",
        severity: "medium",
        value: locVal,
        replacement: scrubbed,
        fieldPath: "sourceFile/@location",
      });
      return `${pre}${scrubbed}${suf}`;
    },
  );

  // 4. Scrub clinical metadata inside <sample> & <userParam> tags
  out = out.replace(/<userParam\b[^>]*>/gi, (upTag, tagOffset: number) => {
    const nameMatch = upTag.match(/\bname=["']([^"']+)["']/i);
    const valMatch = upTag.match(/\bvalue=["']([^"']+)["']/i);
    const key = nameMatch?.[1]?.trim() ?? "";
    const val = valMatch?.[1]?.trim() ?? "";
    if (!key || !val || isAlreadyMasked(val)) return upTag;

    let replacement: string | null = null;
    if (/age/i.test(key)) {
      const age = Number.parseFloat(val);
      if (Number.isFinite(age) && age > 89) {
        replacement = "90+";
        addMzMlFinding(ctx, tagOffset, {
          ruleId: "mzml-age-over-89",
          ruleName: "mzML Subject Age > 89 (HIPAA Safe Harbor)",
          category: "DOB",
          severity: "critical",
          value: val,
          replacement,
          fieldPath: `userParam/${key}`,
        });
      }
    } else if (/dob|birth/i.test(key)) {
      replacement = maskStructuredDate(ctx, val, true);
      addMzMlFinding(ctx, tagOffset, {
        ruleId: "mzml-birth-date",
        ruleName: "mzML Patient Birth Date",
        category: "DOB",
        severity: "critical",
        value: val,
        replacement,
        fieldPath: `userParam/${key}`,
      });
    } else if (/date|collected|acquired/i.test(key)) {
      replacement = maskStructuredDate(ctx, val, false);
      addMzMlFinding(ctx, tagOffset, {
        ruleId: "mzml-sample-date",
        ruleName: "mzML Clinical Sample Date",
        category: "DATE",
        severity: "medium",
        value: val,
        replacement,
        fieldPath: `userParam/${key}`,
      });
    } else if (/mrn|patient_?id|subject_?id|accession/i.test(key)) {
      recordSensitiveToken(ctx, val, false);
      replacement = ctx.vault.getToken("MRN", val, ctx.mode);
      addMzMlFinding(ctx, tagOffset, {
        ruleId: "mzml-patient-id",
        ruleName: "mzML Patient Identifier / MRN",
        category: "MRN",
        severity: "critical",
        value: val,
        replacement,
        fieldPath: `userParam/${key}`,
      });
    } else if (/patient|subject/i.test(key)) {
      recordSensitiveToken(ctx, val, true);
      replacement = ctx.vault.getToken("PATIENT_NAME", val, ctx.mode);
      addMzMlFinding(ctx, tagOffset, {
        ruleId: "mzml-patient-name",
        ruleName: "mzML Patient Name",
        category: "PATIENT_NAME",
        severity: "critical",
        value: val,
        replacement,
        fieldPath: `userParam/${key}`,
      });
    } else if (
      /physician|clinician|doctor|investigator|operator|institution|facility|hospital/i.test(key)
    ) {
      const isFacility = /institution|facility|hospital/i.test(key);
      recordSensitiveToken(ctx, val, true);
      const category: PhiCategory = isFacility ? "FACILITY_NAME" : "PRACTITIONER_NAME";
      replacement = ctx.vault.getToken(category, val, ctx.mode);
      addMzMlFinding(ctx, tagOffset, {
        ruleId: isFacility ? "mzml-facility" : "mzml-practitioner",
        ruleName: `mzML ${key}`,
        category,
        severity: "high",
        value: val,
        replacement,
        fieldPath: `userParam/${key}`,
      });
    } else {
      const textScan = scanAndDeidentifyText(val, ctx, `userParam/${key}`);
      if (textScan.findings.length > 0 && textScan.output !== val) {
        replacement = textScan.output;
        for (const f of textScan.findings) {
          addMzMlFinding(ctx, tagOffset, {
            ruleId: `mzml-${f.ruleId}`,
            ruleName: `mzML ${key} (${f.ruleName})`,
            category: f.category,
            severity: f.severity,
            value: val,
            replacement,
            fieldPath: `userParam/${key}`,
          });
        }
      }
    }

    if (replacement === null) return upTag;
    return upTag.replace(/(\bvalue=["'])([^"']+)(["'])/i, `$1${replacement}$3`);
  });

  // 5. Cross-field PII propagation across <sourceFile>, <sample>, <userParam>, <contact>
  if (ctx.sensitiveTokens.size > 0) {
    const ordered = Array.from(ctx.sensitiveTokens).sort((a, b) => b.length - a.length);
    out = out.replace(
      /(<(?:sourceFile|sample|userParam)\b[^>]*\/>|<sample\b[\s\S]*?<\/sample>|<contact\b[\s\S]*?<\/contact>)/gi,
      (seg, _full, segOffset: number) => {
        let nextSeg = seg;
        for (const tok of ordered) {
          const escaped = escapeRegExp(tok);
          const re = new RegExp(`(?<![A-Za-z0-9-])${escaped}(?![A-Za-z0-9-])`, "gi");
          nextSeg = nextSeg.replace(re, (match) => {
            if (isAlreadyMasked(match)) return match;
            const replacement = ctx.vault.getToken("PATIENT_NAME", match, ctx.mode);
            addMzMlFinding(ctx, segOffset, {
              ruleId: "mzml-cross-field-leak",
              ruleName: "mzML Cross-Field PII Token Leak",
              category: "PATIENT_NAME",
              severity: "high",
              value: match,
              replacement,
              fieldPath: "sourceFile/sample/userParam",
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

export const SAMPLE_MZML_XML = [
  '<?xml version="1.0" encoding="UTF-8"?>',
  '<mzML xmlns="http://psi.hupo.org/ms/mzml" version="1.1.0" id="MZML-COHORT-2025">',
  "  <fileDescription>",
  "    <fileContent>",
  '      <cvParam cvRef="MS" accession="MS:1000579" name="MS1 spectrum" value=""/>',
  '      <cvParam cvRef="MS" accession="MS:1000580" name="MSn spectrum" value=""/>',
  "    </fileContent>",
  '    <sourceFileList count="1">',
  '      <sourceFile id="RAW1" name="Elena_Vance_MRN-884120.raw" location="C:\\Users\\mbell\\LCMS\\Elena_Vance_MRN-884120.raw"/>',
  "    </sourceFileList>",
  "    <contact>",
  '      <cvParam cvRef="MS" accession="MS:1000586" name="contact name" value="Dr. Marcus Bell"/>',
  '      <cvParam cvRef="MS" accession="MS:1000590" name="contact affiliation" value="Nordic Precision Proteomics Core"/>',
  '      <cvParam cvRef="MS" accession="MS:1000589" name="contact email" value="m.bell@nordicproteomics.org"/>',
  '      <cvParam cvRef="MS" accession="MS:1000588" name="contact address" value="142 Harborview Medical Pkwy, Boston MA 02115"/>',
  "    </contact>",
  "  </fileDescription>",
  '  <sampleList count="1">',
  '    <sample id="SMP1" name="Elena Vance Clinical CSF Sample">',
  '      <userParam name="patient_name" value="Elena Vance"/>',
  '      <userParam name="patient_id" value="MRN-884120"/>',
  '      <userParam name="patient_dob" value="1933-05-14"/>',
  '      <userParam name="patient_age" value="93"/>',
  '      <userParam name="clinical_note" value="CSF proteomics follow-up for Elena Vance"/>',
  "    </sample>",
  "  </sampleList>",
  '  <run id="RUN_1" defaultInstrumentConfigurationRef="IC1" sampleRef="SMP1" startTimeStamp="2025-04-12T08:45:00Z">',
  '    <spectrumList count="1" defaultDataProcessingRef="DP1">',
  '      <spectrum index="0" id="controllerType=0 controllerNumber=1 scan=1420" defaultArrayLength="2">',
  '        <cvParam cvRef="MS" accession="MS:1000511" name="ms level" value="2"/>',
  '        <cvParam cvRef="MS" accession="MS:1000016" name="scan start time" value="24.51"/>',
  '        <cvParam cvRef="MS" accession="MS:1000744" name="selected ion m/z" value="610.285"/>',
  '        <binaryDataArrayList count="1">',
  "          <binaryDataArray>",
  "            <binary>AAAAAAAAWUAAAAAAAABZQAAAAAAAAFlA</binary>",
  "          </binaryDataArray>",
  "        </binaryDataArrayList>",
  "      </spectrum>",
  "    </spectrumList>",
  "  </run>",
  "</mzML>",
  "",
].join("\n");
