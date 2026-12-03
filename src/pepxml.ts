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

export interface PepXmlProcessOptions {
  subjectId?: string;
  shiftDays?: number;
  referenceYear?: number;
  capAgeOver89?: boolean;
}

interface PepXmlContext {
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

const REG_REF = "HIPAA §164.514(b) / TPP ProteoWizard PepXML Clinical Proteomics De-identification";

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

function addPepXmlFinding(
  ctx: PepXmlContext,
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

function recordSensitiveToken(ctx: PepXmlContext, value: string, splitWords = true): void {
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

function maskStructuredDate(ctx: PepXmlContext, raw: string, isDob: boolean): string {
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
  if (/^\/redacted\//i.test(raw.trim())) return null;
  if (!/^(?:file:\/\/\/|[A-Za-z]:\\|\/(?:Users|home|var|data|Volumes|mnt)\/)/i.test(raw.trim())) {
    return null;
  }
  const clean = raw.replace(/^file:\/\//i, "");
  const parts = clean.split(/[\\/]+/).filter(Boolean);
  const basename = parts[parts.length - 1] ?? "cohort.pep.xml";
  return `/redacted/${basename}`;
}

/**
 * Checks whether input text is a TPP / ProteoWizard PepXML (.pep.xml) MS/MS proteomics identification document.
 */
export function isPepXml(text: string): boolean {
  const trimmed = text.trim();
  if (!trimmed.startsWith("<")) return false;
  return (
    /<msms_pipeline_analysis\b/i.test(trimmed) &&
    (/<msms_run_summary\b/i.test(trimmed) ||
      /<search_summary\b/i.test(trimmed) ||
      /<spectrum_query\b/i.test(trimmed))
  );
}

/**
 * Scans and de-identifies PepXML (.pep.xml) headers, workstation paths, and clinical parameters while preserving peptide/protein PSMs and expect scores.
 */
export function processPepXml(
  input: string,
  profile: JurisdictionProfile,
  mode: DeidentifyMode,
  secret: string,
  vault: TokenVault,
  options: PepXmlProcessOptions = {},
): { output: string; findings: PhiFinding[] } {
  const ctx: PepXmlContext = {
    source: input,
    profile,
    mode,
    vault,
    shiftDays: options.shiftDays ?? deriveShiftDays(options.subjectId ?? "pepxml-subject", secret),
    referenceYear: options.referenceYear ?? new Date().getUTCFullYear(),
    capAgeOver89: options.capAgeOver89 ?? true,
    findings: [],
    sensitiveTokens: new Set<string>(),
  };

  let out = input;

  // 1. Scrub <msms_pipeline_analysis date="..." summary_xml="...">
  out = out.replace(
    /(<msms_pipeline_analysis\b[^>]*\bdate=["'])([^"']+)(["'])/gi,
    (full, pre: string, val: string, suf: string, offset: number) => {
      if (isAlreadyMasked(val)) return full;
      const replacement = maskStructuredDate(ctx, val, false);
      addPepXmlFinding(ctx, offset + pre.length, {
        ruleId: "pepxml-analysis-date",
        ruleName: "PepXML Pipeline Analysis Timestamp",
        category: "DATE",
        severity: "medium",
        value: val,
        replacement,
        fieldPath: "msms_pipeline_analysis/@date",
      });
      return `${pre}${replacement}${suf}`;
    },
  );

  // 2. Scrub workstation paths in summary_xml, base_name, and <search_database local_path="...">
  out = out.replace(
    /(\b(?:summary_xml|base_name|local_path)=["'])([^"']+)(["'])/gi,
    (full, pre: string, val: string, suf: string, offset: number) => {
      const scrubbed = scrubLocalPath(val);
      if (!scrubbed) return full;
      addPepXmlFinding(ctx, offset + pre.length, {
        ruleId: "pepxml-local-file-path",
        ruleName: "PepXML Workstation File Path",
        category: "ADDRESS",
        severity: "medium",
        value: val,
        replacement: scrubbed,
        fieldPath: "msms_pipeline_analysis/path",
      });
      return `${pre}${scrubbed}${suf}`;
    },
  );

  // 3. Scrub clinical metadata inside <parameter name="..." value="..."/>
  out = out.replace(/<parameter\b[^>]*>/gi, (tag, offset: number) => {
    const nameMatch = tag.match(/\bname=["']([^"']+)["']/i);
    const valMatch = tag.match(/\bvalue=["']([^"']+)["']/i);
    const key = nameMatch?.[1]?.trim() ?? "";
    const val = valMatch?.[1]?.trim() ?? "";
    if (!key || !val || isAlreadyMasked(val)) return tag;

    let replacement: string | null = null;
    if (/age/i.test(key)) {
      const age = Number.parseFloat(val);
      if (Number.isFinite(age) && age > 89) {
        replacement = "90+";
        addPepXmlFinding(ctx, offset, {
          ruleId: "pepxml-age-over-89",
          ruleName: "PepXML Subject Age > 89 (HIPAA Safe Harbor)",
          category: "DOB",
          severity: "critical",
          value: val,
          replacement,
          fieldPath: `parameter/${key}`,
        });
      }
    } else if (/dob|birth/i.test(key)) {
      replacement = maskStructuredDate(ctx, val, true);
      addPepXmlFinding(ctx, offset, {
        ruleId: "pepxml-birth-date",
        ruleName: "PepXML Patient Birth Date",
        category: "DOB",
        severity: "critical",
        value: val,
        replacement,
        fieldPath: `parameter/${key}`,
      });
    } else if (/date|acquired|collected/i.test(key)) {
      replacement = maskStructuredDate(ctx, val, false);
      addPepXmlFinding(ctx, offset, {
        ruleId: "pepxml-sample-date",
        ruleName: "PepXML Clinical Sample Date",
        category: "DATE",
        severity: "medium",
        value: val,
        replacement,
        fieldPath: `parameter/${key}`,
      });
    } else if (/mrn|patient_?id|subject_?id|accession/i.test(key)) {
      recordSensitiveToken(ctx, val, false);
      replacement = ctx.vault.getToken("MRN", val, ctx.mode);
      addPepXmlFinding(ctx, offset, {
        ruleId: "pepxml-patient-id",
        ruleName: "PepXML Patient Identifier / MRN",
        category: "MRN",
        severity: "critical",
        value: val,
        replacement,
        fieldPath: `parameter/${key}`,
      });
    } else if (/patient|subject/i.test(key)) {
      recordSensitiveToken(ctx, val, true);
      replacement = ctx.vault.getToken("PATIENT_NAME", val, ctx.mode);
      addPepXmlFinding(ctx, offset, {
        ruleId: "pepxml-patient-name",
        ruleName: "PepXML Patient Name",
        category: "PATIENT_NAME",
        severity: "critical",
        value: val,
        replacement,
        fieldPath: `parameter/${key}`,
      });
    } else if (
      /physician|clinician|doctor|operator|investigator|facility|institution|hospital|email/i.test(
        key,
      )
    ) {
      const isEmail = /email/i.test(key);
      const isFacility = /facility|institution|hospital/i.test(key);
      recordSensitiveToken(ctx, val, !isEmail);
      const category: PhiCategory = isEmail
        ? "EMAIL"
        : isFacility
          ? "FACILITY_NAME"
          : "PRACTITIONER_NAME";
      replacement = ctx.vault.getToken(category, val, ctx.mode);
      addPepXmlFinding(ctx, offset, {
        ruleId: isEmail ? "pepxml-email" : isFacility ? "pepxml-facility" : "pepxml-practitioner",
        ruleName: `PepXML ${key}`,
        category,
        severity: "high",
        value: val,
        replacement,
        fieldPath: `parameter/${key}`,
      });
    } else if (/note|comment|diagnosis|summary/i.test(key)) {
      const textScan = scanAndDeidentifyText(val, ctx, `parameter/${key}`);
      if (textScan.findings.length > 0 && textScan.output !== val) {
        replacement = textScan.output;
        for (const f of textScan.findings) {
          addPepXmlFinding(ctx, offset, {
            ruleId: `pepxml-${f.ruleId}`,
            ruleName: `PepXML ${key} (${f.ruleName})`,
            category: f.category,
            severity: f.severity,
            value: val,
            replacement,
            fieldPath: `parameter/${key}`,
          });
        }
      }
    }

    if (replacement === null) return tag;
    return tag.replace(/(\bvalue=["'])([^"']+)(["'])/i, `$1${replacement}$3`);
  });

  // 4. Cross-field PII propagation across spectrum_query/@spectrum and summary/database paths (preserving peptide/protein)
  if (ctx.sensitiveTokens.size > 0) {
    const ordered = Array.from(ctx.sensitiveTokens).sort((a, b) => b.length - a.length);
    out = out.replace(
      /(<(?:msms_pipeline_analysis|msms_run_summary|search_summary|search_database|spectrum_query|parameter)\b[^>]*>)/gi,
      (seg, _full, segOffset: number) => {
        let nextSeg = seg;
        for (const tok of ordered) {
          const escaped = escapeRegExp(tok);
          const re = new RegExp(`(?<![A-Za-z0-9-])${escaped}(?![A-Za-z0-9-])`, "gi");
          nextSeg = nextSeg.replace(re, (match) => {
            if (isAlreadyMasked(match)) return match;
            const replacement = ctx.vault.getToken("PATIENT_NAME", match, ctx.mode);
            addPepXmlFinding(ctx, segOffset, {
              ruleId: "pepxml-cross-field-leak",
              ruleName: "PepXML Cross-Field PII Token Leak",
              category: "PATIENT_NAME",
              severity: "high",
              value: match,
              replacement,
              fieldPath: "spectrum_query/msms_run_summary",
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

export const SAMPLE_PEPXML = [
  '<?xml version="1.0" encoding="UTF-8"?>',
  '<msms_pipeline_analysis date="2025-04-12T11:30:00" xmlns="http://regis-web.systemsbiology.net/pepXML" summary_xml="C:\\Users\\mbell\\LCMS\\Elena_Vance_MRN-884120.pep.xml">',
  '  <msms_run_summary base_name="C:\\Users\\mbell\\LCMS\\Elena_Vance_MRN-884120" msManufacturer="Thermo Scientific" msModel="Orbitrap Exploris 480" raw_data_type="raw" raw_data=".mzML">',
  '    <sample_enzyme name="trypsin"/>',
  '    <search_summary base_name="C:\\Users\\mbell\\LCMS\\Elena_Vance_MRN-884120" search_engine="Comet">',
  '      <search_database local_path="C:\\Databases\\uniprot_human_tp53.fasta" type="AA"/>',
  '      <parameter name="patient_name" value="Elena Vance"/>',
  '      <parameter name="patient_id" value="MRN-884120"/>',
  '      <parameter name="patient_dob" value="1933-05-14"/>',
  '      <parameter name="patient_age" value="93"/>',
  '      <parameter name="operator" value="Dr. Marcus Bell"/>',
  '      <parameter name="institution" value="Nordic Precision Proteomics Core"/>',
  '      <parameter name="operator_email" value="m.bell@nordicproteomics.org"/>',
  '      <parameter name="clinical_note" value="CSF proteomics screen for Elena Vance"/>',
  "    </search_summary>",
  '    <spectrum_query spectrum="Elena_Vance_MRN-884120.01420.01420.3" start_scan="1420" end_scan="1420" precursor_neutral_mass="3655.65" assumed_charge="3" index="1">',
  "      <search_result>",
  '        <search_hit hit_rank="1" peptide="SPLPSQAMDDLMLSPDDIEQWFTEDPGPDEAPR" peptide_prev_aa="R" peptide_next_aa="M" protein="sp|P04637|P53_HUMAN" num_tot_proteins="1" calc_neutral_pep_mass="3655.64" massdiff="0.01">',
  '          <search_score name="expect" value="0.0012"/>',
  "        </search_hit>",
  "      </search_result>",
  "    </spectrum_query>",
  "  </msms_run_summary>",
  "</msms_pipeline_analysis>",
  "",
].join("\n");
