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

export interface ProtXmlProcessOptions {
  subjectId?: string;
  shiftDays?: number;
  referenceYear?: number;
  capAgeOver89?: boolean;
}

interface ProtXmlContext {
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

const REG_REF = "HIPAA §164.514(b) / TPP ProtXML Clinical Protein Inference De-identification";

function isAlreadyMasked(value: string): boolean {
  const t = value.trim();
  return (
    t === "" ||
    /^\[REDACTED(?:_[A-Z0-9_]+)?\]$/i.test(t) ||
    /^\[[A-Z0-9_]+:[a-f0-9]+\]$/i.test(t) ||
    /^90\+$/.test(t) ||
    /^1900(?:-01-01(?:T00:00:00Z?)?|0101)$/.test(t) ||
    /^\/redacted\//.test(t)
  );
}

function escapeRegExp(s: string): string {
  return s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function addProtXmlFinding(
  ctx: ProtXmlContext,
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

function recordSensitiveToken(ctx: ProtXmlContext, value: string, splitWords = true): void {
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

function maskStructuredDate(ctx: ProtXmlContext, raw: string, isDob: boolean): string {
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
  const basename = parts[parts.length - 1] ?? "cohort.prot.xml";
  return `/redacted/${basename}`;
}

/**
 * Checks whether input text is a TPP ProtXML (.prot.xml) protein inference document.
 */
export function isProtXml(text: string): boolean {
  const trimmed = text.trim();
  if (!trimmed.startsWith("<")) return false;
  return (
    /<protein_summary\b/i.test(trimmed) &&
    (/<protein_summary_header\b/i.test(trimmed) ||
      /<protein_group\b/i.test(trimmed) ||
      /<protein\b/i.test(trimmed))
  );
}

/**
 * Scans and de-identifies TPP ProtXML (.prot.xml) headers, workstation paths, comments,
 * protein annotation descriptions, and clinical parameters while preserving protein inference
 * probabilities, percent coverage, and peptide sequences.
 */
export function processProtXml(
  input: string,
  profile: JurisdictionProfile,
  mode: DeidentifyMode,
  secret: string,
  vault: TokenVault,
  options: ProtXmlProcessOptions = {},
): { output: string; findings: PhiFinding[] } {
  const ctx: ProtXmlContext = {
    source: input,
    profile,
    mode,
    vault,
    shiftDays: options.shiftDays ?? deriveShiftDays(options.subjectId ?? "protxml-subject", secret),
    referenceYear: options.referenceYear ?? new Date().getUTCFullYear(),
    capAgeOver89: options.capAgeOver89 ?? true,
    findings: [],
    sensitiveTokens: new Set<string>(),
  };

  let out = input;

  // 1. Scrub timestamps on <protein_summary date="..."> or <protein_summary_header ...>
  out = out.replace(
    /(<protein_summary(?:_header)?\b[^>]*\b(?:date|run_date)=["'])([^"']+)(["'])/gi,
    (full, pre: string, val: string, suf: string, offset: number) => {
      if (isAlreadyMasked(val)) return full;
      const replacement = maskStructuredDate(ctx, val, false);
      addProtXmlFinding(ctx, offset + pre.length, {
        ruleId: "protxml-analysis-date",
        ruleName: "ProtXML Protein Summary Timestamp",
        category: "DATE",
        severity: "medium",
        value: val,
        replacement,
        fieldPath: "protein_summary/@date",
      });
      return `${pre}${replacement}${suf}`;
    },
  );

  // 2. Scrub workstation paths in reference_database, source_files, source_files_alt, win-cyg_source_files, summary_xml
  out = out.replace(
    /(\b(?:reference_database|source_files|source_files_alt|win-cyg_source_files|summary_xml)=["'])([^"']+)(["'])/gi,
    (full, pre: string, val: string, suf: string, offset: number) => {
      const segments = val.split(/\s+/).filter(Boolean);
      let changed = false;
      const cleanedSegments = segments.map((seg) => {
        const scrubbed = scrubLocalPath(seg);
        if (scrubbed) {
          changed = true;
          return scrubbed;
        }
        return seg;
      });
      if (!changed) return full;
      const replacement = cleanedSegments.join(" ");
      addProtXmlFinding(ctx, offset + pre.length, {
        ruleId: "protxml-local-file-path",
        ruleName: "ProtXML Workstation File Path",
        category: "ADDRESS",
        severity: "medium",
        value: val,
        replacement,
        fieldPath: "protein_summary_header/path",
      });
      return `${pre}${replacement}${suf}`;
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
        addProtXmlFinding(ctx, offset, {
          ruleId: "protxml-age-over-89",
          ruleName: "ProtXML Subject Age > 89 (HIPAA Safe Harbor)",
          category: "DOB",
          severity: "critical",
          value: val,
          replacement,
          fieldPath: `parameter/${key}`,
        });
      }
    } else if (/dob|birth/i.test(key)) {
      replacement = maskStructuredDate(ctx, val, true);
      addProtXmlFinding(ctx, offset, {
        ruleId: "protxml-birth-date",
        ruleName: "ProtXML Patient Birth Date",
        category: "DOB",
        severity: "critical",
        value: val,
        replacement,
        fieldPath: `parameter/${key}`,
      });
    } else if (/date|acquired|collected/i.test(key)) {
      replacement = maskStructuredDate(ctx, val, false);
      addProtXmlFinding(ctx, offset, {
        ruleId: "protxml-sample-date",
        ruleName: "ProtXML Clinical Sample Date",
        category: "DATE",
        severity: "medium",
        value: val,
        replacement,
        fieldPath: `parameter/${key}`,
      });
    } else if (/mrn|patient_?id|subject_?id|accession/i.test(key)) {
      recordSensitiveToken(ctx, val, false);
      replacement = ctx.vault.getToken("MRN", val, ctx.mode);
      addProtXmlFinding(ctx, offset, {
        ruleId: "protxml-patient-id",
        ruleName: "ProtXML Patient Identifier / MRN",
        category: "MRN",
        severity: "critical",
        value: val,
        replacement,
        fieldPath: `parameter/${key}`,
      });
    } else if (/patient|subject/i.test(key)) {
      recordSensitiveToken(ctx, val, true);
      replacement = ctx.vault.getToken("PATIENT_NAME", val, ctx.mode);
      addProtXmlFinding(ctx, offset, {
        ruleId: "protxml-patient-name",
        ruleName: "ProtXML Patient Name",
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
      addProtXmlFinding(ctx, offset, {
        ruleId: isEmail
          ? "protxml-email"
          : isFacility
            ? "protxml-facility"
            : "protxml-practitioner",
        ruleName: `ProtXML ${key}`,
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
          addProtXmlFinding(ctx, offset, {
            ruleId: `protxml-${f.ruleId}`,
            ruleName: `ProtXML ${key} (${f.ruleName})`,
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

  // 4. Scrub XML comments containing PII (including cross-field tokens)
  out = out.replace(/<!--([\s\S]*?)-->/g, (full, inner: string, offset: number) => {
    const trimmed = inner.trim();
    if (!trimmed || isAlreadyMasked(trimmed)) return full;
    const textScan = scanAndDeidentifyText(trimmed, ctx, "protxml/comment");
    let nextComment = textScan.output;
    for (const f of textScan.findings) {
      addProtXmlFinding(ctx, offset, {
        ruleId: `protxml-${f.ruleId}`,
        ruleName: `ProtXML Comment (${f.ruleName})`,
        category: f.category,
        severity: f.severity,
        value: f.maskedValue,
        replacement: textScan.output,
        fieldPath: "protxml/comment",
      });
    }
    if (ctx.sensitiveTokens.size > 0) {
      const ordered = Array.from(ctx.sensitiveTokens).sort((a, b) => b.length - a.length);
      for (const tok of ordered) {
        const escaped = escapeRegExp(tok);
        const re = new RegExp(`(?<![A-Za-z0-9-])${escaped}(?![A-Za-z0-9-])`, "gi");
        nextComment = nextComment.replace(re, (match) => {
          if (isAlreadyMasked(match)) return match;
          const replacement = ctx.vault.getToken("PATIENT_NAME", match, ctx.mode);
          addProtXmlFinding(ctx, offset, {
            ruleId: "protxml-cross-field-leak",
            ruleName: "ProtXML Cross-Field PII Token Leak",
            category: "PATIENT_NAME",
            severity: "high",
            value: match,
            replacement,
            fieldPath: "protxml/comment",
          });
          return replacement;
        });
      }
    }
    if (nextComment === trimmed) return full;
    return `<!-- ${nextComment} -->`;
  });

  // 5. Cross-field PII propagation across protein_summary_header, protein, annotation & parameter tags
  if (ctx.sensitiveTokens.size > 0) {
    const ordered = Array.from(ctx.sensitiveTokens).sort((a, b) => b.length - a.length);
    out = out.replace(
      /(<(?:protein_summary|protein_summary_header|program_details|protein_group|protein|annotation|parameter|peptide)\b[^>]*>)/gi,
      (seg, _full, segOffset: number) => {
        let nextSeg = seg;
        for (const tok of ordered) {
          const escaped = escapeRegExp(tok);
          const re = new RegExp(`(?<![A-Za-z0-9-])${escaped}(?![A-Za-z0-9-])`, "gi");
          nextSeg = nextSeg.replace(re, (match) => {
            if (isAlreadyMasked(match)) return match;
            const replacement = ctx.vault.getToken("PATIENT_NAME", match, ctx.mode);
            addProtXmlFinding(ctx, segOffset, {
              ruleId: "protxml-cross-field-leak",
              ruleName: "ProtXML Cross-Field PII Token Leak",
              category: "PATIENT_NAME",
              severity: "high",
              value: match,
              replacement,
              fieldPath: "protein_summary/tag",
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

export const SAMPLE_PROTXML = [
  '<?xml version="1.0" encoding="UTF-8"?>',
  '<protein_summary date="2025-04-12T12:15:00" xmlns="http://regis-web.systemsbiology.net/protXML" summary_xml="C:\\Users\\mbell\\LCMS\\Elena_Vance_MRN-884120.prot.xml">',
  '  <protein_summary_header reference_database="C:\\Databases\\uniprot_human_tp53.fasta" residue_substitution_list="" source_files="C:\\Users\\mbell\\LCMS\\Elena_Vance_MRN-884120.pep.xml" source_files_alt="C:\\Users\\mbell\\LCMS\\Elena_Vance_MRN-884120.pep.xml" min_peptide_probability="0.20" min_peptide_weight="0.50" num_predicted_correct_prots="1.0">',
  '    <program_details analysis="proteinprophet" time="2025-04-12T12:15:00" version="TPP v6.3.0"/>',
  "  </protein_summary_header>",
  "  <!-- Cohort specimen note: CSF biopsy Elena Vance (m.bell@nordicproteomics.org) -->",
  '  <parameter name="patient_name" value="Elena Vance"/>',
  '  <parameter name="patient_id" value="MRN-884120"/>',
  '  <parameter name="patient_dob" value="1933-05-14"/>',
  '  <parameter name="patient_age" value="93"/>',
  '  <parameter name="operator" value="Dr. Marcus Bell"/>',
  '  <parameter name="institution" value="Nordic Precision Proteomics Core"/>',
  '  <parameter name="operator_email" value="m.bell@nordicproteomics.org"/>',
  '  <parameter name="clinical_note" value="CSF proteomics screen for Elena Vance"/>',
  '  <protein_group group_number="1" probability="1.0000">',
  '    <protein protein_name="sp|P04637|P53_HUMAN" n_indistinguishable_proteins="1" probability="1.0000" percent_coverage="42.5" unique_stripped_peptides="SPLPSQAMDDLMLSPDDIEQWFTEDPGPDEAPR" total_number_peptides="4" pct_spectrum_ids="3.12">',
  '      <annotation protein_description="Cellular tumor antigen p53 OS=Homo sapiens OX=9606 GN=TP53 [Sample Elena Vance MRN-884120]"/>',
  '      <peptide peptide_sequence="SPLPSQAMDDLMLSPDDIEQWFTEDPGPDEAPR" charge="3" initial_probability="0.9985" nsp_adjusted_probability="0.9994" weight="1.00" is_nondegenerate_evidence="Y" n_enzymatic_termini="2" n_sibling_peptides="2.4" calc_neutral_pep_mass="3655.64" n_instances="3" is_contributing_evidence="Y"/>',
  "    </protein>",
  "  </protein_group>",
  "</protein_summary>",
  "",
].join("\n");
