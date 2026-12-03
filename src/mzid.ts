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

export interface MzIdentMlProcessOptions {
  subjectId?: string;
  shiftDays?: number;
  referenceYear?: number;
  capAgeOver89?: boolean;
}

interface MzIdContext {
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
  "HIPAA §164.514(b) / HUPO-PSI mzIdentML Proteomics Identification De-identification";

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
    ruleId: "mzid-contact-email",
    ruleName: "mzIdentML Contact Email",
    severity: "high",
  },
  {
    re: /^contact phone$/i,
    category: "PHONE",
    ruleId: "mzid-contact-phone",
    ruleName: "mzIdentML Contact Phone",
    severity: "high",
  },
  {
    re: /^contact address$/i,
    category: "ADDRESS",
    ruleId: "mzid-contact-address",
    ruleName: "mzIdentML Contact Address",
    severity: "high",
  },
  {
    re: /^contact url$/i,
    category: "URL",
    ruleId: "mzid-contact-url",
    ruleName: "mzIdentML Contact URL",
    severity: "medium",
  },
  {
    re: /^contact (?:name|person)$/i,
    category: "PRACTITIONER_NAME",
    ruleId: "mzid-contact-name",
    ruleName: "mzIdentML Contact Name",
    severity: "high",
  },
  {
    re: /^contact affiliation$/i,
    category: "FACILITY_NAME",
    ruleId: "mzid-contact-affiliation",
    ruleName: "mzIdentML Contact Affiliation",
    severity: "medium",
  },
];

function isAlreadyMasked(value: string): boolean {
  const trimmed = value.trim();
  if (!trimmed) return true;
  if (/^90\+$/i.test(trimmed)) return true;
  if (/^(?:1900-01-01(?:T00:00:00Z?)?|19000101)$/.test(trimmed)) return true;
  return /^\[(?:REDACTED(?:_[A-Z0-9_]+)?|[A-Z_]+_[A-Za-z0-9]+)\]$/.test(trimmed);
}

function addMzIdFinding(
  ctx: MzIdContext,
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
  const { line, column } = getLineAndColumn(ctx.source, Math.max(0, offset));
  ctx.findings.push({
    ruleId: params.ruleId,
    ruleName: params.ruleName,
    category: params.category,
    severity: params.severity,
    regulationRef: REG_REF,
    line,
    column,
    start: Math.max(0, offset),
    end: Math.max(0, offset) + clean.length,
    maskedValue: maskPhiValue(clean),
    replacement: params.replacement,
    ...(params.fieldPath ? { fieldPath: params.fieldPath } : {}),
  });
}

function escapeRegExp(s: string): string {
  return s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function recordSensitiveToken(ctx: MzIdContext, value: string, splitWords = true): void {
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

function maskStructuredDate(ctx: MzIdContext, raw: string, isDob: boolean): string {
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

/**
 * Checks whether input XML is a HUPO-PSI mzIdentML (.mzid) proteomics identification document.
 */
export function isMzIdentMlXml(text: string): boolean {
  const trimmed = text.trim();
  if (!trimmed.startsWith("<")) return false;
  return (
    /<MzIdentML\b/i.test(trimmed) &&
    (/<AuditCollection\b/i.test(trimmed) ||
      /<SequenceCollection\b/i.test(trimmed) ||
      /<DataCollection\b/i.test(trimmed))
  );
}

/**
 * Scans and de-identifies HUPO-PSI mzIdentML (.mzid) XML while preserving DBSequence, PeptideSequence, and FDR metrics.
 */
export function processMzIdentMlXml(
  input: string,
  profile: JurisdictionProfile,
  mode: DeidentifyMode,
  secret: string,
  vault: TokenVault,
  options: MzIdentMlProcessOptions = {},
): { output: string; findings: PhiFinding[] } {
  const ctx: MzIdContext = {
    source: input,
    profile,
    mode,
    vault,
    shiftDays: options.shiftDays ?? deriveShiftDays(options.subjectId ?? "mzid-subject", secret),
    referenceYear: options.referenceYear ?? new Date().getUTCFullYear(),
    capAgeOver89: options.capAgeOver89 ?? true,
    findings: [],
    sensitiveTokens: new Set<string>(),
  };

  let out = input;

  // 1. Scrub creationDate on root <MzIdentML ... creationDate="YYYY-MM-DD...">
  out = out.replace(
    /(<MzIdentML\b[^>]*\bcreationDate=["'])([^"']+)(["'])/gi,
    (full, pre: string, val: string, suf: string, offset: number) => {
      if (isAlreadyMasked(val)) return full;
      const replacement = maskStructuredDate(ctx, val, false);
      addMzIdFinding(ctx, offset + pre.length, {
        ruleId: "mzid-creation-date",
        ruleName: "mzIdentML Creation Timestamp",
        category: "DATE",
        severity: "medium",
        value: val,
        replacement,
        fieldPath: "MzIdentML/@creationDate",
      });
      return `${pre}${replacement}${suf}`;
    },
  );

  // 2. Scrub <AuditCollection> (<Person>, <Organization>, and contact <cvParam>)
  out = out.replace(
    /<AuditCollection\b[\s\S]*?<\/AuditCollection>/gi,
    (auditBlock, auditOffset: number) => {
      let updated = auditBlock;

      updated = updated.replace(/<Person\b[^>]*>/gi, (personTag, tagOffset: number) => {
        let nextTag = personTag;
        for (const attr of ["firstName", "lastName", "midInitials", "name"] as const) {
          nextTag = nextTag.replace(
            new RegExp(`(\\b${attr}=["'])([^"']+)(["'])`, "i"),
            (m, pre: string, val: string, suf: string) => {
              if (isAlreadyMasked(val)) return m;
              recordSensitiveToken(ctx, val, attr !== "midInitials");
              const replacement = ctx.vault.getToken("PRACTITIONER_NAME", val, ctx.mode);
              addMzIdFinding(ctx, auditOffset + tagOffset, {
                ruleId: `mzid-person-${attr.toLowerCase()}`,
                ruleName: `mzIdentML Person ${attr}`,
                category: "PRACTITIONER_NAME",
                severity: "high",
                value: val,
                replacement,
                fieldPath: `AuditCollection/Person/@${attr}`,
              });
              return `${pre}${replacement}${suf}`;
            },
          );
        }
        return nextTag;
      });

      updated = updated.replace(
        /(<Organization\b[^>]*\bname=["'])([^"']+)(["'])/gi,
        (full, pre: string, val: string, suf: string, tagOffset: number) => {
          if (isAlreadyMasked(val)) return full;
          recordSensitiveToken(ctx, val, false);
          const replacement = ctx.vault.getToken("FACILITY_NAME", val, ctx.mode);
          addMzIdFinding(ctx, auditOffset + tagOffset + pre.length, {
            ruleId: "mzid-organization-name",
            ruleName: "mzIdentML Organization Name",
            category: "FACILITY_NAME",
            severity: "medium",
            value: val,
            replacement,
            fieldPath: "AuditCollection/Organization/@name",
          });
          return `${pre}${replacement}${suf}`;
        },
      );

      updated = updated.replace(
        /<cvParam\b([^>]*)\/?>/gi,
        (full, attrs: string, tagOffset: number) => {
          const nameMatch = attrs.match(/\bname=["']([^"']+)["']/i);
          const valMatch = attrs.match(/\bvalue=["']([^"']+)["']/i);
          if (!nameMatch?.[1] || !valMatch?.[1]) return full;
          const paramName = nameMatch[1].trim();
          const paramVal = valMatch[1];
          if (isAlreadyMasked(paramVal)) return full;

          const rule = CONTACT_CV_RULES.find((r) => r.re.test(paramName));
          if (!rule) return full;

          recordSensitiveToken(ctx, paramVal, rule.category === "PRACTITIONER_NAME");
          const replacement = ctx.vault.getToken(rule.category, paramVal, ctx.mode);
          addMzIdFinding(ctx, auditOffset + tagOffset, {
            ruleId: rule.ruleId,
            ruleName: rule.ruleName,
            category: rule.category,
            severity: rule.severity,
            value: paramVal,
            replacement,
            fieldPath: `AuditCollection/cvParam[${paramName}]`,
          });

          const nextAttrs = attrs.replace(/(\bvalue=["'])([^"']+)(["'])/i, `$1${replacement}$3`);
          return full.endsWith("/>") ? `<cvParam${nextAttrs}/>` : `<cvParam${nextAttrs}>`;
        },
      );

      return updated;
    },
  );

  // 3. Scrub local machine/user paths in location="..." (keeping basename / scientific filename)
  out = out.replace(
    /(\blocation=["'])([^"']+)(["'])/gi,
    (full, pre: string, val: string, suf: string, offset: number) => {
      if (
        !/(?:[A-Za-z]:\\(?:Users|Documents|Data|PatientRuns|Home|Clinics)\\|^\/(?:Users|home)\/)/i.test(
          val,
        )
      ) {
        return full;
      }
      const parts = val.split(/[\\/]/).filter(Boolean);
      const fileName = parts[parts.length - 1] ?? "file.mzML";
      const replacement = `/redacted/${fileName}`;
      addMzIdFinding(ctx, offset + pre.length, {
        ruleId: "mzid-local-file-path",
        ruleName: "mzIdentML Workstation File Path",
        category: "ADDRESS",
        severity: "high",
        value: val,
        replacement,
        fieldPath: "@location",
      });
      return `${pre}${replacement}${suf}`;
    },
  );

  // 4. Scrub age > 89 & free-text clinical notes/IDs inside <userParam ...>
  out = out.replace(/<userParam\b([^>]*)\/?>/gi, (full, attrs: string, offset: number) => {
    const nameMatch = attrs.match(/\bname=["']([^"']+)["']/i);
    const valMatch = attrs.match(/\bvalue=["']([^"']+)["']/i);
    if (!nameMatch?.[1] || !valMatch?.[1]) return full;
    const pName = nameMatch[1].trim();
    const pVal = valMatch[1];
    if (isAlreadyMasked(pVal)) return full;

    let replacement = pVal;
    if (/^(?:patient_?age|subject_?age|age)$/i.test(pName) && ctx.capAgeOver89) {
      const age = Number.parseFloat(pVal);
      if (Number.isFinite(age) && age > 89) {
        replacement = "90+";
        addMzIdFinding(ctx, offset, {
          ruleId: "mzid-age-over-89",
          ruleName: "mzIdentML Subject Age > 89 (HIPAA Safe Harbor)",
          category: "DOB",
          severity: "critical",
          value: pVal,
          replacement,
          fieldPath: `userParam[${pName}]`,
        });
      }
    } else if (
      /^(?:patient_?name|subject_?name|mrn|patient_?id|subject_?id|clinical_?note|comment|description)$/i.test(
        pName,
      )
    ) {
      if (/^(?:patient_?name|subject_?name)$/i.test(pName)) {
        recordSensitiveToken(ctx, pVal, true);
        replacement = ctx.vault.getToken("PATIENT_NAME", pVal, ctx.mode);
        addMzIdFinding(ctx, offset, {
          ruleId: "mzid-patient-name",
          ruleName: "mzIdentML Patient Name",
          category: "PATIENT_NAME",
          severity: "critical",
          value: pVal,
          replacement,
          fieldPath: `userParam[${pName}]`,
        });
      } else if (/^(?:mrn|patient_?id|subject_?id)$/i.test(pName)) {
        recordSensitiveToken(ctx, pVal, false);
        replacement = ctx.vault.getToken("MRN", pVal, ctx.mode);
        addMzIdFinding(ctx, offset, {
          ruleId: "mzid-patient-id",
          ruleName: "mzIdentML Subject ID / MRN",
          category: "MRN",
          severity: "critical",
          value: pVal,
          replacement,
          fieldPath: `userParam[${pName}]`,
        });
      } else {
        const scanned = scanAndDeidentifyText(pVal, ctx, `userParam[${pName}]`);
        replacement = scanned.output;
        for (const f of scanned.findings) {
          addMzIdFinding(ctx, offset, {
            ruleId: `mzid-${f.ruleId}`,
            ruleName: `mzIdentML Note (${f.ruleName})`,
            category: f.category,
            severity: f.severity,
            value: pVal,
            replacement,
            fieldPath: `userParam[${pName}]`,
          });
        }
      }
    }

    if (replacement === pVal) return full;
    const nextAttrs = attrs.replace(/(\bvalue=["'])([^"']+)(["'])/i, `$1${replacement}$3`);
    return full.endsWith("/>") ? `<userParam${nextAttrs}/>` : `<userParam${nextAttrs}>`;
  });

  // 5. Cross-field PII token propagation inside SpectraData / userParam / AuditCollection (never touching PeptideSequence or DBSequence)
  if (ctx.sensitiveTokens.size > 0) {
    const ordered = Array.from(ctx.sensitiveTokens).sort((a, b) => b.length - a.length);
    out = out.replace(
      /(<(?:SpectraData|userParam|AuditCollection)\b[^>]*(?:\/>|>[\s\S]*?<\/AuditCollection>))/gi,
      (seg, _full, segOffset: number) => {
        let nextSeg = seg;
        for (const tok of ordered) {
          const escaped = escapeRegExp(tok);
          const re = new RegExp(`(?<![A-Za-z0-9-])${escaped}(?![A-Za-z0-9-])`, "gi");
          nextSeg = nextSeg.replace(re, (match) => {
            if (isAlreadyMasked(match)) return match;
            const replacement = ctx.vault.getToken("PATIENT_NAME", match, ctx.mode);
            addMzIdFinding(ctx, segOffset, {
              ruleId: "mzid-cross-field-leak",
              ruleName: "mzIdentML Cross-Field PII Token Leak",
              category: "PATIENT_NAME",
              severity: "high",
              value: match,
              replacement,
              fieldPath: "SpectraData/userParam",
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

export const SAMPLE_MZID_XML = [
  '<?xml version="1.0" encoding="UTF-8"?>',
  '<MzIdentML id="MZID-COHORT-2025" version="1.2.0" creationDate="2025-04-12T10:15:00" xmlns="http://psidev.info/psi/pi/mzIdentML/1.2">',
  "  <AuditCollection>",
  '    <Person id="PERS_1" firstName="Elena" lastName="Vance" midInitials="M">',
  '      <cvParam cvRef="PSI-MS" accession="MS:1000589" name="contact email" value="e.vance@nordicproteomics.org"/>',
  '      <cvParam cvRef="PSI-MS" accession="MS:1000587" name="contact address" value="142 Harborview Medical Pkwy, Boston MA 02115"/>',
  "    </Person>",
  '    <Person id="PERS_2" firstName="Marcus" lastName="Bell">',
  '      <cvParam cvRef="PSI-MS" accession="MS:1000589" name="contact email" value="m.bell@nordichospital.org"/>',
  "    </Person>",
  '    <Organization id="ORG_1" name="Nordic Precision Proteomics Core"/>',
  "  </AuditCollection>",
  "  <SequenceCollection>",
  '    <DBSequence id="DBSEQ_1" accession="P04637" searchDatabase_ref="SearchDB_1">',
  '      <cvParam cvRef="PSI-MS" accession="MS:1001088" name="protein description" value="Cellular tumor antigen p53 OS=Homo sapiens OX=9606 GN=TP53 PE=1 SV=4"/>',
  "    </DBSequence>",
  '    <Peptide id="PEP_1">',
  "      <PeptideSequence>SPLPSQAMDDLMLSPDDIEQWFTEDPGPDEAPR</PeptideSequence>",
  "    </Peptide>",
  "  </SequenceCollection>",
  "  <AnalysisProtocolCollection>",
  '    <SpectrumIdentificationProtocol id="SIP_1" analysisSoftware_ref="AS_1">',
  "      <AdditionalSearchParams>",
  '        <cvParam cvRef="PSI-MS" accession="MS:1000449" name="Orbitrap Exploris 480" value=""/>',
  "      </AdditionalSearchParams>",
  "    </SpectrumIdentificationProtocol>",
  "  </AnalysisProtocolCollection>",
  "  <DataCollection>",
  "    <Inputs>",
  '      <SpectraData id="SD_1" location="C:\\Users\\mbell\\PatientRuns\\Vance_Elena_MRN-884120.mzML" name="Vance_Elena_MRN-884120.mzML"/>',
  '      <userParam name="patient_id" value="MRN-884120"/>',
  '      <userParam name="patient_age" value="93"/>',
  '      <userParam name="clinical_note" value="CSF proteomics follow-up for Elena Vance"/>',
  "    </Inputs>",
  "    <AnalysisData>",
  '      <SpectrumIdentificationList id="SIL_1">',
  '        <SpectrumIdentificationResult id="SIR_1" spectrumID="index=1420" spectraData_ref="SD_1">',
  '          <SpectrumIdentificationItem id="SII_1" rank="1" peptide_ref="PEP_1" chargeState="3" experimentalMassToCharge="1219.56" passThreshold="true">',
  '            <cvParam cvRef="PSI-MS" accession="MS:1002054" name="MS-GF:QValue" value="0.0021"/>',
  "          </SpectrumIdentificationItem>",
  "        </SpectrumIdentificationResult>",
  "      </SpectrumIdentificationList>",
  "    </AnalysisData>",
  "  </DataCollection>",
  "</MzIdentML>",
  "",
].join("\n");
