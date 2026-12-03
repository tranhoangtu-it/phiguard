import { isAstmLis2, processAstmLis2 } from "./astm.js";
import { isAtnaAuditXml, processAtnaAuditXml } from "./atna.js";
import { isBeaconV2Json, processBeaconV2Json } from "./beacon.js";
import { isBioCText, processBioCText } from "./bioc.js";
import { isCdaXml, processCdaXml } from "./cda.js";
import { isClinicalCsv, processClinicalCsv } from "./csv.js";
import { isDatasetJson, processDatasetJson } from "./dataset-json.js";
import { deriveShiftDays } from "./date-shift.js";
import {
  PHI_RULES,
  detectInputFormat,
  ruleMatchesProfile,
  scanAndDeidentifyText,
  summarizeFindings,
} from "./detectors.js";
import { isE2bSafetyReport, processE2bSafetyReport } from "./e2b.js";
import { isEdifactHealthcare, processEdifactHealthcare } from "./edifact.js";
import { processFhirJson } from "./fhir.js";
import { isGff3Text, processGff3Text } from "./gff3.js";
import { processHl7v2 } from "./hl7v2.js";
import { isI2b2PdoXml, processI2b2PdoXml } from "./i2b2.js";
import { isMafText, processMafText } from "./maf.js";
import { isMgfText, processMgf } from "./mgf.js";
import { isMzIdentMlXml, processMzIdentMlXml } from "./mzid.js";
import { isMzMlXml, processMzMlXml } from "./mzml.js";
import { isMzTabText, processMzTabText } from "./mztab.js";
import { isMzXml, processMzXml } from "./mzxml.js";
import { isNcpdpScriptXml, processNcpdpScriptXml } from "./ncpdp.js";
import { isFhirNdjson, processFhirNdjson } from "./ndjson.js";
import { isCdiscOdmXml, processCdiscOdmXml } from "./odm.js";
import { isOmopCdm, processOmopCdm } from "./omop.js";
import { isOpenEhrComposition, processOpenEhrComposition } from "./openehr.js";
import { isPedText, processPedText } from "./ped.js";
import { isPepXml, processPepXml } from "./pepxml.js";
import { isPhenopacketJson, processPhenopacketJson } from "./phenopacket.js";
import { isProtXml, processProtXml } from "./protxml.js";
import { isRedcapJson, processRedcapJson } from "./redcap.js";
import { isSamText, processSamText } from "./sam.js";
import { isSdrfText, processSdrfText } from "./sdrf.js";
import type {
  DeidentifyOptions,
  DeidentifyResult,
  FileScanResult,
  InputFormat,
  JurisdictionProfile,
  MultiFileScanReport,
  PhiFinding,
  PhiRule,
  ScanSummary,
  TokenVaultData,
} from "./types.js";
import { TokenVault, reidentifyText } from "./vault.js";
import { isVcfText, processVcfText } from "./vcf.js";
import { processVnXml4750 } from "./vn-xml4750.js";
import { isX12Edi, processX12Edi } from "./x12.js";

export const APP_NAME = "phiguard";
export const APP_VERSION = "0.35.0";

export * from "./types.js";
export * from "./checksums.js";
export * from "./crypto-lite.js";
export * from "./date-shift.js";
export { TokenVault, reidentifyText, verifyVaultIntegrity } from "./vault.js";
export {
  PHI_RULES,
  detectInputFormat,
  maskPhiValue,
  ruleMatchesProfile,
  scanPlainText,
  summarizeFindings,
} from "./detectors.js";
export { validateFhirHipaa } from "./fhir.js";
export { isFhirNdjson, processFhirNdjson } from "./ndjson.js";
export { isClinicalCsv, processClinicalCsv } from "./csv.js";
export { isCdaXml, processCdaXml } from "./cda.js";
export { isNcpdpScriptXml, processNcpdpScriptXml } from "./ncpdp.js";
export { isX12Edi, processX12Edi } from "./x12.js";
export { isAstmLis2, processAstmLis2 } from "./astm.js";
export { isCdiscOdmXml, processCdiscOdmXml } from "./odm.js";
export { isOmopCdm, processOmopCdm } from "./omop.js";
export {
  SAMPLE_E2B_ICSR,
  isE2bSafetyReport,
  processE2bSafetyReport,
} from "./e2b.js";
export {
  SAMPLE_OPENEHR_COMPOSITION,
  isOpenEhrComposition,
  processOpenEhrComposition,
} from "./openehr.js";
export {
  SAMPLE_PHENOPACKET,
  isPhenopacketJson,
  processPhenopacketJson,
} from "./phenopacket.js";
export {
  SAMPLE_DATASET_JSON,
  isDatasetJson,
  processDatasetJson,
} from "./dataset-json.js";
export {
  SAMPLE_REDCAP_EXPORT,
  isRedcapJson,
  processRedcapJson,
} from "./redcap.js";
export {
  SAMPLE_VCF,
  isVcfText,
  processVcfText,
} from "./vcf.js";
export {
  SAMPLE_PED,
  isPedText,
  processPedText,
} from "./ped.js";
export {
  SAMPLE_SAM,
  isSamText,
  processSamText,
} from "./sam.js";
export {
  SAMPLE_ATNA,
  isAtnaAuditXml,
  processAtnaAuditXml,
} from "./atna.js";
export {
  SAMPLE_BEACON,
  isBeaconV2Json,
  processBeaconV2Json,
} from "./beacon.js";
export {
  SAMPLE_EDIFACT_MEDRPT,
  isEdifactHealthcare,
  processEdifactHealthcare,
} from "./edifact.js";
export {
  SAMPLE_MAF,
  isMafText,
  processMafText,
} from "./maf.js";
export {
  SAMPLE_MZTAB,
  isMzTabText,
  processMzTabText,
} from "./mztab.js";
export {
  SAMPLE_BIOC_XML,
  isBioCText,
  processBioCText,
} from "./bioc.js";
export {
  SAMPLE_I2B2_PDO_XML,
  isI2b2PdoXml,
  processI2b2PdoXml,
} from "./i2b2.js";
export {
  SAMPLE_SDRF_TSV,
  isSdrfText,
  processSdrfText,
} from "./sdrf.js";
export {
  SAMPLE_MZID_XML,
  isMzIdentMlXml,
  processMzIdentMlXml,
} from "./mzid.js";
export {
  SAMPLE_GFF3,
  isGff3Text,
  processGff3Text,
} from "./gff3.js";
export {
  SAMPLE_MZML_XML,
  isMzMlXml,
  processMzMlXml,
} from "./mzml.js";
export {
  SAMPLE_PEPXML,
  isPepXml,
  processPepXml,
} from "./pepxml.js";
export {
  SAMPLE_MGF,
  isMgfText,
  processMgf,
} from "./mgf.js";
export {
  SAMPLE_MZXML,
  isMzXml,
  processMzXml,
} from "./mzxml.js";
export {
  SAMPLE_PROTXML,
  isProtXml,
  processProtXml,
} from "./protxml.js";
export {
  formatComplianceBadgeMarkdown,
  formatComplianceBadgeUrl,
  formatScanJson,
  formatScanJunit,
  formatScanMarkdown,
  formatScanSarif,
} from "./reporters.js";

/**
 * De-identifies clinical text, HL7 FHIR R4/R5 JSON, HL7 v2.x messages, or Vietnam MOH QD 4750 XML.
 * Auto-detects input format when `options.format` is omitted or `"auto"`.
 */
export function deidentify(input: string, options: DeidentifyOptions = {}): DeidentifyResult {
  const profile: JurisdictionProfile = options.profile ?? "all";
  const mode = options.mode ?? "pseudonymize";
  const requestedFormat: InputFormat = options.format ?? "auto";
  const format = requestedFormat === "auto" ? detectInputFormat(input) : requestedFormat;
  const secret = options.secret ?? "phiguard-local-key";
  const referenceYear = options.referenceYear ?? new Date().getUTCFullYear();
  const capAgeOver89 = options.capAgeOver89 ?? true;
  const vault = new TokenVault(profile, mode, options.vault);
  const subjectId = options.subjectId ?? "default-subject";
  const shiftDays = options.shiftDays ?? deriveShiftDays(secret, subjectId);

  let output = input;
  let findings: PhiFinding[] = [];

  if (format === "fhir") {
    const res = processFhirJson(input, profile, mode, secret, vault, {
      subjectId: options.subjectId,
      shiftDays: options.shiftDays,
      referenceYear,
      capAgeOver89,
    });
    output = res.output;
    findings = res.findings;
  } else if (format === "fhir-ndjson") {
    const res = processFhirNdjson(input, profile, mode, secret, vault, {
      subjectId: options.subjectId,
      shiftDays: options.shiftDays,
      referenceYear,
      capAgeOver89,
    });
    output = res.output;
    findings = res.findings;
  } else if (format === "hl7v2") {
    const res = processHl7v2(input, profile, mode, secret, vault, {
      subjectId: options.subjectId,
      shiftDays: options.shiftDays,
      referenceYear,
      capAgeOver89,
    });
    output = res.output;
    findings = res.findings;
  } else if (format === "vn-xml") {
    const res = processVnXml4750(input, mode, secret, vault, {
      subjectId: options.subjectId,
      shiftDays: options.shiftDays,
      referenceYear,
      capAgeOver89,
    });
    output = res.output;
    findings = res.findings;
  } else if (format === "cda") {
    const res = processCdaXml(input, profile, mode, secret, vault, {
      subjectId: options.subjectId,
      shiftDays: options.shiftDays,
      referenceYear,
      capAgeOver89,
    });
    output = res.output;
    findings = res.findings;
  } else if (format === "ncpdp") {
    const res = processNcpdpScriptXml(input, profile, mode, secret, vault, {
      subjectId: options.subjectId,
      shiftDays: options.shiftDays,
      referenceYear,
      capAgeOver89,
    });
    output = res.output;
    findings = res.findings;
  } else if (format === "x12") {
    const res = processX12Edi(input, profile, mode, secret, vault, {
      subjectId: options.subjectId,
      shiftDays: options.shiftDays,
      referenceYear,
      capAgeOver89,
    });
    output = res.output;
    findings = res.findings;
  } else if (format === "astm") {
    const res = processAstmLis2(input, profile, mode, secret, vault, {
      subjectId: options.subjectId,
      shiftDays: options.shiftDays,
      referenceYear,
      capAgeOver89,
    });
    output = res.output;
    findings = res.findings;
  } else if (format === "odm") {
    const res = processCdiscOdmXml(input, profile, mode, secret, vault, {
      subjectId: options.subjectId,
      shiftDays: options.shiftDays,
      referenceYear,
      capAgeOver89,
    });
    output = res.output;
    findings = res.findings;
  } else if (format === "omop") {
    const res = processOmopCdm(input, profile, mode, secret, vault, {
      subjectId: options.subjectId,
      shiftDays: options.shiftDays,
      referenceYear,
      capAgeOver89,
    });
    output = res.output;
    findings = res.findings;
  } else if (format === "openehr") {
    const res = processOpenEhrComposition(input, profile, mode, secret, vault, {
      subjectId: options.subjectId,
      shiftDays: options.shiftDays,
      referenceYear,
      capAgeOver89,
    });
    output = res.output;
    findings = res.findings;
  } else if (format === "e2b") {
    const res = processE2bSafetyReport(input, profile, mode, secret, vault, {
      subjectId: options.subjectId,
      shiftDays: options.shiftDays,
      referenceYear,
      capAgeOver89,
    });
    output = res.output;
    findings = res.findings;
  } else if (format === "phenopacket") {
    const res = processPhenopacketJson(input, profile, mode, secret, vault, {
      subjectId: options.subjectId,
      shiftDays: options.shiftDays,
      referenceYear,
      capAgeOver89,
    });
    output = res.output;
    findings = res.findings;
  } else if (format === "dataset-json") {
    const res = processDatasetJson(input, profile, mode, secret, vault, {
      subjectId: options.subjectId,
      shiftDays: options.shiftDays,
      referenceYear,
      capAgeOver89,
    });
    output = res.output;
    findings = res.findings;
  } else if (format === "redcap") {
    const res = processRedcapJson(input, profile, mode, secret, vault, {
      subjectId: options.subjectId,
      shiftDays: options.shiftDays,
      referenceYear,
      capAgeOver89,
    });
    output = res.output;
    findings = res.findings;
  } else if (format === "vcf") {
    const res = processVcfText(input, profile, mode, secret, vault, {
      subjectId: options.subjectId,
      shiftDays: options.shiftDays,
      referenceYear,
      capAgeOver89,
    });
    output = res.output;
    findings = res.findings;
  } else if (format === "ped") {
    const res = processPedText(input, profile, mode, secret, vault, {
      subjectId: options.subjectId,
      shiftDays: options.shiftDays,
      referenceYear,
      capAgeOver89,
    });
    output = res.output;
    findings = res.findings;
  } else if (format === "sam") {
    const res = processSamText(input, profile, mode, secret, vault, {
      subjectId: options.subjectId,
      shiftDays: options.shiftDays,
      referenceYear,
      capAgeOver89,
    });
    output = res.output;
    findings = res.findings;
  } else if (format === "atna") {
    const res = processAtnaAuditXml(input, profile, mode, secret, vault, {
      subjectId: options.subjectId,
      shiftDays: options.shiftDays,
      referenceYear,
      capAgeOver89,
    });
    output = res.output;
    findings = res.findings;
  } else if (format === "beacon") {
    const res = processBeaconV2Json(input, profile, mode, secret, vault, {
      subjectId: options.subjectId,
      shiftDays: options.shiftDays,
      referenceYear,
      capAgeOver89,
    });
    output = res.output;
    findings = res.findings;
  } else if (format === "edifact") {
    const res = processEdifactHealthcare(input, profile, mode, secret, vault, {
      subjectId: options.subjectId,
      shiftDays: options.shiftDays,
      referenceYear,
      capAgeOver89,
    });
    output = res.output;
    findings = res.findings;
  } else if (format === "maf") {
    const res = processMafText(input, profile, mode, secret, vault, {
      subjectId: options.subjectId,
      shiftDays: options.shiftDays,
      referenceYear,
      capAgeOver89,
    });
    output = res.output;
    findings = res.findings;
  } else if (format === "mztab") {
    const res = processMzTabText(input, profile, mode, secret, vault, {
      subjectId: options.subjectId,
      shiftDays: options.shiftDays,
      referenceYear,
      capAgeOver89,
    });
    output = res.output;
    findings = res.findings;
  } else if (format === "bioc") {
    const res = processBioCText(input, profile, mode, secret, vault, {
      subjectId: options.subjectId,
      shiftDays: options.shiftDays,
      referenceYear,
      capAgeOver89,
    });
    output = res.output;
    findings = res.findings;
  } else if (format === "i2b2") {
    const res = processI2b2PdoXml(input, profile, mode, secret, vault, {
      subjectId: options.subjectId,
      shiftDays: options.shiftDays,
      referenceYear,
      capAgeOver89,
    });
    output = res.output;
    findings = res.findings;
  } else if (format === "sdrf") {
    const res = processSdrfText(input, profile, mode, secret, vault, {
      subjectId: options.subjectId,
      shiftDays: options.shiftDays,
      referenceYear,
      capAgeOver89,
    });
    output = res.output;
    findings = res.findings;
  } else if (format === "mzid") {
    const res = processMzIdentMlXml(input, profile, mode, secret, vault, {
      subjectId: options.subjectId,
      shiftDays: options.shiftDays,
      referenceYear,
      capAgeOver89,
    });
    output = res.output;
    findings = res.findings;
  } else if (format === "gff3") {
    const res = processGff3Text(input, profile, mode, secret, vault, {
      subjectId: options.subjectId,
      shiftDays: options.shiftDays,
      referenceYear,
      capAgeOver89,
    });
    output = res.output;
    findings = res.findings;
  } else if (format === "mzml") {
    const res = processMzMlXml(input, profile, mode, secret, vault, {
      subjectId: options.subjectId,
      shiftDays: options.shiftDays,
      referenceYear,
      capAgeOver89,
    });
    output = res.output;
    findings = res.findings;
  } else if (format === "pepxml") {
    const res = processPepXml(input, profile, mode, secret, vault, {
      subjectId: options.subjectId,
      shiftDays: options.shiftDays,
      referenceYear,
      capAgeOver89,
    });
    output = res.output;
    findings = res.findings;
  } else if (format === "mgf") {
    const res = processMgf(input, profile, mode, secret, vault, {
      subjectId: options.subjectId,
      shiftDays: options.shiftDays,
      referenceYear,
      capAgeOver89,
    });
    output = res.output;
    findings = res.findings;
  } else if (format === "mzxml") {
    const res = processMzXml(input, profile, mode, secret, vault, {
      subjectId: options.subjectId,
      shiftDays: options.shiftDays,
      referenceYear,
      capAgeOver89,
    });
    output = res.output;
    findings = res.findings;
  } else if (format === "protxml") {
    const res = processProtXml(input, profile, mode, secret, vault, {
      subjectId: options.subjectId,
      shiftDays: options.shiftDays,
      referenceYear,
      capAgeOver89,
    });
    output = res.output;
    findings = res.findings;
  } else if (format === "csv") {
    const res = processClinicalCsv(input, profile, mode, secret, vault, {
      subjectId: options.subjectId,
      shiftDays: options.shiftDays,
      referenceYear,
      capAgeOver89,
    });
    output = res.output;
    findings = res.findings;
  } else {
    if (mode === "date-shift") {
      vault.recordDateShift(subjectId, shiftDays);
    }
    const res = scanAndDeidentifyText(input, {
      profile,
      mode,
      vault,
      shiftDays,
      referenceYear,
      capAgeOver89,
    });
    output = res.output;
    findings = res.findings;
  }

  const summary = summarizeFindings(profile, format, findings);
  return {
    format,
    profile,
    mode,
    output,
    changed: output !== input,
    findings,
    summary,
    vault: vault.export(options.secret),
  };
}

/**
 * Audits clinical text, FHIR JSON, HL7 v2, or Vietnam XML for PHI leakage without mutating input.
 */
export function scan(
  input: string,
  options: Omit<DeidentifyOptions, "mode"> = {},
): {
  format: Exclude<InputFormat, "auto">;
  findings: PhiFinding[];
  summary: ScanSummary;
} {
  const res = deidentify(input, { ...options, mode: "redact" });
  return {
    format: res.format,
    findings: res.findings,
    summary: res.summary,
  };
}

/**
 * Restores original values inside de-identified text or JSON/XML using a TokenVault.
 */
export function reidentify(
  deidentifiedText: string,
  vault: TokenVaultData,
  secret?: string,
): string {
  return reidentifyText(deidentifiedText, vault, secret);
}

/**
 * Lists built-in PHI detection rules filtered optionally by jurisdiction profile.
 */
export function listRules(profile: JurisdictionProfile = "all"): PhiRule[] {
  return PHI_RULES.filter((r) => ruleMatchesProfile(r, profile));
}

/**
 * Aggregates individual FileScanResult items into a multi-file compliance report.
 */
export function buildMultiFileReport(
  files: FileScanResult[],
  profile: JurisdictionProfile = "all",
): MultiFileScanReport {
  const bySeverity = { critical: 0, high: 0, medium: 0, low: 0 };
  let totalFindings = 0;

  for (const file of files) {
    totalFindings += file.findings.length;
    bySeverity.critical += file.summary.bySeverity.critical;
    bySeverity.high += file.summary.bySeverity.high;
    bySeverity.medium += file.summary.bySeverity.medium;
    bySeverity.low += file.summary.bySeverity.low;
  }

  const avgScore =
    files.length === 0
      ? 100
      : Math.round(files.reduce((sum, f) => sum + f.summary.score, 0) / files.length);
  const grade =
    avgScore === 100
      ? "A+"
      : avgScore >= 90
        ? "A"
        : avgScore >= 75
          ? "B"
          : avgScore >= 60
            ? "C"
            : avgScore >= 40
              ? "D"
              : "F";

  return {
    version: APP_VERSION,
    scannedAt: new Date().toISOString(),
    profile,
    filesScanned: files.length,
    totalFindings,
    score: avgScore,
    grade,
    bySeverity,
    files,
  };
}

export interface PreToolUseDecision {
  blocked: boolean;
  reason: string;
  findingsCount: number;
  ruleIds: string[];
}

function collectToolStrings(value: unknown, out: string[]): void {
  if (typeof value === "string") {
    if (value.trim().length > 0) out.push(value);
    return;
  }
  if (Array.isArray(value)) {
    for (const item of value) collectToolStrings(item, out);
    return;
  }
  if (value && typeof value === "object") {
    for (const v of Object.values(value as Record<string, unknown>)) {
      collectToolStrings(v, out);
    }
  }
}

/**
 * Evaluates a Claude Code `PreToolUse` JSON stdin payload for unredacted high/critical PHI.
 */
export function evaluatePreToolUsePayload(
  rawStdin: string,
  profile: JurisdictionProfile = "all",
  extraContent?: string,
): PreToolUseDecision {
  const chunks: string[] = [];
  try {
    const parsed = JSON.parse(rawStdin) as Record<string, unknown>;
    if (parsed.tool_input !== undefined) {
      collectToolStrings(parsed.tool_input, chunks);
    } else {
      collectToolStrings(parsed, chunks);
    }
  } catch {
    if (rawStdin.trim().length > 0) chunks.push(rawStdin);
  }
  if (extraContent && extraContent.trim().length > 0) {
    chunks.push(extraContent);
  }

  const combined = chunks.join("\n");
  if (!combined.trim()) {
    return { blocked: false, reason: "Empty tool payload", findingsCount: 0, ruleIds: [] };
  }

  const res = scan(combined, { profile });
  const severe = res.findings.filter((f) => f.severity === "critical" || f.severity === "high");
  if (severe.length === 0) {
    return {
      blocked: false,
      reason: "No critical/high PHI detected",
      findingsCount: 0,
      ruleIds: [],
    };
  }

  const ruleIds = [...new Set(severe.map((f) => f.ruleId))];
  return {
    blocked: true,
    reason: `phiguard blocked tool call: detected ${severe.length} unredacted high/critical PHI item(s) [${ruleIds.join(", ")}]`,
    findingsCount: severe.length,
    ruleIds,
  };
}
