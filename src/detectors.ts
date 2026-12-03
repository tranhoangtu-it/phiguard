import { isAstmLis2 } from "./astm.js";
import { isAtnaAuditXml } from "./atna.js";
import { isBeaconV2Json } from "./beacon.js";
import { isBioCText } from "./bioc.js";
import { isCdaXml } from "./cda.js";
import {
  generalizeHipaaZip,
  isValidDea,
  isValidJapanMyNumber,
  isValidMedicareMbi,
  isValidNpi,
  isValidSsn,
  isValidVietnamBhyt,
  isValidVietnamCccd,
} from "./checksums.js";
import { isClinicalCsv } from "./csv.js";
import { isDatasetJson } from "./dataset-json.js";
import { shiftDmyDate, shiftIsoDate } from "./date-shift.js";
import { isE2bSafetyReport } from "./e2b.js";
import { isEdifactHealthcare } from "./edifact.js";
import { isGff3Text } from "./gff3.js";
import { isI2b2PdoXml } from "./i2b2.js";
import { isMafText } from "./maf.js";
import { isMgfText } from "./mgf.js";
import { isMzIdentMlXml } from "./mzid.js";
import { isMzMlXml } from "./mzml.js";
import { isMzTabText } from "./mztab.js";
import { isMzXml } from "./mzxml.js";
import { isNcpdpScriptXml } from "./ncpdp.js";
import { isFhirNdjson } from "./ndjson.js";
import { isCdiscOdmXml } from "./odm.js";
import { isOmopCdm } from "./omop.js";
import { isOpenEhrComposition } from "./openehr.js";
import { isPedText } from "./ped.js";
import { isPepXml } from "./pepxml.js";
import { isPhenopacketJson } from "./phenopacket.js";
import { isProtXml } from "./protxml.js";
import { isRedcapJson } from "./redcap.js";
import { isSamText } from "./sam.js";
import { isSdrfText } from "./sdrf.js";
import type {
  DeidentifyMode,
  InputFormat,
  JurisdictionProfile,
  PhiFinding,
  PhiRule,
  ScanSummary,
  Severity,
} from "./types.js";
import type { TokenVault } from "./vault.js";
import { isVcfText } from "./vcf.js";
import { isX12Edi } from "./x12.js";

interface InternalPhiRule extends PhiRule {
  pattern: RegExp;
  captureGroup?: number;
  validator?: (captured: string) => boolean;
  customReplace?: (
    captured: string,
    mode: DeidentifyMode,
    shiftDays: number,
    refYear: number,
    cap89: boolean,
  ) => string | undefined;
}

const INTERNAL_RULES: InternalPhiRule[] = [
  {
    id: "hipaa-ssn",
    name: "US Social Security Number",
    category: "SSN",
    severity: "critical",
    profiles: ["hipaa"],
    regulationRef: "45 CFR §164.514(b)(2)(i)(G)",
    description: "9-digit US SSN validated against SSA area/group/serial rules.",
    priority: 100,
    pattern: /\b\d{3}-\d{2}-\d{4}\b/g,
    validator: isValidSsn,
  },
  {
    id: "hipaa-medicare-mbi",
    name: "US Medicare Beneficiary Identifier (MBI)",
    category: "MEDICARE_MBI",
    severity: "critical",
    profiles: ["hipaa"],
    regulationRef: "45 CFR §164.514(b)(2)(i)(I)",
    description: "11-character CMS Medicare Beneficiary Identifier.",
    priority: 98,
    pattern:
      /\b[1-9][AC-HJKMNPQRT-Y][0-9AC-HJKMNPQRT-Y]\d-?[AC-HJKMNPQRT-Y][0-9AC-HJKMNPQRT-Y]\d-?[AC-HJKMNPQRT-Y]{2}\d{2}\b/gi,
    validator: isValidMedicareMbi,
  },
  {
    id: "hipaa-npi",
    name: "US National Provider Identifier (NPI)",
    category: "NPI",
    severity: "high",
    profiles: ["hipaa"],
    regulationRef: "45 CFR §164.514(b)(2)(i)(R)",
    description: "10-digit healthcare provider NPI verified with 80840-prefixed Luhn checksum.",
    priority: 97,
    pattern: /(?:NPI[ \t]*[:=#]?[ \t]*)([12]\d{9})\b/gi,
    captureGroup: 1,
    validator: isValidNpi,
  },
  {
    id: "hipaa-dea",
    name: "US DEA Registration Number",
    category: "DEA",
    severity: "high",
    profiles: ["hipaa"],
    regulationRef: "45 CFR §164.514(b)(2)(i)(R)",
    description: "9-character DEA prescriber identifier verified via check-digit formula.",
    priority: 96,
    pattern: /\b[A-Za-z][A-Za-z9]\d{7}\b/g,
    validator: isValidDea,
  },
  {
    id: "vn-bhyt",
    name: "Vietnam Health Insurance Card (Thẻ BHYT)",
    category: "BHYT",
    severity: "critical",
    profiles: ["vn-byt"],
    regulationRef: "QĐ 4750/QĐ-BYT & Luật BHYT",
    description: "15-character Vietnam BHYT card verified against 42 official BHXH prefixes.",
    priority: 100,
    pattern: /\b[A-Z]{2}[1-5]\d{12}\b/g,
    validator: isValidVietnamBhyt,
  },
  {
    id: "vn-cccd",
    name: "Vietnam Citizen ID (CCCD)",
    category: "CCCD",
    severity: "critical",
    profiles: ["vn-byt"],
    regulationRef: "QĐ 4750/QĐ-BYT (SO_CCCD) & NĐ 13/2023/NĐ-CP",
    description: "12-digit Vietnam Citizen Identity Card verified against province codes 001–096.",
    priority: 98,
    pattern:
      /(?:CCCD|CMND|Căn[ \t]*cước(?:[ \t]*công[ \t]*dân)?|Số[ \t]*định[ \t]*danh|SO_CCCD)[ \t]*[:=#]?[ \t]*(\d{12})\b/giu,
    captureGroup: 1,
    validator: isValidVietnamCccd,
  },
  {
    id: "jp-mynumber",
    name: "Japan Individual Number (MyNumber / 個人番号)",
    category: "MYNUMBER",
    severity: "critical",
    profiles: ["jp-appi"],
    regulationRef: "Japan APPI & Act on the Use of Numbers (個人番号)",
    description: "12-digit Japan MyNumber validated with official Mod-11 check digit.",
    priority: 100,
    pattern:
      /(?:個人番号|マイナンバー|My[ \t]*Number|MyNumber)[ \t]*[:=#：]?[ \t]*(\d{4}[- \t]?\d{4}[- \t]?\d{4}|\d{12})/giu,
    captureGroup: 1,
    validator: isValidJapanMyNumber,
  },
  {
    id: "hipaa-dob-label",
    name: "Patient Date of Birth",
    category: "DOB",
    severity: "high",
    profiles: ["hipaa", "vn-byt", "jp-appi"],
    regulationRef: "45 CFR §164.514(b)(2)(i)(C)",
    description: "Labeled date of birth; enforces Safe Harbor age > 89 aggregation when enabled.",
    priority: 95,
    pattern:
      /(?:DOB|Date[ \t]+of[ \t]+Birth|Birth[ \t]*Date|Ngày[ \t]*sinh|NGAY_SINH|生年月日)[ \t]*[:=：][ \t]*(\d{4}[-/]\d{2}[-/]\d{2}|\d{2}[-/]\d{2}[-/]\d{4})/giu,
    captureGroup: 1,
    customReplace: (captured, mode, shiftDays, refYear, cap89) => {
      if (mode === "date-shift") {
        if (/^\d{4}[-/]\d{2}[-/]\d{2}$/.test(captured)) {
          return shiftIsoDate(
            captured,
            { shiftDays, referenceYear: refYear, capAgeOver89: cap89 },
            true,
          );
        }
        return shiftDmyDate(
          captured,
          { shiftDays, referenceYear: refYear, capAgeOver89: cap89 },
          true,
        );
      }
      return undefined;
    },
  },
  {
    id: "hipaa-mrn",
    name: "Medical Record Number (MRN)",
    category: "MRN",
    severity: "critical",
    profiles: ["hipaa"],
    regulationRef: "45 CFR §164.514(b)(2)(i)(H)",
    description: "Clinical medical record, chart, or encounter identifier.",
    priority: 92,
    pattern:
      /(?:MRN|Medical[ \t]+Record(?:[ \t]+Number)?|Chart[ \t]*(?:ID|No|#)?|Patient[ \t]+ID|Encounter[ \t]+ID)[ \t]*[:=#][ \t]*([A-Z0-9][A-Z0-9-]{3,22})/gi,
    captureGroup: 1,
  },
  {
    id: "vn-clinical-id",
    name: "Vietnam Hospital Record / Visit Code (Mã BN / Mã LK)",
    category: "MRN",
    severity: "critical",
    profiles: ["vn-byt"],
    regulationRef: "QĐ 130/QĐ-BYT & QĐ 4750/QĐ-BYT (MA_BN / MA_LK)",
    description: "Hospital medical code, visit code, or admission number.",
    priority: 92,
    pattern:
      /(?:Mã[ \t]*(?:BN|bệnh[ \t]*nhân|LK|lượt[ \t]*khám|HS|hồ[ \t]*sơ|BA)|Số[ \t]*vào[ \t]*viện|Số[ \t]*lưu[ \t]*trữ)[ \t]*[:=#][ \t]*([A-Z0-9][A-Z0-9./-]{3,24})/giu,
    captureGroup: 1,
  },
  {
    id: "jp-karte-id",
    name: "Japan Karte / Patient Card ID (カルテ番号)",
    category: "MRN",
    severity: "critical",
    profiles: ["jp-appi"],
    regulationRef: "Japan APPI Medical Guideline",
    description: "Electronic medical record (Karte) or patient registration card number.",
    priority: 92,
    pattern: /(?:カルテ番号|診察券番号|患者ID)[ \t]*[:=：#]?[ \t]*([A-Z0-9][A-Z0-9-]{3,20})/giu,
    captureGroup: 1,
  },
  {
    id: "hipaa-email",
    name: "Email Address",
    category: "EMAIL",
    severity: "high",
    profiles: ["hipaa", "vn-byt", "jp-appi"],
    regulationRef: "45 CFR §164.514(b)(2)(i)(F)",
    description: "Electronic mail address.",
    priority: 90,
    pattern: /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g,
  },
  {
    id: "hipaa-url",
    name: "Web URL",
    category: "URL",
    severity: "medium",
    profiles: ["hipaa", "vn-byt", "jp-appi"],
    regulationRef: "45 CFR §164.514(b)(2)(i)(N)",
    description: "Web Universal Resource Locator pointing to patient/portal resources.",
    priority: 85,
    pattern: /https?:\/\/[^\s"'<>()]+/g,
    validator: (v) => !v.startsWith("http://hl7.org/") && !v.startsWith("https://hl7.org/"),
  },
  {
    id: "hipaa-ipv4",
    name: "IPv4 Address",
    category: "IP_ADDRESS",
    severity: "medium",
    profiles: ["hipaa", "vn-byt", "jp-appi"],
    regulationRef: "45 CFR §164.514(b)(2)(i)(O)",
    description: "Internet Protocol address excluding localhost placeholder.",
    priority: 82,
    pattern: /\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b/g,
    validator: (v) => v !== "127.0.0.1" && v !== "0.0.0.0",
  },
  {
    id: "vn-phone",
    name: "Vietnam Telephone Number",
    category: "PHONE",
    severity: "high",
    profiles: ["vn-byt"],
    regulationRef: "NĐ 13/2023/NĐ-CP & QĐ 4750/QĐ-BYT",
    description: "Vietnam mobile or landline telephone number.",
    priority: 89,
    pattern: /(?:\+84|0)(?:3[2-9]|5[2689]|7[06-9]|8[1-9]|9[0-9])(?:[-. \t]?\d{3,4}){2}\b/g,
  },
  {
    id: "jp-phone",
    name: "Japan Telephone Number",
    category: "PHONE",
    severity: "high",
    profiles: ["jp-appi"],
    regulationRef: "Japan APPI Personal Contact Data",
    description: "Japanese mobile, IP, or landline telephone number.",
    priority: 89,
    pattern: /\b0(?:\d{1,4}-\d{1,4}-\d{4}|[789]0\d{8})\b/g,
  },
  {
    id: "hipaa-phone",
    name: "US / International Phone or Fax",
    category: "PHONE",
    severity: "high",
    profiles: ["hipaa"],
    regulationRef: "45 CFR §164.514(b)(2)(i)(D)-(E)",
    description: "Telephone or fax number in NANP / E.164 format.",
    priority: 88,
    pattern: /(?:\+?1[-. \t])?(?:\(\d{3}\)|\d{3})[-. \t]\d{3}[-. \t]\d{4}\b/g,
  },
  {
    id: "vn-patient-label",
    name: "Vietnam Patient Name",
    category: "PATIENT_NAME",
    severity: "critical",
    profiles: ["vn-byt"],
    regulationRef: "QĐ 4750/QĐ-BYT (HO_TEN) & NĐ 13/2023/NĐ-CP",
    description: "Labeled Vietnamese patient or relative full name.",
    priority: 91,
    pattern:
      /(?:Họ[ \t]*(?:và[ \t]*)?tên(?:[ \t]*(?:bệnh[ \t]*nhân|BN|người[ \t]*bệnh|cha|mẹ))?|Bệnh[ \t]*nhân)[ \t]*[:=][ \t]*([^\r\n,;]{3,55})/giu,
    captureGroup: 1,
  },
  {
    id: "vn-practitioner-label",
    name: "Vietnam Clinician Name",
    category: "PRACTITIONER_NAME",
    severity: "medium",
    profiles: ["vn-byt"],
    regulationRef: "QĐ 4750/QĐ-BYT (TEN_BAC_SI)",
    description: "Labeled Vietnamese attending physician or nurse name.",
    priority: 87,
    pattern:
      /(?:Bác[ \t]*sĩ(?:[ \t]*(?:điều[ \t]*trị|khám|chỉ[ \t]*định))?|Điều[ \t]*dưỡng|BS\.?)[ \t]*[:=][ \t]*([^\r\n,;]{3,55})/giu,
    captureGroup: 1,
  },
  {
    id: "vn-address-label",
    name: "Vietnam Residential Address",
    category: "ADDRESS",
    severity: "high",
    profiles: ["vn-byt"],
    regulationRef: "QĐ 4750/QĐ-BYT (DIA_CHI)",
    description: "Labeled Vietnamese residential street/ward/district address.",
    priority: 86,
    pattern:
      /(?:Địa[ \t]*chỉ|Nơi[ \t]*cư[ \t]*trú|Thường[ \t]*trú)[ \t]*[:=][ \t]*([^\r\n;]{5,90})/giu,
    captureGroup: 1,
  },
  {
    id: "jp-patient-label",
    name: "Japan Patient Name (患者氏名)",
    category: "PATIENT_NAME",
    severity: "critical",
    profiles: ["jp-appi"],
    regulationRef: "Japan APPI / JP-Core Patient.name",
    description: "Labeled Japanese patient full name.",
    priority: 91,
    pattern: /(?:患者氏名|氏名|受診者名)[ \t]*[:=：][ \t]*([^\r\n,;、。]{2,40})/giu,
    captureGroup: 1,
  },
  {
    id: "jp-practitioner-label",
    name: "Japan Clinician Name (担当医)",
    category: "PRACTITIONER_NAME",
    severity: "medium",
    profiles: ["jp-appi"],
    regulationRef: "Japan JP-Core Practitioner.name",
    description: "Labeled Japanese attending doctor name.",
    priority: 87,
    pattern: /(?:担当医|主治医|医師名)[ \t]*[:=：][ \t]*([^\r\n,;、。]{2,40})/giu,
    captureGroup: 1,
  },
  {
    id: "jp-postal",
    name: "Japan Postal Code (〒)",
    category: "ZIP_POSTAL",
    severity: "medium",
    profiles: ["jp-appi"],
    regulationRef: "Japan APPI Geographic Location",
    description: "Japanese 7-digit postal code with 〒 symbol or 郵便番号 label.",
    priority: 86,
    pattern: /(?:〒[ \t]*|郵便番号[ \t]*[:=：]?[ \t]*)(\d{3}-\d{4})\b/gu,
    captureGroup: 1,
  },
  {
    id: "hipaa-patient-label",
    name: "Patient Full Name",
    category: "PATIENT_NAME",
    severity: "critical",
    profiles: ["hipaa"],
    regulationRef: "45 CFR §164.514(b)(2)(i)(A)",
    description: "Patient full name following an explicit clinical label.",
    priority: 90,
    pattern:
      /(?:Patient(?:[ \t]+Name)?|Pt\.?[ \t]+Name|Subject[ \t]+Name)[ \t]*[:=][ \t]*([A-ZÀ-Ỵ][\p{L}'-]+(?:[ \t]+[A-ZÀ-Ỵ][\p{L}'-]+){1,4})/gu,
    captureGroup: 1,
  },
  {
    id: "hipaa-practitioner-label",
    name: "Clinician / Provider Name",
    category: "PRACTITIONER_NAME",
    severity: "medium",
    profiles: ["hipaa"],
    regulationRef: "45 CFR §164.514(b)(2)(i)(A)",
    description: "Physician or provider name in clinical notes.",
    priority: 85,
    pattern:
      /(?:(?:Attending|Ordering|Referring)?[ \t]*Physician|Clinician|Provider|Signed[ \t]+by)[ \t]*[:=][ \t]*((?:Dr\.?[ \t]+)?[A-ZÀ-Ỵ][\p{L}'-]+(?:[ \t]+[A-ZÀ-Ỵ][\p{L}'-]+){1,3})/gu,
    captureGroup: 1,
  },
  {
    id: "hipaa-facility-label",
    name: "Healthcare Facility / Organization Name",
    category: "FACILITY_NAME",
    severity: "medium",
    profiles: ["hipaa", "vn-byt", "jp-appi"],
    regulationRef: "45 CFR §164.514(b)(2)(i)(B)",
    description: "Hospital, clinic, or health center name.",
    priority: 84,
    pattern:
      /(?:Facility|Hospital|Medical[ \t]+Center|Bệnh[ \t]*viện|Phòng[ \t]*khám|病院名)[ \t]*[:=：][ \t]*([^\r\n,;]{4,60})/giu,
    captureGroup: 1,
  },
  {
    id: "hipaa-street-address",
    name: "Street Address",
    category: "ADDRESS",
    severity: "high",
    profiles: ["hipaa"],
    regulationRef: "45 CFR §164.514(b)(2)(i)(B)",
    description: "Geographic subdivision smaller than a state (street address).",
    priority: 83,
    pattern:
      /\b\d{1,5}[ \t]+[A-Z][A-Za-z0-9.'-]+(?:[ \t]+[A-Z][A-Za-z0-9.'-]+){0,3}[ \t]+(?:St(?:reet)?|Ave(?:nue)?|Rd|Road|Blvd|Boulevard|Dr(?:ive)?|Ln|Lane|Way|Ct|Court|Pkwy|Parkway)\b(?:,?[ \t]*[A-Za-z. \t-]+,[ \t]*[A-Z]{2}[ \t]+\d{5}(?:-\d{4})?)?/g,
  },
  {
    id: "hipaa-zip",
    name: "US ZIP Code",
    category: "ZIP_POSTAL",
    severity: "medium",
    profiles: ["hipaa"],
    regulationRef: "45 CFR §164.514(b)(2)(i)(B)",
    description: "5-digit or ZIP+4 US postal code; generalizes via 17 restricted ZIP-3 prefixes.",
    priority: 81,
    pattern: /(?:ZIP(?:[ \t]*Code)?[ \t]*[:=#]?[ \t]*|,[ \t]*[A-Z]{2}[ \t]+)(\d{5}(?:-\d{4})?)\b/g,
    captureGroup: 1,
    customReplace: (captured, mode) =>
      mode === "redact" || mode === "date-shift" ? generalizeHipaaZip(captured) : undefined,
  },
  {
    id: "hipaa-device-serial",
    name: "Device / Implant Serial or UDI / Vehicle ID",
    category: "VEHICLE_DEVICE",
    severity: "medium",
    profiles: ["hipaa"],
    regulationRef: "45 CFR §164.514(b)(2)(i)(L)-(M)",
    description: "Medical device UDI/serial number or vehicle license/VIN.",
    priority: 80,
    pattern:
      /(?:UDI|Device[ \t]*(?:ID|Serial)|Implant[ \t]*Serial|License[ \t]*Plate|VIN)[ \t]*[:=#][ \t]*([A-Z0-9-]{5,24})/gi,
    captureGroup: 1,
  },
  {
    id: "hipaa-account",
    name: "Health Plan / Account / Claim Number",
    category: "ACCOUNT",
    severity: "high",
    profiles: ["hipaa", "vn-byt"],
    regulationRef: "45 CFR §164.514(b)(2)(i)(I)-(J)",
    description: "Insurance beneficiary, policy, claim, or billing account number.",
    priority: 79,
    pattern:
      /(?:Account|Policy|Member[ \t]*ID|Subscriber[ \t]*ID|Claim[ \t]*ID)[ \t]*[:=#][ \t]*([A-Z0-9-]{5,24})/gi,
    captureGroup: 1,
  },
  {
    id: "hipaa-iso-date",
    name: "Full Calendar Date (ISO-8601)",
    category: "DATE",
    severity: "medium",
    profiles: ["hipaa", "vn-byt", "jp-appi"],
    regulationRef: "45 CFR §164.514(b)(2)(i)(C)",
    description: "Full YYYY-MM-DD clinical date (must strip day/month or deterministically shift).",
    priority: 65,
    pattern:
      /\b(?:19|20)\d{2}[-/](?:0[1-9]|1[0-2])[-/](?:0[1-9]|[12]\d|3[01])(?:T\d{2}:\d{2}(?::\d{2}(?:\.\d+)?)?(?:Z|[+-]\d{2}:?\d{2})?)?\b/g,
    customReplace: (captured, mode, shiftDays, refYear, cap89) => {
      if (mode === "date-shift") {
        return shiftIsoDate(
          captured,
          { shiftDays, referenceYear: refYear, capAgeOver89: cap89 },
          false,
        );
      }
      return undefined;
    },
  },
  {
    id: "hipaa-dmy-us-date",
    name: "Full Calendar Date (MM/DD/YYYY or DD/MM/YYYY)",
    category: "DATE",
    severity: "medium",
    profiles: ["hipaa", "vn-byt", "jp-appi"],
    regulationRef: "45 CFR §164.514(b)(2)(i)(C)",
    description: "Slash-separated full clinical date with day, month, and year.",
    priority: 60,
    pattern: /\b(?:0?[1-9]|[12]\d|3[01])\/(?:0?[1-9]|[12]\d|3[01])\/(?:19|20)\d{2}\b/g,
    customReplace: (captured, mode, shiftDays, refYear, cap89) => {
      if (mode === "date-shift") {
        return shiftDmyDate(
          captured,
          { shiftDays, referenceYear: refYear, capAgeOver89: cap89 },
          false,
        );
      }
      return undefined;
    },
  },
];

export const PHI_RULES: readonly PhiRule[] = INTERNAL_RULES.map(
  ({ pattern: _p, captureGroup: _c, validator: _v, customReplace: _cr, ...rule }) => rule,
);

export function maskPhiValue(raw: string): string {
  const trimmed = raw.trim();
  if (trimmed.length <= 4) {
    return "*".repeat(trimmed.length);
  }
  if (trimmed.length <= 8) {
    return `${trimmed.slice(0, 2)}${"*".repeat(trimmed.length - 4)}${trimmed.slice(-2)}`;
  }
  return `${trimmed.slice(0, 3)}${"*".repeat(Math.min(8, trimmed.length - 6))}${trimmed.slice(-3)}`;
}

export function ruleMatchesProfile(rule: PhiRule, profile: JurisdictionProfile): boolean {
  if (profile === "all") return true;
  return rule.profiles.includes(profile);
}

export function getLineAndColumn(text: string, index: number): { line: number; column: number } {
  const prefix = text.slice(0, index);
  const lines = prefix.split("\n");
  return {
    line: lines.length,
    column: (lines[lines.length - 1]?.length ?? 0) + 1,
  };
}

export function detectInputFormat(content: string): Exclude<InputFormat, "auto"> {
  const trimmed = content.trimStart();
  if (trimmed.startsWith("MSH|")) {
    return "hl7v2";
  }
  if (isX12Edi(trimmed)) {
    return "x12";
  }
  if (isEdifactHealthcare(trimmed)) {
    return "edifact";
  }
  if (isAstmLis2(trimmed)) {
    return "astm";
  }
  if (trimmed.startsWith("{") || trimmed.startsWith("[")) {
    if (trimmed.startsWith("{")) {
      try {
        const parsed = JSON.parse(trimmed) as { resourceType?: unknown };
        if (parsed && typeof parsed.resourceType === "string") {
          return "fhir";
        }
      } catch {
        if (isFhirNdjson(trimmed)) {
          return "fhir-ndjson";
        }
      }
    }
    if (isOpenEhrComposition(trimmed)) {
      return "openehr";
    }
    if (isPhenopacketJson(trimmed)) {
      return "phenopacket";
    }
    if (isBeaconV2Json(trimmed)) {
      return "beacon";
    }
    if (isDatasetJson(trimmed)) {
      return "dataset-json";
    }
    if (isRedcapJson(trimmed)) {
      return "redcap";
    }
    if (isOmopCdm(trimmed)) {
      return "omop";
    }
    if (isE2bSafetyReport(trimmed)) {
      return "e2b";
    }
  }
  if (
    trimmed.startsWith("<") &&
    (trimmed.includes("<GIAMDINHHS") ||
      trimmed.includes("<TONG_HOP") ||
      trimmed.includes("<MA_THE_BHYT") ||
      trimmed.includes("<NOIDUNGFILE"))
  ) {
    return "vn-xml";
  }
  if (isE2bSafetyReport(trimmed)) {
    return "e2b";
  }
  if (isNcpdpScriptXml(trimmed)) {
    return "ncpdp";
  }
  if (isCdiscOdmXml(trimmed)) {
    return "odm";
  }
  if (isCdaXml(trimmed)) {
    return "cda";
  }
  if (isAtnaAuditXml(trimmed)) {
    return "atna";
  }
  if (isVcfText(trimmed)) {
    return "vcf";
  }
  if (isPedText(trimmed)) {
    return "ped";
  }
  if (isSamText(trimmed)) {
    return "sam";
  }
  if (isMafText(trimmed)) {
    return "maf";
  }
  if (isMzIdentMlXml(trimmed)) {
    return "mzid";
  }
  if (isMzTabText(trimmed)) {
    return "mztab";
  }
  if (isBioCText(trimmed)) {
    return "bioc";
  }
  if (isI2b2PdoXml(trimmed)) {
    return "i2b2";
  }
  if (isSdrfText(trimmed)) {
    return "sdrf";
  }
  if (isGff3Text(trimmed)) {
    return "gff3";
  }
  if (isMzMlXml(trimmed)) {
    return "mzml";
  }
  if (isPepXml(trimmed)) {
    return "pepxml";
  }
  if (isMgfText(trimmed)) {
    return "mgf";
  }
  if (isMzXml(trimmed)) {
    return "mzxml";
  }
  if (isProtXml(trimmed)) {
    return "protxml";
  }
  if (isClinicalCsv(trimmed)) {
    return "csv";
  }
  return "text";
}

interface RawSpanMatch {
  rule: InternalPhiRule;
  start: number;
  end: number;
  value: string;
}

function collectNonOverlappingMatches(text: string, profile: JurisdictionProfile): RawSpanMatch[] {
  const rawMatches: RawSpanMatch[] = [];

  for (const rule of INTERNAL_RULES) {
    if (!ruleMatchesProfile(rule, profile)) continue;
    const flags = rule.pattern.flags.includes("g") ? rule.pattern.flags : `${rule.pattern.flags}g`;
    const regex = new RegExp(rule.pattern.source, flags);

    for (;;) {
      const match = regex.exec(text);
      if (!match) break;
      const fullMatch = match[0] ?? "";
      if (!fullMatch) {
        regex.lastIndex += 1;
        continue;
      }

      let targetValue = fullMatch;
      let start = match.index;
      if (rule.captureGroup !== undefined) {
        const captured = match[rule.captureGroup];
        if (!captured) continue;
        const innerOffset = fullMatch.indexOf(captured);
        if (innerOffset === -1) continue;
        targetValue = captured;
        start = match.index + innerOffset;
      }

      const end = start + targetValue.length;
      if (rule.validator && !rule.validator(targetValue)) {
        continue;
      }
      // Skip already-replaced tokens like [PATIENT_01] or [REDACTED_SSN]
      if (/^\[[A-Z0-9_]+\]$/.test(targetValue.trim())) {
        continue;
      }

      rawMatches.push({ rule, start, end, value: targetValue });
    }
  }

  rawMatches.sort(
    (a, b) =>
      b.rule.priority - a.rule.priority || b.value.length - a.value.length || a.start - b.start,
  );

  const accepted: RawSpanMatch[] = [];
  for (const cand of rawMatches) {
    const overlaps = accepted.some((item) => cand.start < item.end && cand.end > item.start);
    if (!overlaps) {
      accepted.push(cand);
    }
  }

  accepted.sort((a, b) => a.start - b.start);
  return accepted;
}

const SEVERITY_WEIGHT: Record<Severity, number> = {
  critical: 18,
  high: 10,
  medium: 5,
  low: 2,
};

export function summarizeFindings(
  profile: JurisdictionProfile,
  format: Exclude<InputFormat, "auto">,
  findings: PhiFinding[],
): ScanSummary {
  const bySeverity: Record<Severity, number> = {
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
  };
  const byCategory: Record<string, number> = {};

  let penalty = 0;
  for (const f of findings) {
    bySeverity[f.severity] += 1;
    byCategory[f.category] = (byCategory[f.category] ?? 0) + 1;
    penalty += SEVERITY_WEIGHT[f.severity];
  }

  const score = Math.max(0, Math.min(100, 100 - penalty));
  let grade: ScanSummary["grade"] = "F";
  if (score === 100) grade = "A+";
  else if (score >= 90) grade = "A";
  else if (score >= 75) grade = "B";
  else if (score >= 60) grade = "C";
  else if (score >= 40) grade = "D";

  return {
    profile,
    format,
    totalFindings: findings.length,
    bySeverity,
    byCategory,
    score,
    grade,
    compliant: findings.length === 0,
  };
}

export interface TextDeidentifyContext {
  profile: JurisdictionProfile;
  mode: DeidentifyMode;
  vault: TokenVault;
  shiftDays: number;
  referenceYear: number;
  capAgeOver89: boolean;
}

export function scanAndDeidentifyText(
  text: string,
  ctx: TextDeidentifyContext,
  fieldPath?: string,
): { output: string; findings: PhiFinding[] } {
  const matches = collectNonOverlappingMatches(text, ctx.profile);
  const findings: PhiFinding[] = [];
  const parts: string[] = [];
  let cursor = 0;

  for (const m of matches) {
    parts.push(text.slice(cursor, m.start));
    const custom = m.rule.customReplace?.(
      m.value,
      ctx.mode,
      ctx.shiftDays,
      ctx.referenceYear,
      ctx.capAgeOver89,
    );
    const replacement = custom ?? ctx.vault.getToken(m.rule.category, m.value, ctx.mode);

    parts.push(replacement);
    cursor = m.end;

    const { line, column } = getLineAndColumn(text, m.start);
    findings.push({
      ruleId: m.rule.id,
      ruleName: m.rule.name,
      category: m.rule.category,
      severity: m.rule.severity,
      regulationRef: m.rule.regulationRef,
      line,
      column,
      start: m.start,
      end: m.end,
      maskedValue: maskPhiValue(m.value),
      replacement,
      ...(fieldPath ? { fieldPath } : {}),
    });
  }

  parts.push(text.slice(cursor));
  return {
    output: parts.join(""),
    findings,
  };
}

export function scanPlainText(
  text: string,
  profile: JurisdictionProfile = "all",
  format: Exclude<InputFormat, "auto"> = "text",
): { findings: PhiFinding[]; summary: ScanSummary } {
  const matches = collectNonOverlappingMatches(text, profile);
  const findings: PhiFinding[] = matches.map((m) => {
    const { line, column } = getLineAndColumn(text, m.start);
    return {
      ruleId: m.rule.id,
      ruleName: m.rule.name,
      category: m.rule.category,
      severity: m.rule.severity,
      regulationRef: m.rule.regulationRef,
      line,
      column,
      start: m.start,
      end: m.end,
      maskedValue: maskPhiValue(m.value),
    };
  });

  return {
    findings,
    summary: summarizeFindings(profile, format, findings),
  };
}
