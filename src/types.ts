export type JurisdictionProfile = "hipaa" | "vn-byt" | "jp-appi" | "all";

export type DeidentifyMode = "redact" | "pseudonymize" | "date-shift";

export type InputFormat =
  | "auto"
  | "text"
  | "fhir"
  | "fhir-ndjson"
  | "hl7v2"
  | "vn-xml"
  | "cda"
  | "ncpdp"
  | "x12"
  | "astm"
  | "odm"
  | "omop"
  | "openehr"
  | "e2b"
  | "phenopacket"
  | "dataset-json"
  | "redcap"
  | "vcf"
  | "ped"
  | "sam"
  | "atna"
  | "beacon"
  | "edifact"
  | "maf"
  | "mztab"
  | "bioc"
  | "i2b2"
  | "sdrf"
  | "mzid"
  | "mzml"
  | "pepxml"
  | "mgf"
  | "mzxml"
  | "protxml"
  | "gff3"
  | "csv";

export type Severity = "critical" | "high" | "medium" | "low";

export type PhiCategory =
  | "PATIENT_NAME"
  | "PRACTITIONER_NAME"
  | "FACILITY_NAME"
  | "MRN"
  | "SSN"
  | "NPI"
  | "DEA"
  | "MEDICARE_MBI"
  | "BHYT"
  | "CCCD"
  | "MYNUMBER"
  | "PHONE"
  | "EMAIL"
  | "IP_ADDRESS"
  | "URL"
  | "DATE"
  | "DOB"
  | "ZIP_POSTAL"
  | "ADDRESS"
  | "VEHICLE_DEVICE"
  | "ACCOUNT";

export interface PhiRule {
  id: string;
  name: string;
  category: PhiCategory;
  severity: Severity;
  profiles: Array<Exclude<JurisdictionProfile, "all">>;
  regulationRef: string;
  description: string;
  priority: number;
}

export interface PhiFinding {
  ruleId: string;
  ruleName: string;
  category: PhiCategory;
  severity: Severity;
  regulationRef: string;
  line: number;
  column: number;
  start: number;
  end: number;
  maskedValue: string;
  replacement?: string;
  fieldPath?: string;
}

export interface TokenVaultData {
  version: 1;
  profile: JurisdictionProfile;
  mode: DeidentifyMode;
  createdAt: string;
  hmac?: string;
  tokens: Record<string, string>;
  dateShifts: Record<string, number>;
}

export interface ScanSummary {
  profile: JurisdictionProfile;
  format: Exclude<InputFormat, "auto">;
  totalFindings: number;
  bySeverity: Record<Severity, number>;
  byCategory: Record<string, number>;
  score: number;
  grade: "A+" | "A" | "B" | "C" | "D" | "F";
  compliant: boolean;
}

export interface FileScanResult {
  file: string;
  summary: ScanSummary;
  findings: PhiFinding[];
}

export interface MultiFileScanReport {
  version: string;
  scannedAt: string;
  profile: JurisdictionProfile;
  filesScanned: number;
  totalFindings: number;
  score: number;
  grade: "A+" | "A" | "B" | "C" | "D" | "F";
  bySeverity: Record<Severity, number>;
  files: FileScanResult[];
}

export interface DeidentifyOptions {
  profile?: JurisdictionProfile;
  mode?: DeidentifyMode;
  format?: InputFormat;
  secret?: string;
  subjectId?: string;
  referenceYear?: number;
  capAgeOver89?: boolean;
  shiftDays?: number;
  vault?: TokenVaultData;
}

export interface DeidentifyResult {
  format: Exclude<InputFormat, "auto">;
  profile: JurisdictionProfile;
  mode: DeidentifyMode;
  output: string;
  changed: boolean;
  findings: PhiFinding[];
  summary: ScanSummary;
  vault: TokenVaultData;
}

export interface FhirValidationIssue {
  severity: Severity;
  code: string;
  path: string;
  message: string;
  regulationRef: string;
}

export interface FhirValidationReport {
  validStructure: boolean;
  hipaaCompliant: boolean;
  resourceType: string;
  entryCount: number;
  score: number;
  grade: "A+" | "A" | "B" | "C" | "D" | "F";
  issues: FhirValidationIssue[];
}
