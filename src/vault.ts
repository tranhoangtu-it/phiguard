import { hmacSha256Hex } from "./crypto-lite.js";
import type { DeidentifyMode, JurisdictionProfile, PhiCategory, TokenVaultData } from "./types.js";

const CATEGORY_PREFIX: Record<PhiCategory, string> = {
  PATIENT_NAME: "PATIENT",
  PRACTITIONER_NAME: "PRACTITIONER",
  FACILITY_NAME: "FACILITY",
  MRN: "MRN",
  SSN: "SSN",
  NPI: "NPI",
  DEA: "DEA",
  MEDICARE_MBI: "MBI",
  BHYT: "BHYT",
  CCCD: "CCCD",
  MYNUMBER: "MYNUMBER",
  PHONE: "PHONE",
  EMAIL: "EMAIL",
  IP_ADDRESS: "IP",
  URL: "URL",
  DATE: "DATE",
  DOB: "DOB",
  ZIP_POSTAL: "ZIP",
  ADDRESS: "ADDR",
  VEHICLE_DEVICE: "DEVICE",
  ACCOUNT: "ACCT",
};

function computeVaultSignaturePayload(vault: TokenVaultData): string {
  const sortedTokens = Object.entries(vault.tokens)
    .sort(([a], [b]) => a.localeCompare(b))
    .map(([k, v]) => `${k}=${v}`)
    .join("\n");
  const sortedShifts = Object.entries(vault.dateShifts)
    .sort(([a], [b]) => a.localeCompare(b))
    .map(([k, v]) => `${k}=${v}`)
    .join("\n");
  return `${vault.version}|${vault.profile}|${vault.mode}|${sortedTokens}|${sortedShifts}`;
}

/**
 * Bidirectional TokenVault maintaining entity coreference (`[PATIENT_01]`, `[PRACTITIONER_01]`, ...)
 * across clinical documents and multi-resource FHIR Bundles, with optional HMAC integrity signing.
 */
export class TokenVault {
  private readonly profile: JurisdictionProfile;
  private readonly mode: DeidentifyMode;
  private readonly reverseMap = new Map<string, string>(); // key: `${prefix}:${raw}` -> token
  private readonly tokens: Record<string, string> = {};
  private readonly counters = new Map<string, number>();
  private readonly dateShifts: Record<string, number> = {};
  private readonly createdAt: string;

  constructor(profile: JurisdictionProfile, mode: DeidentifyMode, seed?: TokenVaultData) {
    this.profile = profile;
    this.mode = mode;
    this.createdAt = seed?.createdAt ?? new Date().toISOString();

    if (seed) {
      for (const [token, raw] of Object.entries(seed.tokens)) {
        this.tokens[token] = raw;
        const prefixMatch = token.match(/^\[([A-Z_]+)_(\d+)\]$/);
        if (prefixMatch?.[1] && prefixMatch[2]) {
          const prefix = prefixMatch[1];
          const num = Number.parseInt(prefixMatch[2], 10);
          this.reverseMap.set(`${prefix}:${raw.trim().toLowerCase()}`, token);
          this.counters.set(prefix, Math.max(this.counters.get(prefix) ?? 0, num));
        }
      }
      for (const [k, v] of Object.entries(seed.dateShifts)) {
        this.dateShifts[k] = v;
      }
    }
  }

  getToken(category: PhiCategory, rawValue: string, modeOverride?: DeidentifyMode): string {
    const activeMode = modeOverride ?? this.mode;
    const prefix = CATEGORY_PREFIX[category];
    if (activeMode === "redact") {
      return `[REDACTED_${prefix}]`;
    }

    const normalized = rawValue.trim().toLowerCase();
    const lookupKey = `${prefix}:${normalized}`;
    const existing = this.reverseMap.get(lookupKey);
    if (existing) {
      return existing;
    }

    const next = (this.counters.get(prefix) ?? 0) + 1;
    this.counters.set(prefix, next);
    const token = `[${prefix}_${String(next).padStart(2, "0")}]`;
    this.reverseMap.set(lookupKey, token);
    this.tokens[token] = rawValue;
    return token;
  }

  recordDateShift(subjectId: string, shiftDays: number): void {
    this.dateShifts[subjectId] = shiftDays;
  }

  export(secret?: string): TokenVaultData {
    const data: TokenVaultData = {
      version: 1,
      profile: this.profile,
      mode: this.mode,
      createdAt: this.createdAt,
      tokens: { ...this.tokens },
      dateShifts: { ...this.dateShifts },
    };
    if (secret) {
      data.hmac = hmacSha256Hex(secret, computeVaultSignaturePayload(data));
    }
    return data;
  }
}

export function verifyVaultIntegrity(vault: TokenVaultData, secret: string): boolean {
  if (!vault.hmac) return false;
  const expected = hmacSha256Hex(secret, computeVaultSignaturePayload(vault));
  return vault.hmac === expected;
}

/**
 * Re-hydrates pseudonymized tokens back to original values from a TokenVault,
 * verifying HMAC signature first if `secret` is supplied.
 */
export function reidentifyText(text: string, vault: TokenVaultData, secret?: string): string {
  if (secret && !verifyVaultIntegrity(vault, secret)) {
    throw new Error(
      "TokenVault HMAC integrity verification failed: invalid secret or tampered vault.",
    );
  }

  let restored = text;
  // Sort longest keys first so `[PATIENT_10]` is replaced cleanly without partial collisions
  const entries = Object.entries(vault.tokens).sort(([a], [b]) => b.length - a.length);
  for (const [token, raw] of entries) {
    if (restored.includes(token)) {
      restored = restored.replaceAll(token, raw);
    }
  }
  return restored;
}
