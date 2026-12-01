// Healthcare & national identifier validation checksums to eliminate false positives.

/**
 * 17 restricted 3-digit US ZIP prefixes under HIPAA Safe Harbor 45 CFR §164.514(b)(2)(i)(B)
 * whose initial 3 digits combine geographic units with population <= 20,000.
 */
export const HIPAA_RESTRICTED_ZIP3 = new Set([
  "036",
  "059",
  "063",
  "102",
  "203",
  "556",
  "692",
  "790",
  "821",
  "823",
  "830",
  "831",
  "878",
  "879",
  "884",
  "890",
  "893",
]);

/**
 * Official 42 Vietnam Social Security (BHXH) benefit subject prefixes for 15-character BHYT cards.
 */
export const VIETNAM_BHYT_PREFIXES = new Set([
  "DN",
  "HX",
  "CH",
  "NN",
  "TK",
  "HC",
  "XK",
  "HT",
  "TB",
  "NO",
  "CT",
  "XB",
  "TN",
  "CS",
  "QN",
  "CA",
  "CY",
  "XN",
  "MS",
  "CC",
  "CK",
  "CB",
  "KC",
  "HD",
  "TE",
  "BT",
  "HN",
  "DT",
  "DK",
  "XD",
  "TS",
  "TC",
  "TQ",
  "TA",
  "TY",
  "HG",
  "LS",
  "CN",
  "HS",
  "SV",
  "GB",
  "GD",
]);

function passesLuhn(digits: string): boolean {
  let sum = 0;
  let shouldDouble = false;
  for (let i = digits.length - 1; i >= 0; i--) {
    let d = digits.charCodeAt(i) - 48;
    if (d < 0 || d > 9) return false;
    if (shouldDouble) {
      d *= 2;
      if (d > 9) d -= 9;
    }
    sum += d;
    shouldDouble = !shouldDouble;
  }
  return sum % 10 === 0;
}

/**
 * Validates a 10-digit US National Provider Identifier (NPI) via official 80840-prefixed Luhn check.
 */
export function isValidNpi(raw: string): boolean {
  const digits = raw.trim();
  if (!/^[12]\d{9}$/.test(digits)) return false;
  return passesLuhn(`80840${digits}`);
}

/**
 * Validates a 9-character US DEA registration number using the statutory check-digit formula.
 */
export function isValidDea(raw: string): boolean {
  const clean = raw.trim().toUpperCase();
  if (!/^[A-Z][A-Z9]\d{7}$/.test(clean)) return false;
  const d = Array.from(clean.slice(2), (c) => c.charCodeAt(0) - 48);
  const check =
    ((d[0] ?? 0) + (d[2] ?? 0) + (d[4] ?? 0) + 2 * ((d[1] ?? 0) + (d[3] ?? 0) + (d[5] ?? 0))) % 10;
  return check === d[6];
}

/**
 * Validates a 9-digit US Social Security Number format against SSA allocation rules.
 */
export function isValidSsn(raw: string): boolean {
  const digits = raw.replace(/\D/g, "");
  if (digits.length !== 9) return false;
  const area = digits.slice(0, 3);
  const group = digits.slice(3, 5);
  const serial = digits.slice(5, 9);
  if (area === "000" || area === "666" || Number(area) >= 900) return false;
  if (group === "00" || serial === "0000") return false;
  if (/^(\d)\1{8}$/.test(digits)) return false;
  return true;
}

/**
 * Validates an 11-character US CMS Medicare Beneficiary Identifier (MBI).
 */
export function isValidMedicareMbi(raw: string): boolean {
  const clean = raw.replace(/[-\s]/g, "").toUpperCase();
  if (clean.length !== 11) return false;
  // Position 1: 1-9
  // Position 2, 5, 8, 9: A-Z excluding S, L, O, I, B, Z
  // Position 3, 6: 0-9 or A-Z excluding S, L, O, I, B, Z
  // Position 4, 7, 10, 11: 0-9
  return /^[1-9][AC-HJKMNPQRT-Y][0-9AC-HJKMNPQRT-Y]\d[AC-HJKMNPQRT-Y][0-9AC-HJKMNPQRT-Y]\d[AC-HJKMNPQRT-Y]{2}\d{2}$/.test(
    clean,
  );
}

/**
 * Validates a 12-digit Japan Individual Number (MyNumber / 個人番号) using official Mod-11 weights.
 */
export function isValidJapanMyNumber(raw: string): boolean {
  const digits = raw.replace(/[-\s]/g, "");
  if (!/^\d{12}$/.test(digits)) return false;
  if (/^(\d)\1{11}$/.test(digits)) return false;

  let sum = 0;
  for (let n = 1; n <= 11; n++) {
    const p = digits.charCodeAt(11 - n) - 48;
    const q = n <= 6 ? n + 1 : n - 5;
    sum += p * q;
  }
  const rem = sum % 11;
  const expected = rem <= 1 ? 0 : 11 - rem;
  const actual = digits.charCodeAt(11) - 48;
  return actual === expected;
}

/**
 * Validates a 12-digit Vietnam Citizen Identity Card (CCCD) number by province & century/gender prefix.
 */
export function isValidVietnamCccd(raw: string): boolean {
  const digits = raw.replace(/\s+/g, "");
  if (!/^\d{12}$/.test(digits)) return false;
  if (/^(\d)\1{11}$/.test(digits)) return false;
  const province = Number(digits.slice(0, 3));
  if (province < 1 || province > 96) return false;
  return true;
}

/**
 * Validates a 15-character Vietnam Health Insurance card (Thẻ BHYT: 2-char prefix + tier 1..5 + province + 10 digits).
 */
export function isValidVietnamBhyt(raw: string): boolean {
  const clean = raw.replace(/[-\s]/g, "").toUpperCase();
  if (!/^[A-Z]{2}[1-5]\d{12}$/.test(clean)) return false;
  const prefix = clean.slice(0, 2);
  if (!VIETNAM_BHYT_PREFIXES.has(prefix)) return false;
  const province = Number(clean.slice(3, 5));
  if (province < 1 || province > 99) return false;
  return true;
}

/**
 * Generalizes a US ZIP or ZIP+4 string per HIPAA Safe Harbor 45 CFR §164.514(b)(2)(i)(B).
 */
export function generalizeHipaaZip(raw: string): string {
  const digits = raw.replace(/\D/g, "");
  if (digits.length < 5) return "00000";
  const zip3 = digits.slice(0, 3);
  if (HIPAA_RESTRICTED_ZIP3.has(zip3)) {
    return "00000";
  }
  return `${zip3}00`;
}
