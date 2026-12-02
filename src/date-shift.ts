import { hmacSha256Hex } from "./crypto-lite.js";

export interface DateShiftOptions {
  shiftDays: number;
  referenceYear?: number;
  capAgeOver89?: boolean;
}

/**
 * Derives a deterministic non-zero day shift in [-365, -30] U [30, 365] from a secret and subject ID
 * so relative clinical intervals (e.g., admission to discharge) remain exact for one patient.
 */
export function deriveShiftDays(secret: string, subjectId: string): number {
  const digest = hmacSha256Hex(secret || "phiguard-default-key", `date-shift:${subjectId}`);
  const val = Number.parseInt(digest.slice(0, 8), 16);
  const magnitude = 30 + (val % 336); // 30..365 days
  const sign = (val & 1) === 0 ? 1 : -1;
  return sign * magnitude;
}

function shiftCalendarDate(
  year: number,
  month: number,
  day: number,
  shiftDays: number,
): { year: number; month: number; day: number } {
  const utcMs = Date.UTC(year, month - 1, day) + shiftDays * 86_400_000;
  const shifted = new Date(utcMs);
  return {
    year: shifted.getUTCFullYear(),
    month: shifted.getUTCMonth() + 1,
    day: shifted.getUTCDate(),
  };
}

function pad2(n: number): string {
  return String(n).padStart(2, "0");
}

function pad4(n: number): string {
  return String(n).padStart(4, "0");
}

/**
 * Shifts ISO-8601 date or dateTime strings (`YYYY-MM-DD`, `YYYY-MM-DDTHH:mm:ssZ`, or `YYYY/MM/DD`)
 * while enforcing the HIPAA Safe Harbor Age > 89 aggregation cap when enabled.
 */
export function shiftIsoDate(
  input: string,
  options: DateShiftOptions,
  isBirthDate = false,
): string {
  const trimmed = input.trim();
  const refYear = options.referenceYear ?? new Date().getUTCFullYear();
  const cap89 = options.capAgeOver89 ?? true;

  // Year-only date (`YYYY`)
  if (/^\d{4}$/.test(trimmed)) {
    const year = Number(trimmed);
    if (isBirthDate && cap89 && refYear - year > 89) {
      return "1900";
    }
    const deltaYears = Math.round(options.shiftDays / 365);
    return String(year + deltaYears);
  }

  // YYYY-MM-DD[T...] or YYYY/MM/DD
  const m = trimmed.match(/^(\d{4})([-/])(\d{2})\2(\d{2})(.*)$/);
  if (!m) {
    return trimmed;
  }

  const year = Number(m[1]);
  const sep = m[2] ?? "-";
  const month = Number(m[3]);
  const day = Number(m[4]);
  const suffix = m[5] ?? "";

  if (month < 1 || month > 12 || day < 1 || day > 31) {
    return trimmed;
  }

  if (isBirthDate && cap89 && refYear - year > 89) {
    return "1900";
  }

  const shifted = shiftCalendarDate(year, month, day, options.shiftDays);
  if (isBirthDate && cap89 && refYear - shifted.year > 89) {
    return "1900";
  }

  return `${pad4(shifted.year)}${sep}${pad2(shifted.month)}${sep}${pad2(shifted.day)}${suffix}`;
}

/**
 * Shifts compact clinical date strings (`YYYYMMDD` or `YYYYMMDDHHMM[SS]`) used in HL7 v2 & Vietnam QD 4750 XML.
 */
export function shiftCompactDate(
  input: string,
  options: DateShiftOptions,
  isBirthDate = false,
): string {
  const trimmed = input.trim();
  const refYear = options.referenceYear ?? new Date().getUTCFullYear();
  const cap89 = options.capAgeOver89 ?? true;

  const m = trimmed.match(/^(\d{4})(\d{2})(\d{2})(\d*)$/);
  if (!m) return trimmed;

  const year = Number(m[1]);
  const month = Number(m[2]);
  const day = Number(m[3]);
  const timeSuffix = m[4] ?? "";
  if (month < 1 || month > 12 || day < 1 || day > 31) return trimmed;

  if (isBirthDate && cap89 && refYear - year > 89) {
    return timeSuffix ? `19000101${timeSuffix}` : "19000101";
  }

  const shifted = shiftCalendarDate(year, month, day, options.shiftDays);
  if (isBirthDate && cap89 && refYear - shifted.year > 89) {
    return timeSuffix ? `19000101${timeSuffix}` : "19000101";
  }

  return `${pad4(shifted.year)}${pad2(shifted.month)}${pad2(shifted.day)}${timeSuffix}`;
}

/**
 * Normalizes a non-ISO DD/MM/YYYY or DD-MM-YYYY date via shifting while preserving delimiter and order.
 */
export function shiftDmyDate(
  input: string,
  options: DateShiftOptions,
  isBirthDate = false,
): string {
  const m = input.trim().match(/^(\d{2})([-/])(\d{2})\2(\d{4})$/);
  if (!m) return input;
  const day = Number(m[1]);
  const sep = m[2] ?? "/";
  const month = Number(m[3]);
  const year = Number(m[4]);
  const refYear = options.referenceYear ?? new Date().getUTCFullYear();
  const cap89 = options.capAgeOver89 ?? true;

  if (month < 1 || month > 12 || day < 1 || day > 31) return input;
  if (isBirthDate && cap89 && refYear - year > 89) {
    return `01${sep}01${sep}1900`;
  }

  const shifted = shiftCalendarDate(year, month, day, options.shiftDays);
  if (isBirthDate && cap89 && refYear - shifted.year > 89) {
    return `01${sep}01${sep}1900`;
  }

  return `${pad2(shifted.day)}${sep}${pad2(shifted.month)}${sep}${pad4(shifted.year)}`;
}
