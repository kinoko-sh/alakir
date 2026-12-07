export function strParam(v: unknown): string | undefined {
  if (typeof v !== 'string') return undefined;
  const s = v.trim();
  return s.length > 0 ? s : undefined;
}

export function rawStrParam(v: unknown): string | undefined {
  return typeof v === 'string' && v.length > 0 ? v : undefined;
}

export function boolParam(v: unknown): boolean | undefined {
  if (v === true || v === '1' || v === 'true' || v === 1) return true;
  if (v === false || v === '0' || v === 'false' || v === 0) return false;
  return undefined;
}

export function intParam(v: unknown, min = 0): number | undefined {
  if (typeof v === 'number' && Number.isInteger(v) && v >= min) return v;
  if (typeof v === 'string' && /^\d+$/.test(v.trim())) {
    const n = Number(v.trim());
    if (Number.isSafeInteger(n) && n >= min) return n;
  }
  return undefined;
}

export function enumParam<const T extends readonly string[]>(
  v: unknown,
  allowed: T,
): T[number] | undefined {
  if (typeof v === 'string' && (allowed as readonly string[]).includes(v)) {
    return v as T[number];
  }
  return undefined;
}
