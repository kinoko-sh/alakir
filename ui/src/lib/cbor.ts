export type StateEncoding = 'JSON' | 'CBOR' | 'RAW';

export function decodeCbor(bytes: Uint8Array): unknown {
  let off = 0;
  const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const td = new TextDecoder();

  function readLen(ai: number): number {
    if (ai < 24) return ai;
    if (ai === 24) return bytes[off++];
    if (ai === 25) {
      const v = dv.getUint16(off);
      off += 2;
      return v;
    }
    if (ai === 26) {
      const v = dv.getUint32(off);
      off += 4;
      return v;
    }
    if (ai === 27) {
      const hi = dv.getUint32(off);
      const lo = dv.getUint32(off + 4);
      off += 8;
      return hi * 4294967296 + lo;
    }
    if (ai === 31) return -1;
    throw new Error(`unsupported CBOR ai ${ai}`);
  }

  function next(): unknown {
    if (off >= bytes.length) throw new Error('unexpected CBOR EOF');
    const b = bytes[off++];
    const mt = b >> 5;
    const ai = b & 31;
    if (mt === 0) return readLen(ai);
    if (mt === 1) return -1 - readLen(ai);
    if (mt === 2) {
      const n = readLen(ai);
      if (n < 0) {
        const chunks: unknown[] = [];
        while (bytes[off] !== 0xff) chunks.push(next());
        off++;
        return chunks;
      }
      const sl = bytes.subarray(off, off + n);
      off += n;
      return Array.from(sl);
    }
    if (mt === 3) {
      const n = readLen(ai);
      if (n < 0) {
        let s = '';
        while (bytes[off] !== 0xff) s += String(next());
        off++;
        return s;
      }
      const s = td.decode(bytes.subarray(off, off + n));
      off += n;
      return s;
    }
    if (mt === 4) {
      const n = readLen(ai);
      const arr: unknown[] = [];
      if (n < 0) {
        while (bytes[off] !== 0xff) arr.push(next());
        off++;
        return arr;
      }
      for (let i = 0; i < n; i++) arr.push(next());
      return arr;
    }
    if (mt === 5) {
      const n = readLen(ai);
      const obj: Record<string, unknown> = {};
      if (n < 0) {
        while (bytes[off] !== 0xff) {
          const k = String(next());
          obj[k] = next();
        }
        off++;
        return obj;
      }
      for (let i = 0; i < n; i++) {
        const k = String(next());
        obj[k] = next();
      }
      return obj;
    }
    if (mt === 6) {
      readLen(ai);
      return next();
    }
    if (mt === 7) {
      if (ai === 20) return false;
      if (ai === 21) return true;
      if (ai === 22 || ai === 23) return null;
      if (ai === 25) {
        const h = dv.getUint16(off);
        off += 2;
        const s = h >> 15 ? -1 : 1;
        const e = (h >> 10) & 31;
        const f = h & 1023;
        return e === 0
          ? s * 6.103515625e-5 * (f / 1024)
          : e === 31
            ? f
              ? Number.NaN
              : s * Infinity
            : s * Math.pow(2, e - 15) * (1 + f / 1024);
      }
      if (ai === 26) {
        const v = dv.getFloat32(off);
        off += 4;
        return v;
      }
      if (ai === 27) {
        const v = dv.getFloat64(off);
        off += 8;
        return v;
      }
    }
    throw new Error(`unsupported CBOR major ${mt}`);
  }

  return next();
}

export function decodeBase64ToBytes(b64: string): Uint8Array {
  if (!b64) return new Uint8Array();
  const bin = atob(b64);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  return bytes;
}

export function decodeDoState(stateB64: string): {
  rawBytes: Uint8Array;
  parsed: unknown;
  encoding: StateEncoding;
} {
  const rawBytes = decodeBase64ToBytes(stateB64);
  if (rawBytes.length === 0) {
    return { rawBytes, parsed: null, encoding: 'RAW' };
  }
  try {
    const text = new TextDecoder().decode(rawBytes);
    return { rawBytes, parsed: JSON.parse(text), encoding: 'JSON' };
  } catch {
    try {
      return { rawBytes, parsed: decodeCbor(rawBytes), encoding: 'CBOR' };
    } catch {
      return { rawBytes, parsed: null, encoding: 'RAW' };
    }
  }
}

const FORBIDDEN_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

/** Pure, prototype-pollution-safe dot-path update on a JSON value. */
export function setByPath(obj: unknown, path: string, val: unknown): unknown {
  if (obj === null || typeof obj !== 'object') return obj;
  const parts = path.split('.');
  if (parts.length === 0 || parts.some((p) => FORBIDDEN_KEYS.has(p))) {
    return structuredClone(obj);
  }
  const copy = structuredClone(obj) as Record<string, unknown>;
  let cur: Record<string, unknown> = copy;
  for (let i = 0; i < parts.length - 1; i++) {
    const k = parts[i];
    if (!Object.prototype.hasOwnProperty.call(cur, k)) return copy;
    const next = cur[k];
    if (next === null || typeof next !== 'object') return copy;
    cur = next as Record<string, unknown>;
  }
  cur[parts[parts.length - 1]] = val;
  return copy;
}
