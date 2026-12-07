import { describe, expect, test } from 'bun:test';
import { decodeCbor, decodeDoState, setByPath } from '../lib/cbor';
import { encodeUtf8Base64 } from '../lib/format';

describe('CBOR & DO state helpers', () => {
  test('decodeCbor decodes maps, arrays, ints, strings, and bools', () => {
    // CBOR for {"a": 1, "b": true}
    const bytes = new Uint8Array([0xa2, 0x61, 0x61, 0x01, 0x61, 0x62, 0xf5]);
    expect(decodeCbor(bytes)).toEqual({ a: 1, b: true });
  });

  test('decodeDoState detects JSON vs CBOR vs RAW', () => {
    const jsonRes = decodeDoState(encodeUtf8Base64('{"count":42}'));
    expect(jsonRes.encoding).toBe('JSON');
    expect(jsonRes.parsed).toEqual({ count: 42 });

    const emptyRes = decodeDoState('');
    expect(emptyRes.encoding).toBe('RAW');
    expect(emptyRes.parsed).toBeNull();
  });

  test('setByPath updates nested fields immutably and blocks prototype pollution', () => {
    const src = { user: { name: 'ada', active: true } };
    const updated = setByPath(src, 'user.name', 'grace');
    expect(updated).toEqual({ user: { name: 'grace', active: true } });
    expect(src.user.name).toBe('ada');

    const polluted = setByPath(src, '__proto__.polluted', true);
    expect(({} as Record<string, unknown>).polluted).toBeUndefined();
    expect(polluted).toEqual(src);
  });
});
