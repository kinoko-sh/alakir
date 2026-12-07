import { describe, expect, test } from 'bun:test';
import { boolParam, enumParam, intParam, rawStrParam, strParam } from '../lib/search';

describe('search param validators', () => {
  test('strParam trims and omits empty values', () => {
    expect(strParam('  abc  ')).toBe('abc');
    expect(strParam('   ')).toBeUndefined();
    expect(strParam(42)).toBeUndefined();
  });

  test('rawStrParam preserves whitespace for SQL deep links', () => {
    expect(rawStrParam('  SELECT 1;\n')).toBe('  SELECT 1;\n');
    expect(rawStrParam('')).toBeUndefined();
  });

  test('boolParam parses booleans and 1/0 strings', () => {
    expect(boolParam('1')).toBe(true);
    expect(boolParam('true')).toBe(true);
    expect(boolParam(true)).toBe(true);
    expect(boolParam('0')).toBe(false);
    expect(boolParam('false')).toBe(false);
    expect(boolParam('nope')).toBeUndefined();
  });

  test('intParam parses non-negative integers respecting min', () => {
    expect(intParam('3', 1)).toBe(3);
    expect(intParam('0', 1)).toBeUndefined();
    expect(intParam('0', 0)).toBe(0);
    expect(intParam('-1', 0)).toBeUndefined();
    expect(intParam('1.5', 0)).toBeUndefined();
  });

  test('enumParam validates literal unions', () => {
    const tabs = ['dag', 'waterfall', 'logs'] as const;
    expect(enumParam('logs', tabs)).toBe('logs');
    expect(enumParam('other', tabs)).toBeUndefined();
  });
});
