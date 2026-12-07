import { describe, expect, test } from 'bun:test';
import { parseSseBuffer } from '../api/client';

describe('parseSseBuffer', () => {
  test('handles chunked frames, CRLF, comments, and multi-line data', () => {
    const chunk1 = ': keepalive\r\n\r\nevent: log\r\nid: 7\r\ndata: {"a":1}\r\n\r\ndata: {"part":';
    const r1 = parseSseBuffer(chunk1);
    expect(r1.frames).toEqual([{ event: 'log', id: '7', data: '{"a":1}' }]);
    expect(r1.rest).toBe('data: {"part":');

    const chunk2 = `${r1.rest}2}\ndata: second\n\n`;
    const r2 = parseSseBuffer(chunk2);
    expect(r2.frames).toEqual([{ event: 'message', id: undefined, data: '{"part":2}\nsecond' }]);
    expect(r2.rest).toBe('');
  });
});
