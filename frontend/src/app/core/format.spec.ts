import { bytes, fromUtcInput, shortHash, toUtcInput, utc } from './format';

describe('format', () => {
  it('shows dates in UTC regardless of the browser timezone', () => {
    expect(utc('2026-11-28T02:09:52-03:00')).toBe('2026-11-28 05:09:52');
    expect(utc('2026-11-28T05:09:52Z', false)).toBe('2026-11-28 05:09');
    expect(utc(null)).toBe('');
  });

  it('formats sizes with binary units', () => {
    expect(bytes(512)).toBe('512 B');
    expect(bytes(1536)).toBe('1,5 KiB');
    expect(bytes(5 * 1024 ** 3)).toBe('5,0 GiB');
  });

  it('shortens hashes keeping both ends', () => {
    const h = 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad';
    expect(shortHash(h, 6)).toBe('ba7816…0015ad');
    expect(shortHash('abc')).toBe('abc');
  });

  it('round-trips datetime-local values as UTC', () => {
    expect(toUtcInput('2026-11-28T05:09:52Z')).toBe('2026-11-28T05:09:52');
    expect(fromUtcInput('2026-11-28T05:09')).toBe('2026-11-28T05:09:00Z');
    expect(fromUtcInput('')).toBe('');
  });
});
