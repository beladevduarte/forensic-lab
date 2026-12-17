import { bucketLabel, layout } from './histogram';

describe('histogram layout', () => {
  const data = [
    { at: '2026-11-28T03:00:00Z', count: 4 },
    { at: '2026-11-28T04:00:00Z', count: 40 },
    { at: '2026-11-28T07:00:00Z', count: 10 },
  ];

  it('keeps empty intervals as gaps on a real time scale', () => {
    const bars = layout(data, 3600, 500, 100);
    expect(bars.map((b) => b.x)).toEqual([0, 100, 400]);
    expect(bars[1].h).toBe(100);
    expect(bars[1].y).toBe(0);
  });

  it('never draws a bar too small to see', () => {
    const bars = layout([{ at: '2026-11-28T03:00:00Z', count: 1 }, { at: '2026-11-28T04:00:00Z', count: 1000 }], 3600, 200, 100);
    expect(bars[0].h).toBe(2);
  });

  it('marks every bucket a finding spans', () => {
    const bars = layout(data, 3600, 500, 100, [{ from: '2026-11-28T03:30:00Z', to: '2026-11-28T04:10:00Z' }]);
    expect(bars.map((b) => b.marked)).toEqual([true, true, false]);
  });

  it('handles no data', () => {
    expect(layout([], 86400, 100, 100)).toEqual([]);
  });

  it('labels by minute or by day', () => {
    expect(bucketLabel('2026-11-28T05:09:00Z', 60)).toBe('2026-11-28 05:09');
    expect(bucketLabel('2026-11-28T00:00:00Z', 86400)).toBe('2026-11-28');
  });
});
