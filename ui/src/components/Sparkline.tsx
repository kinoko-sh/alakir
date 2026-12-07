import { useEffect, useRef } from 'react';

const BAYER4 = [
  [0 / 16, 8 / 16, 2 / 16, 10 / 16],
  [12 / 16, 4 / 16, 14 / 16, 6 / 16],
  [3 / 16, 11 / 16, 1 / 16, 9 / 16],
  [15 / 16, 7 / 16, 13 / 16, 5 / 16],
];

function hexRgb(hex: string): [number, number, number] {
  const clean = hex.replace('#', '');
  const n = parseInt(clean.length === 3 ? clean.replace(/(.)/g, '$1$1') : clean, 16);
  return [(n >> 16) & 255, (n >> 8) & 255, n & 255];
}

export function Sparkline({
  values,
  stroke = '#10263a',
  stone = '#9a9384',
  height = 28,
}: {
  values: readonly number[];
  stroke?: string;
  stone?: string;
  height?: number;
}) {
  const ref = useRef<HTMLCanvasElement | null>(null);

  useEffect(() => {
    const canvas = ref.current;
    if (!canvas) return;
    const dpr = Math.min(window.devicePixelRatio || 1, 2);
    const rect = canvas.getBoundingClientRect();
    const w = Math.max(40, Math.round(rect.width || 160));
    const h = Math.max(18, Math.round(rect.height || height));
    canvas.width = Math.round(w * dpr);
    canvas.height = Math.round(h * dpr);

    const ctx = canvas.getContext('2d');
    if (!ctx) return;
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);

    const step = 3;
    const dot = 1.9;
    const cols = Math.max(4, Math.floor((w - 4) / step));
    const rows = Math.max(3, Math.floor((h - 4) / step));
    const ox = Math.floor((w - cols * step) / 2);
    const oy = Math.floor((h - rows * step) / 2);

    const pts = values.length >= 2 ? values : [0, 0];
    const [sr, sg, sb] = hexRgb(stroke);
    const [mr, mg, mb] = hexRgb(stone);

    const rawMin = Math.min(...pts);
    const rawMax = Math.max(...pts);
    const flat = Math.abs(rawMax - rawMin) < 1e-9;
    const min = flat ? rawMin - 1 : rawMin * 0.85;
    const max = flat ? rawMax + 1 : rawMax * 1.08 + 0.01;

    ctx.fillStyle = '#f6f4ee';
    ctx.fillRect(0, 0, w, h);

    for (let x = 0; x < cols; x++) {
      const idx = (x / Math.max(1, cols - 1)) * (pts.length - 1);
      const lo = Math.floor(idx);
      const hi = Math.min(pts.length - 1, lo + 1);
      const v = pts[lo] * (1 - (idx - lo)) + pts[hi] * (idx - lo);
      const norm = flat ? (rawMax > 0 ? 0.55 : 0.22) : (v - min) / (max - min);
      const topRow = (1 - norm) * Math.max(1, rows - 2);

      for (let y = 0; y < rows; y++) {
        const px = ox + x * step + 0.55;
        const py = oy + y * step + 0.55;
        if (Math.abs(y - topRow) < 0.68) {
          ctx.fillStyle = x === cols - 1 ? '#10263a' : `rgba(${sr},${sg},${sb},0.88)`;
        } else if (y > topRow) {
          const depth = 1 - (y - topRow) / rows;
          const level = depth * 0.78;
          ctx.fillStyle =
            level > BAYER4[y & 3][x & 3]
              ? `rgba(${mr},${mg},${mb},0.58)`
              : 'rgba(186,180,166,0.20)';
        } else {
          ctx.fillStyle = 'rgba(186,180,166,0.14)';
        }
        ctx.fillRect(px, py, dot, dot);
      }
    }
  }, [values, stroke, stone, height]);

  return <canvas ref={ref} className="stone-spark" style={{ height }} />;
}
