// Linear scales and tick values, for the charts' SVG.

export interface Linear {
  (value: number): number
  invert(pixel: number): number
  domain: [number, number]
  range: [number, number]
}

export function linear(domain: [number, number], range: [number, number]): Linear {
  const [d0, d1] = domain
  const [r0, r1] = range
  const k = d1 === d0 ? 0 : (r1 - r0) / (d1 - d0)
  const scale = ((v: number) => r0 + (v - d0) * k) as Linear
  scale.invert = (p: number) => (k === 0 ? d0 : d0 + (p - r0) / k)
  scale.domain = domain
  scale.range = range
  return scale
}

// A round step near (to - from) / count: 1, 2 or 5 times a power of ten
export function niceStep(from: number, to: number, count: number): number {
  const raw = (to - from) / Math.max(1, count)
  if (!(raw > 0)) return 1
  const power = 10 ** Math.floor(Math.log10(raw))
  const error = raw / power
  return power * (error >= Math.sqrt(50) ? 10 : error >= Math.sqrt(10) ? 5 : error >= Math.sqrt(2) ? 2 : 1)
}

export function niceTicks(from: number, to: number, count: number): number[] {
  const step = niceStep(from, to, count)
  const ticks: number[] = []
  for (let v = Math.ceil(from / step - 1e-9) * step; v <= to + step * 1e-9; v += step) {
    ticks.push(Math.round(v / step) * step || 0) // || 0: no -0
  }
  return ticks
}

// The smallest round number at or above max, for a value axis that starts at 0
export function niceMax(max: number, count = 4): number {
  if (!(max > 0)) return 1
  const step = niceStep(0, max, count)
  return Math.ceil(max / step - 1e-9) * step
}

const TIME_STEPS = [1, 2, 5, 10, 15, 30, 60, 120, 300, 600, 900, 1800, 3600]

// Ticks on a time axis at round seconds of the times shown: t0 + t for a live page's clock
export function timeTicks(from: number, to: number, most: number, t0 = 0): number[] {
  const step = TIME_STEPS.find((s) => (to - from) / s <= most) ?? 3600
  const ticks: number[] = []
  for (let v = Math.ceil((from + t0) / step) * step; v <= to + t0 + 1e-9; v += step) ticks.push(v - t0)
  return ticks
}
