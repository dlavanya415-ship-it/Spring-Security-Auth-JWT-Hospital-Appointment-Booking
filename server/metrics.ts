export interface TimingSnapshot {
  count: number;
  avgMs: number;
  p50Ms: number;
  p95Ms: number;
  minMs: number;
  maxMs: number;
}

const MAX_SAMPLES = 1024;

export class TimingMetricsRegistry {
  private readonly jwtSigningNs: number[] = [];
  private readonly jwtVerificationNs: number[] = [];
  private readonly authFilterNs: number[] = [];

  recordTokenSign(ns: number): void {
    this.append(this.jwtSigningNs, ns);
  }

  recordTokenVerify(ns: number): void {
    this.append(this.jwtVerificationNs, ns);
  }

  recordAuthFilter(ns: number): void {
    this.append(this.authFilterNs, ns);
  }

  snapshotAll(): Record<'jwtSigning' | 'jwtVerification' | 'authFilter', TimingSnapshot> {
    return {
      jwtSigning: this.compute(this.jwtSigningNs),
      jwtVerification: this.compute(this.jwtVerificationNs),
      authFilter: this.compute(this.authFilterNs),
    };
  }

  private append(target: number[], ns: number): void {
    if (target.length >= MAX_SAMPLES) {
      target.shift();
    }
    target.push(Math.max(0, ns));
  }

  private compute(samples: number[]): TimingSnapshot {
    if (samples.length === 0) {
      return { count: 0, avgMs: 0, p50Ms: 0, p95Ms: 0, minMs: 0, maxMs: 0 };
    }
    const sorted = [...samples].sort((a, b) => a - b);
    const sum = sorted.reduce((acc, v) => acc + v, 0);
    const avgMs = sum / sorted.length / 1_000_000;
    const minMs = sorted[0] / 1_000_000;
    const maxMs = sorted[sorted.length - 1] / 1_000_000;
    const p50Ms = this.percentile(sorted, 0.5) / 1_000_000;
    const p95Ms = this.percentile(sorted, 0.95) / 1_000_000;
    return {
      count: sorted.length,
      avgMs: this.round4(avgMs),
      p50Ms: this.round4(p50Ms),
      p95Ms: this.round4(p95Ms),
      minMs: this.round4(minMs),
      maxMs: this.round4(maxMs),
    };
  }

  private percentile(sorted: number[], q: number): number {
    const idx = Math.max(0, Math.min(sorted.length - 1, Math.ceil(q * sorted.length) - 1));
    return sorted[idx];
  }

  private round4(v: number): number {
    return Math.round(v * 10_000) / 10_000;
  }
}
