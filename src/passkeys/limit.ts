const PER_IP = { max: 5, windowMs: 15 * 60_000 };
const OVERALL = { max: 100, windowMs: 60 * 60_000 };

/** Setup-secret tries: 5 per client IP per 15 minutes and 100 an hour overall, in memory. */
export class SetupLimiter {
  private tries: { ip: string; at: number }[] = [];

  /** Records a try and returns 0, or returns the seconds to wait without recording it. */
  take(ip: string, now = Date.now()): number {
    this.tries = this.tries.filter((t) => t.at > now - OVERALL.windowMs);
    const own = this.tries.filter((t) => t.ip === ip && t.at > now - PER_IP.windowMs);
    for (const [{ max, windowMs }, counted] of [[PER_IP, own], [OVERALL, this.tries]] as const) {
      const oldest = counted[counted.length - max];
      if (oldest) return Math.ceil((oldest.at + windowMs - now) / 1000);
    }
    this.tries.push({ ip, at: now });
    return 0;
  }
}
