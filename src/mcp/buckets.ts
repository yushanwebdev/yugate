/**
 * In-memory token buckets (ADR-0010): `capacity` requests per `windowMs` for each key, refilled
 * continuously. A refused request is counted nowhere and written nowhere. The map is bounded, so a
 * flood of distinct keys cannot grow it without limit: the oldest bucket is dropped first.
 */
export class RateBuckets {
  private readonly buckets = new Map<string, { tokens: number; at: number }>();

  constructor(
    private readonly capacity: number,
    private readonly windowMs: number,
    private readonly maxKeys = 10_000,
  ) {}

  get size(): number {
    return this.buckets.size;
  }

  /** Takes a token and returns 0, or returns the seconds until one is free. */
  take(key: string, now = Date.now()): number {
    const rate = this.capacity / this.windowMs;
    const held = this.buckets.get(key);
    const tokens = held ? Math.min(this.capacity, held.tokens + (now - held.at) * rate) : this.capacity;
    // Re-inserted last, so the map is in order of last use.
    this.buckets.delete(key);
    if (tokens < 1) {
      this.buckets.set(key, { tokens, at: now });
      return Math.max(1, Math.ceil((1 - tokens) / rate / 1000));
    }
    this.buckets.set(key, { tokens: tokens - 1, at: now });
    while (this.buckets.size > this.maxKeys) this.buckets.delete(this.buckets.keys().next().value as string);
    return 0;
  }
}
