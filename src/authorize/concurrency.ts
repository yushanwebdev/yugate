/** In-memory locks and budgets (ADR-0010): nothing global is held across network I/O. */

/** One holder per key; a waiter gives up after `waitMs` and gets null. */
export class KeyedLock {
  private readonly tails = new Map<string, Promise<void>>();

  constructor(private readonly waitMs = 5000) {}

  async run<T>(key: string, fn: () => Promise<T>): Promise<T | null> {
    const before = this.tails.get(key) ?? Promise.resolve();
    let release = () => {};
    const done = new Promise<void>((resolve) => (release = resolve));
    // The next waiter queues behind both, so one that gives up lets nobody jump the holder.
    const tail = Promise.all([before, done]).then(() => {
      if (this.tails.get(key) === tail) this.tails.delete(key);
    });
    this.tails.set(key, tail);
    let timer: ReturnType<typeof setTimeout> | undefined;
    const timedOut = new Promise<false>((resolve) => (timer = setTimeout(resolve, this.waitMs, false)));
    try {
      return (await Promise.race([before.then(() => true), timedOut])) ? await fn() : null;
    } finally {
      clearTimeout(timer);
      release();
    }
  }
}

/** At most `max` running at once; a caller over the budget is refused at once, with null. */
export class Slots {
  private used = 0;

  constructor(private readonly max: number) {}

  async run<T>(fn: () => Promise<T>): Promise<T | null> {
    if (this.used >= this.max) return null;
    this.used++;
    try {
      return await fn();
    } finally {
      this.used--;
    }
  }
}
