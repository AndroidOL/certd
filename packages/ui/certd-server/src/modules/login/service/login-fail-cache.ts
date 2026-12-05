export class LoginFailCacheCapacityError extends Error {
  constructor(message = "登录失败计数缓存已满") {
    super(message);
    this.name = "LoginFailCacheCapacityError";
  }
}

/**
 * 登录失败计数专用存储：与普通业务LRU隔离，达到上限拒绝新key而不是淘汰已有计数。
 * 进程内Map，仅保证单实例一致性。
 */
export class LoginFailCache {
  private store = new Map<string, { value: number; expiresAt: number }>();
  private readonly max: number;

  constructor(opts: { max?: number; clearInterval?: number } = {}) {
    this.max = opts.max ?? 10000;
    const intervalId = setInterval(() => this.clearExpires(), opts.clearInterval ?? 60 * 1000);
    intervalId.unref?.();
  }

  get(key: string): number | undefined {
    const entry = this.store.get(key);
    if (!entry) {
      return undefined;
    }
    if (Date.now() > entry.expiresAt) {
      this.store.delete(key);
      return undefined;
    }
    return entry.value;
  }

  set(key: string, value: number, ttl: number) {
    if (!this.store.has(key) && this.store.size >= this.max) {
      this.clearExpires();
      if (this.store.size >= this.max) {
        throw new LoginFailCacheCapacityError();
      }
    }
    this.store.set(key, { value, expiresAt: Date.now() + ttl });
  }

  delete(key: string): boolean {
    return this.store.delete(key);
  }

  increment(key: string, ttl: number): number {
    const next = Number(this.get(key) || 0) + 1;
    this.set(key, next, ttl);
    return next;
  }

  getRemainingTTL(key: string): number {
    const entry = this.store.get(key);
    if (!entry) {
      return 0;
    }
    const remaining = entry.expiresAt - Date.now();
    if (remaining <= 0) {
      this.store.delete(key);
      return 0;
    }
    return remaining;
  }

  clearExpires() {
    const now = Date.now();
    for (const [key, entry] of this.store) {
      if (entry.expiresAt < now) {
        this.store.delete(key);
      }
    }
  }

  get size() {
    return this.store.size;
  }
}

export const loginFailCache = new LoginFailCache();
