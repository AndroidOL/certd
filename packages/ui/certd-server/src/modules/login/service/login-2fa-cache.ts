export class Login2faCacheCapacityError extends Error {
  constructor(message = "登录二次验证会话缓存已满") {
    super(message);
    this.name = "Login2faCacheCapacityError";
  }
}

/** 登录二次验证会话专用存储：独立容量、原子消费，避免与普通业务缓存互相挤占。 */
export class Login2faCache {
  private store = new Map<string, { value: string; expiresAt: number }>();
  private readonly max: number;

  constructor(opts: { max?: number; clearInterval?: number } = {}) {
    this.max = opts.max ?? 5000;
    const intervalId = setInterval(() => this.clearExpires(), opts.clearInterval ?? 60 * 1000);
    intervalId.unref?.();
  }

  get(key: string): string | undefined {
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

  set(key: string, value: string, ttl: number) {
    if (!this.store.has(key) && this.store.size >= this.max) {
      this.clearExpires();
      if (this.store.size >= this.max) {
        throw new Login2faCacheCapacityError();
      }
    }
    this.store.set(key, { value, expiresAt: Date.now() + ttl });
  }

  setIfAbsent(key: string, value: string, ttl: number): boolean {
    if (this.get(key) !== undefined) {
      return false;
    }
    this.set(key, value, ttl);
    return true;
  }

  take(key: string): string | undefined {
    const value = this.get(key);
    if (value !== undefined) {
      this.store.delete(key);
    }
    return value;
  }

  delete(key: string): boolean {
    return this.store.delete(key);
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

export const login2faCache = new Login2faCache();
