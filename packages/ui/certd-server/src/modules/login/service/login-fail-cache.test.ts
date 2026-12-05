import assert from "node:assert/strict";
import { LoginFailCache, LoginFailCacheCapacityError } from "./login-fail-cache.js";

describe("LoginFailCache", () => {
  it("达到容量上限拒绝新key，不淘汰已有计数", () => {
    const store = new LoginFailCache({ max: 2, clearInterval: 60 * 60 * 1000 });
    store.set("a", 1, 60000);
    store.set("b", 2, 60000);
    assert.throws(() => store.set("c", 3, 60000), LoginFailCacheCapacityError);
    assert.equal(store.get("a"), 1);
    assert.equal(store.get("b"), 2);
    store.set("a", 9, 60000);
    assert.equal(store.get("a"), 9);
  });

  it("过期记录清理后可继续写入", async () => {
    const store = new LoginFailCache({ max: 1, clearInterval: 60 * 60 * 1000 });
    store.set("expired", 1, 20);
    await new Promise(resolve => setTimeout(resolve, 35));
    store.set("next", 2, 60000);
    assert.equal(store.get("next"), 2);
  });

  it("increment与TTL读取正确", () => {
    const store = new LoginFailCache({ clearInterval: 60 * 60 * 1000 });
    assert.equal(store.increment("k", 60000), 1);
    assert.equal(store.increment("k", 60000), 2);
    assert.ok(store.getRemainingTTL("k") > 0);
  });
});
