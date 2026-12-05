import assert from "node:assert/strict";
import esmock from "esmock";
import { Login2faCache, Login2faCacheCapacityError } from "./login-2fa-cache.js";

async function createPlusService() {
  const { LoginService: PlusLoginService } = await esmock("./login-service.js", {
    "@certd/plus-core": { isPlus: () => true },
  });
  const service = new PlusLoginService();
  service.twoFactorService = {
    async getSetting() {
      return { authenticator: { enabled: true }, loginEnabled: true };
    },
  } as any;
  return service;
}

describe("Login2faCache", () => {
  it("容量满拒绝新会话，不淘汰已有会话", () => {
    const store = new Login2faCache({ max: 2, clearInterval: 60 * 60 * 1000 });
    store.set("a", "1", 60000);
    store.set("b", "2", 60000);
    assert.throws(() => store.set("c", "3", 60000), Login2faCacheCapacityError);
    assert.equal(store.get("a"), "1");
    assert.equal(store.take("b"), "2");
    assert.equal(store.get("b"), undefined);
  });
});

describe("登录待验证会话创建限额", () => {
  it("同一用户复用有效待验证会话", async () => {
    const service = await createPlusService();
    const ctx = { ip: "10.20.0.1" };
    const first: any = await service.checkTwoFactorEnabled(9201, ctx).catch(e => e);
    const second: any = await service.checkTwoFactorEnabled(9201, ctx).catch(e => e);
    assert.equal(first.data, second.data);
  });

  it("同一IP批量创建会话达到上限后拒绝", async () => {
    const service = await createPlusService();
    const ctx = { ip: "10.20.0.2" };
    for (let i = 0; i < 20; i++) {
      await assert.rejects(() => service.checkTwoFactorEnabled(9300 + i, ctx), /已开启多重认证/);
    }
    await assert.rejects(() => service.checkTwoFactorEnabled(9399, ctx), /请求过于频繁/);
  });

  it("并发创建同一用户会话只能得到一个有效会话", async () => {
    const service = await createPlusService();
    const ctx = { ip: "10.20.0.3" };
    const results = await Promise.allSettled(Array.from({ length: 20 }, () => service.checkTwoFactorEnabled(9401, ctx)));
    const loginIds = new Set(
      results
        .filter(item => item.status === "rejected")
        .map(item => (item as PromiseRejectedResult).reason?.data)
        .filter(Boolean)
    );
    assert.equal(loginIds.size, 1);
  });
});
