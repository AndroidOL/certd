import assert from "node:assert/strict";
import { cache } from "@certd/basic";
import { LoginService } from "./login-service.js";
import { loginFailCache } from "./login-fail-cache.js";

describe("登录失败限额保护", () => {
  it("同一IP大量不同身份达到IP上限后拒绝且不创建身份key", () => {
    const service = new LoginService();
    (service as any).trustProxyCidrs = ["10.0.0.0/8"];
    const ctx = { req: { socket: { remoteAddress: "10.9.0.1" } } };
    for (let i = 0; i < 100; i++) {
      assert.throws(() => service.addErrorTimes(`limit-identity-${i}`, "bad", undefined, ctx));
    }
    assert.throws(() => service.addErrorTimes("limit-identity-overflow", "bad", undefined, ctx), /登录失败次数过多/);
    assert.equal(loginFailCache.get("login_error_times:limit-identity-overflow"), undefined);
  });

  it("可信代理才采信XFF，非可信来源回退socket IP", () => {
    const service = new LoginService();
    (service as any).trustProxyCidrs = ["10.0.0.0/8"];
    assert.equal(
      (service as any).resolveRequestIp({ req: { socket: { remoteAddress: "10.0.0.2" } }, headers: { "x-forwarded-for": "203.0.113.9" } }),
      "203.0.113.9"
    );
    assert.equal(
      (service as any).resolveRequestIp({ req: { socket: { remoteAddress: "203.0.113.9" } }, headers: { "x-forwarded-for": "1.2.3.4" } }),
      "203.0.113.9"
    );
    assert.equal((service as any).resolveRequestIp({}), null);
  });

  it("登录失败计数与2FA会话使用独立存储", () => {
    cache.set("login_2fa_code:session-marker", 7, { ttl: 60000 });
    for (let i = 0; i < 200; i++) {
      loginFailCache.set(`fill-${i}`, i, 60000);
    }
    assert.equal(cache.get("login_2fa_code:session-marker"), 7);
    cache.delete("login_2fa_code:session-marker");
  });
});
