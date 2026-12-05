import { Config, Inject, Provide, Scope, ScopeEnum } from "@midwayjs/core";
import { UserService } from "../../sys/authority/service/user-service.js";
import jwt from "jsonwebtoken";
import { AuthException, CommonException, Need2FAException, SysPrivateSettings, SysSettingsService } from "@certd/lib-server";
import { RoleService } from "../../sys/authority/service/role-service.js";
import { UserEntity } from "../../sys/authority/entity/user.js";
import { logger, utils } from "@certd/basic";
import { LoginErrorException } from "@certd/lib-server";
import { CodeService } from "../../basic/service/code-service.js";
import { TwoFactorService } from "../../mine/service/two-factor-service.js";
import { UserSettingsService } from "../../mine/service/user-settings-service.js";
import { isPlus } from "@certd/plus-core";
import { AddonService } from "@certd/lib-server";
import { OauthBoundService } from "./oauth-bound-service.js";
import { PasskeyService } from "./passkey-service.js";
import { InviteService } from "@certd/commercial-core";
import { EntityManager } from "typeorm";
import { LoginFailCacheCapacityError, loginFailCache } from "./login-fail-cache.js";
import { login2faCache } from "./login-2fa-cache.js";
import { resolveClientIp } from "../../acme-server/protocol/acme-access.js";

const PASSWORD_LOGIN_GRACE_PERIOD_SECONDS = 10 * 60;
const LOGIN_IP_FAIL_MAX = 100;
const LOGIN_IP_FAIL_WINDOW_MS = 15 * 60 * 1000;
const LOGIN_2FA_SESSION_TTL_MS = 2 * 60 * 1000;
const LOGIN_2FA_CREATE_IP_MAX = 20;
const LOGIN_2FA_CREATE_IP_WINDOW_MS = 5 * 60 * 1000;

/**
 */
@Provide()
@Scope(ScopeEnum.Request, { allowDowngrade: true })
export class LoginService {
  @Inject()
  userService: UserService;
  @Inject()
  roleService: RoleService;

  @Inject()
  codeService: CodeService;
  @Config("auth.jwt")
  private jwt: any;
  @Config("koa.trustProxyCidrs")
  private trustProxyCidrs: string[] = ["127.0.0.0/8", "::1/128"];

  @Inject()
  sysSettingsService: SysSettingsService;
  @Inject()
  userSettingsService: UserSettingsService;
  @Inject()
  twoFactorService: TwoFactorService;
  @Inject()
  addonService: AddonService;
  @Inject()
  oauthBoundService: OauthBoundService;

  @Inject()
  passkeyService: PasskeyService;

  @Inject()
  inviteService: InviteService;

  private normalizeLoginIdentity(value: any) {
    return String(value ?? "")
      .trim()
      .toLowerCase()
      .slice(0, 128) || "-";
  }

  private resolveRequestIp(ctx: any): string | null {
    const socketIp = ctx?.req?.socket?.remoteAddress || ctx?.request?.socket?.remoteAddress || ctx?.socket?.remoteAddress || ctx?.ip;
    const xff = ctx?.get?.("x-forwarded-for") || ctx?.headers?.["x-forwarded-for"];
    const trusted = Array.isArray(this.trustProxyCidrs) && this.trustProxyCidrs.length ? this.trustProxyCidrs : ["127.0.0.0/8", "::1/128"];
    return resolveClientIp(String(socketIp || ""), xff, trusted) || null;
  }

  checkIsBlocked(username: string) {
    const blockDurationKey = `login_block_duration:${this.normalizeLoginIdentity(username)}`;
    const value = loginFailCache.get(blockDurationKey);
    if (value) {
      const ttl = loginFailCache.getRemainingTTL(blockDurationKey);
      const leftMin = Math.ceil(ttl / 1000 / 60);
      throw new CommonException(`账号被锁定，请${leftMin}分钟后重试`);
    }
  }

  clearCacheOnSuccess(username: string) {
    const identity = this.normalizeLoginIdentity(username);
    loginFailCache.delete(`login_error_times:${identity}`);
    loginFailCache.delete(`login_block_times:${identity}`);
    loginFailCache.delete(`login_block_duration:${identity}`);
  }

  addErrorTimes(username: string, errorMessage: string, userId?: number, ctx?: any) {
    const identity = this.normalizeLoginIdentity(username);
    try {
      const ip = this.resolveRequestIp(ctx);
      if (ip) {
        const ipFailures = loginFailCache.increment(`login_fail:ip:${ip}`, LOGIN_IP_FAIL_WINDOW_MS);
        if (ipFailures > LOGIN_IP_FAIL_MAX) {
          throw new LoginErrorException("登录失败次数过多，请稍后再试", 0, userId);
        }
      }

      const errorTimesKey = `login_error_times:${identity}`;
      const blockTimesKey = `login_block_times:${identity}`;
      const blockDurationKey = `login_block_duration:${identity}`;
      let blockTimes = loginFailCache.get(blockTimesKey);
      const maxRetryTimes = blockTimes > 1 ? 3 : 5;
      if (blockTimes == null) {
        blockTimes = 0;
      }

      let errorTimes = loginFailCache.get(errorTimesKey);
      if (errorTimes == null) {
        errorTimes = 0;
      }
      errorTimes += 1;
      const ttl24H = 24 * 60 * 60 * 1000;
      loginFailCache.set(errorTimesKey, errorTimes, ttl24H);
      if (errorTimes > maxRetryTimes) {
        blockTimes += 1;
        loginFailCache.set(blockTimesKey, blockTimes, ttl24H);
        //按照block次数指数递增，最长24小时
        const ttl = Math.min(blockTimes * blockTimes * 60 * 1000, ttl24H);
        const leftMin = Math.ceil(ttl / 1000 / 60);
        loginFailCache.set(blockDurationKey, 1, ttl);
        // 清除error次数
        loginFailCache.delete(errorTimesKey);
        throw new LoginErrorException(`登录失败次数过多，请${leftMin}分钟后重试`, 0, userId);
      }
      const leftTimes = maxRetryTimes - errorTimes;
      if (leftTimes < 3) {
        throw new LoginErrorException(`登录失败(${errorMessage})，剩余尝试次数：${leftTimes}`, leftTimes, userId);
      }
      throw new LoginErrorException(errorMessage, leftTimes, userId);
    } catch (e) {
      if (e instanceof LoginFailCacheCapacityError) {
        throw new LoginErrorException("登录失败次数过多，请稍后再试", 0, userId);
      }
      throw e;
    }
  }

  async register(type: string, user: UserEntity, inviteCode?: string, withTx?: (tx: EntityManager) => Promise<void>) {
    const newUser = await this.userService.register(type, user, withTx);
    if (!inviteCode) {
      return newUser;
    }
    try {
      await this.inviteService.bindInvitee({}, { inviteeUserId: newUser.id, inviteCode });
    } catch (e) {
      logger.error("绑定邀请关系失败，不影响用户注册", e);
    }
    return newUser;
  }

  async loginBySmsCode(req: { mobile: string; phoneCode: string; smsCode: string; randomStr: string; inviteCode?: string }, ctx?: any) {
    this.checkIsBlocked(req.mobile);

    const smsChecked = await this.codeService.checkSmsCode({
      mobile: req.mobile,
      phoneCode: req.phoneCode,
      smsCode: req.smsCode,
      throwError: false,
    });

    const { mobile, phoneCode } = req;
    if (!smsChecked) {
      this.addErrorTimes(mobile, "手机验证码错误", undefined, ctx);
    }
    let info = await this.userService.findOne({ phoneCode, mobile: mobile });
    if (info == null) {
      //用户不存在，注册
      const registerUser = {
        phoneCode,
        mobile,
        password: "",
      } as any;
      info = await this.register("mobile", registerUser, req.inviteCode);
    }
    this.clearCacheOnSuccess(mobile);
    return this.onLoginSuccess(info, ctx);
  }

  async loginByPassword(req: { username: string; password: string; phoneCode: string }, ctx?: any) {
    const publicSettings = await this.sysSettingsService.getPublicSettings();
    if (publicSettings.oauthOnly && process.uptime() >= PASSWORD_LOGIN_GRACE_PERIOD_SECONDS) {
      throw new CommonException(`当前站点仅允许第三方登录，如果需要使用密码登录，请在服务重启后的前10分钟内登录`);
    }

    this.checkIsBlocked(req.username);
    const { username, password, phoneCode } = req;
    const info = await this.userService.findOne([
      { username: username },
      { email: username },
      {
        phoneCode,
        mobile: username,
      },
    ]);
    if (info == null) {
      throw new CommonException("用户名或密码错误");
    }
    const right = await this.userService.checkPassword(password, info.password, info.passwordVersion);
    if (!right) {
      this.addErrorTimes(username, "用户名或密码错误", info.id, ctx);
    }
    this.clearCacheOnSuccess(username);
    return this.onLoginSuccess(info, ctx);
  }

  private clearTwoFactorSessionIndex(userId: number, loginId: string) {
    const indexKey = `login_2fa_user:${userId}`;
    if (login2faCache.get(indexKey) === loginId) {
      login2faCache.delete(indexKey);
    }
  }

  async checkTwoFactorEnabled(userId: number, ctx?: any) {
    //检查是否开启多重认证
    if (!isPlus()) {
      return true;
    }

    const twoFactorSetting = await this.twoFactorService.getSetting(userId);

    const authenticatorSetting = twoFactorSetting.authenticator;
    if (authenticatorSetting.enabled && twoFactorSetting.loginEnabled !== false) {
      const indexKey = `login_2fa_user:${userId}`;
      const existingLoginId = login2faCache.get(indexKey);
      if (existingLoginId && login2faCache.get(`login_2fa_code:${existingLoginId}`) !== undefined) {
        throw new Need2FAException("已开启多重认证，请在2分钟内输入OPT验证码", existingLoginId);
      }

      const ip = this.resolveRequestIp(ctx);
      if (ip) {
        const attempts = loginFailCache.increment(`login_2fa_create:ip:${ip}`, LOGIN_2FA_CREATE_IP_WINDOW_MS);
        if (attempts > LOGIN_2FA_CREATE_IP_MAX) {
          throw new CommonException("请求过于频繁，请稍后再试");
        }
      }

      const randomKey = utils.id.simpleNanoId(12);
      login2faCache.set(`login_2fa_code:${randomKey}`, String(userId), LOGIN_2FA_SESSION_TTL_MS);
      if (!login2faCache.setIfAbsent(indexKey, randomKey, LOGIN_2FA_SESSION_TTL_MS)) {
        const winner = login2faCache.get(indexKey);
        if (winner && login2faCache.get(`login_2fa_code:${winner}`) !== undefined) {
          login2faCache.delete(`login_2fa_code:${randomKey}`);
          throw new Need2FAException("已开启多重认证，请在2分钟内输入OPT验证码", winner);
        }
        login2faCache.set(indexKey, randomKey, LOGIN_2FA_SESSION_TTL_MS);
      }
      throw new Need2FAException("已开启多重认证，请在2分钟内输入OPT验证码", randomKey);
    }
  }

  async loginByTwoFactor(req: { loginId: string; verifyCode: string }) {
    //检查是否开启多重认证
    if (!isPlus()) {
      throw new Error("本功能需要开通Certd专业版");
    }
    const userId = login2faCache.get(`login_2fa_code:${req.loginId}`);
    if (!userId) {
      throw new AuthException("已超时，请返回重新登录");
    }
    await this.twoFactorService.verifyAuthenticatorCode(userId, req.verifyCode);
    const consumedUserId = login2faCache.take(`login_2fa_code:${req.loginId}`);
    if (consumedUserId == null || Number(consumedUserId) !== Number(userId)) {
      throw new AuthException("登录会话已失效，请返回重新登录");
    }
    this.clearTwoFactorSessionIndex(Number(userId), req.loginId);

    const user = await this.userService.info(userId);
    if (!user) {
      throw new AuthException("用户不存在");
    }
    return this.generateToken(user);
  }

  private getTwoFactorLoginUserId(loginId: string): number {
    if (!loginId) {
      throw new AuthException("登录会话已失效，请返回重新登录");
    }
    const userId = login2faCache.get(`login_2fa_code:${loginId}`);
    if (!userId) {
      throw new AuthException("已超时，请返回重新登录");
    }
    return Number(userId);
  }

  private async assertPasskeyLoginEnabled() {
    const settings = await this.sysSettingsService.getPublicSettings();
    if (settings.passkeyEnabled !== true) {
      throw new CommonException("当前站点未启用Passkey");
    }
  }

  /** 两步验证阶段：生成绑定当前登录用户的Passkey验证选项。 */
  async generateTwoFactorPasskeyOptions(loginId: string, ctx: any) {
    if (!isPlus()) {
      throw new CommonException("本功能需要开通Certd专业版");
    }
    await this.assertPasskeyLoginEnabled();
    const userId = this.getTwoFactorLoginUserId(loginId);
    return await this.passkeyService.generateAuthenticationOptions(ctx, {
      userId,
      purpose: "login2fa",
      userVerification: "required",
    });
  }

  /** 两步验证阶段：使用绑定该登录用户的Passkey完成登录。 */
  async loginByTwoFactorPasskey(req: { loginId: string; credential: any; challenge: string }, ctx: any) {
    if (!isPlus()) {
      throw new CommonException("本功能需要开通Certd专业版");
    }
    await this.assertPasskeyLoginEnabled();
    const userId = this.getTwoFactorLoginUserId(req.loginId);
    await this.passkeyService.verifyAuthenticationResponse(req.credential, req.challenge, ctx, {
      expectedUserId: userId,
      purpose: "login2fa",
      requireUserVerification: true,
    });
    // Passkey已验证，原子消费登录2FA会话，避免重复签发
    const consumedUserId = login2faCache.take(`login_2fa_code:${req.loginId}`);
    if (consumedUserId == null || Number(consumedUserId) !== Number(userId)) {
      throw new AuthException("登录会话已失效，请返回重新登录");
    }
    this.clearTwoFactorSessionIndex(Number(userId), req.loginId);
    const user = await this.userService.info(userId);
    if (!user) {
      throw new AuthException("用户不存在");
    }
    return this.generateToken(user);
  }

  private async onLoginSuccess(info: UserEntity, ctx?: any) {
    if (info.status === 0) {
      throw new CommonException("用户已被禁用");
    }
    await this.checkTwoFactorEnabled(info.id, ctx);
    return this.generateToken(info);
  }

  writeTokenCookie(ctx: any, token: { expire: any; token: any }) {
    ctx.cookies.set("certd_token", token.token, {
      maxAge: 1000 * token.expire,
    });
  }

  /**
   * 生成token
   * @param user 用户对象
   * @param roleIds
   */
  async generateToken(user: UserEntity) {
    if (user.status === 0) {
      throw new CommonException("用户已被禁用");
    }

    const roleIds = await this.roleService.getRoleIdsByUserId(user.id);
    const tokenInfo = {
      username: user.username,
      id: user.id,
      roles: roleIds,
    };
    const expire = this.jwt.expire;

    const setting = await this.sysSettingsService.getSetting<SysPrivateSettings>(SysPrivateSettings);
    const jwtSecret = setting.jwtKey;

    const token = jwt.sign(tokenInfo, jwtSecret, {
      expiresIn: expire,
    });

    return {
      token,
      expire,
      userId: user.id,
      username: user.username,
    };
  }

  async generateScopedAccessToken(user: { id: number; username: string; roles: number[] }, scoped: string[]) {
    const normalizedScopes = [...new Set((scoped || []).map(item => `${item || ""}`.trim()).filter(Boolean))];
    if (normalizedScopes.length === 0) {
      throw new CommonException("scoped不能为空");
    }
    const setting = await this.sysSettingsService.getSetting<SysPrivateSettings>(SysPrivateSettings);
    // 受限令牌短时效：不超过全局 jwt 过期时间，且上限 6 小时
    const expire = Math.min(this.jwt.expire, 6 * 60 * 60);
    const token = jwt.sign(
      {
        username: user.username,
        id: user.id,
        roles: user.roles,
        scoped: normalizedScopes,
      },
      setting.jwtKey,
      { expiresIn: expire }
    );

    return {
      token,
      expire,
      userId: user.id,
      username: user.username,
      scoped: normalizedScopes,
    };
  }

  async loginByOpenId(req: { openId: string; type: string }) {
    const { openId, type } = req;
    const oauthBound = await this.oauthBoundService.findOne({
      where: { openId, type },
    });
    if (oauthBound == null) {
      return null;
    }
    const info = await this.userService.findOne({ id: oauthBound.userId });
    if (info == null) {
      // 用户已被删除，删除此oauth绑定
      await this.oauthBoundService.delete([oauthBound.id]);
      return null;
    }
    return this.generateToken(info);
  }

  async loginByPasskey(req: { credential: any; challenge: string }, ctx: any) {
    const { credential, challenge } = req;
    const user = await this.passkeyService.loginByPasskey(credential, challenge, ctx);
    return this.generateToken(user);
  }
}
