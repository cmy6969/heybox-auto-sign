const { HttpClient, tools } = require("../core");
const {
  API_BASE,
  APP_BUILD,
  APP_PROFILE,
  APP_REFERER,
  APP_UA,
  APP_VERSION,
  DATA_BASE,
  WEB_PROFILE,
  WEB_UA,
  WEB_VERSION,
  OK_STATE,
} = require("./constants");
const {
  buildQueryString,
  makeWebSignature,
  normalizePath,
} = require("./signature");
const { signAppRequest } = require("./native-sign");
const { encryptAppReport } = require("./report");

class HeyboxAppClient extends HttpClient {
  constructor(account, options = {}) {
    super({ timeoutMs: options.timeoutMs || 15000, retries: options.retries || 0 });
    this.account = account;
    this.runtime = options.runtime || { version: "", build: "" };
  }

  appHeaders(extra = {}) {
    return {
      "User-Agent": APP_UA,
      Referer: APP_REFERER,
      Cookie: this.account.appCookie,
      Accept: "application/json",
      ...extra,
    };
  }

  // 本地生成 APP 请求签名（APP 1.3.398 / build 1142 / shader 14），不再依赖外部 hkey 服务。
  requestHkey(path, timeSec = Math.floor(Date.now() / 1000)) {
    const version = this.runtime.version || APP_VERSION;
    const build = this.runtime.build || APP_BUILD;
    const signature = signAppRequest({
      path: normalizePath(path),
      timeSec,
      imei: this.account.imei,
      heyboxId: this.account.heyboxId,
      osVersion: APP_PROFILE.os_version,
      version,
    });
    return {
      hkey: signature.hkey,
      _rnd: signature._rnd,
      nonce: signature.nonce,
      version,
      build,
      time: String(timeSec),
    };
  }

  buildSignedQuery(path, hkeyResult, extraQuery = {}) {
    this.runtime.version = hkeyResult.version || this.runtime.version;
    this.runtime.build = hkeyResult.build || this.runtime.build;
    return {
      heybox_id: this.account.heyboxId,
      imei: this.account.imei,
      device_info: this.account.deviceInfo,
      nonce: hkeyResult.nonce,
      hkey: hkeyResult.hkey,
      _rnd: hkeyResult._rnd,
      os_type: APP_PROFILE.os_type,
      x_os_type: APP_PROFILE.x_os_type,
      x_client_type: APP_PROFILE.x_client_type,
      os_version: APP_PROFILE.os_version,
      version: this.runtime.version,
      build: this.runtime.build,
      _time: String(hkeyResult.time),
      dw: APP_PROFILE.dw,
      channel: APP_PROFILE.channel,
      x_app: APP_PROFILE.x_app,
      time_zone: APP_PROFILE.time_zone,
      ...extraQuery,
    };
  }

  async getJson(path, extraQuery = {}, options = {}) {
    const timeSec = Math.floor(Date.now() / 1000);
    const hk = this.requestHkey(path, timeSec);
    const query = buildQueryString(this.buildSignedQuery(path, hk, extraQuery));
    const response = await this.get({
      url: `${options.baseUrl || API_BASE}${path}?${query}`,
      headers: this.appHeaders(options.headers),
      timeoutMs: options.timeoutMs,
      retries: options.retries,
    });
    return response.result;
  }

  async postJson(path, extraQuery = {}, bodyData = undefined, options = {}) {
    const timeSec = Math.floor(Date.now() / 1000);
    const hk = this.requestHkey(path, timeSec);
    const query = buildQueryString(this.buildSignedQuery(path, hk, extraQuery));
    const body = bodyData ? buildQueryString(bodyData) : undefined;
    const response = await this.post({
      url: `${options.baseUrl || API_BASE}${path}?${query}`,
      headers: this.appHeaders({
        ...(body ? { "Content-Type": "application/x-www-form-urlencoded" } : {}),
        ...(options.headers || {}),
      }),
      body,
      timeoutMs: options.timeoutMs,
      retries: options.retries,
    });
    return response.result;
  }

  async postEncryptedForm(path, textPayload, extraQuery = {}, options = {}) {
    const timeSec = String(Math.floor(Date.now() / 1000));
    const rp = encryptAppReport(textPayload, timeSec);
    const hk = this.requestHkey(path, Number(timeSec));
    const query = buildQueryString(this.buildSignedQuery(path, hk, { time_: timeSec, ...extraQuery }));
    const body = buildQueryString({ data: rp.data, key: rp.key, sid: rp.sid });
    const response = await this.post({
      url: `${options.baseUrl || DATA_BASE}${path}?${query}`,
      headers: this.appHeaders({ "Content-Type": "application/x-www-form-urlencoded", ...(options.headers || {}) }),
      body,
      timeoutMs: options.timeoutMs,
      retries: options.retries,
    });
    return response.result;
  }
}

class HeyboxWebClient extends HttpClient {
  constructor(account, options = {}) {
    super({ timeoutMs: options.timeoutMs || 15000, retries: Number.isInteger(options.retries) ? options.retries : 1 });
    this.account = account;
    this.version = options.version || WEB_VERSION;
    this.clientVersion = options.clientVersion || WEB_PROFILE.x_client_version;
  }

  headers(hasBody = false, extra = {}) {
    const headers = {
      "User-Agent": WEB_UA,
      Accept: "application/json, text/plain, */*",
      Origin: "https://web.xiaoheihe.cn",
      "X-Requested-With": "com.max.xiaoheihe",
      Referer: "https://web.xiaoheihe.cn/",
      Cookie: this.account.webCookie,
      ...extra,
    };
    if (hasBody) headers["Content-Type"] = "application/x-www-form-urlencoded;charset=UTF-8";
    return headers;
  }

  buildQuery(path, query = {}) {
    return {
      ...WEB_PROFILE,
      x_client_version: this.clientVersion,
      heybox_id: this.account.heyboxId,
      ...makeWebSignature(path, this.version),
      ...query,
    };
  }

  async getJson(path, options = {}) {
    const query = buildQueryString(this.buildQuery(path, options.query));
    const response = await this.get({
      url: `${options.baseUrl || API_BASE}${path}?${query}`,
      headers: this.headers(false, options.headers),
      timeoutMs: options.timeoutMs,
      retries: options.retries,
    });
    return response.result;
  }

  async postJson(path, options = {}) {
    const query = buildQueryString(this.buildQuery(path, options.query));
    const body = options.body ? buildQueryString(options.body) : undefined;
    const response = await this.post({
      url: `${options.baseUrl || API_BASE}${path}?${query}`,
      headers: this.headers(Boolean(body), options.headers),
      body,
      timeoutMs: options.timeoutMs,
      retries: options.retries,
    });
    return response.result;
  }
}

module.exports = {
  HeyboxAppClient,
  HeyboxWebClient,
};
