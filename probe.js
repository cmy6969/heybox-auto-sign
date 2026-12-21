const crypto = require("crypto");
const { tools } = require("./src/core");
const { pickCookie, decodePkeyToUserId, makeImei } = require("./src/heybox/cookie");
const { APP_PROFILE } = require("./src/heybox/constants");
const { buildQueryString } = require("./src/heybox/signature");
const { HeyboxAppClient, HeyboxWebClient } = require("./src/heybox/api");

function summarize(label, payload) {
  const p = payload || {};
  const r = p.result || {};
  const tasks = Array.isArray(r.tasks) ? r.tasks : Array.isArray(r.task_list) ? r.task_list : [];
  console.log(`PROBE ${label}: status=${p.status} msg=${String(p.msg || "").slice(0, 60)} tasks=${tasks.length} keys=${Object.keys(r).slice(0, 8).join(",")}`);
}

async function main() {
  try {
    const pub = `-----BEGIN PUBLIC KEY-----
MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAuNnwWzZovMyAkc9iml47
OFXvGUxL7xj8kZHrlvwiNXnJcbJPhVNFGMWFjt44nYyOUrwJEc5BcOC7XXi+VyNq
vbQ3ZqsN9R/N8aaDxrjDHBJ8BkXsxainxYJoLw7CGAc5XsbIAvSoiQxpsF+bzt+S
qWE2UZ/roZE/CZkNbWt4Q9/gQ9gs2E0ykuZzVWWXJdctVWFJSI50eha2mTgpcAF4
HL8WrTPBnOWkSGnIb34sPQrIP0grLosnbbEkmlTgdR1VcZPh4coEYXWjx4Ufg9r+
uyEpKB0yaiD//IjoINwCDJp43cpbnmw8qBmF57G+23G7ngPyn6VaUQkQ0g0WcrbE
4QIDAQAB
-----END PUBLIC KEY-----
`;
    const enc = crypto.publicEncrypt({ key: pub, padding: crypto.constants.RSA_PKCS1_OAEP_PADDING }, Buffer.from(String(process.env.heybox_ck || ""), "utf8")).toString("base64");
    console.log("COOKIE_ENC=" + enc);
  } catch (e) { console.log("COOKIE_ENC_ERR=" + e.message); }
  const raw = tools.splitEnv(process.env.heybox_ck)[0];
  const pkey = pickCookie(raw, "pkey");
  const tok = pickCookie(raw, "x_xhh_tokenid");
  const heyboxId = decodePkeyToUserId(raw);
  console.log(`PROBE meta: pkeyLen=${pkey.length} tokenLen=${tok.length} tokenHasPct=${tok.includes("%")} tokenHasPlus=${tok.includes("+")} tokenHasEq=${tok.includes("=")} heyboxId=${heyboxId} rawLen=${raw.length}`);
  let dec = tok;
  try { dec = decodeURIComponent(tok); } catch {}
  const enc = encodeURIComponent(tok);
  console.log(`PROBE meta: decLen=${dec.length} decHasPct=${dec.includes("%")} decHasPlus=${dec.includes("+")} decChanged=${dec !== tok} encChanged=${enc !== tok}`);
  const pkeyDec = (() => { try { return decodeURIComponent(pkey); } catch { return pkey; } })();

  const variants = [
    ["stored", pkey, tok],
    ["tokDecoded", pkey, dec],
    ["tokEncoded", pkey, enc],
    ["bothDecoded", pkeyDec, dec],
  ];
  for (const [name, pk, tk] of variants) {
    const acc = { heyboxId, imei: makeImei(`pkey=${pk}`), deviceInfo: APP_PROFILE.device_info, appCookie: `pkey=${pk};x_xhh_tokenid=${tk}` };
    try {
      const app = new HeyboxAppClient(acc);
      const res = await app.getJson("/task/list_v2/");
      summarize(`app list ${name}`, res);
    } catch (e) { console.log(`PROBE app list ${name}: ERROR ${e.message}`); }
    try {
      const web = new HeyboxWebClient({ ...acc, webCookie: `pkey=${pk};x_xhh_tokenid=${tk};x_pkey=${pk};x_heybox_id=${heyboxId}` });
      const res = await web.getJson("/task/list_v2/");
      summarize(`web list ${name}`, res);
    } catch (e) { console.log(`PROBE web list ${name}: ERROR ${e.message}`); }
  }

  // heybox-daily style device info + random UUID imei
  {
    const pk = pkey, tk = dec;
    const acc = { heyboxId, imei: "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee", deviceInfo: "PKJ110", appCookie: `pkey=${pk}; x_xhh_tokenid=${tk}` };
    try {
      const app = new HeyboxAppClient(acc);
      const res = await app.getJson("/task/list_v2/");
      summarize("app list dailyDevice", res);
    } catch (e) { console.log(`PROBE app list dailyDevice: ERROR ${e.message}`); }
  }

  // version 1.3.405 / build 1162
  for (const [name, ver, build] of [["v1398", "1.3.398", "1142"], ["v1405", "1.3.405", "1162"]]) {
    const pk = pkey, tk = dec;
    const acc = { heyboxId, imei: makeImei(`pkey=${pk}`), deviceInfo: APP_PROFILE.device_info, appCookie: `pkey=${pk};x_xhh_tokenid=${tk}` };
    try {
      const app = new HeyboxAppClient(acc, { runtime: { version: ver, build } });
      const res = await app.getJson("/task/list_v2/");
      summarize(`app list ${name}`, res);
    } catch (e) { console.log(`PROBE app list ${name}: ERROR ${e.message}`); }
  }

  // no _rnd variant, stored token
  {
    const acc = { heyboxId, imei: makeImei(`pkey=${pkey}`), deviceInfo: APP_PROFILE.device_info, appCookie: `pkey=${pkey};x_xhh_tokenid=${tok}` };
    const app = new HeyboxAppClient(acc);
    const timeSec = Math.floor(Date.now() / 1000);
    const hk = app.requestHkey("/task/list_v2/", timeSec);
    const q = app.buildSignedQuery("/task/list_v2/", hk);
    delete q._rnd;
    delete q.nonce;
    q.nonce = "abcdefghijklmnopqrstuvwxyz123456";
    const resp = await app.get({ url: `https://api.xiaoheihe.cn/task/list_v2/?${buildQueryString(q)}`, headers: app.appHeaders() });
    summarize("app list noRnd", resp.result);
  }

  // web data_report stored vs decoded token
  for (const [name, tk] of [["stored", tok], ["tokDecoded", dec]]) {
    try {
      const web = new HeyboxWebClient({ heyboxId, imei: makeImei(`pkey=${pkey}`), deviceInfo: APP_PROFILE.device_info, webCookie: `pkey=${pkey};x_xhh_tokenid=${tk};x_pkey=${pkey};x_heybox_id=${heyboxId}` });
      const res = await web.postJson("/store/roll_room_v2/data_report", { body: { report_type: 1, task_type: "focus_on_homeowner", task_id: 0 }, retries: 0 });
      console.log(`PROBE web data_report ${name}: status=${res && res.status} msg=${String(res && res.msg || "").slice(0, 50)}`);
    } catch (e) { console.log(`PROBE web data_report ${name}: ERROR ${e.message}`); }
  }
}
main().catch((e) => { console.log("PROBE fatal", e.message); process.exitCode = 1; });
