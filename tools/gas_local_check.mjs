// Local harness for gas/Code.gs: stubs the Apps Script globals and exercises the routes.
import fs from "fs";
import crypto from "crypto";

const here = process.cwd();
const source = fs.readFileSync(`${here}/gas/Code.gs`, "utf8") + "\nreturn { doGet, doPost };";

const map = new Map();
const props = {
  getProperty: (k) => (map.has(k) ? map.get(k) : null),
  setProperty: (k, v) => { map.set(k, String(v)); },
  deleteProperty: (k) => { map.delete(k); },
};

const Utilities = {
  DigestAlgorithm: { SHA_256: "sha256" },
  Charset: { UTF_8: "utf8" },
  computeDigest: (_alg, value) => Array.from(crypto.createHash("sha256").update(value, "utf8").digest()),
  getUuid: () => crypto.randomUUID(),
  base64Encode: (value) => Buffer.from(value, "utf8").toString("base64"),
};
const ContentService = {
  MimeType: { JSON: "json", TEXT: "text" },
  createTextOutput: (data) => ({ data, mime: "text/plain", setMimeType(m) { this.mime = m; return this; } }),
};
const PropertiesService = { getScriptProperties: () => props };
const LockService = { getScriptLock: () => ({ waitLock() {}, releaseLock() {} }) };
const ScriptApp = { getService: () => ({ getUrl: () => "https://example.test/exec" }) };

const api = new Function(
  "Utilities", "ContentService", "PropertiesService", "LockService", "ScriptApp", source,
)(Utilities, ContentService, PropertiesService, LockService, ScriptApp);

const get = (params) => api.doGet({ parameter: params });
const post = (route, body, headers = {}) =>
  JSON.parse(api.doPost({ parameter: { route }, postData: { contents: JSON.stringify(body) }, headers }).data);

let failures = 0;
function check(name, ok, detail = "") {
  if (!ok) { failures++; console.log(`FAIL ${name} ${detail}`); }
  else console.log(`ok   ${name}`);
}

check("ping", JSON.parse(get({ route: "ping" }).data).version === 2);

const regA = post("register", { device_id: "a".repeat(32), label: "Pixel" });
check("register A", regA.status === "ok" && regA.api_token.startsWith("cfa_") && regA.subscription_url.includes("route=sub"), JSON.stringify(regA));
const regA2 = post("register", { device_id: "a".repeat(32), label: "Pixel" });
check("register A idempotent", regA2.api_token === regA.api_token && regA2.subscription_token === regA.subscription_token);

const regB = post("register", { device_id: "b".repeat(32), label: "Other" });
check("register B separate", regB.api_token !== regA.api_token && regB.subscription_token !== regA.subscription_token);
check("register invalid id", post("register", { device_id: "short" }).status === "error");

const link = (ip) => `vless://uuid@${ip}:443?security=tls&sni=vpn.example.com&type=xhttp&path=%2Fx#CF-${ip}`;
const pub = post("publish", { links: [link("1.1.1.1"), link("2.2.2.2"), link("1.1.1.1"), "javascript:bad", "nope"] },
  { Authorization: `Bearer ${regA.api_token}` });
check("publish A", pub.status === "ok" && pub.links === 2, JSON.stringify(pub));
check("publish no auth", post("publish", { links: [link("3.3.3.3")] }).status === "error");
check("publish foreign token", post("publish", { links: [link("3.3.3.3")] }, { Authorization: `Bearer cfa_${"0".repeat(32)}` }).status === "error");

const bodyA = Buffer.from(get({ route: "sub", t: regA.subscription_token }).data, "base64").toString("utf8");
check("sub A body", bodyA.split("\n").length === 2 && bodyA.includes("1.1.1.1") && !bodyA.includes("3.3.3.3"), bodyA);
check("sub B empty", get({ route: "sub", t: regB.subscription_token }).data === "Subscription not found");
check("sub bad token", get({ route: "sub", t: "nope" }).data === "Invalid subscription");

post("publish", { links: [link("4.4.4.4")] }, { Authorization: `Bearer ${regB.api_token}` });
const bodyB = Buffer.from(get({ route: "sub", t: regB.subscription_token }).data, "base64").toString("utf8");
check("sub B own", bodyB === link("4.4.4.4"), bodyB);
check("sub A untouched", Buffer.from(get({ route: "sub", t: regA.subscription_token }).data, "base64").toString("utf8") === bodyA);

const status = JSON.parse(get({ route: "status", token: regA.api_token }).data);
check("status A", status.status === "ok" && status.links === 2, JSON.stringify(status));
check("status no token", JSON.parse(get({ route: "status" }).data).status === "error");

// Shrinking the pool must drop stale chunk properties, not leave old tails.
post("publish", { links: [link("5.5.5.5")] }, { Authorization: `Bearer ${regA.api_token}` });
const shrunk = Buffer.from(get({ route: "sub", t: regA.subscription_token }).data, "base64").toString("utf8");
check("republish replaces", shrunk === link("5.5.5.5"), shrunk);

const many = [];
for (let i = 0; i < 200; i++) many.push(link(`10.0.${Math.floor(i / 200)}.${i}`));
const capped = post("publish", { links: many }, { Authorization: `Bearer ${regB.api_token}` });
check("publish caps at 120", capped.links === 120 && capped.truncated === true, JSON.stringify(capped));
const bigBody = Buffer.from(get({ route: "sub", t: regB.subscription_token }).data, "base64").toString("utf8");
check("chunked read", bigBody.split("\n").length === 120);

console.log(failures === 0 ? "ALL GAS CHECKS PASSED" : `${failures} FAILURE(S)`);
process.exit(failures === 0 ? 0 : 1);
