/**
 * CF Picker relay v2 — персональная подписка на каждое устройство.
 *
 * Раньше скрипт был тонким релеем к picker.example.com. VPS недоступен с
 * телефона (IP в чёрном списке), поэтому релей стал самостоятельным:
 *
 *   POST ?route=register  {device_id, label}
 *        — выдаёт устройству его api_token и постоянный адрес подписки.
 *          Повторный вызов с тем же device_id возвращает те же ключи.
 *   POST ?route=publish   Authorization: Bearer <api_token>  {links:[...]}
 *        — сохраняет пул ссылок ИМЕННО этого устройства.
 *   GET  ?route=sub&t=<subscription_token>
 *        — отдаёт base64-подписку этого устройства (только его собственный пул).
 *   GET  ?route=status&token=<api_token>
 *        — сколько ссылок сохранено и когда обновлялось (без секретов).
 *   GET  ?route=ping
 *
 * Хранение — ScriptProperties этого скрипта. Ключи устройства разнесены:
 *   d_<sha256(device_id)> = {api, sub, label, created_at}
 *   a_<api_token>         = ключ d_...   (обратный поиск по токену)
 *   m_<sub_token>         = {count, chunks, updated_at, updated_ms}
 *   p_<sub_token>_<i>     = кусок пула (значение свойства ограничено 9 КБ)
 *
 * Лимиты GAS: 500 КБ на все свойства скрипта, поэтому пул одного устройства
 * ограничен MAX_LINKS ссылками (120 × ~400 байт ≈ 48 КБ).
 */

var MAX_LINKS = 120;
var MAX_LINK_LENGTH = 4096;
var MAX_CHUNK = 8000;

function props() {
  return PropertiesService.getScriptProperties();
}

function json(data) {
  return ContentService
    .createTextOutput(JSON.stringify(data))
    .setMimeType(ContentService.MimeType.JSON);
}

function text(data) {
  return ContentService
    .createTextOutput(data)
    .setMimeType(ContentService.MimeType.TEXT);
}

function sha256hex(value) {
  var digest = Utilities.computeDigest(
    Utilities.DigestAlgorithm.SHA_256,
    value,
    Utilities.Charset.UTF_8
  );

  return digest.map(function (b) {
    return ("0" + ((b + 256) % 256).toString(16)).slice(-2);
  }).join("");
}

function newToken(prefix) {
  return prefix + Utilities.getUuid().replace(/-/g, "");
}

function relayUrl(subToken) {
  return ScriptApp.getService().getUrl() +
    "?route=sub&t=" + encodeURIComponent(subToken);
}

function readMeta(subToken) {
  var raw = props().getProperty("m_" + subToken);

  if (!raw) {
    return { count: 0, chunks: 0, updated_at: "", updated_ms: 0 };
  }

  try {
    var meta = JSON.parse(raw);
    return {
      count: Number(meta.count) || 0,
      chunks: Number(meta.chunks) || 0,
      updated_at: String(meta.updated_at || ""),
      updated_ms: Number(meta.updated_ms) || 0
    };
  } catch (err) {
    return { count: 0, chunks: 0, updated_at: "", updated_ms: 0 };
  }
}

function readLinks(subToken) {
  var meta = readMeta(subToken);

  if (!meta.chunks) {
    return "";
  }

  var parts = [];

  for (var i = 0; i < meta.chunks; i++) {
    parts.push(props().getProperty("p_" + subToken + "_" + i) || "");
  }

  return parts.join("");
}

function writeLinks(subToken, links) {
  var body = links.join("\n");
  var chunks = [];

  for (var i = 0; i < body.length; i += MAX_CHUNK) {
    chunks.push(body.slice(i, i + MAX_CHUNK));
  }

  if (chunks.length === 0) {
    chunks.push("");
  }

  var previous = readMeta(subToken).chunks || 0;
  var total = Math.max(previous, chunks.length);

  for (var j = 0; j < total; j++) {
    var name = "p_" + subToken + "_" + j;

    if (j < chunks.length) {
      props().setProperty(name, chunks[j]);
    } else {
      props().deleteProperty(name);
    }
  }

  props().setProperty("m_" + subToken, JSON.stringify({
    count: links.length,
    chunks: chunks.length,
    updated_at: new Date().toISOString(),
    updated_ms: Date.now()
  }));
}

/**
 * Bearer-токен из заголовков.
 *
 * Apps Script отдаёт заголовки с произвольным регистром, поэтому перебираем их
 * без учёта регистра; при редиректе на script.googleusercontent.com часть
 * заголовков теряется, и тогда токен приходит в теле или в ?token=.
 */
function headerToken(e) {
  if (!e || !e.headers) {
    return "";
  }

  var headers = e.headers;

  for (var key in headers) {
    if (String(key).toLowerCase() !== "authorization") {
      continue;
    }

    var value = String(headers[key] || "").trim();

    if (value.indexOf("Bearer ") === 0) {
      return value.slice(7).trim();
    }

    return value;
  }

  return "";
}

/** Ищет устройство по токену. Возвращает null, если токен не подходит. */
function authorize(e, data) {
  var token = headerToken(e);

  if (!token && data && data.api_token) {
    token = String(data.api_token);
  }

  if (!token && e && e.parameter && e.parameter.token) {
    token = String(e.parameter.token);
  }

  if (!/^cfa_[a-f0-9]{32}$/.test(token)) {
    return null;
  }

  var deviceKey = props().getProperty("a_" + token);

  if (!deviceKey) {
    return null;
  }

  var raw = props().getProperty(deviceKey);

  if (!raw) {
    return null;
  }

  var device;

  try {
    device = JSON.parse(raw);
  } catch (err) {
    return null;
  }

  if (!device || device.api !== token) {
    return null;
  }

  return { key: deviceKey, device: device };
}

function registerDevice(data) {
  var deviceId = data && data.device_id;

  if (
    typeof deviceId !== "string" ||
    deviceId.length < 8 ||
    deviceId.length > 128
  ) {
    return json({ status: "error", message: "Invalid device id" });
  }

  var label = String((data && data.label) || "").slice(0, 64);
  var lock = LockService.getScriptLock();
  lock.waitLock(20000);

  try {
    var key = "d_" + sha256hex(deviceId);
    var raw = props().getProperty(key);
    var device = null;

    if (raw) {
      try {
        device = JSON.parse(raw);
      } catch (err) {
        device = null;
      }
    }

    if (!device || !device.api || !device.sub) {
      device = {
        api: newToken("cfa_"),
        sub: newToken("cfs_"),
        label: label,
        created_at: new Date().toISOString()
      };

      props().setProperty(key, JSON.stringify(device));
      props().setProperty("a_" + device.api, key);
    } else if (label && device.label !== label) {
      device.label = label;
      props().setProperty(key, JSON.stringify(device));
    }

    var meta = readMeta(device.sub);

    return json({
      status: "ok",
      device_id: deviceId,
      label: device.label || "",
      api_token: device.api,
      subscription_token: device.sub,
      subscription_url: relayUrl(device.sub),
      links: meta.count,
      updated_at: meta.updated_at,
      updated_ms: meta.updated_ms
    });
  } finally {
    lock.releaseLock();
  }
}

function publishPool(e, data) {
  var auth = authorize(e, data);

  if (!auth) {
    return json({ status: "error", message: "Unauthorized" });
  }

  var incoming = Array.isArray(data && data.links) ? data.links : [];
  var links = [];
  var seen = {};

  for (var i = 0; i < incoming.length && links.length < MAX_LINKS; i++) {
    var link = incoming[i];

    if (typeof link !== "string") {
      continue;
    }

    link = link.trim();

    if (!link || link.length > MAX_LINK_LENGTH) {
      continue;
    }

    if (!/^(vless|vmess|trojan|ss|socks|http|https):\/\//i.test(link)) {
      continue;
    }

    if (!seen[link]) {
      seen[link] = true;
      links.push(link);
    }
  }

  if (links.length === 0) {
    return json({ status: "error", message: "No valid links" });
  }

  var lock = LockService.getScriptLock();
  lock.waitLock(20000);

  try {
    writeLinks(auth.device.sub, links);
  } finally {
    lock.releaseLock();
  }

  var meta = readMeta(auth.device.sub);

  return json({
    status: "ok",
    links: meta.count,
    truncated: incoming.length > links.length,
    subscription_url: relayUrl(auth.device.sub),
    updated_at: meta.updated_at,
    updated_ms: meta.updated_ms
  });
}

function doGet(e) {
  var route = e && e.parameter ? e.parameter.route : "";

  if (route === "ping") {
    return json({ status: "ok", relay: "cf-picker", version: 2 });
  }

  if (route === "sub") {
    var subToken = String(e.parameter.t || "");

    if (!/^cfs_[a-f0-9]{32}$/.test(subToken)) {
      return text("Invalid subscription");
    }

    var body = readLinks(subToken);

    if (!body) {
      return text("Subscription not found");
    }

    return text(Utilities.base64Encode(body, Utilities.Charset.UTF_8));
  }

  if (route === "status") {
    var auth = authorize(e, {
      api_token: String(e.parameter.token || "")
    });

    if (!auth) {
      return json({ status: "error", message: "Unauthorized" });
    }

    var meta = readMeta(auth.device.sub);

    return json({
      status: "ok",
      label: auth.device.label || "",
      links: meta.count,
      updated_at: meta.updated_at,
      updated_ms: meta.updated_ms,
      subscription_url: relayUrl(auth.device.sub)
    });
  }

  return json({ status: "ok", service: "CF Picker Relay", version: 2 });
}

function doPost(e) {
  var route = e && e.parameter ? e.parameter.route : "";

  if (!e || !e.postData || !e.postData.contents) {
    return json({ status: "error", message: "Empty request" });
  }

  var data;

  try {
    data = JSON.parse(e.postData.contents);
  } catch (err) {
    return json({ status: "error", message: "Invalid JSON" });
  }

  if (route === "register") return registerDevice(data);
  if (route === "publish") return publishPool(e, data);

  return json({ status: "error", message: "Unknown route" });
}
