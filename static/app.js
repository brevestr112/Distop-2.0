/*
 * app.js - клиентская часть веб-мессенджера DISTOP.
 * Всё шифрование выполняется здесь, в браузере, через встроенный Web Crypto API:
 *   1. ECDH P-256   - обмен ключами (общий секрет по сети не передаётся)
 *   2. HKDF-SHA256  - превращает общий секрет в ключ AES-256
 *   3. AES-256-GCM  - шифрует каждое сообщение (+ защита от подделки)
 */
const enc = new TextEncoder();
const dec = new TextDecoder();
const $ = (id) => document.getElementById(id);

let sid = null;        // id сессии на сервере
let aesKey = null;     // ключ шифрования (в браузере не извлекается)
let myNick = "";
let source = null;     // соединение EventSource

// ---------- вспомогательные функции ----------
const toB64 = (buf) => btoa(String.fromCharCode(...new Uint8Array(buf)));
const fromB64 = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
const toHex = (buf) => [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, "0")).join("");

function netLog(direction, text) {
  const row = document.createElement("div");
  row.textContent = `${direction} ${text}`;
  const log = $("netlog");
  log.prepend(row);
  while (log.children.length > 30) log.lastChild.remove();
}

// ---------- шифрование ----------
async function encrypt(message) {
  const iv = crypto.getRandomValues(new Uint8Array(12));       // nonce, каждый раз новый
  const ct = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv }, aesKey, enc.encode(JSON.stringify(message)));
  const packet = new Uint8Array(12 + ct.byteLength);           // nonce + шифртекст + тег
  packet.set(iv);
  packet.set(new Uint8Array(ct), 12);
  return packet;
}

async function decrypt(packet) {
  const plain = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv: packet.slice(0, 12) }, aesKey, packet.slice(12));
  return JSON.parse(dec.decode(plain));
}

// ---------- рукопожатие ----------
async function handshake() {
  const curve = { name: "ECDH", namedCurve: "P-256" };
  const pair = await crypto.subtle.generateKey(curve, false, ["deriveBits"]);
  const myPub = await crypto.subtle.exportKey("raw", pair.publicKey);

  const res = await fetch("/api/hello", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ pub: toB64(myPub) }),
  });
  if (!res.ok) throw new Error("сервер отклонил подключение");
  const hello = await res.json();
  sid = hello.sid;

  const serverPub = await crypto.subtle.importKey("raw", fromB64(hello.pub), curve, false, []);
  const shared = await crypto.subtle.deriveBits({ name: "ECDH", public: serverPub }, pair.privateKey, 256);
  const hkdf = await crypto.subtle.importKey("raw", shared, "HKDF", false, ["deriveKey", "deriveBits"]);
  const kdf = (info) => ({ name: "HKDF", hash: "SHA-256", salt: new Uint8Array(0), info: enc.encode(info) });

  aesKey = await crypto.subtle.deriveKey(
    kdf("school-messenger-web-v1"), hkdf, { name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
  // отпечаток: у браузера и сервера он должен совпасть
  return toHex(await crypto.subtle.deriveBits(kdf("fingerprint"), hkdf, 32));
}

// ---------- отправка ----------
async function sendMessage(message) {
  const packet = await encrypt(message);
  netLog("→", toHex(packet).slice(0, 48) + "...");
  await fetch("/api/send", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ sid, data: toB64(packet) }),
  });
}

// ---------- вывод ----------
function addMessage(cls, parts) {
  const box = $("messages");
  const el = document.createElement("div");
  el.className = "msg " + cls;
  for (const [text, bold] of parts) {          // textContent: защита от вставки HTML
    const span = document.createElement(bold ? "b" : "span");
    span.textContent = text;
    el.append(span);
  }
  box.append(el);
  box.scrollTop = box.scrollHeight;
}

function show(msg) {
  switch (msg.type) {
    case "chat":
      addMessage(msg.nick === myNick ? "mine" : "", [[msg.nick, true], [": " + msg.text]]);
      break;
    case "private":
      addMessage("private", [["лично от " + msg.nick, true], [": " + msg.text]]);
      break;
    case "private_sent":
      addMessage("private mine", [["вы → " + msg.to, true], [": " + msg.text]]);
      break;
    case "joined":
      myNick = msg.nick;
      break;
    case "error":
      $("loginInfo").textContent = msg.text;
      $("loginInfo").className = "error";
      leaveChat();
      break;
    default:
      addMessage("sys", [[msg.text || ""]]);
  }
}

function leaveChat() {
  if (source) source.close();
  source = null;
  $("chat").style.display = "none";
  $("login").style.display = "flex";
}

// ---------- запуск ----------
$("login").addEventListener("submit", async (e) => {
  e.preventDefault();
  const info = $("loginInfo");
  info.className = "muted";
  if (!window.crypto || !crypto.subtle) {
    info.className = "error";
    info.textContent = "Шифрование в браузере работает только по HTTPS или на localhost.";
    return;
  }
  try {
    info.textContent = "Устанавливаем защищённое соединение...";
    const fp = await handshake();
    myNick = "";
    $("messages").replaceChildren();
    $("status").textContent = "Защищённое соединение установлено. Отпечаток ключа: " + fp;
    $("login").style.display = "none";
    $("chat").style.display = "flex";

    source = new EventSource("/api/stream?sid=" + encodeURIComponent(sid));
    source.onopen = () => sendMessage({ nick: $("nick").value.trim() });
    source.onmessage = async (ev) => {
      const packet = fromB64(ev.data);
      netLog("←", toHex(packet).slice(0, 48) + "...");
      try { show(await decrypt(packet)); } catch { addMessage("sys", [["Ошибка расшифровки"]]); }
    };
    source.onerror = () => {
      addMessage("sys", [["Соединение потеряно. Обновите страницу."]]);
      source.close();
    };
  } catch (err) {
    leaveChat();
    info.className = "error";
    info.textContent = "Не удалось подключиться: " + err.message;
  }
});

$("sendForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  const text = $("text").value.trim();
  if (!text) return;
  $("text").value = "";
  await sendMessage({ text });
  if (text === "/quit") leaveChat();
});
