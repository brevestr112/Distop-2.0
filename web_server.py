"""
web_server.py - сервер веб-версии мессенджера DISTOP (браузерный клиент в папке static/).

Запуск:  uvicorn web_server:app --host 0.0.0.0 --port 8000
Потом открыть в браузере:  http://localhost:8000

Как общаются браузер и сервер:
  POST /api/hello   - обмен открытыми ключами (ECDH P-256), сервер выдаёт id сессии
  GET  /api/stream  - постоянное соединение (SSE): сервер присылает входящие сообщения
  POST /api/send    - браузер отправляет своё сообщение
Всё, что идёт по /api/stream и /api/send, зашифровано AES-256-GCM.
"""
import asyncio
import base64
import json
import os
import secrets

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import FileResponse, JSONResponse, StreamingResponse
from starlette.routing import Mount, Route
from starlette.staticfiles import StaticFiles

BASE = os.path.dirname(os.path.abspath(__file__))
MAX_SESSIONS = 500


def b64e(data: bytes) -> str:
    return base64.b64encode(data).decode()


def b64d(text: str) -> bytes:
    return base64.b64decode(text, validate=True)


class Session:
    """Один подключённый браузер: ключ шифрования, очередь исходящих сообщений, ник."""

    def __init__(self, key: bytes):
        self.key = key
        self.queue: asyncio.Queue = asyncio.Queue()
        self.nick = None

    def push(self, message: dict):
        """Шифрует сообщение ключом ЭТОГО клиента и кладёт в его очередь."""
        nonce = os.urandom(12)
        plain = json.dumps(message, ensure_ascii=False).encode("utf-8")
        self.queue.put_nowait(b64e(nonce + AESGCM(self.key).encrypt(nonce, plain, None)))


sessions: dict = {}  # id сессии -> Session


def broadcast(message: dict, skip=None):
    for sid, s in list(sessions.items()):
        if s.nick and s.nick != skip:
            s.push(message)


def find_by_nick(nick):
    return next((s for s in sessions.values() if s.nick == nick), None)


def leave(sid: str):
    s = sessions.pop(sid, None)
    if s and s.nick:
        broadcast({"type": "system", "text": f"{s.nick} вышел из чата"})
        print(f"[-] {s.nick} вышел")


# ---------------------------------------------------------------------------
# Рукопожатие: обмен открытыми ключами
# ---------------------------------------------------------------------------
async def hello(request: Request):
    if len(sessions) >= MAX_SESSIONS:
        return JSONResponse({"error": "сервер переполнен"}, status_code=503)
    try:
        body = await request.json()
        client_pub = ec.EllipticCurvePublicKey.from_encoded_point(
            ec.SECP256R1(), b64d(body["pub"]))
    except Exception:
        return JSONResponse({"error": "неверный ключ"}, status_code=400)

    private = ec.generate_private_key(ec.SECP256R1())
    shared = private.exchange(ec.ECDH(), client_pub)  # общий секрет
    key = HKDF(hashes.SHA256(), 32, None, b"school-messenger-web-v1").derive(shared)
    fp = HKDF(hashes.SHA256(), 4, None, b"fingerprint").derive(shared).hex()

    sid = secrets.token_urlsafe(16)
    sessions[sid] = Session(key)
    server_pub = private.public_key().public_bytes(
        Encoding.X962, PublicFormat.UncompressedPoint)
    print(f"[+] новая сессия, отпечаток ключа: {fp}")
    return JSONResponse({"sid": sid, "pub": b64e(server_pub)})


# ---------------------------------------------------------------------------
# Входящие сообщения для браузера (Server-Sent Events)
# ---------------------------------------------------------------------------
async def stream(request: Request):
    sid = request.query_params.get("sid", "")
    session = sessions.get(sid)
    if session is None:
        return JSONResponse({"error": "нет такой сессии"}, status_code=404)

    async def events():
        try:
            yield ": connected\n\n"
            while True:
                try:
                    item = await asyncio.wait_for(session.queue.get(), timeout=15)
                    yield f"data: {item}\n\n"
                except asyncio.TimeoutError:
                    yield ": ping\n\n"  # чтобы прокси не закрыл "молчащее" соединение
                if await request.is_disconnected():
                    break
        finally:
            leave(sid)

    return StreamingResponse(events(), media_type="text/event-stream", headers={
        "Cache-Control": "no-cache", "X-Accel-Buffering": "no"})


# ---------------------------------------------------------------------------
# Сообщение от браузера
# ---------------------------------------------------------------------------
async def send(request: Request):
    try:
        body = await request.json()
        session = sessions[body["sid"]]
        blob = b64d(body["data"])
        msg = json.loads(AESGCM(session.key).decrypt(blob[:12], blob[12:], None))
    except (KeyError, InvalidTag, ValueError):
        return JSONResponse({"error": "не удалось расшифровать"}, status_code=400)

    # Для демонстрации на защите: как сообщение выглядит в сети и после расшифровки
    print(f"    по сети: {blob.hex()[:48]}...")
    print(f"    после расшифровки: {msg}")

    if session.nick is None:  # первое сообщение - ник
        nick = str(msg.get("nick", "")).strip()[:20]
        if not nick or find_by_nick(nick):
            session.push({"type": "error", "text": "Ник пустой или уже занят."})
            return JSONResponse({"ok": False})
        session.nick = nick
        session.push({"type": "system",
                      "text": f"Добро пожаловать, {nick}! Команды: /users, /w ник текст, /quit"})
        session.push({"type": "joined", "nick": nick})
        broadcast({"type": "system", "text": f"{nick} вошёл в чат"}, skip=nick)
        print(f"[i] {nick} вошёл в чат")
        return JSONResponse({"ok": True})

    text = str(msg.get("text", "")).strip()[:2000]
    if not text:
        return JSONResponse({"ok": True})
    nick = session.nick
    if text == "/users":
        names = ", ".join(s.nick for s in sessions.values() if s.nick)
        session.push({"type": "system", "text": f"Сейчас в чате: {names}"})
    elif text.startswith("/w "):
        parts = text.split(" ", 2)
        target = find_by_nick(parts[1]) if len(parts) > 1 else None
        if len(parts) < 3 or not parts[2].strip():
            session.push({"type": "system", "text": "Формат: /w ник текст"})
        elif target is None:
            session.push({"type": "system", "text": f"Пользователь {parts[1]} не найден"})
        else:
            target.push({"type": "private", "nick": nick, "text": parts[2]})
            session.push({"type": "private_sent", "to": parts[1], "text": parts[2]})
    else:
        broadcast({"type": "chat", "nick": nick, "text": text})
    return JSONResponse({"ok": True})


async def index(request: Request):
    return FileResponse(os.path.join(BASE, "static", "index.html"))


app = Starlette(routes=[
    Route("/", index),
    Route("/api/hello", hello, methods=["POST"]),
    Route("/api/stream", stream),
    Route("/api/send", send, methods=["POST"]),
    Mount("/static", StaticFiles(directory=os.path.join(BASE, "static")), name="static"),
])
