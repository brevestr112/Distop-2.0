"""
crypto_utils.py - всё, что связано с шифрованием и передачей данных по сети.

Как устроена защита:
  1. Клиент и сервер обмениваются ключами по алгоритму Диффи-Хеллмана
     (кривая X25519) и получают ОБЩИЙ секрет, который по сети не передаётся.
  2. Из общего секрета функция HKDF делает ключ AES-256.
  3. Каждое сообщение шифруется алгоритмом AES-256-GCM: он и скрывает текст,
     и проверяет, что сообщение не изменили по дороге.
"""
import hashlib
import json
import os
import struct

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

MAX_PACKET = 1_000_000  # защита: не принимаем пакеты больше 1 МБ


# ---------------------------------------------------------------------------
# 1. Передача пакетов по TCP
# TCP - это поток байтов без границ между сообщениями. Чтобы понять, где
# кончается одно сообщение, перед каждым пакетом ставим 4 байта с его длиной.
# ---------------------------------------------------------------------------

def recv_exact(sock, n):
    """Читает из сокета ровно n байт (recv может вернуть меньше, поэтому цикл)."""
    data = b""
    while len(data) < n:
        chunk = sock.recv(n - len(data))
        if not chunk:
            raise ConnectionError("соединение закрыто")
        data += chunk
    return data


def send_raw(sock, data):
    """Отправляет пакет: 4 байта длины + сами данные."""
    sock.sendall(struct.pack(">I", len(data)) + data)


def recv_raw(sock):
    """Принимает один пакет целиком."""
    (length,) = struct.unpack(">I", recv_exact(sock, 4))
    if length > MAX_PACKET:
        raise ValueError("слишком большой пакет")
    return recv_exact(sock, length)


# ---------------------------------------------------------------------------
# 2. Обмен ключами (Диффи-Хеллман на кривой X25519)
# У каждой стороны есть пара ключей: секретный (хранится у себя) и открытый
# (его можно слать открыто). Смешав свой секретный ключ с чужим открытым,
# обе стороны получают одно и то же число. Подслушивающий видит только
# открытые ключи и не может получить общий секрет.
# ---------------------------------------------------------------------------

def new_keypair():
    """Создаёт пару ключей. Возвращает (секретный_ключ, открытый_ключ_в_байтах)."""
    private = X25519PrivateKey.generate()
    public = private.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    return private, public


def derive_key(private, peer_public_bytes):
    """Из своего секретного и чужого открытого ключа получает ключ AES-256 (32 байта)."""
    shared_secret = private.exchange(X25519PublicKey.from_public_bytes(peer_public_bytes))
    # HKDF "растягивает" общий секрет в качественный ключ нужной длины
    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=None,
        info=b"school-messenger-v1",
    ).derive(shared_secret)


def handshake_client(sock):
    """Клиентская часть рукопожатия: отправили свой открытый ключ, получили ключ сервера."""
    private, public = new_keypair()
    send_raw(sock, public)
    server_public = recv_raw(sock)
    return derive_key(private, server_public)


def handshake_server(sock):
    """Серверная часть рукопожатия (зеркальная клиентской)."""
    client_public = recv_raw(sock)
    private, public = new_keypair()
    send_raw(sock, public)
    return derive_key(private, client_public)


def fingerprint(key):
    """Короткий "отпечаток" ключа. Если у клиента и сервера он одинаковый - ключи совпали."""
    return hashlib.sha256(b"fingerprint" + key).hexdigest()[:8]


# ---------------------------------------------------------------------------
# 3. Шифрование сообщений (AES-256-GCM)
# Формат зашифрованного пакета:  nonce (12 байт) + шифртекст + тег (16 байт)
#   nonce - случайное число, для каждого сообщения новое (иначе шифр ломается)
#   тег   - "печать" целостности: если хоть один бит изменён, расшифровка
#           завершится ошибкой InvalidTag
# ---------------------------------------------------------------------------

def encrypt(key, message):
    """Превращает словарь в зашифрованные байты."""
    nonce = os.urandom(12)
    plaintext = json.dumps(message, ensure_ascii=False).encode("utf-8")
    return nonce + AESGCM(key).encrypt(nonce, plaintext, None)


def decrypt(key, blob):
    """Расшифровывает байты обратно в словарь. Бросает InvalidTag, если данные подделаны."""
    nonce, ciphertext = blob[:12], blob[12:]
    plaintext = AESGCM(key).decrypt(nonce, ciphertext, None)
    return json.loads(plaintext.decode("utf-8"))


def send_secure(sock, key, message):
    """Зашифровать и отправить."""
    send_raw(sock, encrypt(key, message))


def recv_secure(sock, key):
    """Принять и расшифровать."""
    return decrypt(key, recv_raw(sock))
