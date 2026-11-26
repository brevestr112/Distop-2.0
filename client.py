"""
client.py - клиент мессенджера DISTOP.

Запуск:  python client.py                  (сервер на этом же компьютере)
         python client.py 192.168.1.5      (сервер на другом компьютере)
"""
import os
import socket
import sys
import threading

from cryptography.exceptions import InvalidTag

from crypto_utils import fingerprint, handshake_client, recv_secure, send_secure


def show(msg):
    """Красиво выводит сообщение в зависимости от его типа."""
    kind = msg.get("type")
    if kind == "chat":
        print(f"{msg['nick']}: {msg['text']}")
    elif kind == "private":
        print(f"[лично от {msg['nick']}]: {msg['text']}")
    elif kind == "private_sent":
        print(f"[вы -> {msg['to']}]: {msg['text']}")
    else:
        print(f"* {msg.get('text', '')}")


def receive_loop(sock, key):
    """Фоновый поток: постоянно принимает и показывает входящие сообщения."""
    try:
        while True:
            show(recv_secure(sock, key))
    except (ConnectionError, OSError, InvalidTag, ValueError):
        pass
    print("Соединение закрыто.")
    os._exit(0)  # завершаем программу целиком (главный поток ждёт ввода с клавиатуры)


def main():
    host = sys.argv[1] if len(sys.argv) > 1 else "127.0.0.1"
    port = int(sys.argv[2]) if len(sys.argv) > 2 else 5555

    nick = input("Ваш ник: ").strip()
    sock = socket.create_connection((host, port))

    # Рукопожатие: договариваемся с сервером о ключе шифрования
    key = handshake_client(sock)
    print(f"Защищённое соединение установлено. Отпечаток ключа: {fingerprint(key)}")

    send_secure(sock, key, {"nick": nick})
    threading.Thread(target=receive_loop, args=(sock, key), daemon=True).start()

    # Главный поток: читаем строки с клавиатуры и отправляем на сервер
    try:
        while True:
            text = input()
            send_secure(sock, key, {"text": text})
            if text.strip() == "/quit":
                break
    except (EOFError, KeyboardInterrupt, OSError):
        pass
    finally:
        sock.close()


if __name__ == "__main__":
    main()
