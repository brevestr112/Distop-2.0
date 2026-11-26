"""
server.py - сервер мессенджера DISTOP.

Запуск:  python server.py

Что делает сервер:
  - принимает подключения (на каждого клиента свой поток);
  - с каждым клиентом договаривается о СВОЕМ ключе шифрования;
  - расшифровывает входящие сообщения и рассылает их всем, шифруя
    для каждого получателя его собственным ключом.
"""
import socket
import threading

from cryptography.exceptions import InvalidTag

from crypto_utils import decrypt, fingerprint, handshake_server, recv_raw, send_secure

HOST = "0.0.0.0"  # слушаем на всех сетевых интерфейсах
PORT = 5555


class Client:
    """Один подключённый пользователь: его сокет, его ключ и замок для отправки."""

    def __init__(self, sock, key):
        self.sock = sock
        self.key = key
        # Замок нужен, потому что в сокет могут писать сразу несколько потоков,
        # а пакеты не должны перемешиваться.
        self.send_lock = threading.Lock()

    def send(self, message):
        with self.send_lock:
            send_secure(self.sock, self.key, message)


clients = {}  # ник -> Client
clients_lock = threading.Lock()  # защищает словарь clients от одновременного доступа


def broadcast(message, skip=None):
    """Отправляет сообщение всем, кроме пользователя skip."""
    with clients_lock:
        targets = [c for nick, c in clients.items() if nick != skip]
    for client in targets:
        try:
            client.send(message)
        except OSError:
            pass  # у этого клиента обрыв связи, его уберёт его собственный поток


def handle_client(sock, addr):
    """Работа с одним клиентом (выполняется в отдельном потоке)."""
    nick = None
    try:
        # Шаг 1. Рукопожатие: получаем общий ключ шифрования с этим клиентом
        key = handshake_server(sock)
        print(f"[+] {addr[0]}:{addr[1]} подключился, отпечаток ключа: {fingerprint(key)}")

        # Шаг 2. Первое сообщение клиента - его ник
        first = decrypt(key, recv_raw(sock))
        wanted = str(first.get("nick", "")).strip()[:20]
        client = Client(sock, key)

        with clients_lock:
            ok = bool(wanted) and wanted not in clients
            if ok:
                clients[wanted] = client
        if not ok:
            client.send({"type": "system", "text": "Ник пустой или уже занят."})
            return
        nick = wanted

        client.send({"type": "system",
                     "text": f"Добро пожаловать, {nick}! Команды: /users, /w ник текст, /quit"})
        broadcast({"type": "system", "text": f"{nick} вошёл в чат"}, skip=nick)
        print(f"[i] {nick} вошёл в чат")

        # Шаг 3. Основной цикл: принимаем сообщения
        while True:
            blob = recv_raw(sock)
            # Для демонстрации на защите: так сообщение выглядит в сети...
            print(f"    от {nick} по сети: {blob.hex()[:48]}...")
            msg = decrypt(key, blob)
            text = str(msg.get("text", "")).strip()
            # ...а так - после расшифровки
            print(f"    после расшифровки: {text}")

            if not text:
                continue
            if text == "/quit":
                break
            elif text == "/users":
                with clients_lock:
                    names = ", ".join(clients)
                client.send({"type": "system", "text": f"Сейчас в чате: {names}"})
            elif text.startswith("/w "):
                parts = text.split(" ", 2)
                if len(parts) < 3 or not parts[2].strip():
                    client.send({"type": "system", "text": "Формат: /w ник текст"})
                    continue
                with clients_lock:
                    target = clients.get(parts[1])
                if target is None:
                    client.send({"type": "system", "text": f"Пользователь {parts[1]} не найден"})
                else:
                    target.send({"type": "private", "nick": nick, "text": parts[2]})
                    client.send({"type": "private_sent", "to": parts[1], "text": parts[2]})
            else:
                broadcast({"type": "chat", "nick": nick, "text": text})

    except InvalidTag:
        print(f"[!] {addr[0]}:{addr[1]}: сообщение подделано или ключ не совпал - отключаем")
    except (ConnectionError, OSError, ValueError):
        pass  # клиент отключился или прислал мусор
    finally:
        if nick:
            with clients_lock:
                clients.pop(nick, None)
            broadcast({"type": "system", "text": f"{nick} вышел из чата"})
            print(f"[-] {nick} вышел")
        sock.close()


def main():
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind((HOST, PORT))
    server.listen()
    print(f"Сервер запущен на порту {PORT}. Остановка: Ctrl+C")
    try:
        while True:
            sock, addr = server.accept()
            threading.Thread(target=handle_client, args=(sock, addr), daemon=True).start()
    except KeyboardInterrupt:
        print("\nСервер остановлен")
    finally:
        server.close()


if __name__ == "__main__":
    main()
