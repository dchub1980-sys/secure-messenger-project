import asyncio
import re
from uuid import UUID, uuid4

from fastapi import WebSocket, WebSocketDisconnect
from sqlalchemy.exc import SQLAlchemyError

from . import database

MAX_CONNECTIONS = 2
MAX_CIPHERTEXT_LENGTH = 8192

CLIENT_ID_PATTERN = re.compile(r"^[0-9a-f]{32}$")
BASE64_PATTERN = re.compile(r"^[A-Za-z0-9+/]+={0,2}$")
IV_BASE64_LENGTH = 16  # 12 байт nonce для AES-GCM в base64

CLOSE_CHAT_FULL = 1008
CLOSE_REPLACED = 4000


def normalize_client_id(value: str | None) -> str:
    """Принимает идентификатор клиента или выдает новый, если он некорректен."""
    if value and CLIENT_ID_PATTERN.fullmatch(value):
        return value
    return uuid4().hex


def parse_message_event(event: dict) -> dict | None:
    """Проверяет форму зашифрованного сообщения. Расшифровать его сервер не может."""
    if set(event) != {"type", "message_id", "recipient_id", "iv", "ciphertext"}:
        return None
    message_id = event["message_id"]
    recipient_id = event["recipient_id"]
    iv = event["iv"]
    ciphertext = event["ciphertext"]
    if not all(isinstance(value, str) for value in (message_id, recipient_id, iv, ciphertext)):
        return None
    try:
        message_id = str(UUID(message_id))
    except ValueError:
        return None
    if not CLIENT_ID_PATTERN.fullmatch(recipient_id):
        return None
    if len(iv) != IV_BASE64_LENGTH or not BASE64_PATTERN.fullmatch(iv):
        return None
    if not 1 <= len(ciphertext) <= MAX_CIPHERTEXT_LENGTH or not BASE64_PATTERN.fullmatch(ciphertext):
        return None
    return {
        "message_id": message_id,
        "recipient_id": recipient_id,
        "iv": iv,
        "ciphertext": ciphertext,
    }


class ConnectionManager:
    """Хранит подключения чата в памяти одного процесса.

    Сообщения проходят через сервер только в зашифрованном виде. Пока получатель не
    отправил подтверждение, сообщение остается в базе и выдается при его возвращении.
    """

    def __init__(self) -> None:
        self.active_connections: list[WebSocket] = []
        self.connection_info: dict[WebSocket, dict[str, str]] = {}
        self.public_keys: dict[WebSocket, str] = {}
        self._departed: dict[WebSocket, dict[str, str]] = {}
        self.lock = asyncio.Lock()

    # --- служебные методы -------------------------------------------------

    @staticmethod
    async def _send(connection: WebSocket, event: dict) -> bool:
        """Отправляет событие; возвращает False, если соединение оборвано."""
        try:
            await connection.send_json(event)
        except (OSError, RuntimeError, WebSocketDisconnect):
            return False
        return True

    async def _send_or_drop(self, connection: WebSocket, event: dict) -> None:
        if not await self._send(connection, event):
            self.disconnect(connection)

    def _find(self, client_id: str) -> WebSocket | None:
        for connection, info in self.connection_info.items():
            if info["client_id"] == client_id:
                return connection
        return None

    def _peers_of(self, websocket: WebSocket) -> list[WebSocket]:
        return [
            connection
            for connection in self.active_connections
            if connection is not websocket and connection in self.connection_info
        ]

    def _drop(self, stale_connections: list[WebSocket]) -> None:
        for connection in stale_connections:
            self.disconnect(connection)

    @staticmethod
    def _message_event(item: dict, username: str | None) -> dict:
        return {
            "type": "message",
            "message_id": item["message_id"],
            "sender_id": item["sender_id"],
            "recipient_id": item["recipient_id"],
            "username": username,
            "iv": item["iv"],
            "ciphertext": item["ciphertext"],
            "timestamp": item["created_at"].isoformat(),
        }

    # --- подключение и отключение ----------------------------------------

    async def connect(self, websocket: WebSocket, username: str, client_id: str) -> bool:
        async with self.lock:
            await websocket.accept()

            # Клиент переподключился, а сервер еще считает старое соединение живым.
            replaced = self._find(client_id)
            if replaced is not None:
                self.disconnect(replaced)

            if len(self.active_connections) >= MAX_CONNECTIONS:
                await websocket.close(code=CLOSE_CHAT_FULL, reason="Чат уже занят")
                return False

            self.active_connections.append(websocket)
            self.connection_info[websocket] = {
                "username": username,
                "client_id": client_id,
            }

            if replaced is not None:
                try:
                    await replaced.close(code=CLOSE_REPLACED, reason="Открыто в другом окне")
                except (OSError, RuntimeError):
                    pass
            return True

    def disconnect(self, websocket: WebSocket) -> None:
        info = self.connection_info.pop(websocket, None)
        if info is not None:
            self._departed[websocket] = info
        if websocket in self.active_connections:
            self.active_connections.remove(websocket)
        self.public_keys.pop(websocket, None)

    async def leave(self, websocket: WebSocket, username: str) -> None:
        """Убирает участника и сообщает остальным, что он вышел."""
        info = self.connection_info.get(websocket) or self._departed.get(websocket)
        self.disconnect(websocket)
        self._departed.pop(websocket, None)

        # Соединение заменено новым с тем же client_id: это не уход участника.
        if info is None or self._find(info["client_id"]) is not None:
            return

        await self.broadcast({
            "type": "peer_left",
            "client_id": info["client_id"],
            "username": info["username"],
        })
        await self.broadcast({"type": "system", "text": f"{username} отключился"})

    # --- рассылка событий -------------------------------------------------

    async def announce_peer(self, websocket: WebSocket) -> None:
        """Сообщает новому участнику и собеседнику друг о друге."""
        async with self.lock:
            info = self.connection_info.get(websocket)
            if info is None:
                return

            stale_connections = []
            for peer in self._peers_of(websocket):
                peer_info = self.connection_info[peer]
                if not await self._send(websocket, {
                    "type": "peer",
                    "client_id": peer_info["client_id"],
                    "username": peer_info["username"],
                }):
                    stale_connections.append(websocket)
                if not await self._send(peer, {
                    "type": "peer",
                    "client_id": info["client_id"],
                    "username": info["username"],
                }):
                    stale_connections.append(peer)

            self._drop(stale_connections)

    async def broadcast(self, event: dict) -> None:
        async with self.lock:
            stale_connections = [
                connection
                for connection in self.active_connections
                if not await self._send(connection, event)
            ]
            self._drop(stale_connections)

    async def relay_public_key(self, sender: WebSocket, public_key: str) -> None:
        """Пересылает открытые SPKI-ключи; закрытые ключи и секреты остаются в браузерах."""
        async with self.lock:
            sender_info = self.connection_info.get(sender)
            if sender_info is None:
                return

            self.public_keys[sender] = public_key
            stale_connections = []

            for peer in self._peers_of(sender):
                peer_key = self.public_keys.get(peer)
                if not peer_key:
                    continue
                peer_info = self.connection_info[peer]
                if not await self._send(sender, {
                    "type": "public_key",
                    "client_id": peer_info["client_id"],
                    "username": peer_info["username"],
                    "public_key": peer_key,
                }):
                    stale_connections.append(sender)
                    break

            event = {
                "type": "public_key",
                "client_id": sender_info["client_id"],
                "username": sender_info["username"],
                "public_key": public_key,
            }
            for peer in self._peers_of(sender):
                if not await self._send(peer, event):
                    stale_connections.append(peer)

            self._drop(stale_connections)

    # --- доставка сообщений ----------------------------------------------

    async def purge_expired(self) -> None:
        """Удаляет сообщения с истекшим сроком хранения."""
        try:
            await asyncio.to_thread(database.purge_expired)
        except SQLAlchemyError:
            pass

    async def relay_message(self, sender: WebSocket, event: dict) -> None:
        """Сохраняет зашифрованное сообщение и передает его получателю, если он в сети.

        Повторная отправка с тем же message_id не создает дубликата: если сообщение
        уже доставлено, отправитель сразу получает подтверждение.
        """
        sender_info = self.connection_info.get(sender)
        if sender_info is None:
            return

        parsed = parse_message_event(event)
        if parsed is None or parsed["recipient_id"] == sender_info["client_id"]:
            await self._send(sender, {"type": "error", "text": "Некорректное сообщение"})
            return

        try:
            stored = await asyncio.to_thread(
                database.store_message,
                message_id=parsed["message_id"],
                sender_id=sender_info["client_id"],
                recipient_id=parsed["recipient_id"],
                iv=parsed["iv"],
                ciphertext=parsed["ciphertext"],
            )
        except database.MessageConflict:
            await self._send(sender, {"type": "error", "text": "Конфликт идентификатора сообщения"})
            return
        except SQLAlchemyError:
            # Клиент повторит отправку, когда не получит подтверждение сервера.
            await self._send(sender, {"type": "error", "text": "База данных недоступна"})
            return

        message_id = parsed["message_id"]
        async with self.lock:
            if stored["delivered"]:
                await self._send_or_drop(sender, {"type": "ack", "message_id": message_id})
                return

            await self._send_or_drop(sender, {"type": "stored", "message_id": message_id})
            recipient = self._find(parsed["recipient_id"])
            if recipient is not None:
                await self._send_or_drop(
                    recipient,
                    self._message_event(
                        {**stored, "sender_id": sender_info["client_id"]},
                        sender_info["username"],
                    ),
                )

    async def deliver_pending(self, websocket: WebSocket) -> None:
        """Выдает вернувшемуся получателю все недоставленные сообщения по порядку."""
        info = self.connection_info.get(websocket)
        if info is None:
            return

        try:
            pending = await asyncio.to_thread(
                database.get_pending, recipient_id=info["client_id"],
            )
        except SQLAlchemyError:
            return

        async with self.lock:
            for item in pending:
                original_sender = self._find(item["sender_id"])
                username = self.connection_info[original_sender]["username"] if original_sender else None
                if not await self._send(websocket, self._message_event(item, username)):
                    self.disconnect(websocket)
                    return

    async def relay_ack(self, sender: WebSocket, event: dict) -> None:
        """Отмечает сообщение доставленным и пересылает подтверждение отправителю."""
        if set(event) != {"type", "message_id"} or event.get("type") != "ack":
            await self._send(sender, {"type": "error", "text": "Некорректное подтверждение"})
            return
        try:
            message_id = str(UUID(event["message_id"]))
        except (ValueError, TypeError, AttributeError):
            await self._send(sender, {"type": "error", "text": "Некорректный ID подтверждения"})
            return

        sender_info = self.connection_info.get(sender)
        if sender_info is None:
            return

        try:
            original_sender_id = await asyncio.to_thread(
                database.mark_delivered,
                message_id=message_id,
                recipient_id=sender_info["client_id"],
            )
        except SQLAlchemyError:
            await self._send(sender, {"type": "error", "text": "База данных недоступна"})
            return

        if original_sender_id is None:
            await self._send(sender, {
                "type": "error",
                "text": "Подтверждение не соответствует сообщению",
            })
            return

        async with self.lock:
            original_sender = self._find(original_sender_id)
            if original_sender is not None:
                await self._send_or_drop(original_sender, {"type": "ack", "message_id": message_id})
