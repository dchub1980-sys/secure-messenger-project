import asyncio
import re
from uuid import UUID

from fastapi import WebSocket, WebSocketDisconnect
from sqlalchemy.exc import SQLAlchemyError

from . import database
from .auth import is_valid_user_id

MAX_MEMBERS = 20
MAX_CIPHERTEXT_LENGTH = 8192

BASE64_PATTERN = re.compile(r"^[A-Za-z0-9+/]+={0,2}$")
IV_BASE64_LENGTH = 16  # 12 байт nonce для AES-GCM в base64

CLOSE_REPLACED = 4000
CLOSE_UNAUTHORIZED = 4401


def parse_message_event(event: dict) -> dict | None:
    """Проверяет форму зашифрованного сообщения. Расшифровать его сервер не может.

    Событие содержит по одной зашифрованной копии на каждого участника чата.
    """
    if set(event) != {"type", "chat_id", "message_id", "envelopes"}:
        return None
    try:
        chat_id = str(UUID(event["chat_id"]))
        message_id = str(UUID(event["message_id"]))
    except (ValueError, TypeError, AttributeError):
        return None

    raw_envelopes = event["envelopes"]
    if not isinstance(raw_envelopes, list) or not 1 <= len(raw_envelopes) <= MAX_MEMBERS:
        return None

    envelopes = []
    seen_recipients = set()
    for raw in raw_envelopes:
        if not isinstance(raw, dict) or set(raw) != {"recipient_id", "iv", "ciphertext"}:
            return None
        recipient_id, iv, ciphertext = raw["recipient_id"], raw["iv"], raw["ciphertext"]
        if not all(isinstance(value, str) for value in (recipient_id, iv, ciphertext)):
            return None
        if not is_valid_user_id(recipient_id) or recipient_id in seen_recipients:
            return None
        if len(iv) != IV_BASE64_LENGTH or not BASE64_PATTERN.fullmatch(iv):
            return None
        if not 1 <= len(ciphertext) <= MAX_CIPHERTEXT_LENGTH or not BASE64_PATTERN.fullmatch(ciphertext):
            return None
        seen_recipients.add(recipient_id)
        envelopes.append({"recipient_id": recipient_id, "iv": iv, "ciphertext": ciphertext})

    return {"chat_id": chat_id, "message_id": message_id, "envelopes": envelopes}


def message_event(item: dict) -> dict:
    return {
        "type": "message",
        "chat_id": item["chat_id"],
        "message_id": item["message_id"],
        "sender_id": item["sender_id"],
        "iv": item["iv"],
        "ciphertext": item["ciphertext"],
        "timestamp": item["created_at"].isoformat(),
        "delivered": item["delivered"],
    }


class ConnectionManager:
    """Хранит WebSocket-подключения вошедших пользователей (по одному на пользователя).

    Сообщения проходят через сервер только в зашифрованном виде. Пока получатель не
    отправил подтверждение, сообщение остается в базе и выдается при его возвращении.
    """

    def __init__(self) -> None:
        self.connections: dict[str, WebSocket] = {}
        self.lock = asyncio.Lock()

    @staticmethod
    async def _send(connection: WebSocket, event: dict) -> bool:
        """Отправляет событие; возвращает False, если соединение оборвано."""
        try:
            await connection.send_json(event)
        except (OSError, RuntimeError, WebSocketDisconnect):
            return False
        return True

    async def send_event(self, websocket: WebSocket, event: dict) -> bool:
        return await self._send(websocket, event)

    async def _send_to_user(self, user_id: str, event: dict) -> None:
        connection = self.connections.get(user_id)
        if connection is not None and not await self._send(connection, event):
            self.unregister(user_id, connection)

    def is_online(self, user_id: str) -> bool:
        return user_id in self.connections

    
    async def register(self, user_id: str, websocket: WebSocket) -> None:
        """Запоминает подключение. Старое соединение этого пользователя закрывается:
        оно могло «зависнуть» после обрыва сети, пока клиент уже переподключился."""
        async with self.lock:
            replaced = self.connections.get(user_id)
            self.connections[user_id] = websocket
            if replaced is not None and replaced is not websocket:
                try:
                    await replaced.close(code=CLOSE_REPLACED, reason="Открыто в другом окне")
                except (OSError, RuntimeError):
                    pass

    def unregister(self, user_id: str, websocket: WebSocket) -> None:
        # Если уже зарегистрировано новое соединение, его не трогаем.
        if self.connections.get(user_id) is websocket:
            del self.connections[user_id]

    async def purge_expired(self) -> None:
        """Удаляет сообщения с истекшим сроком хранения."""
        try:
            await asyncio.to_thread(database.purge_expired)
        except SQLAlchemyError:
            pass

    async def notify_chat(self, chat: dict, skip_user: str | None = None) -> None:
        """Сообщает онлайн-участникам о новом чате."""
        async with self.lock:
            for member in chat["members"]:
                if member["user_id"] != skip_user:
                    await self._send_to_user(member["user_id"], {"type": "chat", "chat": chat})

    async def relay_message(self, user_id: str, websocket: WebSocket, event: dict) -> None:
        """Сохраняет зашифрованные копии сообщения и передает их получателям в сети.

        Повторная отправка с тем же message_id не создает дубликатов: уже доставленным
        получателям соответствует мгновенное подтверждение отправителю.
        """
        parsed = parse_message_event(event)
        if parsed is None:
            await self._send(websocket, {"type": "error", "text": "Некорректное сообщение"})
            return

        try:
            chat = await asyncio.to_thread(database.get_chat, parsed["chat_id"])
        except SQLAlchemyError:
            await self._send(websocket, {"type": "error", "text": "База данных недоступна"})
            return

        members = {member["user_id"] for member in chat["members"]} if chat else set()
        if user_id not in members:
            await self._send(websocket, {"type": "error", "text": "Чат не найден"})
            return

        # Копии нужны всем участникам, включая отправителя (для его истории).
        if {item["recipient_id"] for item in parsed["envelopes"]} != members:
            await self._send(websocket, {"type": "chat", "chat": chat})
            await self._send(websocket, {"type": "error", "text": "Состав чата изменился"})
            return

        try:
            stored = await asyncio.to_thread(
                database.store_envelopes,
                message_id=parsed["message_id"],
                chat_id=parsed["chat_id"],
                sender_id=user_id,
                envelopes=parsed["envelopes"],
            )
        except database.MessageConflict:
            await self._send(websocket, {"type": "error", "text": "Конфликт идентификатора сообщения"})
            return
        except SQLAlchemyError:
            # Клиент повторит отправку, когда не получит подтверждение сервера.
            await self._send(websocket, {"type": "error", "text": "База данных недоступна"})
            return

        message_id = parsed["message_id"]
        async with self.lock:
            await self._send_to_user(user_id, {"type": "stored", "message_id": message_id})
            for item in stored:
                recipient_id = item["recipient_id"]
                if recipient_id == user_id:
                    continue
                if item["delivered"]:
                    await self._send_to_user(
                        user_id,
                        {"type": "ack", "message_id": message_id, "user_id": recipient_id},
                    )
                else:
                    await self._send_to_user(recipient_id, message_event(item))

    async def deliver_history(
        self, user_id: str, websocket: WebSocket, full_history: bool = True,
    ) -> None:
        """Выдает вернувшемуся пользователю его сообщения по порядку.

        Без full_history выдаются только недоставленные (переподключение в одной вкладке).
        С full_history добавляются доставленные (первый вход): ключи сохранены в браузере,
        поэтому клиент может расшифровать их снова и восстановить переписку.
        """
        try:
            history = await asyncio.to_thread(
                database.get_history,
                recipient_id=user_id,
                only_undelivered=not full_history,
            )
        except SQLAlchemyError:
            return

        async with self.lock:
            for item in history:
                if not await self._send(websocket, message_event(item)):
                    self.unregister(user_id, websocket)
                    return

    async def relay_ack(self, user_id: str, event: dict) -> None:
        """Отмечает копию доставленной и сообщает об этом отправителю."""
        if set(event) != {"type", "message_id"}:
            return
        try:
            message_id = str(UUID(event["message_id"]))
        except (ValueError, TypeError, AttributeError):
            return

        try:
            sender_id, newly_delivered = await asyncio.to_thread(
                database.mark_delivered, message_id=message_id, recipient_id=user_id,
            )
        except SQLAlchemyError:
            return

        if sender_id is not None and newly_delivered:
            async with self.lock:
                await self._send_to_user(
                    sender_id,
                    {"type": "ack", "message_id": message_id, "user_id": user_id},
                )
