import asyncio
import json
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, Query, WebSocket, WebSocketDisconnect
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

from . import database
from .connection_manager import ConnectionManager, normalize_client_id

APP_DIR = Path(__file__).resolve().parent
STATIC_DIR = APP_DIR / "static"

MAX_USERNAME_LENGTH = 32
MAX_PUBLIC_KEY_LENGTH = 2048


@asynccontextmanager
async def lifespan(_app: FastAPI):
    await asyncio.to_thread(database.initialize_database)
    await asyncio.to_thread(database.purge_expired)
    yield
    database.close_engine()


app = FastAPI(title="Мессенджер", version="0.2.0", lifespan=lifespan)
app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")

manager = ConnectionManager()


@app.get("/", include_in_schema=False)
async def chat_page() -> FileResponse:
    """Показывает страницу интерфейса чата."""
    return FileResponse(STATIC_DIR / "index.html")


async def handle_payload(websocket: WebSocket, payload: str) -> None:
    """Разбирает одно входящее событие клиента и передает его менеджеру.

    Открытый текст сервер не принимает: сообщения должны приходить зашифрованными.
    """
    try:
        event = json.loads(payload)
    except json.JSONDecodeError:
        event = None

    if not isinstance(event, dict):
        await websocket.send_json({"type": "error", "text": "Неподдерживаемый формат"})
        return

    event_type = event.get("type")
    if event_type == "public_key":
        public_key = event.get("public_key")
        if isinstance(public_key, str) and 1 <= len(public_key) <= MAX_PUBLIC_KEY_LENGTH:
            await manager.relay_public_key(websocket, public_key)
    elif event_type == "message":
        await manager.relay_message(websocket, event)
    elif event_type == "ack":
        await manager.relay_ack(websocket, event)


@app.websocket("/ws")
async def chat_websocket(
    websocket: WebSocket,
    username: str = Query(default="Гость"),
    client_id: str = Query(default=""),
) -> None:
    username = username.strip()[:MAX_USERNAME_LENGTH] or "Гость"
    client_id = normalize_client_id(client_id)

    if not await manager.connect(websocket, username, client_id):
        return
    await manager.purge_expired()
    await manager.broadcast({"type": "system", "text": f"{username} подключился"})
    await manager.announce_peer(websocket)
    await manager.deliver_pending(websocket)

    try:
        while True:
            payload = (await websocket.receive_text()).strip()
            await handle_payload(websocket, payload)
    except WebSocketDisconnect:
        pass
    finally:
        await manager.leave(websocket, username)
