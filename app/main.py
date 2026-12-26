import asyncio
import json
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Literal

from fastapi import Depends, FastAPI, Header, HTTPException, WebSocket, WebSocketDisconnect, Request
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from . import auth, database
from .connection_manager import CLOSE_UNAUTHORIZED, MAX_MEMBERS, ConnectionManager

APP_DIR = Path(__file__).resolve().parent
STATIC_DIR = APP_DIR / "static"

WS_AUTH_TIMEOUT_SECONDS = 10

SECURITY_HEADERS = {
    "Content-Security-Policy": (
        "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self'; "
        "connect-src 'self'; object-src 'none'; base-uri 'none'; "
        "form-action 'self'; frame-ancestors 'none'"
    ),
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
}

@asynccontextmanager
async def lifespan(_app: FastAPI):
    await asyncio.to_thread(database.initialize_database)
    await asyncio.to_thread(database.purge_expired)
    yield
    database.close_engine()


app = FastAPI(title="Мессенджер", version="0.3.0", lifespan=lifespan)
app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")

manager = ConnectionManager()
login_throttle = auth.LoginThrottle()


@app.middleware("http")
async def add_security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers.update(SECURITY_HEADERS)
   
    if request.url.scheme == "https" and request.url.hostname not in ("localhost", "127.0.0.1"):
        response.headers["Strict-Transport-Security"] = "max-age=31536000"
    return response


@app.get("/", include_in_schema=False)
async def chat_page() -> FileResponse:
    """Показывает страницу интерфейса чата."""
    return FileResponse(STATIC_DIR / "index.html")


class RegisterBody(BaseModel):
    user_id: str
    nickname: str
    password: str
    public_key: str


class LoginBody(BaseModel):
    user_id: str
    password: str
    public_key: str


class ChatBody(BaseModel):
    kind: Literal["direct", "group"]
    title: str | None = None
    member_ids: list[str]


# Auth

def _bearer_token(authorization: str) -> str:
    scheme, _, token = authorization.partition(" ")
    return token.strip() if scheme.lower() == "bearer" else ""


async def current_user(authorization: str = Header(default="")) -> dict:
    token = _bearer_token(authorization)
    user = await asyncio.to_thread(database.user_by_token_hash, auth.token_hash(token)) if token else None
    if user is None:
        raise HTTPException(status_code=401, detail="Требуется вход")
    return user


async def _open_session(user_id: str) -> str:
    token = auth.new_token()
    await asyncio.to_thread(
        database.create_session, user_id=user_id, token_hash=auth.token_hash(token),
    )
    return token


@app.post("/api/register", status_code=201)
async def register(body: RegisterBody) -> dict:
    user_id = auth.normalize_user_id(body.user_id)
    nickname = auth.clean_text(body.nickname, auth.MAX_NICKNAME_LENGTH)
    if not auth.is_valid_user_id(user_id):
        raise HTTPException(status_code=422, detail="Некорректный ID")
    if not nickname:
        raise HTTPException(status_code=422, detail="Введите никнейм (до 32 символов)")
    if not auth.is_valid_password(body.password):
        raise HTTPException(
            status_code=422,
            detail=f"Пароль должен быть от {auth.MIN_PASSWORD_LENGTH} до {auth.MAX_PASSWORD_LENGTH} символов",
        )
    if not auth.is_valid_public_key(body.public_key):
        raise HTTPException(status_code=422, detail="Некорректный открытый ключ")

    salt, password_hash = await asyncio.to_thread(auth.hash_password, body.password)
    created = await asyncio.to_thread(
        database.create_user,
        user_id=user_id,
        nickname=nickname,
        password_salt=salt,
        password_hash=password_hash,
        public_key=body.public_key,
    )
    if not created:
        raise HTTPException(status_code=409, detail="Этот ID уже занят")

    token = await _open_session(user_id)
    return {
        "token": token,
        "user": {"user_id": user_id, "nickname": nickname, "public_key": body.public_key},
    }


@app.post("/api/login")
async def login(body: LoginBody) -> dict:
    user_id = auth.normalize_user_id(body.user_id)
    if not auth.is_valid_public_key(body.public_key):
        raise HTTPException(status_code=422, detail="Некорректный открытый ключ")
    if login_throttle.is_locked(user_id):
        raise HTTPException(status_code=429, detail="Слишком много попыток. Подождите минуту")

    credentials = (
        await asyncio.to_thread(database.get_credentials, user_id)
        if auth.is_valid_user_id(user_id) and isinstance(body.password, str)
        else None
    )
    password = body.password if isinstance(body.password, str) else ""
    if credentials is None:
        await asyncio.to_thread(auth.burn_password_check, password)
        valid = False
    else:
        valid = await asyncio.to_thread(
            auth.verify_password, password, credentials["salt"], credentials["hash"],
        )
    if not valid:
        login_throttle.register_failure(user_id)
        raise HTTPException(status_code=401, detail="Неверный ID или пароль")

    login_throttle.reset(user_id)
    # Устройство, с которого вошли, становится владельцем ключа аккаунта
    key_changed = await asyncio.to_thread(database.set_public_key, user_id, body.public_key)
    user = await asyncio.to_thread(database.get_user, user_id)
    if key_changed:
        for chat in await asyncio.to_thread(database.chats_of, user_id):
            await manager.notify_chat(chat, skip_user=user_id)
    token = await _open_session(user_id)
    return {"token": token, "user": user, "key_changed": key_changed}


@app.post("/api/logout", status_code=204)
async def logout(authorization: str = Header(default="")) -> None:
    token = _bearer_token(authorization)
    if token:
        await asyncio.to_thread(database.delete_session, auth.token_hash(token))


@app.get("/api/me")
async def me(user: dict = Depends(current_user)) -> dict:
    chats = await asyncio.to_thread(database.chats_of, user["user_id"])
    return {"user": user, "chats": chats}


@app.get("/api/users/{user_id}")
async def user_by_id(user_id: str, _user: dict = Depends(current_user)) -> dict:
    normalized = auth.normalize_user_id(user_id)
    found = await asyncio.to_thread(database.get_user, normalized) if auth.is_valid_user_id(normalized) else None
    if found is None:
        raise HTTPException(status_code=404, detail="Пользователь не найден")
    return found


@app.post("/api/chats", status_code=201)
async def create_chat(body: ChatBody, user: dict = Depends(current_user)) -> dict:
    me_id = user["user_id"]
    others = list(dict.fromkeys(auth.normalize_user_id(item) for item in body.member_ids))
    others = [item for item in others if item != me_id]

    if any(not auth.is_valid_user_id(item) for item in others):
        raise HTTPException(status_code=422, detail="Некорректный ID участника")

    title = None
    if body.kind == "direct":
        if len(others) != 1:
            raise HTTPException(status_code=422, detail="Укажите ID одного собеседника (не свой)")
    else:
        title = auth.clean_text(body.title, auth.MAX_TITLE_LENGTH)
        if not title:
            raise HTTPException(status_code=422, detail="Введите название группы (до 64 символов)")
        if not 2 <= len(others) <= MAX_MEMBERS - 1:
            raise HTTPException(
                status_code=422,
                detail=f"В группе нужно от 2 до {MAX_MEMBERS - 1} участников, не считая вас",
            )

    known = await asyncio.to_thread(database.existing_user_ids, others)
    missing = [item for item in others if item not in known]
    if missing:
        raise HTTPException(status_code=404, detail="Пользователь не найден: " + ", ".join(missing))

    chat, created = await asyncio.to_thread(
        database.create_chat,
        kind=body.kind, title=title, member_ids=others, created_by=me_id,
    )
    if created:
        await manager.notify_chat(chat, skip_user=me_id)
    return {"chat": chat}


@app.get("/api/chats/{chat_id}")
async def chat_by_id(chat_id: str, user: dict = Depends(current_user)) -> dict:
    chat = await asyncio.to_thread(database.get_chat, chat_id)
    if chat is None or user["user_id"] not in {item["user_id"] for item in chat["members"]}:
        raise HTTPException(status_code=404, detail="Чат не найден")
    return {"chat": chat}


# WebSocket

async def _authenticate(websocket: WebSocket) -> tuple[dict, bool, bool] | None:
    """Первое сообщение клиента: {"type": "auth", "token": ...}.

    Возвращает пользователя, флаг полной истории и флаг базового режима.
    """
    try:
        raw = await asyncio.wait_for(websocket.receive_text(), timeout=WS_AUTH_TIMEOUT_SECONDS)
        payload = json.loads(raw)
    except (asyncio.TimeoutError, json.JSONDecodeError, WebSocketDisconnect):
        return None

    if not isinstance(payload, dict) or payload.get("type") != "auth":
        return None
    token = payload.get("token")
    if not isinstance(token, str) or not token:
        return None
    user = await asyncio.to_thread(database.user_by_token_hash, auth.token_hash(token))
    if user is None:
        return None
    return user, payload.get("history") is not False, payload.get("baseline") is True


async def handle_payload(user_id: str, websocket: WebSocket, payload: str) -> None:
    """Разбирает одно входящее событие клиента и передает его менеджеру."""
    try:
        event = json.loads(payload)
    except json.JSONDecodeError:
        event = None

    if not isinstance(event, dict):
        await manager.send_event(websocket, {"type": "error", "text": "Неподдерживаемый формат"})
        return

    event_type = event.get("type")
    if event_type == "message":
        await manager.relay_message(user_id, websocket, event)
    elif event_type == "ack":
        await manager.relay_ack(user_id, event)


@app.websocket("/ws")
async def chat_websocket(websocket: WebSocket) -> None:
    await websocket.accept()

    authenticated = await _authenticate(websocket)
    if authenticated is None:
        await websocket.close(code=CLOSE_UNAUTHORIZED, reason="Требуется вход")
        return

    user, full_history, baseline = authenticated
    user_id = user["user_id"]
    await manager.register(user_id, websocket)
    try:
        await manager.purge_expired()
        await manager.send_event(websocket, {"type": "ready", "user": user})
        if not baseline:
            await manager.deliver_history(user_id, websocket, full_history)

        while True:
            payload = (await websocket.receive_text()).strip()
            await handle_payload(user_id, websocket, payload)
    except WebSocketDisconnect:
        pass
    finally:
        manager.unregister(user_id, websocket)
