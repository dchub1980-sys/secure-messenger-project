import os
from datetime import datetime, timedelta, timezone
from uuid import uuid4

from sqlalchemy import DateTime, Engine, String, Text, create_engine, delete, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import DeclarativeBase, Mapped, Session, mapped_column

# Для PostgreSQL: postgresql+psycopg://user:password@localhost/secure_messenger
# Если переменная не задана, используется локальный файл SQLite.
DATABASE_URL = os.environ.get("DATABASE_URL", "sqlite:///./messenger.db")
# Сколько часов сервер хранит зашифрованные сообщения, потом удаляет.
MESSAGE_TTL = timedelta(hours=int(os.environ.get("MESSAGE_TTL_HOURS", "168")))
SESSION_TTL = timedelta(days=30)
HISTORY_LIMIT = 500

_engine: Engine | None = None


class MessageConflict(Exception):
    """message_id уже занят другим сообщением (другие чат, отправитель или данные)."""


class Base(DeclarativeBase):
    pass


class User(Base):
    __tablename__ = "app_user"

    user_id: Mapped[str] = mapped_column(String(12), primary_key=True)
    nickname: Mapped[str] = mapped_column(String(32), nullable=False)
    password_salt: Mapped[str] = mapped_column(String(64), nullable=False)
    password_hash: Mapped[str] = mapped_column(String(128), nullable=False)
    # Открытый ключ ECDH (SPKI, base64). Закрытый ключ остается в браузере.
    public_key: Mapped[str] = mapped_column(Text, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)


class AuthSession(Base):
    __tablename__ = "app_session"

    token_hash: Mapped[str] = mapped_column(String(64), primary_key=True)
    user_id: Mapped[str] = mapped_column(String(12), nullable=False, index=True)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)


class Chat(Base):
    __tablename__ = "chat"

    chat_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    kind: Mapped[str] = mapped_column(String(8), nullable=False)  # direct | group
    title: Mapped[str | None] = mapped_column(String(64), nullable=True)
    # Для личных чатов: отсортированные ID участников, чтобы не создавать дубликаты.
    direct_key: Mapped[str | None] = mapped_column(String(25), unique=True, nullable=True)
    created_by: Mapped[str] = mapped_column(String(12), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)


class ChatMember(Base):
    __tablename__ = "chat_member"

    chat_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    user_id: Mapped[str] = mapped_column(String(12), primary_key=True, index=True)


class Envelope(Base):
    """Зашифрованная копия сообщения для одного получателя.

    В группе отправитель шифрует сообщение отдельно для каждого участника (и для себя,
    чтобы видеть историю), поэтому на одно message_id приходится несколько записей.
    """

    __tablename__ = "envelope"

    message_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    recipient_id: Mapped[str] = mapped_column(String(12), primary_key=True, index=True)
    chat_id: Mapped[str] = mapped_column(String(36), nullable=False, index=True)
    sender_id: Mapped[str] = mapped_column(String(12), nullable=False)
    iv: Mapped[str] = mapped_column(String(24), nullable=False)
    ciphertext: Mapped[str] = mapped_column(Text, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, index=True)
    delivered_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _as_utc(value: datetime) -> datetime:
    """SQLite не хранит часовой пояс, поэтому возвращаем время как UTC явно."""
    return value if value.tzinfo else value.replace(tzinfo=timezone.utc)


def configure(url: str) -> None:
    """Переключает базу данных (используется в тестах)."""
    global DATABASE_URL
    close_engine()
    DATABASE_URL = url


def get_engine() -> Engine:
    global _engine

    if _engine is None:
        connect_args = (
            {"check_same_thread": False}
            if DATABASE_URL.startswith("sqlite")
            else {}
        )
        _engine = create_engine(
            DATABASE_URL,
            pool_pre_ping=True,
            connect_args=connect_args,
        )
    return _engine


def initialize_database() -> None:
    Base.metadata.create_all(bind=get_engine())


def close_engine() -> None:
    global _engine

    if _engine is not None:
        _engine.dispose()
        _engine = None

def _public_user(row: User) -> dict:
    return {
        "user_id": row.user_id,
        "nickname": row.nickname,
        "public_key": row.public_key,
    }


def create_user(
    *, user_id: str, nickname: str, password_salt: str, password_hash: str, public_key: str,
) -> bool:
    """Создает пользователя. Возвращает False, если такой ID уже занят."""
    with Session(get_engine()) as session:
        session.add(
            User(
                user_id=user_id,
                nickname=nickname,
                password_salt=password_salt,
                password_hash=password_hash,
                public_key=public_key,
                created_at=_now(),
            )
        )
        try:
            session.commit()
        except IntegrityError:
            session.rollback()
            return False
    return True


def get_user(user_id: str) -> dict | None:
    with Session(get_engine()) as session:
        row = session.get(User, user_id)
        return _public_user(row) if row else None


def get_credentials(user_id: str) -> dict | None:
    with Session(get_engine()) as session:
        row = session.get(User, user_id)
        if row is None:
            return None
        return {"salt": row.password_salt, "hash": row.password_hash}


def set_public_key(user_id: str, public_key: str) -> bool:
    """Обновляет открытый ключ. Возвращает True, если ключ действительно изменился."""
    with Session(get_engine()) as session:
        row = session.get(User, user_id)
        if row is None or row.public_key == public_key:
            return False
        row.public_key = public_key
        session.commit()
        return True


def existing_user_ids(user_ids: list[str]) -> set[str]:
    if not user_ids:
        return set()
    with Session(get_engine()) as session:
        return set(session.scalars(select(User.user_id).where(User.user_id.in_(user_ids))))


def create_session(*, user_id: str, token_hash: str) -> None:
    with Session(get_engine()) as session:
        session.add(
            AuthSession(
                token_hash=token_hash,
                user_id=user_id,
                expires_at=_now() + SESSION_TTL,
            )
        )
        session.commit()


def user_by_token_hash(token_hash: str) -> dict | None:
    with Session(get_engine()) as session:
        auth_session = session.get(AuthSession, token_hash)
        if auth_session is None:
            return None
        if _as_utc(auth_session.expires_at) < _now():
            session.delete(auth_session)
            session.commit()
            return None
        row = session.get(User, auth_session.user_id)
        return _public_user(row) if row else None


def delete_session(token_hash: str) -> None:
    with Session(get_engine()) as session:
        session.execute(delete(AuthSession).where(AuthSession.token_hash == token_hash))
        session.commit()

def _chat_dict(session: Session, chat: Chat) -> dict:
    rows = session.execute(
        select(User.user_id, User.nickname, User.public_key)
        .join(ChatMember, ChatMember.user_id == User.user_id)
        .where(ChatMember.chat_id == chat.chat_id)
        .order_by(User.user_id)
    ).all()
    return {
        "chat_id": chat.chat_id,
        "kind": chat.kind,
        "title": chat.title,
        "created_by": chat.created_by,
        "members": [
            {"user_id": user_id, "nickname": nickname, "public_key": public_key}
            for user_id, nickname, public_key in rows
        ],
    }


def create_chat(
    *, kind: str, title: str | None, member_ids: list[str], created_by: str,
) -> tuple[dict, bool]:
    """Создает чат. Для личного чата возвращает уже существующий, если он есть.

    Возвращает (чат, создан_ли_новый).
    """
    members = sorted(set(member_ids) | {created_by})
    direct_key = ":".join(members) if kind == "direct" else None

    with Session(get_engine()) as session:
        if direct_key:
            existing = session.scalar(select(Chat).where(Chat.direct_key == direct_key))
            if existing is not None:
                return _chat_dict(session, existing), False

        chat = Chat(
            chat_id=str(uuid4()),
            kind=kind,
            title=title,
            direct_key=direct_key,
            created_by=created_by,
            created_at=_now(),
        )
        session.add(chat)
        session.add_all([ChatMember(chat_id=chat.chat_id, user_id=user_id) for user_id in members])
        try:
            session.commit()
        except IntegrityError:
            # Два участника одновременно создали один и тот же личный чат.
            session.rollback()
            existing = session.scalar(select(Chat).where(Chat.direct_key == direct_key))
            if existing is None:
                raise
            return _chat_dict(session, existing), False
        return _chat_dict(session, chat), True


def get_chat(chat_id: str) -> dict | None:
    with Session(get_engine()) as session:
        chat = session.get(Chat, chat_id)
        return _chat_dict(session, chat) if chat else None


def chats_of(user_id: str) -> list[dict]:
    with Session(get_engine()) as session:
        chat_ids = select(ChatMember.chat_id).where(ChatMember.user_id == user_id)
        chats = session.scalars(
            select(Chat).where(Chat.chat_id.in_(chat_ids)).order_by(Chat.created_at)
        ).all()
        return [_chat_dict(session, chat) for chat in chats]

def _envelope_dict(row: Envelope) -> dict:
    return {
        "message_id": row.message_id,
        "chat_id": row.chat_id,
        "sender_id": row.sender_id,
        "recipient_id": row.recipient_id,
        "iv": row.iv,
        "ciphertext": row.ciphertext,
        "created_at": _as_utc(row.created_at),
        "delivered": row.delivered_at is not None,
    }


def store_envelopes(
    *, message_id: str, chat_id: str, sender_id: str, envelopes: list[dict],
) -> list[dict]:
    """Сохраняет зашифрованные копии сообщения (по одной на получателя).

    Повторная отправка того же message_id не создает дубликатов. Копия для самого
    отправителя сразу считается доставленной. Возвращает список записей в порядке
    envelopes.
    """
    for _attempt in range(2):
        with Session(get_engine()) as session:
            now = _now()
            result = []
            try:
                for envelope in envelopes:
                    recipient_id = envelope["recipient_id"]
                    row = session.get(Envelope, (message_id, recipient_id))
                    if row is None:
                        row = Envelope(
                            message_id=message_id,
                            recipient_id=recipient_id,
                            chat_id=chat_id,
                            sender_id=sender_id,
                            iv=envelope["iv"],
                            ciphertext=envelope["ciphertext"],
                            created_at=now,
                            delivered_at=now if recipient_id == sender_id else None,
                        )
                        session.add(row)
                    elif (row.chat_id, row.sender_id, row.iv, row.ciphertext) != (
                        chat_id, sender_id, envelope["iv"], envelope["ciphertext"],
                    ):
                        session.rollback()
                        raise MessageConflict(message_id)
                    result.append(_envelope_dict(row))
                session.commit()
            except IntegrityError:
                # Гонка двух одинаковых повторных отправок: повторяем уже по готовым записям.
                session.rollback()
                continue
            return result
    raise MessageConflict(message_id)


def get_history(
    *, recipient_id: str, limit: int = HISTORY_LIMIT, only_undelivered: bool = False,
) -> list[dict]:
    """Последние сообщения пользователя в порядке отправки (по умолчанию и доставленные)."""
    with Session(get_engine()) as session:
        statement = select(Envelope).where(Envelope.recipient_id == recipient_id)
        if only_undelivered:
            statement = statement.where(Envelope.delivered_at.is_(None))
        rows = session.scalars(statement.order_by(Envelope.created_at.desc()).limit(limit)).all()
        return [_envelope_dict(row) for row in reversed(rows)]


def get_envelope(*, message_id: str, recipient_id: str) -> dict | None:
    with Session(get_engine()) as session:
        row = session.get(Envelope, (message_id, recipient_id))
        return _envelope_dict(row) if row else None


def mark_delivered(*, message_id: str, recipient_id: str) -> tuple[str | None, bool]:
    """Отмечает копию доставленной.

    Возвращает (sender_id, впервые_ли_доставлена). sender_id равен None, если такой
    копии для этого получателя нет.
    """
    with Session(get_engine()) as session:
        row = session.get(Envelope, (message_id, recipient_id))
        if row is None:
            return None, False
        if row.delivered_at is not None:
            return row.sender_id, False
        row.delivered_at = _now()
        sender_id = row.sender_id
        session.commit()
        return sender_id, True


def purge_expired(*, max_age: timedelta | None = None) -> int:
    """Удаляет сообщения старше срока хранения и просроченные сессии."""
    now = _now()
    cutoff = now - (max_age if max_age is not None else MESSAGE_TTL)
    with Session(get_engine()) as session:
        result = session.execute(delete(Envelope).where(Envelope.created_at < cutoff))
        session.execute(delete(AuthSession).where(AuthSession.expires_at < now))
        session.commit()
        return result.rowcount or 0
