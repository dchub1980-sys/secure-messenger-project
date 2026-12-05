import os
from datetime import datetime, timedelta, timezone

from sqlalchemy import DateTime, Engine, String, Text, create_engine, delete, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import DeclarativeBase, Mapped, Session, mapped_column

# По умолчанию локальный SQLite-файл, чтобы приложение запускалось без настройки.
# Для PostgreSQL: postgresql+psycopg://user:password@localhost/secure_messenger
DATABASE_URL = os.environ.get("DATABASE_URL", "sqlite:///./messenger.db")
# Сколько часов сервер хранит сообщения (доставленные и ожидающие), потом удаляет.
MESSAGE_TTL = timedelta(hours=int(os.environ.get("MESSAGE_TTL_HOURS", "168")))

_engine: Engine | None = None


class MessageConflict(Exception):
    """message_id уже занят другим сообщением (другие отправитель, получатель или данные)."""


class Base(DeclarativeBase):
    pass


class StoredMessage(Base):
    """Зашифрованное сообщение: сервер хранит только шифртекст и служебные поля."""

    __tablename__ = "message"

    message_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    sender_id: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    recipient_id: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    iv: Mapped[str] = mapped_column(String(24), nullable=False)
    ciphertext: Mapped[str] = mapped_column(Text, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    delivered_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


def _as_utc(value: datetime) -> datetime:
    """SQLite не хранит часовой пояс, поэтому возвращаем время как UTC явно."""
    return value if value.tzinfo else value.replace(tzinfo=timezone.utc)


def _to_dict(row: StoredMessage) -> dict:
    return {
        "message_id": row.message_id,
        "sender_id": row.sender_id,
        "recipient_id": row.recipient_id,
        "iv": row.iv,
        "ciphertext": row.ciphertext,
        "created_at": _as_utc(row.created_at),
        "delivered": row.delivered_at is not None,
    }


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


def store_message(
    *,
    message_id: str,
    sender_id: str,
    recipient_id: str,
    iv: str,
    ciphertext: str,
) -> dict:
    """Сохраняет сообщение. Повторная отправка того же message_id не создает дубликат."""
    payload = (sender_id, recipient_id, iv, ciphertext)

    with Session(get_engine()) as session:
        row = session.get(StoredMessage, message_id)
        if row is None:
            session.add(
                StoredMessage(
                    message_id=message_id,
                    sender_id=sender_id,
                    recipient_id=recipient_id,
                    iv=iv,
                    ciphertext=ciphertext,
                    created_at=datetime.now(timezone.utc),
                )
            )
            try:
                session.commit()
            except IntegrityError:
                # Гонка двух одинаковых повторных отправок: запись уже создана.
                session.rollback()
                row = session.get(StoredMessage, message_id)
            else:
                return _to_dict(session.get(StoredMessage, message_id))

        if (row.sender_id, row.recipient_id, row.iv, row.ciphertext) != payload:
            raise MessageConflict(message_id)
        return _to_dict(row)


def get_message(*, message_id: str) -> dict | None:
    with Session(get_engine()) as session:
        row = session.get(StoredMessage, message_id)
        return _to_dict(row) if row else None


def get_pending(*, recipient_id: str) -> list[dict]:
    """Недоставленные сообщения получателя в порядке отправки."""
    with Session(get_engine()) as session:
        statement = (
            select(StoredMessage)
            .where(
                StoredMessage.recipient_id == recipient_id,
                StoredMessage.delivered_at.is_(None),
            )
            .order_by(StoredMessage.created_at)
        )
        return [_to_dict(row) for row in session.scalars(statement)]


def mark_delivered(*, message_id: str, recipient_id: str) -> str | None:
    """Отмечает сообщение доставленным. Возвращает sender_id или None, если
    сообщения нет либо оно адресовано не этому получателю."""
    with Session(get_engine()) as session:
        row = session.get(StoredMessage, message_id)
        if row is None or row.recipient_id != recipient_id:
            return None
        if row.delivered_at is None:
            row.delivered_at = datetime.now(timezone.utc)
            session.commit()
        return row.sender_id


def purge_expired(*, max_age: timedelta | None = None) -> int:
    """Удаляет сообщения старше срока хранения. Возвращает число удаленных."""
    cutoff = datetime.now(timezone.utc) - (max_age if max_age is not None else MESSAGE_TTL)
    with Session(get_engine()) as session:
        result = session.execute(delete(StoredMessage).where(StoredMessage.created_at < cutoff))
        session.commit()
        return result.rowcount or 0


def close_engine() -> None:
    global _engine

    if _engine is not None:
        _engine.dispose()
        _engine = None
