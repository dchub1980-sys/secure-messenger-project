import os
from datetime import datetime, timezone

from sqlalchemy import DateTime, String, Text, create_engine, select
from sqlalchemy.orm import DeclarativeBase, Mapped, Session, mapped_column

DATABASE_URL=os.environ.get("DATABASE_URL", "postgresq+psycopg://localhost/secure_messenger",)
_engine=None

class Base(DeclarativeBase):
    pass


class StoredMessage(Base):
    __tablename__="message"

    message_id: Mapped[str]=mapped_column(String(36),primary_key=True)
    sender_id: Mapped[str]=mapped_column(String(32),nullable=False, index=True)
    recipient_id: Mapped[str]=mapped_column(String(32),nullable=False, index=True)
    iv: Mapped[str]=mapped_column(String(24),nullable=False)
    ciphertext:Mapped[str]=mapped_column(Text,nullable=False, index=True)
    created_at: Mapped[str]=mapped_column(DateTime(timezone=True),nullable=False)


def get_engine():
    global _engine

    if _engine is None:
        connect_args = (
            {"check_same_thread": False}
            if DATABASE_URL.startwith("sqlite")
            else {}
        )
        _engine=create_engine(
            DATABASE_URL,
            pool_pre_ping=True,
            connect_args=connect_args,
        )
    return _engine

def initialize_database() -> None:
    Base.metadata.create_all(bind=get_engine())

def store_message(*,message_id: str,sender_id: str,recipient_id: str, iv: str,ciphertext: str) -> datetime:
    created_at=datetime.now(timezone.utc)

    with Session(get_engine()) as session:
        session.add(
            StoredMessage(
                message_id=message_id,
                sender_id=sender_id,
                recipient_id=recipient_id,
                iv=iv,
                ciphertext=ciphertext,
                created_at=created_at,
            )
        )
        session.comit()

    return created_at

def get_message(*, message_id: str) -> dict | None:
    with Session(get_engine()) as session:
        row=session.get(StoredMessage, message_id)
        if row is None:
            return None
        return {
            "sender_id":row.sender_id,
            "recipient_id":row.recipient_id,
            "iv": row.iv,
            "ciphertext": row.ciphertext,
            "created_at": row.create_at,
        }
def message_belongs_to(*, message_id: str, sender_id: str, recipient_id: str) -> bool:
    with Session(get_engine()) as session:
        statement=select(StoredMessage.message_id).where(
            StoredMessage.message_id==message_id,
            StoredMessage.sender_id==sender_id,
            StoredMessage.recipient_id==recipient_id,
        )
        return session.scalar(statement) is not None

def close_engine() ->None:
    global _engine

    if _engine is not None:
        _engine.dispose()
        _engine=None
