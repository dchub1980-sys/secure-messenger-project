from datetime import timedelta

import pytest

from app import database

ALICE = "AAAAAAAAAAAA"
BOB = "BBBBBBBBBBBB"
CAROL = "CCCCCCCCCCCC"
CHAT_ID = "11111111-1111-4111-8111-111111111111"
MESSAGE_ID = "22222222-2222-4222-8222-222222222222"


def make_user(user_id, nickname="Тест", public_key="a2V5"):
    assert database.create_user(
        user_id=user_id,
        nickname=nickname,
        password_salt="00" * 16,
        password_hash="11" * 32,
        public_key=public_key,
    )


def envelope(recipient_id, ciphertext="Y2lwaGVy"):
    return {"recipient_id": recipient_id, "iv": "AAAAAAAAAAAAAAAA", "ciphertext": ciphertext}


def store(message_id=MESSAGE_ID, recipients=(ALICE, BOB), ciphertext="Y2lwaGVy"):
    return database.store_envelopes(
        message_id=message_id,
        chat_id=CHAT_ID,
        sender_id=ALICE,
        envelopes=[envelope(recipient, ciphertext) for recipient in recipients],
    )


# --- пользователи и сессии ------------------------------------------------

def test_user_can_be_created_once():
    make_user(ALICE, "Алиса")

    assert database.create_user(
        user_id=ALICE, nickname="Другая", password_salt="", password_hash="", public_key="x",
    ) is False
    assert database.get_user(ALICE) == {"user_id": ALICE, "nickname": "Алиса", "public_key": "a2V5"}
    assert database.get_user(BOB) is None


def test_credentials_are_stored_but_not_in_public_profile():
    make_user(ALICE)

    assert database.get_credentials(ALICE) == {"salt": "00" * 16, "hash": "11" * 32}
    assert "hash" not in database.get_user(ALICE)
    assert database.get_credentials(BOB) is None


def test_public_key_update_reports_change():
    make_user(ALICE, public_key="b2xk")

    assert database.set_public_key(ALICE, "b2xk") is False
    assert database.set_public_key(ALICE, "bmV3") is True
    assert database.get_user(ALICE)["public_key"] == "bmV3"


def test_session_lookup_and_logout():
    make_user(ALICE)
    database.create_session(user_id=ALICE, token_hash="t" * 64)

    assert database.user_by_token_hash("t" * 64)["user_id"] == ALICE
    assert database.user_by_token_hash("x" * 64) is None

    database.delete_session("t" * 64)
    assert database.user_by_token_hash("t" * 64) is None


def test_expired_session_is_rejected(monkeypatch):
    make_user(ALICE)
    monkeypatch.setattr(database, "SESSION_TTL", timedelta(seconds=-1))
    database.create_session(user_id=ALICE, token_hash="e" * 64)

    assert database.user_by_token_hash("e" * 64) is None


# --- чаты -----------------------------------------------------------------

def test_direct_chat_is_created_once_for_a_pair():
    make_user(ALICE, "Алиса")
    make_user(BOB, "Боб")

    first, created_first = database.create_chat(
        kind="direct", title=None, member_ids=[BOB], created_by=ALICE,
    )
    second, created_second = database.create_chat(
        kind="direct", title=None, member_ids=[ALICE], created_by=BOB,
    )

    assert created_first is True and created_second is False
    assert first["chat_id"] == second["chat_id"]
    assert {member["user_id"] for member in first["members"]} == {ALICE, BOB}
    assert all(member["public_key"] for member in first["members"])


def test_group_chat_lists_members_for_each_of_them():
    for user_id in (ALICE, BOB, CAROL):
        make_user(user_id)

    chat, created = database.create_chat(
        kind="group", title="Команда", member_ids=[BOB, CAROL], created_by=ALICE,
    )

    assert created is True
    assert chat["title"] == "Команда"
    assert len(chat["members"]) == 3
    for user_id in (ALICE, BOB, CAROL):
        assert [item["chat_id"] for item in database.chats_of(user_id)] == [chat["chat_id"]]
    assert database.get_chat(chat["chat_id"])["kind"] == "group"
    assert database.get_chat("missing") is None


def test_two_groups_with_same_members_are_separate_chats():
    for user_id in (ALICE, BOB, CAROL):
        make_user(user_id)

    first, _ = database.create_chat(kind="group", title="Раз", member_ids=[BOB, CAROL], created_by=ALICE)
    second, created = database.create_chat(kind="group", title="Два", member_ids=[BOB, CAROL], created_by=ALICE)

    assert created is True
    assert first["chat_id"] != second["chat_id"]


def test_existing_user_ids_filters_unknown():
    make_user(ALICE)

    assert database.existing_user_ids([ALICE, BOB]) == {ALICE}
    assert database.existing_user_ids([]) == set()


# --- сообщения ------------------------------------------------------------

def test_envelopes_are_stored_per_recipient_and_own_copy_is_delivered():
    stored = store()

    by_recipient = {item["recipient_id"]: item for item in stored}
    assert by_recipient[ALICE]["delivered"] is True
    assert by_recipient[BOB]["delivered"] is False
    assert by_recipient[BOB]["created_at"].tzinfo is not None


def test_repeated_store_does_not_create_duplicates():
    store()
    store()

    assert len(database.get_history(recipient_id=BOB)) == 1
    assert len(database.get_history(recipient_id=ALICE)) == 1


def test_same_id_with_different_ciphertext_is_rejected():
    store()

    with pytest.raises(database.MessageConflict):
        store(ciphertext="ZGlmZmVyZW50")


def test_only_recipient_can_mark_delivered_and_only_once():
    store()

    assert database.mark_delivered(message_id=MESSAGE_ID, recipient_id=CAROL) == (None, False)
    assert database.mark_delivered(message_id=MESSAGE_ID, recipient_id=BOB) == (ALICE, True)
    # Повторное подтверждение безопасно и не считается новой доставкой.
    assert database.mark_delivered(message_id=MESSAGE_ID, recipient_id=BOB) == (ALICE, False)
    assert database.mark_delivered(message_id="no-such-id", recipient_id=BOB) == (None, False)


def test_retry_after_delivery_reports_delivered():
    store()
    database.mark_delivered(message_id=MESSAGE_ID, recipient_id=BOB)

    retried = {item["recipient_id"]: item for item in store()}

    assert retried[BOB]["delivered"] is True


def test_history_modes_full_and_undelivered_only():
    first = "33333333-3333-4333-8333-333333333333"
    second = "44444444-4444-4444-8444-444444444444"
    store(first)
    store(second)
    database.mark_delivered(message_id=first, recipient_id=BOB)

    full = [item["message_id"] for item in database.get_history(recipient_id=BOB)]
    pending = [item["message_id"] for item in database.get_history(recipient_id=BOB, only_undelivered=True)]

    assert full == [first, second]
    assert pending == [second]


def test_expired_messages_are_purged():
    store()

    assert database.purge_expired(max_age=timedelta(days=1)) == 0
    assert database.get_envelope(message_id=MESSAGE_ID, recipient_id=BOB) is not None

    # Отрицательный срок: любое сообщение считается просроченным.
    assert database.purge_expired(max_age=timedelta(seconds=-1)) == 2
    assert database.get_envelope(message_id=MESSAGE_ID, recipient_id=BOB) is None
