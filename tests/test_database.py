from datetime import timedelta
import pytest
from app import database

ALICE = 'a'*32
BOB = 'b'*32
MESSAGE_ID = "11111111-1111-4111-8111-111111111111"

def store(message_id=MESSAGE_ID, ciphertext="Y2lwaGVydGV4dA=="):
    return database.store_message(
        message_id=message_id,
        sender_id=ALICE,
        recipient_id=BOB,
        iv="AAAAAAAAAAAAAAAA",
        ciphertext=ciphertext,
    )

def test_stored_message_is_pending_until_delivered():
    stored = store()

    assert stored["delivered"] is False
    assert stored["created_at"].tzinfo is not None
    assert [m["message_id"] for m in database.get_pending(recipient_id=BOB)] == [MESSAGE_ID]
    assert database.get_pending(recipient_id=ALICE) == []

def test_repeated_store_does_not_create_duplicate():
    store()
    store()

    assert len(database.get_pending(recipient_id=BOB)) == 1

def test_same_id_with_different_ciphertext_is_rejected():
    store()

    with pytest.raises(database.MessageConflict):
        store(ciphertext="ZGlmZmVyZW50")

def test_only_recipient_can_mark_delivered():
    store()

    assert database.mark_delivered(message_id=MESSAGE_ID, recipient_id=ALICE) is None
    assert database.mark_delivered(message_id=MESSAGE_ID, recipient_id=BOB) == ALICE
    assert database.get_pending(recipient_id=BOB) == []
    assert database.get_message(message_id=MESSAGE_ID)["delivered"] is True
    assert database.mark_delivered(message_id=MESSAGE_ID, recipient_id=BOB) == ALICE

def test_pending_messages_keep_sending_order():
    first = "11111111-1111-4111-8111-111111111111"
    second = "22222222-2222-4222-8222-222222222222"
    store(first)
    store(second)

    ids = [m["message_id"] for m in database.get_pending(recipient_id=BOB)]
    assert ids == [first, second]

def test_expired_messages_are_purged():
    store()

    assert database.purge_expired(max_age=timedelta(days=1)) == 0
    assert database.get_message(message_id=MESSAGE_ID) is not None

    assert database.purge_expired(max_age=timedelta(seconds=-1)) == 1
    assert database.get_message(message_id=MESSAGE_ID) is None



