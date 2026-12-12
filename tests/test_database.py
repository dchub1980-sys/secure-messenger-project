from datetime import timedelta

import pytest

from app import database

ALICE = "AAAAAAAAAAAA"
BOB = "BBBBBBBBBBBB"
CHAT_ID = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
MESSAGE_ID = "11111111-1111-4111-8111-111111111111"
IV = "AAAAAAAAAAAAAAAA"
CIPHERTEXT = "Y2lwaGVydGV4dA=="


def store(message_id=MESSAGE_ID, bob_ciphertext=CIPHERTEXT):
    return database.store_envelopes(
        message_id=message_id,
        chat_id=CHAT_ID,
        sender_id=ALICE,
        envelopes=[
            {"recipient_id": ALICE, "iv": IV, "ciphertext": CIPHERTEXT},
            {"recipient_id": BOB, "iv": IV, "ciphertext": bob_ciphertext},
        ],
    )


def test_store_envelopes_and_history_track_delivery():
    stored = store()

    assert len(stored) == 2
    assert stored[0]["delivered"] is True  # Копия отправителя сразу доставлена.
    assert stored[1]["delivered"] is False
    assert [item["message_id"] for item in database.get_history(recipient_id=BOB)] == [MESSAGE_ID]
    assert [item["message_id"] for item in database.get_history(
        recipient_id=BOB, only_undelivered=True,
    )] == [MESSAGE_ID]
    assert database.get_history(recipient_id=ALICE, only_undelivered=True) == []


def test_repeated_store_does_not_create_duplicate_envelopes():
    store()
    store()

    assert len(database.get_history(recipient_id=BOB)) == 1
    assert len(database.get_history(recipient_id=ALICE)) == 1


def test_same_id_with_different_ciphertext_is_rejected():
    store()

    with pytest.raises(database.MessageConflict):
        store(bob_ciphertext="ZGlmZmVyZW50")


def test_only_recipient_can_mark_delivered_and_repeat_is_safe():
    store()

    assert database.mark_delivered(message_id=MESSAGE_ID, recipient_id="CCCCCCCCCCCC") == (None, False)
    assert database.mark_delivered(message_id=MESSAGE_ID, recipient_id=ALICE) == (ALICE, False)
    assert database.mark_delivered(message_id=MESSAGE_ID, recipient_id=BOB) == (ALICE, True)
    assert database.get_history(recipient_id=BOB, only_undelivered=True) == []
    assert database.mark_delivered(message_id=MESSAGE_ID, recipient_id=BOB) == (ALICE, False)


def test_unknown_message_cannot_be_marked_delivered():
    assert database.mark_delivered(message_id=MESSAGE_ID, recipient_id=BOB) == (None, False)


def test_history_is_ordered_oldest_first(monkeypatch):
    first = "11111111-1111-4111-8111-111111111111"
    second = "22222222-2222-4222-8222-222222222222"
    times = iter([
        database._now(),
        database._now() + timedelta(seconds=1),
    ])
    monkeypatch.setattr(database, "_now", lambda: next(times))
    store(first)
    store(second)

    ids = [item["message_id"] for item in database.get_history(recipient_id=BOB)]
    assert ids == [first, second]


def test_expired_envelopes_are_purged():
    store()

    assert database.purge_expired(max_age=timedelta(days=1)) == 0
    assert len(database.get_history(recipient_id=BOB)) == 1

    assert database.purge_expired(max_age=timedelta(seconds=-1)) == 2
    assert database.get_history(recipient_id=BOB) == []
