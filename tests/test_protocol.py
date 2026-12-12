import base64

from app.connection_manager import parse_message_event

CHAT_ID = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
MESSAGE_ID = "11111111-1111-4111-8111-111111111111"
RECIPIENT = "BBBBBBBBBBBB"
IV = base64.b64encode(b"x" * 12).decode()
CIPHERTEXT = base64.b64encode(b"y" * 30).decode()


def valid_event(**changes):
    event = {
        "type": "message",
        "chat_id": CHAT_ID,
        "message_id": MESSAGE_ID,
        "envelopes": [
            {"recipient_id": RECIPIENT, "iv": IV, "ciphertext": CIPHERTEXT},
        ],
    }
    event.update(changes)
    return event


def test_valid_encrypted_message_is_accepted():
    parsed = parse_message_event(valid_event())

    assert parsed == {
        "chat_id": CHAT_ID,
        "message_id": MESSAGE_ID,
        "envelopes": [
            {"recipient_id": RECIPIENT, "iv": IV, "ciphertext": CIPHERTEXT},
        ],
    }


def test_plaintext_or_legacy_shape_is_rejected():
    assert parse_message_event(valid_event(text="открытый текст")) is None
    assert parse_message_event({
        "type": "message",
        "message_id": MESSAGE_ID,
        "recipient_id": RECIPIENT,
        "iv": IV,
        "ciphertext": CIPHERTEXT,
    }) is None


def test_malformed_fields_are_rejected():
    assert parse_message_event(valid_event(chat_id="not-a-uuid")) is None
    assert parse_message_event(valid_event(message_id="not-a-uuid")) is None
    assert parse_message_event(valid_event(envelopes="not a list")) is None
    assert parse_message_event(valid_event(envelopes=[])) is None
    assert parse_message_event(valid_event(envelopes=[
        {"recipient_id": "short", "iv": IV, "ciphertext": CIPHERTEXT},
    ])) is None
    assert parse_message_event(valid_event(envelopes=[
        {"recipient_id": RECIPIENT, "iv": "short", "ciphertext": CIPHERTEXT},
    ])) is None
    assert parse_message_event(valid_event(envelopes=[
        {"recipient_id": RECIPIENT, "iv": IV, "ciphertext": "not base64!"},
    ])) is None
    assert parse_message_event(valid_event(envelopes=[
        {"recipient_id": RECIPIENT, "iv": IV, "ciphertext": "A" * 9000},
    ])) is None
    assert parse_message_event(valid_event(envelopes=[
        {"recipient_id": RECIPIENT, "iv": IV, "ciphertext": 123},
    ])) is None


def test_duplicate_recipient_and_extra_envelope_fields_are_rejected():
    envelope = {"recipient_id": RECIPIENT, "iv": IV, "ciphertext": CIPHERTEXT}
    assert parse_message_event(valid_event(envelopes=[envelope, envelope])) is None
    assert parse_message_event(valid_event(envelopes=[
        {**envelope, "text": "plaintext"},
    ])) is None
