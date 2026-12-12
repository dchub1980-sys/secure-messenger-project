import base64

from app.connection_manager import normalize_client_id, parse_message_event

IV = base64.b64encode(b"x" * 12).decode()
CIPHERTEXT = base64.b64encode(b"y" * 30).decode()
RECIPIENT = "b" * 32


def valid_event(**changes):
    event = {
        "type": "message",
        "message_id": "11111111-1111-4111-8111-111111111111",
        "recipient_id": RECIPIENT,
        "iv": IV,
        "ciphertext": CIPHERTEXT,
    }
    event.update(changes)
    return event


def test_valid_encrypted_message_is_accepted():
    parsed = parse_message_event(valid_event())

    assert parsed["recipient_id"] == RECIPIENT
    assert parsed["ciphertext"] == CIPHERTEXT


def test_plaintext_field_is_rejected():
    assert parse_message_event(valid_event(text="открытый текст")) is None


def test_malformed_fields_are_rejected():
    assert parse_message_event(valid_event(message_id="not-a-uuid")) is None
    assert parse_message_event(valid_event(recipient_id="short")) is None
    assert parse_message_event(valid_event(iv="short")) is None
    assert parse_message_event(valid_event(ciphertext="not base64!")) is None
    assert parse_message_event(valid_event(ciphertext="A" * 9000)) is None
    assert parse_message_event(valid_event(ciphertext=123)) is None


def test_client_id_is_kept_when_valid_and_replaced_otherwise():
    assert normalize_client_id("a" * 32) == "a" * 32
    for bad in ("", None, "XYZ", "A" * 32, "a" * 31):
        generated = normalize_client_id(bad)
        assert len(generated) == 32 and generated != bad
