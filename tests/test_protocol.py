import base64

from app.connection_manager import MAX_MEMBERS, parse_message_event

IV = base64.b64encode(b"x" * 12).decode()
CIPHERTEXT = base64.b64encode(b"y" * 30).decode()
CHAT_ID = "11111111-1111-4111-8111-111111111111"
MESSAGE_ID = "22222222-2222-4222-8222-222222222222"
ALICE = "AAAAAAAAAAAA"
BOB = "BBBBBBBBBBBB"


def envelope(recipient_id, **changes):
    item = {"recipient_id": recipient_id, "iv": IV, "ciphertext": CIPHERTEXT}
    item.update(changes)
    return item


def valid_event(**changes):
    event = {
        "type": "message",
        "chat_id": CHAT_ID,
        "message_id": MESSAGE_ID,
        "envelopes": [envelope(ALICE), envelope(BOB)],
    }
    event.update(changes)
    return event


def test_valid_encrypted_message_is_accepted():
    parsed = parse_message_event(valid_event())

    assert parsed["chat_id"] == CHAT_ID
    assert [item["recipient_id"] for item in parsed["envelopes"]] == [ALICE, BOB]


def test_plaintext_field_is_rejected():
    assert parse_message_event(valid_event(text="открытый текст")) is None


def test_malformed_identifiers_are_rejected():
    assert parse_message_event(valid_event(chat_id="not-a-uuid")) is None
    assert parse_message_event(valid_event(message_id="not-a-uuid")) is None
    assert parse_message_event(valid_event(chat_id=123)) is None


def test_malformed_envelopes_are_rejected():
    assert parse_message_event(valid_event(envelopes=[])) is None
    assert parse_message_event(valid_event(envelopes="x")) is None
    assert parse_message_event(valid_event(envelopes=[envelope("short")])) is None
    assert parse_message_event(valid_event(envelopes=[envelope(ALICE, iv="short")])) is None
    assert parse_message_event(valid_event(envelopes=[envelope(ALICE, ciphertext="not base64!")])) is None
    assert parse_message_event(valid_event(envelopes=[envelope(ALICE, ciphertext="A" * 9000)])) is None
    assert parse_message_event(valid_event(envelopes=[envelope(ALICE, extra=1)])) is None


def test_duplicate_recipient_is_rejected():
    assert parse_message_event(valid_event(envelopes=[envelope(ALICE), envelope(ALICE)])) is None


def test_too_many_recipients_are_rejected():
    letters = "ABCDEFGHJKLMNPQRSTUVWXYZ"
    recipients = [envelope("AAAAAAAAAAA" + letter) for letter in letters[: MAX_MEMBERS + 1]]

    assert parse_message_event(valid_event(envelopes=recipients)) is None
