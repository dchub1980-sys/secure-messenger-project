import hashlib

import pytest

from app import auth
from app.connection_manager import parse_message_event

IV = "eHh4eHh4eHh4eHh4"
CIPHERTEXT = "eXl5eXl5eXl5eXl5eXl5eXl5eXl5eXl5eXl5"
CHAT_ID = "11111111-1111-4111-8111-111111111111"
MESSAGE_ID = "22222222-2222-4222-8222-222222222222"
ALICE = "AAAAAAAAAAAA"


def valid_event():
    return {
        "type": "message",
        "chat_id": CHAT_ID,
        "message_id": MESSAGE_ID,
        "envelopes": [{
            "recipient_id": ALICE,
            "iv": IV,
            "ciphertext": CIPHERTEXT,
        }],
    }


def test_password_hash_uses_scrypt_and_unique_salts():
    salt_bytes = bytes(range(16))
    salt, digest = auth.hash_password("correct horse", salt=salt_bytes)
    expected = hashlib.scrypt(
        b"correct horse", salt=salt_bytes,
        n=2**14, r=8, p=1, dklen=32,
    )

    assert salt == salt_bytes.hex()
    assert digest == expected.hex()
    assert auth.verify_password("correct horse", salt, digest)
    assert not auth.verify_password("wrong password", salt, digest)

    salt2, digest2 = auth.hash_password("correct horse")
    salt3, digest3 = auth.hash_password("correct horse")
    assert salt2 != salt3
    assert digest2 != digest3


def test_token_is_stored_as_sha256_hash():
    token = auth.new_token()
    assert auth.token_hash(token) == hashlib.sha256(token.encode()).hexdigest()
    assert auth.token_hash(token) != token


def test_login_throttle_locks_on_fifth_failure_and_unlocks_after_minute():
    throttle = auth.LoginThrottle()

    for _ in range(4):
        throttle.register_failure("ALICE", now=100.0)
    assert not throttle.is_locked("ALICE", now=100.0)

    throttle.register_failure("ALICE", now=100.0)
    assert throttle.is_locked("ALICE", now=159.0)
    assert not throttle.is_locked("ALICE", now=160.0)


@pytest.mark.parametrize(
    "field",
    ["text", "plaintext", "body", "content", "message", "message_text"],
)
def test_plaintext_fields_are_rejected(field):
    event = valid_event()
    event[field] = "контрольный открытый текст"
    assert parse_message_event(event) is None


@pytest.mark.parametrize(
    "field",
    ["text", "plaintext", "body", "content", "message", "message_text"],
)
def test_plaintext_fields_inside_envelope_are_rejected(field):
    event = valid_event()
    event["envelopes"][0][field] = "контрольный открытый текст"
    assert parse_message_event(event) is None