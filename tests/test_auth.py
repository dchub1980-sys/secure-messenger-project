import base64

from app import auth

PUBLIC_KEY = base64.b64encode(b"browser public key").decode()


def test_scrypt_hash_verifies_password_without_storing_plaintext():
    salt, password_hash = auth.hash_password("correct horse battery staple")

    assert len(salt) == 32
    assert len(password_hash) == 64
    assert auth.verify_password("correct horse battery staple", salt, password_hash)
    assert not auth.verify_password("wrong password", salt, password_hash)


def test_login_throttle_locks_after_limit_and_can_reset():
    throttle = auth.LoginThrottle(max_failures=2, lock_seconds=5)

    throttle.register_failure("alice", now=10)
    assert not throttle.is_locked("alice", now=10)
    throttle.register_failure("alice", now=11)
    assert throttle.is_locked("alice", now=15)
    assert not throttle.is_locked("alice", now=16)

    throttle.register_failure("alice", now=20)
    throttle.reset("alice")
    assert not throttle.is_locked("alice", now=20)


def test_user_id_normalization_and_validation():
    assert auth.normalize_user_id("abcd-efgh-jklm") == "ABCDEFGHJKLM"
    assert auth.is_valid_user_id("ABCDEFGHJKLM")
    assert not auth.is_valid_user_id("ABCDEFGHIJKL")  # Содержит исключенную букву I
    assert not auth.is_valid_user_id("short")
    assert auth.normalize_user_id(None) == ""


def test_public_key_password_and_text_validators():
    assert auth.is_valid_public_key(PUBLIC_KEY)
    assert not auth.is_valid_public_key("invalid key!")
    assert not auth.is_valid_public_key("")

    assert auth.is_valid_password("12345678")
    assert auth.is_valid_password("x" * auth.MAX_PASSWORD_LENGTH)
    assert not auth.is_valid_password("short")
    assert not auth.is_valid_password("x" * (auth.MAX_PASSWORD_LENGTH + 1))

    assert auth.clean_text("  Alice\n  Cooper  ", 32) == "Alice Cooper"
    assert auth.clean_text("x" * 33, 32) == ""
    assert auth.clean_text(None, 32) == ""
