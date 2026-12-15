from app import auth


def test_password_is_verified_and_salted():
    salt, digest = auth.hash_password("correct horse")

    assert auth.verify_password("correct horse", salt, digest)
    assert not auth.verify_password("wrong password", salt, digest)
    assert "correct horse" not in digest

    other_salt, other_digest = auth.hash_password("correct horse")
    assert other_salt != salt and other_digest != digest


def test_verify_password_survives_broken_salt():
    assert auth.verify_password("x", "not-hex", "00" * 32) is False


def test_generated_user_ids_are_valid():
    for _ in range(100):
        assert auth.is_valid_user_id(auth.new_user_id())


def test_user_id_normalization_and_validation():
    assert auth.normalize_user_id(" abcd-efgh jkmn ") == "ABCDEFGHJKMN"
    assert auth.normalize_user_id(None) == ""
    assert not auth.is_valid_user_id("ABCDEFGHJKLO")  # буква O исключена
    assert not auth.is_valid_user_id("ABCDEFGHJKL")  # 11 символов
    assert not auth.is_valid_user_id("abcdefghjklm")  # без нормализации регистр неверен


def test_text_and_password_validation():
    assert auth.clean_text("  Аня \t  Иванова\n", 32) == "Аня Иванова"
    assert auth.clean_text("a\x00b", 10) == "ab"
    assert auth.clean_text("x" * 33, 32) == ""
    assert auth.clean_text(None, 5) == ""

    assert auth.is_valid_password("12345678")
    assert not auth.is_valid_password("1234567")
    assert not auth.is_valid_password("x" * 129)

    assert auth.is_valid_public_key("MFkwEwYHKoZIzj0C+/==")
    assert not auth.is_valid_public_key("not base64!")
    assert not auth.is_valid_public_key("A" * 513)


def test_token_hash_hides_token():
    token = auth.new_token()

    assert auth.token_hash(token) != token
    assert len(auth.token_hash(token)) == 64
    assert auth.new_token() != token


def test_login_throttle_locks_after_repeated_failures():
    throttle = auth.LoginThrottle(max_failures=3, lock_seconds=60)

    for _ in range(3):
        throttle.register_failure("ALICE", now=100.0)

    assert throttle.is_locked("ALICE", now=130.0)
    assert not throttle.is_locked("ALICE", now=161.0)
    assert not throttle.is_locked("BOB", now=130.0)


def test_login_throttle_reset_clears_failures():
    throttle = auth.LoginThrottle(max_failures=3, lock_seconds=60)
    throttle.register_failure("ALICE", now=1.0)
    throttle.register_failure("ALICE", now=1.0)
    throttle.reset("ALICE")
    throttle.register_failure("ALICE", now=1.0)

    assert not throttle.is_locked("ALICE", now=1.0)
