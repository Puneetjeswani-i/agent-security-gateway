"""Tests for key generation and hashing (M2 step 4)."""

from hypothesis import given
from hypothesis import strategies as st

from asg.keys import KEY_PREFIX, generate_key, hash_key


def test_key_has_prefix_and_is_long() -> None:
    key = generate_key()
    assert key.startswith(KEY_PREFIX)
    assert len(key) > 40  # 32 random bytes is about 43 characters


def test_keys_are_different_each_time() -> None:
    assert len({generate_key() for _ in range(100)}) == 100


def test_hash_is_64_hex_chars_and_not_the_key() -> None:
    h = hash_key("asg_mango123")
    assert len(h) == 64
    assert all(c in "0123456789abcdef" for c in h)
    assert "mango" not in h


def test_one_letter_changes_the_whole_hash() -> None:
    assert hash_key("asg_mango123") != hash_key("asg_mango124")


@given(st.text())
def test_same_key_always_gives_same_hash(key: str) -> None:
    assert hash_key(key) == hash_key(key)
