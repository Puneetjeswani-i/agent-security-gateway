"""API keys (M2 step 4).

The gateway gives each agent a random key once, and stores only its SHA-256 hash.
If the database leaks, the thief sees hashes, which cannot be turned back into keys.

Spring twin:
  generate_key()  ~ SecureRandom + Base64 encoder
  hash_key()      ~ MessageDigest.getInstance("SHA-256")
"""

import hashlib
import secrets

KEY_PREFIX = "asg_"  # makes a leaked key easy to spot, like "ghp_" on GitHub tokens


def generate_key() -> str:
    """A new random key, e.g. "asg_Xy3...". Show it to the owner once, then forget it."""
    return KEY_PREFIX + secrets.token_urlsafe(32)  # 32 random bytes from a secure source


def hash_key(key: str) -> str:
    """SHA-256 of the key as 64 hex characters. Same key in, same hash out, every time.

    Plain SHA-256 (not bcrypt) is fine here: the key is long and random, so there
    is nothing to guess, and the check runs on every request so it must be fast.
    """
    return hashlib.sha256(key.encode()).hexdigest()
