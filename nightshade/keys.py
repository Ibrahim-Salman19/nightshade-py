"""Key handling: generation, validation and the public commitment."""

from __future__ import annotations

import hashlib
import hmac
import secrets
import unicodedata

# HMAC-SHA256 replaces a key longer than its 64-byte block with sha256(key).
# That digest is exactly the public commitment, so publishing the commitment of
# a longer key would hand out a working key. Such keys are refused for marking.
MAX_KEY_BYTES = 64
RECOMMENDED_KEY_CHARS = 20


class InvalidKey(ValueError):
    """The key cannot be used."""


def generate_key() -> str:
    """A random 256-bit key. It never starts with ``-``, which a command line
    would take for an option."""
    while (key := secrets.token_urlsafe(32)).startswith("-"):
        pass
    return key


def key_bytes(key: str) -> bytes:
    if not isinstance(key, str) or not key:
        raise InvalidKey("the key must be a non-empty string")
    try:
        return key.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise InvalidKey("the key is not valid Unicode text") from exc


def marking_key_bytes(key: str) -> bytes:
    """Like key_bytes, but also refuses keys whose commitment would leak them."""
    raw = key_bytes(key)
    if len(raw) > MAX_KEY_BYTES:
        raise InvalidKey(
            f"the key is longer than {MAX_KEY_BYTES} bytes; HMAC would reduce it to "
            "sha256(key), which is the public commitment. Use a shorter key."
        )
    return raw


def commitment(key: str) -> str:
    """sha256(key): publish it when you mark code to show which key you held."""
    return hashlib.sha256(marking_key_bytes(key)).hexdigest()


def recipient_key(master: str, recipient: str) -> str:
    """The key for one recipient's copy, derived from your master key.

    It says nothing about the master key or about any other recipient's key, so
    one of them can be shown as proof without giving the rest away.
    """
    name = unicodedata.normalize("NFC", recipient.strip())
    if not name:
        raise InvalidKey("the recipient's name is empty")
    label = "recipient|" + name
    return hmac.new(marking_key_bytes(master), label.encode("utf-8"), hashlib.sha256).hexdigest()


def is_weak(key: str) -> bool:
    """True if a published commitment could plausibly be brute-forced."""
    return len(key) < RECOMMENDED_KEY_CHARS or len(set(key)) < 8
