"""Configurable block-cipher modes for byte sequences.

This educational implementation is not intended for protecting real secrets.
In particular, the custom cipher is not cryptographically secure and these
modes do not authenticate ciphertext.
"""

from __future__ import annotations

import base64
import binascii
import json
from dataclasses import dataclass
from pathlib import Path

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes


_CIPHERS = {"AES-128", "AES-192", "AES-256", "VIGENERE-BIN"}
_MODES = {"ECB", "CBC", "CFB", "OFB", "CTR"}
_PADDINGS = {"ZERO", "DES", "SF"}
_AES_KEY_SIZES = {"AES-128": 16, "AES-192": 24, "AES-256": 32}


@dataclass(frozen=True)
class CipherConfig:
    """Validated parameters for an array-cipher operation."""

    blocksize: int
    cipher: str
    key: bytes
    mode: str
    iv: bytes | None
    padding: str

    @classmethod
    def from_dict(cls, values: dict[str, object]) -> CipherConfig:
        """Create a config from JSON-decoded values and validate the schema."""
        required = {"blocksize", "cipher", "key", "mode", "padding"}
        allowed = required | {"iv"}
        missing = required - values.keys()
        unknown = values.keys() - allowed
        if missing:
            raise ValueError(f"missing configuration properties: {sorted(missing)}")
        if unknown:
            raise ValueError(f"unknown configuration properties: {sorted(unknown)}")

        blocksize = values["blocksize"]
        if type(blocksize) is not int or not 1 <= blocksize <= 64:
            raise ValueError("blocksize must be an integer from 1 through 64")

        cipher = values["cipher"]
        if not isinstance(cipher, str) or cipher not in _CIPHERS:
            raise ValueError(f"cipher must be one of {sorted(_CIPHERS)}")

        mode = values["mode"]
        if not isinstance(mode, str) or mode not in _MODES:
            raise ValueError(f"mode must be one of {sorted(_MODES)}")

        padding = values["padding"]
        if not isinstance(padding, str) or padding not in _PADDINGS:
            raise ValueError(f"padding must be one of {sorted(_PADDINGS)}")

        key_value = values["key"]
        if not isinstance(key_value, str):
            raise ValueError("key must be a Base64-encoded string")
        key = _decode_base64(key_value, "key")
        if not key:
            raise ValueError("key must not be empty")

        iv_value = values.get("iv")
        if mode == "ECB":
            if "iv" in values:
                raise ValueError("iv must be omitted for ECB mode")
            iv = None
        else:
            if not isinstance(iv_value, str):
                raise ValueError(f"iv is required for {mode} mode")
            iv = _decode_base64(iv_value, "iv")
            if len(iv) != blocksize:
                raise ValueError(f"iv must be exactly {blocksize} bytes")

        if cipher.startswith("AES-"):
            if blocksize != 16:
                raise ValueError("AES uses a 16-byte blocksize")
            expected_key_size = _AES_KEY_SIZES[cipher]
            if len(key) != expected_key_size:
                raise ValueError(
                    f"{cipher} requires a {expected_key_size}-byte key"
                )

        return cls(blocksize, cipher, key, mode, iv, padding)

    @classmethod
    def from_file(cls, path: str | Path) -> CipherConfig:
        """Load and validate a JSON configuration file."""
        with Path(path).open("r", encoding="utf-8") as config_file:
            values = json.load(config_file)
        if not isinstance(values, dict):
            raise ValueError("configuration must be a JSON object")
        return cls.from_dict(values)


def _decode_base64(value: str, name: str) -> bytes:
    try:
        return base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError) as error:
        raise ValueError(f"{name} must be valid Base64") from error


class _BlockCipher:
    """Expose one-block encryption and decryption for the selected cipher."""

    def __init__(self, config: CipherConfig) -> None:
        self.config = config
        self._encryptor = None
        self._decryptor = None
        if config.cipher.startswith("AES-"):
            aes = Cipher(algorithms.AES(config.key), modes.ECB())
            self._encryptor = aes.encryptor()
            self._decryptor = aes.decryptor()

    def encrypt(self, block: bytes) -> bytes:
        if self.config.cipher == "VIGENERE-BIN":
            key = self.config.key
            return bytes(value ^ key[index % len(key)]
                         for index, value in enumerate(block))
        if self._encryptor is None:
            raise RuntimeError("AES encryptor is unavailable")
        return self._encryptor.update(block)

    def decrypt(self, block: bytes) -> bytes:
        if self.config.cipher == "VIGENERE-BIN":
            return self.encrypt(block)
        if self._decryptor is None:
            raise RuntimeError("AES decryptor is unavailable")
        return self._decryptor.update(block)

    def finalize(self) -> None:
        if self._encryptor is not None:
            self._encryptor.finalize()
        if self._decryptor is not None:
            self._decryptor.finalize()


def _xor(left: bytes, right: bytes) -> bytes:
    return bytes(a ^ b for a, b in zip(left, right))


def _pad(data: bytes, blocksize: int, scheme: str) -> bytes:
    remainder = len(data) % blocksize
    if scheme == "ZERO":
        amount = (-len(data)) % blocksize
        return data + bytes(amount)
    if scheme == "DES":
        amount = blocksize - remainder
        return data + b"\x80" + bytes(amount - 1)

    amount = blocksize - remainder
    return data + bytes([amount]) * amount


def _unpad(
    data: bytes, scheme: str, plaintext_length: int | None, blocksize: int
) -> bytes:
    if scheme == "ZERO":
        if plaintext_length is not None:
            if not 0 <= plaintext_length <= len(data):
                raise ValueError("plaintext_length is outside the decrypted data")
            if len(data) - plaintext_length >= blocksize:
                raise ValueError("plaintext_length is inconsistent with ZERO padding")
            if any(data[plaintext_length:]):
                raise ValueError("data after plaintext_length is not zero padding")
            return data[:plaintext_length]
        return data.rstrip(b"\x00")

    if not data:
        raise ValueError("padded ciphertext decrypted to an empty value")
    if scheme == "DES":
        marker = data.rfind(b"\x80")
        if marker < len(data) - blocksize or any(data[marker + 1:]):
            raise ValueError("invalid DES padding")
        return data[:marker]

    amount = data[-1]
    if (
        amount == 0
        or amount > blocksize
        or data[-amount:] != bytes([amount]) * amount
    ):
        raise ValueError("invalid SF padding")
    return data[:-amount]


def _transform_blocks(
    data: bytes, config: CipherConfig, decrypting: bool
) -> bytes:
    if len(data) % config.blocksize:
        raise ValueError("input length must be a multiple of blocksize")

    cipher = _BlockCipher(config)
    blocksize = config.blocksize
    result = bytearray()
    feedback = config.iv
    counter = int.from_bytes(config.iv, "big") if config.iv is not None else 0
    max_counter = (1 << (blocksize * 8)) - 1

    try:
        for offset in range(0, len(data), blocksize):
            block = data[offset:offset + blocksize]
            mode = config.mode

            if mode == "ECB":
                transformed = cipher.decrypt(block) if decrypting else cipher.encrypt(block)
            elif mode == "CBC":
                if feedback is None:
                    raise RuntimeError("CBC mode requires an IV")
                if decrypting:
                    transformed = _xor(cipher.decrypt(block), feedback)
                    feedback = block
                else:
                    transformed = cipher.encrypt(_xor(block, feedback))
                    feedback = transformed
            elif mode == "CFB":
                if feedback is None:
                    raise RuntimeError("CFB mode requires an IV")
                mask = cipher.encrypt(feedback)
                transformed = _xor(block, mask)
                feedback = block if decrypting else transformed
            elif mode == "OFB":
                if feedback is None:
                    raise RuntimeError("OFB mode requires an IV")
                feedback = cipher.encrypt(feedback)
                transformed = _xor(block, feedback)
            else:
                counter_block = counter.to_bytes(blocksize, "big")
                transformed = _xor(block, cipher.encrypt(counter_block))
                if offset + blocksize < len(data) and counter == max_counter:
                    raise ValueError("CTR counter would wrap")
                counter += 1

            result.extend(transformed)
    finally:
        cipher.finalize()
    return bytes(result)


def encrypt(data: bytes, config: CipherConfig) -> bytes:
    """Encrypt bytes using the configured block cipher mode and padding."""
    if not isinstance(data, bytes):
        raise TypeError("data must be bytes")
    padded = _pad(data, config.blocksize, config.padding)
    return _transform_blocks(padded, config, decrypting=False)


def decrypt(
    data: bytes, config: CipherConfig, *, plaintext_length: int | None = None
) -> bytes:
    """Decrypt bytes; supply plaintext_length to disambiguate ZERO padding."""
    if not isinstance(data, bytes):
        raise TypeError("data must be bytes")
    if plaintext_length is not None and config.padding != "ZERO":
        raise ValueError("plaintext_length is only used with ZERO padding")
    if plaintext_length is not None and (
        type(plaintext_length) is not int or plaintext_length < 0
    ):
        raise ValueError("plaintext_length must be a non-negative integer")
    padded = _transform_blocks(data, config, decrypting=True)
    return _unpad(padded, config.padding, plaintext_length, config.blocksize)
