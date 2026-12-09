import base64

import pytest
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from array_cipher import CipherConfig, decrypt, encrypt


def make_config(cipher, mode, padding="SF"):
    key = b"0123456789abcdef" if cipher == "AES-128" else b"lab2-custom-key"
    values = {
        "blocksize": 16,
        "cipher": cipher,
        "key": base64.b64encode(key).decode("ascii"),
        "mode": mode,
        "padding": padding,
    }
    if mode != "ECB":
        values["iv"] = base64.b64encode(b"fedcba9876543210").decode("ascii")
    return CipherConfig.from_dict(values)


@pytest.fixture
def binary_file(tmp_path):
    content = bytes(range(256)) * 4096 + b"\x00\x00"
    path = tmp_path / "over-one-megabyte.bin"
    path.write_bytes(content)
    assert path.stat().st_size >= 1024 * 1024
    return path, content


@pytest.mark.parametrize("cipher", ["VIGENERE-BIN", "AES-128"])
@pytest.mark.parametrize("mode", ["ECB", "CBC", "CFB", "OFB", "CTR"])
def test_large_binary_file_round_trip(cipher, mode, binary_file):
    path, original = binary_file
    config = make_config(cipher, mode, padding="ZERO")

    ciphertext = encrypt(path.read_bytes(), config)
    recovered = decrypt(ciphertext, config, plaintext_length=len(original))

    assert len(ciphertext) % config.blocksize == 0
    assert recovered == original


@pytest.mark.parametrize("padding", ["ZERO", "DES", "SF"])
@pytest.mark.parametrize("length", [0, 1, 15, 16, 17, 32])
def test_padding_round_trip(padding, length):
    config = make_config("VIGENERE-BIN", "CBC", padding=padding)
    original = bytes(range(length))

    ciphertext = encrypt(original, config)
    recovered = decrypt(
        ciphertext,
        config,
        plaintext_length=length if padding == "ZERO" else None,
    )

    assert recovered == original


def test_aes_128_matches_nist_ecb_vector():
    key = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
    plaintext = bytes.fromhex("00112233445566778899aabbccddeeff")
    aes = Cipher(algorithms.AES(key), modes.ECB())
    encryptor = aes.encryptor()
    expected = encryptor.update(plaintext) + encryptor.finalize()

    values = {
        "blocksize": 16,
        "cipher": "AES-128",
        "key": base64.b64encode(key).decode("ascii"),
        "mode": "ECB",
        "padding": "ZERO",
    }
    config = CipherConfig.from_dict(values)

    assert encrypt(plaintext, config) == expected


def test_zero_padding_without_length_trims_trailing_zeroes():
    config = make_config("VIGENERE-BIN", "ECB", padding="ZERO")
    original = b"data\x00"

    assert decrypt(encrypt(original, config), config) == b"data"


@pytest.mark.parametrize(
    ("values", "message"),
    [
        ({"blocksize": True}, "blocksize"),
        ({"cipher": "DES"}, "cipher"),
        ({"mode": "CBC"}, "iv"),
    ],
)
def test_invalid_config_is_rejected(values, message):
    base = {
        "blocksize": 16,
        "cipher": "VIGENERE-BIN",
        "key": base64.b64encode(b"key").decode("ascii"),
        "mode": "ECB",
        "padding": "SF",
    }
    base.update(values)

    with pytest.raises(ValueError, match=message):
        CipherConfig.from_dict(base)
