import contextlib
import io
import runpy
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from crypto import (decrypt_caesar, decrypt_railfence, decrypt_scytale,
                    decrypt_vigenere, encrypt_caesar, encrypt_railfence,
                    encrypt_scytale, encrypt_vigenere)


class CryptoInputTests(unittest.TestCase):
    def test_caesar_preserves_case_and_nonletters(self):
        self.assertEqual(encrypt_caesar("Hello, World!"), "Khoor, Zruog!")
        self.assertEqual(decrypt_caesar("Khoor, Zruog!"), "Hello, World!")
        self.assertEqual(encrypt_caesar(""), "")

    def test_caesar_encrypts_arbitrary_bytes(self):
        plaintext = bytes(range(256))
        ciphertext = encrypt_caesar(plaintext)
        self.assertEqual(decrypt_caesar(ciphertext), plaintext)
        self.assertIsInstance(encrypt_caesar(bytearray(b"Ab\x00")), bytearray)

    def test_caesar_console_reads_and_writes_binary_files(self):
        console = runpy.run_path(
            str(Path(__file__).parents[1] / "crypto-console.py"))
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "source.bin"
            destination = Path(directory) / "encrypted.bin"
            plaintext = bytes(range(256))
            source.write_bytes(plaintext)
            answers = iter(("E", "F", str(source), "F", str(destination)))
            with patch("builtins.input", side_effect=answers), \
                    contextlib.redirect_stdout(io.StringIO()):
                console["run_caesar"]()
            self.assertEqual(destination.read_bytes(), encrypt_caesar(plaintext))

    def test_scytale_console_encrypts_from_menu(self):
        console = runpy.run_path(
            str(Path(__file__).parents[1] / "crypto-console.py"))
        answers = iter(("S", "E", "S", "IAMHURTVERYBADLYHELP", "5", "S"))
        output = io.StringIO()
        with patch("builtins.input", side_effect=answers), \
                contextlib.redirect_stdout(output):
            console["run_suite"]()
        self.assertIn("IRYYATBHMVAEHEDLURLP", output.getvalue())

    def test_railfence_console_encrypts_from_menu(self):
        console = runpy.run_path(
            str(Path(__file__).parents[1] / "crypto-console.py"))
        answers = iter(("R", "E", "S", "WEAREDISCOVEREDFLEEATONCE", "3", "S"))
        output = io.StringIO()
        with patch("builtins.input", side_effect=answers), \
                contextlib.redirect_stdout(output):
            console["run_suite"]()
        self.assertIn("WECRLTEERDSOEEFEAOCAIVDEN", output.getvalue())

    def test_caesar_rejects_unsupported_input_type(self):
        with self.assertRaises(TypeError):
            encrypt_caesar(42)

    def test_existing_caesar_vectors(self):
        vector_file = Path(__file__).with_name("caesar-tests.txt")
        for line in vector_file.read_text().splitlines():
            plaintext, ciphertext = line.split("\t")
            with self.subTest(plaintext=plaintext):
                self.assertEqual(encrypt_caesar(plaintext), ciphertext)
                self.assertEqual(decrypt_caesar(ciphertext), plaintext)

    def test_vigenere_preserves_punctuation_and_case(self):
        ciphertext = encrypt_vigenere("Attack, at dawn!", "Lemon")
        self.assertEqual(ciphertext, "Lxfopv, ef rnhr!")
        self.assertEqual(decrypt_vigenere(ciphertext, "Lemon"),
                         "Attack, at dawn!")

    def test_vigenere_encrypts_arbitrary_bytes(self):
        plaintext = bytes(range(256))
        ciphertext = encrypt_vigenere(plaintext, "KEY")
        self.assertEqual(decrypt_vigenere(ciphertext, "KEY"), plaintext)
        self.assertEqual(encrypt_vigenere(b"Az \x00\xff", "KEY"),
                         b"Kd \x00\xff")
        self.assertIsInstance(encrypt_vigenere(bytearray(b"Ab\x00"), "KEY"),
                              bytearray)

    def test_vigenere_validates_keyword(self):
        for keyword in ("", "123 !"):
            with self.subTest(keyword=keyword):
                with self.assertRaises(ValueError):
                    encrypt_vigenere("MESSAGE", keyword)
        with self.assertRaises(TypeError):
            decrypt_vigenere("MESSAGE", None)
        with self.assertRaises(TypeError):
            encrypt_vigenere(42, "KEY")

    def test_existing_vigenere_vectors(self):
        vector_file = Path(__file__).with_name("vigenere-tests.txt")
        for line in vector_file.read_text().splitlines():
            plaintext, keyword, ciphertext = line.split("\t")
            with self.subTest(plaintext=plaintext, keyword=keyword):
                self.assertEqual(encrypt_vigenere(plaintext, keyword),
                                 ciphertext)
                self.assertEqual(decrypt_vigenere(ciphertext, keyword),
                                 plaintext)

    def test_scytale_round_trips_text_and_bytes(self):
        self.assertEqual(decrypt_scytale(encrypt_scytale("HELLO!", 4), 4),
                         "HELLO!")
        plaintext = bytes(range(16))
        self.assertEqual(decrypt_scytale(encrypt_scytale(plaintext, 5), 5),
                         plaintext)
        self.assertEqual(encrypt_scytale("", 3), "")
        self.assertEqual(encrypt_scytale("abc", 10**8), "abc")

    def test_scytale_validates_parameters(self):
        with self.assertRaises(ValueError):
            encrypt_scytale("HELLO", 0)
        with self.assertRaises(TypeError):
            decrypt_scytale("HELLO", 2.5)
        with self.assertRaises(TypeError):
            encrypt_scytale(42, 3)

    def test_railfence_round_trips_text_and_bytes(self):
        plaintext = "WEAREDISCOVEREDFLEEATONCE"
        ciphertext = encrypt_railfence(plaintext, 3)
        self.assertEqual(ciphertext, "WECRLTEERDSOEEFEAOCAIVDEN")
        self.assertEqual(decrypt_railfence(ciphertext, 3), plaintext)
        binary = bytes(range(256))
        self.assertEqual(decrypt_railfence(encrypt_railfence(binary, 7), 7),
                         binary)
        self.assertEqual(encrypt_railfence(b"", 3), b"")
        self.assertEqual(encrypt_railfence("abc", 10**8), "abc")

    def test_railfence_validates_parameters(self):
        with self.assertRaises(ValueError):
            encrypt_railfence("HELLO", 0)
        with self.assertRaises(TypeError):
            decrypt_railfence("HELLO", 1.5)
        with self.assertRaises(TypeError):
            encrypt_railfence(42, 3)


if __name__ == "__main__":
    unittest.main()
