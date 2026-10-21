#!/usr/bin/env python3 -tt
"""
File: crypto.py
---------------
Assignment 1: Cryptography
Course: CS 41
Name: Szabo Csaba
ID: scim2301

Replace this with a description of the program.
"""
import utils


def _validate_sequence(message, name):
    if not isinstance(message, (str, bytes, bytearray)):
        raise TypeError("{} must be str, bytes, or bytearray".format(name))


def _shift_ascii_letter(value, shift):
    if ord('A') <= value <= ord('Z'):
        return (value - ord('A') + shift) % 26 + ord('A')
    if ord('a') <= value <= ord('z'):
        return (value - ord('a') + shift) % 26 + ord('a')
    return value


def _join_chunks(chunks, sequence):
    if isinstance(sequence, str):
        return ''.join(chunks)
    if isinstance(sequence, bytearray):
        return bytearray().join(chunks)
    return b''.join(chunks)


# Caesar Cipher

def encrypt_caesar(plaintext):
    """Encrypt plaintext using a Caesar cipher.

    Shift ASCII letters by three places, preserving case and other data.
    Accept bytes-like values so this cipher also works on binary files.
    """
    _validate_sequence(plaintext, "plaintext")
    values = map(ord, plaintext) if isinstance(plaintext, str) else plaintext
    shifted = (_shift_ascii_letter(value, 3) for value in values)
    if isinstance(plaintext, str):
        return ''.join(map(chr, shifted))
    return type(plaintext)(shifted)


def decrypt_caesar(ciphertext):
    """Decrypt a ciphertext using a Caesar cipher.

    Reverse the three-place ASCII letter shift used by encrypt_caesar.
    """
    _validate_sequence(ciphertext, "ciphertext")
    values = map(ord, ciphertext) if isinstance(ciphertext, str) else ciphertext
    shifted = (_shift_ascii_letter(value, -3) for value in values)
    if isinstance(ciphertext, str):
        return ''.join(map(chr, shifted))
    return type(ciphertext)(shifted)


# Vigenere Cipher

def encrypt_vigenere(plaintext, keyword):
    """Encrypt plaintext using a Vigenere cipher with a keyword.

    Preserve non-ASCII-letter characters without advancing the key, and
    preserve the case of ASCII letters. Nonletters in the keyword are ignored.
    """
    return _transform_vigenere(plaintext, keyword, 1)


def decrypt_vigenere(ciphertext, keyword):
    """Decrypt ciphertext using a Vigenere cipher with a keyword.

    Preserve non-ASCII-letter characters without advancing the key, and
    preserve the case of ASCII letters. Nonletters in the keyword are ignored.
    """
    return _transform_vigenere(ciphertext, keyword, -1)


def _transform_vigenere(message, keyword, direction):
    _validate_sequence(message, "message")
    if not isinstance(keyword, str):
        raise TypeError("keyword must be str")
    key = [ord(char) - ord('A') for char in keyword.upper()
           if 'A' <= char <= 'Z']
    if not key:
        raise ValueError("keyword must contain at least one ASCII letter")

    values = map(ord, message) if isinstance(message, str) else message
    transformed = []
    key_index = 0
    for value in values:
        if ord('A') <= value <= ord('Z'):
            shifted = (value - ord('A') + direction * key[key_index % len(key)]) % 26
            transformed.append(shifted + ord('A'))
            key_index += 1
        elif ord('a') <= value <= ord('z'):
            shifted = (value - ord('a') + direction * key[key_index % len(key)]) % 26
            transformed.append(shifted + ord('a'))
            key_index += 1
        else:
            transformed.append(value)
    if isinstance(message, str):
        return ''.join(map(chr, transformed))
    return type(message)(transformed)


# Scytale Cipher

def encrypt_scytale(plaintext, circumference):
    """Encrypt plaintext using a scytale with the given circumference."""
    _validate_sequence(plaintext, "plaintext")
    if not isinstance(circumference, int) or isinstance(circumference, bool):
        raise TypeError("circumference must be an integer")
    if circumference <= 0:
        raise ValueError("circumference must be positive")
    circumference = min(circumference, max(1, len(plaintext)))

    return _join_chunks(
        [plaintext[row::circumference] for row in range(circumference)],
        plaintext)


def decrypt_scytale(ciphertext, circumference):
    """Decrypt ciphertext using a scytale with the given circumference."""
    _validate_sequence(ciphertext, "ciphertext")
    if not isinstance(circumference, int) or isinstance(circumference, bool):
        raise TypeError("circumference must be an integer")
    if circumference <= 0:
        raise ValueError("circumference must be positive")
    circumference = min(circumference, max(1, len(ciphertext)))

    plaintext = [None] * len(ciphertext)
    offset = 0
    for row in range(circumference):
        row_length = len(range(row, len(ciphertext), circumference))
        for column, char in enumerate(ciphertext[offset:offset + row_length]):
            plaintext[row + column * circumference] = char
        offset += row_length

    if isinstance(ciphertext, str):
        return ''.join(plaintext)
    return type(ciphertext)(plaintext)


# Railfence Cipher

def _railfence_pattern(message_length, num_rails):
    """Return the rail index for each character in a railfence message."""
    if not isinstance(num_rails, int) or isinstance(num_rails, bool):
        raise TypeError("num_rails must be an integer")
    if num_rails <= 0:
        raise ValueError("num_rails must be positive")
    if num_rails == 1:
        return [0] * message_length

    pattern = []
    rail = 0
    direction = 1
    for _ in range(message_length):
        pattern.append(rail)
        if rail == 0:
            direction = 1
        elif rail == num_rails - 1:
            direction = -1
        rail += direction

    return pattern


def encrypt_railfence(plaintext, num_rails):
    """Encrypt plaintext by writing it diagonally across the given rails."""
    _validate_sequence(plaintext, "plaintext")
    pattern = _railfence_pattern(len(plaintext), num_rails)
    rails = [[] for _ in range(max(pattern, default=0) + 1)]
    for char, rail in zip(plaintext, pattern):
        rails[rail].append(char)
    if isinstance(plaintext, str):
        return ''.join(''.join(rail) for rail in rails)
    return type(plaintext)(char for rail in rails for char in rail)


def decrypt_railfence(ciphertext, num_rails):
    """Decrypt a railfence ciphertext using the given number of rails."""
    _validate_sequence(ciphertext, "ciphertext")
    pattern = _railfence_pattern(len(ciphertext), num_rails)
    rail_count = max(pattern, default=0) + 1
    rail_lengths = [0] * rail_count
    for rail in pattern:
        rail_lengths[rail] += 1

    rails = []
    offset = 0
    for rail_length in rail_lengths:
        rails.append(ciphertext[offset:offset + rail_length])
        offset += rail_length

    rail_positions = [0] * rail_count
    plaintext = []
    for rail in pattern:
        plaintext.append(rails[rail][rail_positions[rail]])
        rail_positions[rail] += 1

    if isinstance(ciphertext, str):
        return ''.join(plaintext)
    return type(ciphertext)(plaintext)


# Merkle-Hellman Knapsack Cryptosystem

def generate_private_key(n=8):
    """Generate a private key for use in the Merkle-Hellman Knapsack Cryptosystem.

    Following the instructions in the handout, construct the private key components
    of the MH Cryptosystem. This consistutes 3 tasks:

    1. Build a superincreasing sequence `w` of length n
        (Note: you can check if a sequence is superincreasing with `utils.is_superincreasing(seq)`)
    2. Choose some integer `q` greater than the sum of all elements in `w`
    3. Discover an integer `r` between 2 and q that is coprime to `q` (you can use utils.coprime)

    You'll need to use the random module for this function, which has been imported already

    Somehow, you'll have to return all of these values out of this function! Can we do that in Python?!

    @param n bitsize of message to send (default 8)
    @type n int

    @return 3-tuple `(w, q, r)`, with `w` a n-tuple, and q and r ints.
    """
    raise NotImplementedError  # Your implementation here

def create_public_key(private_key):
    """Create a public key corresponding to the given private key.

    To accomplish this, you only need to build and return `beta` as described in the handout.

        beta = (b_1, b_2, ..., b_n) where b_i = r × w_i mod q

    Hint: this can be written in one line using a list comprehension

    @param private_key The private key
    @type private_key 3-tuple `(w, q, r)`, with `w` a n-tuple, and q and r ints.

    @return n-tuple public key
    """
    raise NotImplementedError  # Your implementation here


def encrypt_mh(message, public_key):
    """Encrypt an outgoing message using a public key.

    1. Separate the message into chunks the size of the public key (in our case, fixed at 8)
    2. For each byte, determine the 8 bits (the `a_i`s) using `utils.byte_to_bits`
    3. Encrypt the 8 message bits by computing
         c = sum of a_i * b_i for i = 1 to n
    4. Return a list of the encrypted ciphertexts for each chunk in the message

    Hint: think about using `zip` at some point

    @param message The message to be encrypted
    @type message bytes
    @param public_key The public key of the desired recipient
    @type public_key n-tuple of ints

    @return list of ints representing encrypted bytes
    """
    raise NotImplementedError  # Your implementation here

def decrypt_mh(message, private_key):
    """Decrypt an incoming message using a private key

    1. Extract w, q, and r from the private key
    2. Compute s, the modular inverse of r mod q, using the
        Extended Euclidean algorithm (implemented at `utils.modinv(r, q)`)
    3. For each byte-sized chunk, compute
         c' = cs (mod q)
    4. Solve the superincreasing subset sum using c' and w to recover the original byte
    5. Reconsitite the encrypted bytes to get the original message back

    @param message Encrypted message chunks
    @type message list of ints
    @param private_key The private key of the recipient
    @type private_key 3-tuple of w, q, and r

    @return bytearray or str of decrypted characters
    """
    raise NotImplementedError  # Your implementation here
