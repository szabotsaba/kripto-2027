"""Command-line file encryption and decryption."""

import argparse
from pathlib import Path

from array_cipher import CipherConfig, decrypt, encrypt


def main() -> None:
    parser = argparse.ArgumentParser(description="Encrypt or decrypt a binary file.")
    parser.add_argument("operation", choices=("encrypt", "decrypt"))
    parser.add_argument("--config", default="cipher_config.json")
    parser.add_argument("--input", required=True, dest="input_path")
    parser.add_argument("--output", required=True, dest="output_path")
    parser.add_argument(
        "--plaintext-length",
        type=int,
        help="original byte length (recommended for ZERO padding)",
    )
    args = parser.parse_args()

    config = CipherConfig.from_file(args.config)
    input_data = Path(args.input_path).read_bytes()
    if args.operation == "encrypt":
        output_data = encrypt(input_data, config)
    else:
        output_data = decrypt(
            input_data, config, plaintext_length=args.plaintext_length
        )
    Path(args.output_path).write_bytes(output_data)


if __name__ == "__main__":
    main()
