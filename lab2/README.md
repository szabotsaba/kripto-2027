# Általános tömbtitkosító

Python 3.12+ modul bájtsorozatok ECB, CBC, CFB, OFB és CTR módban történő
kódolásához és dekódolásához. Az `AES-128`, `AES-192` és `AES-256` algoritmust
a `cryptography` csomag biztosítja; a saját `VIGENERE-BIN` algoritmus egy
ismétlődő kulccsal végzett XOR-transzformáció.

## Telepítés és tesztelés

```sh
python -m pip install -r requirements.txt
python -m pytest -v
```

A parametrizált fájltesztek mind az öt módot legalább 1 MiB bináris adattal
próbálják ki a két implementált algoritmussal (10 külön kombináció).

## Konfiguráció és használat

A példa konfiguráció a [`cipher_config.json`](cipher_config.json), a JSON
Schema pedig a [`cipher_config.schema.json`](cipher_config.schema.json).
Az AES blokk- és IV-mérete 16 bájt, kulcshossza algoritmustól függően 16, 24
vagy 32 bájt. A `VIGENERE-BIN` a megadott, 1–64 bájtos blokkméretet használja.
Az IV CBC, CFB, OFB és CTR módhoz kötelező, ECB-hez nem adható meg.

```python
from array_cipher import CipherConfig, decrypt, encrypt

config = CipherConfig.from_file("cipher_config.json")
ciphertext = encrypt(b"binary data", config)
plaintext = decrypt(ciphertext, config)
```

Parancssori fájlművelet:

```sh
python cli.py encrypt --config cipher_config.json --input input.bin --output encrypted.bin
python cli.py decrypt --config cipher_config.json --input encrypted.bin --output output.bin
```

ZERO padding esetén a záró nulla bájtok nem különböztethetők meg a
kitöltéstől. A veszteségmentes visszaállításhoz a dekódoláskor add meg az
eredeti bájthosszt (`decrypt(..., plaintext_length=...)` vagy
`--plaintext-length`). Enélkül a dekódoló az összes záró nulla bájtot levágja.
DES padding `0x80` bájtot, majd nullákat ad hozzá; SF padding az SF-féle
`n` darab `n` értékű bájtot használja. Az összes mód azonos padding-szabályt
használ, így a CFB/OFB/CTR is teljes blokkokon dolgozik.

## Biztonsági megjegyzés

Ez oktatási célú feladatmegoldás, nem hitelesített titkosítási rendszer.
A VIGENERE-BIN nem biztonságos, a módok pedig önmagukban nem észlelik a
ciphertext módosítását. Éles adatvédelemhez hitelesített módot (például
AES-GCM-et) és egyedi, megfelelően kezelt nonce-ot használj. A mellékelt
konfigurációban szereplő kulcs és IV kizárólag demonstrációs érték.
