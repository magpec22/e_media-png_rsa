#!/usr/bin/env python3
"""
Warstwa PNG: szyfrowanie wyłącznie masy bitowej obrazu (pikseli) algorytmem RSA.

Najważniejsze decyzje projektowe (do uzasadnienia na obronie):

1. Co jest "masą bitową"?  W PNG dane obrazu leżą w chunkach IDAT jako
   sPNGowany (Deflate) strumień przefiltrowanych skanlinii. Prawdziwą treścią
   obrazu są zdekompresowane i odfiltrowane próbki pikseli. Dlatego:
        odczyt pikseli -> szyfrowanie próbek -> ponowne złożenie obrazu PNG.

2. Plik wynikowy musi się otwierać.  RSA POWIĘKSZA blok (block_in bajtów ->
   block_in+1 bajtów). Gdybyśmy wpisali pełny szyfrogram jako piksele, obraz
   musiałby zmienić rozmiar (zmiana IHDR). Aby NIE ruszać nagłówka i zachować
   te same wymiary, dzielimy każdy blok szyfrogramu na:
        * `widoczne`  = młodsze `channels` bajtów  -> trafiają do pikseli PNG,
        * `nadmiar`   = starsze (block_in+1-channels) bajtów -> plik poboczny .ovf.
   Dzięki temu zaszyfrowany PNG ma identyczne wymiary i metadane, otwiera się w
   każdej przeglądarce, a pełny szyfrogram (do deszyfracji) odtwarzamy z pliku
   .ovf. Plik .ovf pełni rolę materiału pomocniczego, podobnie jak wektor IV.

3. Metadane.  Krytyczne chunki (IHDR) zostają nietknięte. Tekstowe/pomiarowe
   chunki ancillary (tEXt, tIME, pHYs, gAMA, ...) są PRZEPISYWANE 1:1, więc
   metadane pliku są zachowane. (Można je też świadomie usunąć — to nawiązuje
   do anonimizacji z projektu 1.)
"""

from __future__ import annotations
import struct
import zlib
import json
import base64
import os

from PIL import Image

import rsa_cipher as rsa
from png_analyzer import PNGFile, PNG_SIGNATURE

# tryb PIL -> (color_type PNG, liczba kanałów)
_MODE_INFO = {
    "L":    (0, 1),
    "LA":   (4, 2),
    "RGB":  (2, 3),
    "RGBA": (6, 4),
}

# chunki ancillary, które przepisujemy, aby zachować metadane
_META_CHUNKS = {"tEXt", "iTXt", "zTXt", "tIME", "pHYs", "gAMA", "cHRM", "sRGB"}


# ─────────────────────────────────────────────────────────────────────────────
# Wczytywanie / zapisywanie pikseli
# ─────────────────────────────────────────────────────────────────────────────

def load_image_samples(path: str):
    """Zwraca (samples, W, H, channels, color_type, pil_mode)."""
    img = Image.open(path)
    if img.mode not in _MODE_INFO:
        img = img.convert("RGB")          # palety / inne tryby -> RGB
    color_type, channels = _MODE_INFO[img.mode]
    samples = img.tobytes()               # próbki w kolejności wierszami, kanały przeplecione
    W, H = img.size
    return samples, W, H, channels, color_type, img.mode


def _chunk(ctype: bytes, data: bytes) -> bytes:
    crc = zlib.crc32(ctype + data) & 0xFFFFFFFF
    return struct.pack(">I", len(data)) + ctype + data + struct.pack(">I", crc)


def write_png(path: str, W: int, H: int, color_type: int, channels: int,
              samples: bytes, ancillary: list | None = None):
    """Składa poprawny plik PNG: IHDR + (metadane) + IDAT(filtr 0) + IEND."""
    assert len(samples) == W * H * channels, "rozmiar próbek != W*H*channels"

    ihdr = struct.pack(">IIBBBBB", W, H, 8, color_type, 0, 0, 0)

    # każdy wiersz poprzedzony bajtem filtra 0 (None)
    stride = W * channels
    rows = bytearray()
    for y in range(H):
        rows.append(0)
        rows += samples[y * stride:(y + 1) * stride]
    idat = zlib.compress(bytes(rows), level=6)

    out = bytearray(PNG_SIGNATURE)
    out += _chunk(b"IHDR", ihdr)
    for ctype, cdata in (ancillary or []):
        out += _chunk(ctype, cdata)
    out += _chunk(b"IDAT", idat)
    out += _chunk(b"IEND", b"")

    with open(path, "wb") as f:
        f.write(out)


def _collect_metadata(path: str) -> list:
    """Zbiera chunki metadanych z oryginału (do przepisania)."""
    png = PNGFile(path)
    meta = []
    for c in png.ancillary_chunks:
        if c.type_str in _META_CHUNKS:
            meta.append((c.chunk_type, c.data))
    return meta


# ─────────────────────────────────────────────────────────────────────────────
# Szyfrowanie / deszyfracja całego pliku PNG (na poziomie pikseli)
# ─────────────────────────────────────────────────────────────────────────────

def encrypt_png(in_path: str, out_path: str, key: dict,
                mode: str = "ECB", block_in: int | None = None,
                keep_metadata: bool = True) -> dict:
    """
    Szyfruje piksele obrazu i zapisuje:
        out_path             – zaszyfrowany PNG (te same wymiary, otwieralny),
        out_path + '.params.json' – parametry potrzebne do deszyfracji,
        out_path + '.ovf'    – starsze bajty szyfrogramu (ekspansja RSA).
    """
    samples, W, H, channels, color_type, pil_mode = load_image_samples(in_path)
    if block_in is None:
        block_in = channels                       # jeden piksel = jeden blok

    cb = rsa.cipher_block_bytes(key["n"])         # bajtów na blok szyfrogramu
    overflow_per_block = cb - channels            # starsze bajty trafiające do .ovf
    if overflow_per_block < 0:
        raise ValueError("Moduł zbyt mały dla tej liczby kanałów")

    iv = None
    if mode.upper() == "ECB":
        cipher = rsa.encrypt_ecb(samples, key, block_in)
    elif mode.upper() == "CBC":
        iv = rsa.random_iv(block_in)
        cipher = rsa.encrypt_cbc(samples, key, block_in, iv)
    else:
        raise ValueError("mode musi być 'ECB' albo 'CBC'")

    # Rozdział każdego bloku cb-bajtowego na część widoczną (młodsze) i nadmiar (starsze)
    nblocks = len(cipher) // cb
    visible = bytearray()
    overflow = bytearray()
    for i in range(nblocks):
        blk = cipher[i * cb:(i + 1) * cb]
        overflow += blk[:overflow_per_block]
        visible += blk[overflow_per_block:]       # młodsze `channels` bajtów

    # część widoczna ma dokładnie W*H*channels bajtów (block_in==channels) -> piksele
    if len(visible) != W * H * channels:
        # przy block_in != channels dopinamy/przycinamy do siatki pikseli
        target = W * H * channels
        visible = (bytes(visible) + b"\x00" * target)[:target]

    ancillary = _collect_metadata(in_path) if keep_metadata else []
    write_png(out_path, W, H, color_type, channels, bytes(visible), ancillary)

    with open(out_path + ".ovf", "wb") as f:
        f.write(bytes(overflow))

    params = {
        "mode":        mode.upper(),
        "block_in":    block_in,
        "cipher_block_bytes": cb,
        "overflow_per_block": overflow_per_block,
        "orig_len":    len(samples),
        "nblocks":     nblocks,
        "width":       W,
        "height":      H,
        "channels":    channels,
        "color_type":  color_type,
        "pil_mode":    pil_mode,
        "iv":          base64.b64encode(iv).decode() if iv else None,
        "n_bits":      key["bits"],
    }
    with open(out_path + ".params.json", "w") as f:
        json.dump(params, f, indent=2)
    return params


def decrypt_png(enc_path: str, out_path: str, key: dict) -> dict:
    """Odtwarza oryginalny obraz z zaszyfrowanego PNG + .params.json + .ovf."""
    with open(enc_path + ".params.json") as f:
        p = json.load(f)

    cb       = p["cipher_block_bytes"]
    opb      = p["overflow_per_block"]
    channels = p["channels"]
    block_in = p["block_in"]
    nblocks  = p["nblocks"]

    # część widoczna z pikseli zaszyfrowanego PNG
    img = Image.open(enc_path)
    visible = img.tobytes()
    with open(enc_path + ".ovf", "rb") as f:
        overflow = f.read()

    vis_per_block = cb - opb
    cipher = bytearray()
    for i in range(nblocks):
        cipher += overflow[i * opb:(i + 1) * opb]
        cipher += visible[i * vis_per_block:(i + 1) * vis_per_block]

    if p["mode"] == "ECB":
        samples = rsa.decrypt_ecb(bytes(cipher), key, block_in, p["orig_len"])
    else:
        iv = base64.b64decode(p["iv"])
        samples = rsa.decrypt_cbc(bytes(cipher), key, block_in, iv, p["orig_len"])

    out_img = Image.frombytes(p["pil_mode"], (p["width"], p["height"]), samples)
    out_img.save(out_path)
    return p


# ─────────────────────────────────────────────────────────────────────────────
# Eksperyment: kompresja PRZED czy PO szyfrowaniu?
# ─────────────────────────────────────────────────────────────────────────────

def compression_experiment(in_path: str, key: dict,
                           block_in: int | None = None, mode: str = "ECB") -> dict:
    """
    Porównuje dwa porządki operacji na masie bitowej (zdekompresowanych pikselach):

        A) szyfrowanie -> kompresja   (encrypt-then-compress)
        B) kompresja  -> szyfrowanie  (compress-then-encrypt)

    Zwraca rozmiary i wnioski. Szyfrujemy całym (pełnym) szyfrogramem cb-bajtowym,
    bo tu interesuje nas tylko rozmiar i podatność na kompresję, nie wymiary obrazu.
    """
    samples, W, H, channels, *_ = load_image_samples(in_path)
    if block_in is None:
        block_in = channels

    iv = rsa.random_iv(block_in)

    def _encrypt(data: bytes) -> bytes:
        if mode.upper() == "ECB":
            return rsa.encrypt_ecb(data, key, block_in)
        return rsa.encrypt_cbc(data, key, block_in, iv)

    raw = samples
    raw_compressed = zlib.compress(raw, level=9)

    # A) encrypt-then-compress
    cipher_A = _encrypt(raw)
    cipher_A_compressed = zlib.compress(cipher_A, level=9)

    # B) compress-then-encrypt
    cipher_B = _encrypt(raw_compressed)

    return {
        "raw_samples":          len(raw),
        "raw_compressed":       len(raw_compressed),
        "A_encrypt":            len(cipher_A),
        "A_encrypt_compressed": len(cipher_A_compressed),
        "B_compress":           len(raw_compressed),
        "B_then_encrypt":       len(cipher_B),
        "A_compression_ratio":  len(cipher_A_compressed) / max(len(cipher_A), 1),
        "raw_compression_ratio": len(raw_compressed) / max(len(raw), 1),
        "equivalent":           cipher_A == cipher_B,   # zawsze False
    }
