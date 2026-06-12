#!/usr/bin/env python3
"""
Testy automatyczne projektu 2 (RSA + PNG). Wzorowane na test_png.py z projektu 1.
Uruchomienie:  python test_rsa.py
"""

import os
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import numpy as np
from PIL import Image

import rsa_cipher as rsa
import png_rsa


def make_demo(path, W=96, H=96):
    img = Image.new("RGB", (W, H), (240, 240, 240))
    from PIL import ImageDraw
    d = ImageDraw.Draw(img)
    d.rectangle([0, 0, W, 24], fill=(30, 90, 200))
    d.ellipse([24, 32, 80, 88], fill=(220, 60, 60))
    img.save(path)
    return path


def run_tests():
    print("═" * 60)
    print("  RSA + PNG — testy automatyczne (projekt 2)")
    print("═" * 60)
    results = []

    # T1: Miller–Rabin rozpoznaje liczby pierwsze i złożone
    ok = (rsa.is_probable_prime(104729) and not rsa.is_probable_prime(104730)
          and rsa.is_probable_prime(2**61 - 1))
    print(f"[T1] Test pierwszości Millera–Rabina: {'✔ OK' if ok else '✘ FAIL'}")
    results.append(("T1 Miller-Rabin", ok))

    # T2: poprawność klucza  e*d ≡ 1 (mod φ)
    key = rsa.generate_keypair(512)
    phi = (key["p"] - 1) * (key["q"] - 1)
    ok = (key["e"] * key["d"]) % phi == 1 and key["p"] * key["q"] == key["n"]
    print(f"[T2] Spójność klucza (e·d ≡ 1 mod φ): {'✔ OK' if ok else '✘ FAIL'}")
    results.append(("T2 Klucz", ok))

    # T3: round-trip ECB na bajtach
    k = rsa.keypair_for_block(3)
    msg = b"Ala ma kota" * 7
    c = rsa.encrypt_ecb(msg, k, 3)
    ok = rsa.decrypt_ecb(c, k, 3, len(msg)) == msg
    print(f"[T3] ECB round-trip (bajty):          {'✔ OK' if ok else '✘ FAIL'}")
    results.append(("T3 ECB bajty", ok))

    # T4: round-trip CBC na bajtach
    iv = rsa.random_iv(3)
    c = rsa.encrypt_cbc(msg, k, 3, iv)
    ok = rsa.decrypt_cbc(c, k, 3, iv, len(msg)) == msg
    print(f"[T4] CBC round-trip (bajty):          {'✔ OK' if ok else '✘ FAIL'}")
    results.append(("T4 CBC bajty", ok))

    # T5: ECB jest deterministyczne, CBC nie (różne IV → różny szyfrogram)
    det = rsa.encrypt_ecb(msg, k, 3) == rsa.encrypt_ecb(msg, k, 3)
    nondet = rsa.encrypt_cbc(msg, k, 3, rsa.random_iv(3)) != \
             rsa.encrypt_cbc(msg, k, 3, rsa.random_iv(3))
    ok = det and nondet
    print(f"[T5] ECB deterministyczne, CBC nie:   {'✔ OK' if ok else '✘ FAIL'}")
    results.append(("T5 Determinizm", ok))

    with tempfile.TemporaryDirectory() as tmp:
        src = make_demo(f"{tmp}/d.png")
        key = rsa.keypair_for_block(3)

        # T6: round-trip całego PNG (ECB) — wynik bit-w-bit
        png_rsa.encrypt_png(src, f"{tmp}/e_ecb.png", key, mode="ECB", block_in=3)
        png_rsa.decrypt_png(f"{tmp}/e_ecb.png", f"{tmp}/r_ecb.png", key)
        a = np.array(Image.open(src).convert("RGB"))
        b = np.array(Image.open(f"{tmp}/r_ecb.png").convert("RGB"))
        ok6 = np.array_equal(a, b)
        print(f"[T6] PNG round-trip ECB (bit-w-bit): {'✔ OK' if ok6 else '✘ FAIL'}")
        results.append(("T6 PNG ECB", ok6))

        # T7: round-trip całego PNG (CBC)
        png_rsa.encrypt_png(src, f"{tmp}/e_cbc.png", key, mode="CBC", block_in=3)
        png_rsa.decrypt_png(f"{tmp}/e_cbc.png", f"{tmp}/r_cbc.png", key)
        b = np.array(Image.open(f"{tmp}/r_cbc.png").convert("RGB"))
        ok7 = np.array_equal(a, b)
        print(f"[T7] PNG round-trip CBC (bit-w-bit): {'✔ OK' if ok7 else '✘ FAIL'}")
        results.append(("T7 PNG CBC", ok7))

        # T8: zaszyfrowany PNG zachowuje wymiary i jest poprawnym PNG
        from png_analyzer import PNGFile
        pe = PNGFile(f"{tmp}/e_ecb.png")
        ih = pe.decode_ihdr()
        ok8 = pe.valid_signature and ih["width"] == 96 and ih["height"] == 96
        print(f"[T8] Zaszyfrowany PNG poprawny:      {'✔ OK' if ok8 else '✘ FAIL'}")
        results.append(("T8 PNG OK", ok8))

        # T9: ECB zachowuje strukturę, CBC nie (liczba unikalnych kolorów)
        ue = len(np.unique(np.array(Image.open(f"{tmp}/e_ecb.png")).reshape(-1, 3), axis=0))
        uc = len(np.unique(np.array(Image.open(f"{tmp}/e_cbc.png")).reshape(-1, 3), axis=0))
        uo = len(np.unique(a.reshape(-1, 3), axis=0))
        ok9 = (ue == uo) and (uc > 10 * uo)
        print(f"[T9] ECB pokazuje zarys, CBC szum:  {'✔ OK' if ok9 else '✘ FAIL'} "
              f"(orig={uo}, ECB={ue}, CBC={uc})")
        results.append(("T9 Efekt pingwina", ok9))

        # T10: eksperyment kompresji — szyfrowanie niszczy podatność na kompresję
        # (widać to jednoznacznie dla CBC: szyfrogram ma wysoką entropię)
        exp = png_rsa.compression_experiment(src, key, block_in=3, mode="CBC")
        ok10 = (not exp["equivalent"]) and (exp["A_compression_ratio"] > 0.5)
        print(f"[T10] Szyfr niszczy kompresowalność: {'✔ OK' if ok10 else '✘ FAIL'} "
              f"(CBC: szyfr→kompr ratio={exp['A_compression_ratio']:.2f})")
        results.append(("T10 Kompresja", ok10))

    print()
    print("═" * 60)
    passed = sum(1 for _, ok in results if ok)
    print(f"  Wyniki: {passed}/{len(results)} testów zaliczonych")
    print("═" * 60)
    for name, ok in results:
        print(f"  {'✔' if ok else '✘'} {name}")
    return all(ok for _, ok in results)


def test_all():
    """Punkt wejścia dla pytest (PyCharm). Uruchamia cały zestaw i sprawdza,
    czy wszystkie testy przeszły. Pełne podsumowanie 10/10 widać w konsoli."""
    assert run_tests(), "Nie wszystkie testy przeszły — zobacz wydruk powyżej"


if __name__ == "__main__":
    sys.exit(0 if run_tests() else 1)