#!/usr/bin/env python3
"""
E-media — projekt 2: szyfrowanie pliku PNG algorytmem RSA.

Punkt wejścia (CLI). Podkomendy:

    python main.py demo [obraz.png]      – pełna prezentacja (generuje wszystko)
    python main.py genkey --block-in 3   – generuje parę kluczy do pliku
    python main.py encrypt we.png wy.png --mode ECB [--key klucz.json]
    python main.py decrypt wy.png odt.png --key klucz.json
    python main.py compare-lib           – porównanie z gotową biblioteką (OAEP)

Jeśli przy 'encrypt' nie podasz klucza, zostanie wygenerowany i zapisany obok
pliku wynikowego (wy.png.key.json).
"""

from __future__ import annotations
import argparse
import json
import os
import sys

import rsa_cipher as rsa
import png_rsa


# ── obsługa klucza ───────────────────────────────────────────────────────────

def save_key(key: dict, path: str):
    with open(path, "w") as f:
        json.dump(key, f, indent=2)


def load_key(path: str) -> dict:
    with open(path) as f:
        return json.load(f)


# ── podkomendy ───────────────────────────────────────────────────────────────

def cmd_genkey(args):
    if args.block_in:
        key = rsa.keypair_for_block(args.block_in)
    else:
        key = rsa.generate_keypair(args.bits)
    save_key(key, args.out)
    print(f"Zapisano klucz ({key['bits']} bitów) do {args.out}")
    print(f"  n = {key['n']}\n  e = {key['e']}")


def cmd_encrypt(args):
    # dobierz/utwórz klucz dopasowany do liczby kanałów obrazu
    _, _, _, channels, *_ = png_rsa.load_image_samples(args.infile)
    block_in = args.block_in or channels

    if args.key:
        key = load_key(args.key)
    else:
        key = rsa.keypair_for_block(block_in)
        save_key(key, args.outfile + ".key.json")
        print(f"Wygenerowano klucz -> {args.outfile}.key.json")

    params = png_rsa.encrypt_png(args.infile, args.outfile, key,
                                 mode=args.mode, block_in=block_in,
                                 keep_metadata=not args.no_metadata)
    print(f"Zaszyfrowano ({args.mode}): {args.infile} -> {args.outfile}")
    print(f"  wymiary zachowane: {params['width']}x{params['height']}, "
          f"kanały={params['channels']}")
    print(f"  pliki pomocnicze: {args.outfile}.params.json, {args.outfile}.ovf")


def cmd_decrypt(args):
    key = load_key(args.key)
    png_rsa.decrypt_png(args.infile, args.outfile, key)
    print(f"Odszyfrowano: {args.infile} -> {args.outfile}")


def cmd_compare_lib(args):
    """Porównanie własnego RSA z gotową biblioteką (PyCryptodome, OAEP)."""
    from Crypto.PublicKey import RSA
    from Crypto.Cipher import PKCS1_OAEP

    key = rsa.generate_keypair(args.bits)
    n, e, d, p, q = key["n"], key["e"], key["d"], key["p"], key["q"]
    lib = RSA.construct((n, e, d, p, q))
    oaep = PKCS1_OAEP.new(lib)

    msg = b"E-media projekt 2 - RSA"
    print(f"Ten sam klucz dla obu metod, {key['bits']} bitów\n")

    ct_lib1 = oaep.encrypt(msg)
    ct_lib2 = oaep.encrypt(msg)
    m = int.from_bytes(msg, "big")
    ct_own1 = rsa.rsa_encrypt_int(m, e, n)
    ct_own2 = rsa.rsa_encrypt_int(m, e, n)

    print("Biblioteka (RSA-OAEP, z paddingiem):")
    print(f"  ten sam jawny -> ten sam szyfrogram? {ct_lib1 == ct_lib2}  (losowy padding)")
    print(f"  deszyfracja zgodna? {oaep.decrypt(ct_lib1) == msg}")
    print("\nWłasna implementacja (textbook RSA, bez paddingu):")
    print(f"  ten sam jawny -> ten sam szyfrogram? {ct_own1 == ct_own2}  (deterministyczne)")
    own_back = rsa.rsa_decrypt_int(ct_own1, d, n)
    own_back = own_back.to_bytes((own_back.bit_length() + 7) // 8, "big")
    print(f"  deszyfracja zgodna? {own_back == msg}")
    print(f"\nSzyfrogramy identyczne (lib vs własne)? "
          f"{ct_lib1 == ct_own1.to_bytes(key['bits'] // 8, 'big')}")
    print("\nWniosek: ta sama matematyka (c = m^e mod n), ale OAEP dokłada losowy")
    print("padding -> szyfrogramy się różnią i nie są deterministyczne. To właśnie")
    print("padding likwiduje 'efekt pingwina' z trybu ECB.")


def cmd_demo(args):
    import numpy as np
    from PIL import Image

    outdir = args.outdir
    os.makedirs(outdir, exist_ok=True)

    # 1) obraz testowy
    src = args.image
    if src is None:
        from make_demo import make_demo
        src = os.path.join(outdir, "demo.png")
        make_demo(src)
        print(f"[1] Wygenerowano obraz testowy: {src}")
    else:
        print(f"[1] Obraz wejściowy: {src}")

    _, W, H, channels, *_ = png_rsa.load_image_samples(src)
    key = rsa.keypair_for_block(channels)
    save_key(key, os.path.join(outdir, "klucz.json"))
    print(f"[2] Klucz RSA: n={key['n']} ({key['bits']} bitów), blok={channels} B/piksel")

    # 2) szyfrowanie ECB + CBC i deszyfracja
    for mode in ("ECB", "CBC"):
        enc = os.path.join(outdir, f"enc_{mode}.png")
        dec = os.path.join(outdir, f"dec_{mode}.png")
        png_rsa.encrypt_png(src, enc, key, mode=mode, block_in=channels)
        png_rsa.decrypt_png(enc, dec, key)
        a = np.array(Image.open(src).convert("RGB"))
        b = np.array(Image.open(dec).convert("RGB"))
        ok = np.array_equal(a, b)
        e_img = np.array(Image.open(enc).convert("RGB"))
        uniq = len(np.unique(e_img.reshape(-1, 3), axis=0))
        flat = float(np.mean(np.all(e_img[:, 1:] == e_img[:, :-1], axis=2)) * 100)
        print(f"[3] {mode}: round-trip={'OK' if ok else 'BŁĄD'}  "
              f"unikalne_kolory={uniq}  jednolitość={flat:4.1f}%  -> {enc}")

    orig_u = len(np.unique(np.array(Image.open(src).convert('RGB')).reshape(-1, 3), axis=0))
    print(f"    (oryginał miał {orig_u} unikalnych kolorów)")

    # 3) obraz porównawczy
    imgs = [
        Image.open(src).convert("RGB"),
        Image.open(os.path.join(outdir, "enc_ECB.png")).convert("RGB"),
        Image.open(os.path.join(outdir, "enc_CBC.png")).convert("RGB"),
    ]
    Wc, Hc = imgs[0].size
    canvas = Image.new("RGB", (Wc * 3 + 20, Hc), (255, 255, 255))
    for i, im in enumerate(imgs):
        canvas.paste(im.resize((Wc, Hc)), (i * (Wc + 10), 0))
    comp = os.path.join(outdir, "porownanie.png")
    canvas.save(comp)
    print(f"[4] Porównanie (oryginał | ECB | CBC): {comp}")

    # 4) eksperyment kompresji
    exp = png_rsa.compression_experiment(src, key, block_in=channels, mode="ECB")
    print("[5] Kompresja a szyfrowanie (bajty):")
    print(f"    surowe piksele                    : {exp['raw_samples']}")
    print(f"    same piksele po kompresji         : {exp['raw_compressed']}")
    print(f"    A) szyfr -> kompresja             : {exp['A_encrypt_compressed']}"
          f"  (kompresja prawie nic nie daje)")
    print(f"    B) kompresja -> szyfr             : {exp['B_then_encrypt']}")
    print(f"    metody równoważne?                : {exp['equivalent']}")

    # 5) porównanie z biblioteką
    print("[6] Porównanie z gotową biblioteką (OAEP):")
    args.bits = 1024
    cmd_compare_lib(args)

    print(f"\nGotowe. Wyniki w katalogu: {outdir}/")


# ── parser ───────────────────────────────────────────────────────────────────

def build_parser():
    p = argparse.ArgumentParser(description="RSA na plikach PNG (E-media projekt 2)")
    sub = p.add_subparsers(dest="cmd", required=True)

    g = sub.add_parser("genkey", help="generuj parę kluczy")
    g.add_argument("--bits", type=int, default=1024)
    g.add_argument("--block-in", type=int, default=None,
                   help="rozmiar bloku jawnego w bajtach (dobiera moduł)")
    g.add_argument("--out", default="klucz.json")
    g.set_defaults(func=cmd_genkey)

    e = sub.add_parser("encrypt", help="zaszyfruj PNG")
    e.add_argument("infile")
    e.add_argument("outfile")
    e.add_argument("--mode", choices=["ECB", "CBC"], default="ECB")
    e.add_argument("--key", default=None)
    e.add_argument("--block-in", type=int, default=None)
    e.add_argument("--no-metadata", action="store_true",
                   help="nie przepisuj metadanych (anonimizacja jak w projekcie 1)")
    e.set_defaults(func=cmd_encrypt)

    d = sub.add_parser("decrypt", help="odszyfruj PNG")
    d.add_argument("infile")
    d.add_argument("outfile")
    d.add_argument("--key", required=True)
    d.set_defaults(func=cmd_decrypt)

    c = sub.add_parser("compare-lib", help="porównaj z biblioteką (OAEP)")
    c.add_argument("--bits", type=int, default=1024)
    c.set_defaults(func=cmd_compare_lib)

    dm = sub.add_parser("demo", help="pełna prezentacja")
    dm.add_argument("image", nargs="?", default=None)
    dm.add_argument("--outdir", default="wyniki")
    dm.set_defaults(func=cmd_demo)
    return p


def main():
    args = build_parser().parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
