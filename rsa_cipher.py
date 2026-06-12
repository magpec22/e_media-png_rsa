#!/usr/bin/env python3
"""
Własna implementacja algorytmu RSA + tryby blokowe ECB i CBC.

Zgodnie z poleceniem projektu 2 metoda szyfrująca i deszyfrująca jest napisana
samodzielnie. Z bibliotek korzystamy WYŁĄCZNIE do tego, na co pozwala polecenie:
    * potęgowanie modulo            -> wbudowane pow(a, b, n) (duże liczby),
    * odwrotność modulo             -> wbudowane pow(e, -1, phi),
    * generowanie liczb losowych    -> moduł secrets.
Sam algorytm RSA (test pierwszości, generacja kluczy, szyfrowanie, deszyfracja
oraz tryby pracy ECB/CBC) jest zaimplementowany ręcznie.
"""

from __future__ import annotations
import secrets


# ─────────────────────────────────────────────────────────────────────────────
# 1. Test pierwszości (Miller–Rabin) i generowanie liczb pierwszych
# ─────────────────────────────────────────────────────────────────────────────

_SMALL_PRIMES = [2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47]


def is_probable_prime(n: int, rounds: int = 40) -> bool:
    """Probabilistyczny test pierwszości Millera–Rabina."""
    if n < 2:
        return False
    for p in _SMALL_PRIMES:
        if n % p == 0:
            return n == p

    # Zapis n-1 = d * 2^r
    d = n - 1
    r = 0
    while d % 2 == 0:
        d //= 2
        r += 1

    for _ in range(rounds):
        a = 2 + secrets.randbelow(n - 3)        # a ∈ [2, n-2]
        x = pow(a, d, n)                        # potęgowanie modulo (duże liczby)
        if x == 1 or x == n - 1:
            continue
        for _ in range(r - 1):
            x = (x * x) % n
            if x == n - 1:
                break
        else:
            return False                        # złożona
    return True                                 # prawdopodobnie pierwsza


def generate_prime(bits: int) -> int:
    """Losuje liczbę pierwszą o zadanej liczbie bitów (z ustawionym najstarszym bitem)."""
    if bits < 2:
        raise ValueError("bits musi być >= 2")
    while True:
        candidate = secrets.randbits(bits)
        candidate |= (1 << (bits - 1))          # gwarantujemy długość bitową
        candidate |= 1                          # gwarantujemy nieparzystość
        if is_probable_prime(candidate):
            return candidate


# ─────────────────────────────────────────────────────────────────────────────
# 2. Generowanie pary kluczy RSA
# ─────────────────────────────────────────────────────────────────────────────

def _gcd(a: int, b: int) -> int:
    while b:
        a, b = b, a % b
    return a


def generate_keypair(bits: int) -> dict:
    """
    Generuje parę kluczy RSA o module n długości ~`bits` bitów.

    Zwraca słownik: {n, e, d, p, q, bits}.
    e domyślnie 65537; dla bardzo małych kluczy dobieramy najmniejsze poprawne e.
    """
    if bits < 16:
        raise ValueError("bits musi być >= 16")

    half = bits // 2
    while True:
        p = generate_prime(half)
        q = generate_prime(bits - half)
        if p == q:
            continue
        n = p * q
        if n.bit_length() != bits:              # pilnujemy dokładnej długości modułu
            continue
        phi = (p - 1) * (q - 1)

        e = 65537
        if e >= phi or _gcd(e, phi) != 1:
            e = 3
            while e < phi and _gcd(e, phi) != 1:
                e += 2
        if e >= phi:
            continue                            # pech – losujemy primy od nowa

        d = pow(e, -1, phi)                     # odwrotność modulo (wbudowana)
        return {"n": n, "e": e, "d": d, "p": p, "q": q, "bits": n.bit_length()}


def keypair_for_block(block_in: int) -> dict:
    """
    Klucz dopasowany do szyfrowania bloków `block_in` bajtów.

    Moduł n ma długość 8*(block_in+1) bitów, więc:
        * każdy blok jawny (block_in bajtów) spełnia  m < 256**block_in < n,
        * każdy blok szyfrogramu mieści się w (block_in+1) bajtach.
    """
    return generate_keypair(8 * (block_in + 1))


def cipher_block_bytes(n: int) -> int:
    """Liczba bajtów potrzebna do zapisania jednego bloku szyfrogramu (= długość n)."""
    return (n.bit_length() + 7) // 8


# ─────────────────────────────────────────────────────────────────────────────
# 3. Operacja "gołego" (textbook) RSA na pojedynczym bloku
# ─────────────────────────────────────────────────────────────────────────────

def rsa_encrypt_int(m: int, e: int, n: int) -> int:
    """c = m^e mod n"""
    if m >= n:
        raise ValueError("blok jawny >= moduł n")
    return pow(m, e, n)


def rsa_decrypt_int(c: int, d: int, n: int) -> int:
    """m = c^d mod n"""
    return pow(c, d, n)


# ─────────────────────────────────────────────────────────────────────────────
# 4. Tryby pracy: ECB i CBC
# ─────────────────────────────────────────────────────────────────────────────
# Uwaga projektowa: RSA powiększa blok (block_in bajtów -> cb = block_in+1 bajtów).
# W trybie CBC sprzężenie zwrotne robimy więc na `block_in` najmłodszych bajtach
# poprzedniego bloku szyfrogramu, tak aby operacja XOR była wykonalna na równych
# długościach. Jest to świadomy wybór wymuszony ekspansją RSA.

def _xor(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))


def _pad_zero(data: bytes, block_in: int) -> tuple[bytes, int]:
    """Dopełnia zerami do wielokrotności block_in. Zwraca (dane, oryginalna_dlugosc)."""
    orig_len = len(data)
    rem = orig_len % block_in
    if rem:
        data = data + b"\x00" * (block_in - rem)
    return data, orig_len


def encrypt_ecb(data: bytes, key: dict, block_in: int) -> bytes:
    """Szyfrowanie w trybie ECB. Każdy blok niezależnie: c = m^e mod n."""
    n, e = key["n"], key["e"]
    cb = cipher_block_bytes(n)
    data, _ = _pad_zero(data, block_in)
    out = bytearray()
    for i in range(0, len(data), block_in):
        m = int.from_bytes(data[i:i + block_in], "big")
        c = rsa_encrypt_int(m, e, n)
        out += c.to_bytes(cb, "big")
    return bytes(out)


def decrypt_ecb(data: bytes, key: dict, block_in: int, orig_len: int) -> bytes:
    """Deszyfracja ECB. `orig_len` przycina dopełnienie."""
    n, d = key["n"], key["d"]
    cb = cipher_block_bytes(n)
    out = bytearray()
    for i in range(0, len(data), cb):
        c = int.from_bytes(data[i:i + cb], "big")
        m = rsa_decrypt_int(c, d, n)
        out += m.to_bytes(block_in, "big")
    return bytes(out[:orig_len])


def encrypt_cbc(data: bytes, key: dict, block_in: int, iv: bytes) -> bytes:
    """Szyfrowanie w trybie CBC. c_i = E(p_i XOR feedback), feedback = młodsze bajty c_{i-1}."""
    n, e = key["n"], key["e"]
    cb = cipher_block_bytes(n)
    if len(iv) != block_in:
        raise ValueError("IV musi mieć block_in bajtów")
    data, _ = _pad_zero(data, block_in)
    prev = iv
    out = bytearray()
    for i in range(0, len(data), block_in):
        block = data[i:i + block_in]
        x = _xor(block, prev)
        m = int.from_bytes(x, "big")
        c = rsa_encrypt_int(m, e, n)
        cbytes = c.to_bytes(cb, "big")
        out += cbytes
        prev = cbytes[-block_in:]                # sprzężenie zwrotne
    return bytes(out)


def decrypt_cbc(data: bytes, key: dict, block_in: int, iv: bytes, orig_len: int) -> bytes:
    """Deszyfracja CBC."""
    n, d = key["n"], key["d"]
    cb = cipher_block_bytes(n)
    prev = iv
    out = bytearray()
    for i in range(0, len(data), cb):
        cbytes = data[i:i + cb]
        c = int.from_bytes(cbytes, "big")
        m = rsa_decrypt_int(c, d, n)
        x = m.to_bytes(block_in, "big")
        block = _xor(x, prev)
        out += block
        prev = cbytes[-block_in:]
    return bytes(out[:orig_len])


def random_iv(block_in: int) -> bytes:
    return secrets.token_bytes(block_in)


# ─────────────────────────────────────────────────────────────────────────────
# Szybki autotest po uruchomieniu modułu bezpośrednio
# ─────────────────────────────────────────────────────────────────────────────
if __name__ == "__main__":
    print("Test RSA + tryby ECB/CBC")
    block_in = 3
    key = keypair_for_block(block_in)
    print(f"  n = {key['n']} ({key['bits']} bitów), e = {key['e']}")

    msg = b"Ala ma kota, a kot ma 256 kolorow pikseli!!!"
    print(f"  jawny     : {msg!r}")

    # ECB
    c = encrypt_ecb(msg, key, block_in)
    back = decrypt_ecb(c, key, block_in, len(msg))
    print(f"  ECB  round-trip: {'OK' if back == msg else 'BŁĄD'}  (|c|={len(c)} B)")

    # CBC
    iv = random_iv(block_in)
    c2 = encrypt_cbc(msg, key, block_in, iv)
    back2 = decrypt_cbc(c2, key, block_in, iv, len(msg))
    print(f"  CBC  round-trip: {'OK' if back2 == msg else 'BŁĄD'}  (|c|={len(c2)} B)")
