# PNG RSA — E-media Projekt 2

Szyfrowanie i deszyfracja pliku PNG algorytmem **RSA** (tryby **ECB** i **CBC**),
z własną implementacją kryptografii. Kontynuacja projektu 1 (ten sam format PNG,
ponownie używamy parsera `png_analyzer.py`).

## Wymagania systemowe

```
Python >= 3.11
pip install numpy pillow pycryptodome
```

`pycryptodome` jest potrzebne **tylko** do wymaganego porównania z gotową
biblioteką (punkt „skorzystać z gotowej funkcji RSA”). Sam algorytm RSA oraz
tryby ECB/CBC są napisane samodzielnie w `rsa_cipher.py`.

## Struktura projektu

```
png_rsa/
├── rsa_cipher.py     # WŁASNY RSA: Miller–Rabin, generacja kluczy, ECB, CBC
├── png_rsa.py        # warstwa PNG: szyfrowanie masy bitowej (pikseli)
├── png_analyzer.py   # parser PNG z projektu 1 (zachowanie metadanych)
├── make_demo.py      # generator czytelnego obrazu testowego
├── main.py           # interfejs wiersza poleceń (CLI)
├── test_rsa.py       # testy automatyczne (10 testów)
└── README.md
```

## Uruchomienie w PyCharm

1. **File → New Project** → wskaż pusty katalog, wybierz interpreter
   *New environment using Virtualenv* (Python 3.11+).
2. Wrzuć wszystkie pliki `.py` do katalogu projektu.
3. **PyCharm → terminal** (dół okna) i zainstaluj zależności:
   ```
   pip install numpy pillow pycryptodome
   ```
   (albo: kliknij żarówkę przy `import numpy` → *Install package numpy*).
4. Otwórz `main.py`, **prawy klik → Modify Run Configuration**, w polu
   *Parameters* wpisz np. `demo` i kliknij **Run**. To wszystko — komenda `demo`
   generuje obraz, klucz, szyfruje w ECB i CBC, deszyfruje, robi porównanie i
   uruchamia eksperymenty. Wyniki lądują w katalogu `wyniki/`.

## Obsługa (CLI)

```bash
# Pełna prezentacja: generuje wszystko do katalogu wyniki/
python main.py demo
python main.py demo moj_obraz.png        # na własnym obrazie

# Wygenerowanie pary kluczy (blok = 3 bajty = 1 piksel RGB)
python main.py genkey --block-in 3 --out klucz.json

# Szyfrowanie (tryb ECB lub CBC). Bez --key klucz zostanie wygenerowany.
python main.py encrypt obraz.png szyfr.png --mode ECB --key klucz.json
python main.py encrypt obraz.png szyfr.png --mode CBC --key klucz.json

# Deszyfracja (potrzebny ten sam klucz + pliki szyfr.png.params.json i .ovf)
python main.py decrypt szyfr.png odszyfrowany.png --key klucz.json

# Anonimizacja przy okazji szyfrowania (usuwa metadane — nawiązanie do proj. 1)
python main.py encrypt obraz.png szyfr.png --mode ECB --key klucz.json --no-metadata

# Porównanie z gotową biblioteką (RSA-OAEP)
python main.py compare-lib

# Testy
python test_rsa.py
```

Szyfrowanie produkuje trzy pliki: `szyfr.png` (otwieralny obraz),
`szyfr.png.params.json` (parametry) oraz `szyfr.png.ovf` (patrz niżej).

## Jak to działa — decyzje projektowe

### Co jest „masą bitową” w PNG?
Dane obrazu leżą w chunkach `IDAT` jako skompresowany (Deflate) strumień
przefiltrowanych skanlinii. Właściwą treścią są **zdekompresowane i odfiltrowane
próbki pikseli**. Dlatego pipeline to: *dekompresja → szyfrowanie próbek →
ponowne złożenie obrazu PNG*. Nagłówek `IHDR` i metadane zostają nietknięte.

### Dlaczego plik pomocniczy `.ovf`?
RSA **powiększa blok**: blok jawny `block_in` bajtów daje szyfrogram
`block_in + 1` bajtów. Gdybyśmy wpisali pełny szyfrogram jako piksele, obraz
musiałby zmienić wymiary (a więc zmienić `IHDR`). Aby **nie ruszać nagłówka**
i zachować identyczne wymiary, każdy blok szyfrogramu dzielimy na:

* **część widoczną** — młodsze `channels` bajtów → trafiają do pikseli PNG,
* **nadmiar** — pozostałe starsze bajty → plik `.ovf`.

Dzięki temu zaszyfrowany PNG ma te same wymiary i metadane, otwiera się w
każdej przeglądarce (pokazując zaszyfrowaną treść), a pełny szyfrogram do
deszyfracji odtwarzamy z `.ovf`. Plik `.ovf` to materiał pomocniczy, dokładnie
jak wektor inicjujący `IV` przy CBC — nie jest „treścią obrazu”.

### Tryb CBC przy RSA
Ponieważ blok rośnie, sprzężenie zwrotne CBC liczymy na `block_in` najmłodszych
bajtach poprzedniego bloku szyfrogramu (XOR wymaga równych długości). Jest to
świadomy wybór wymuszony ekspansją RSA, w pełni odwracalny.

---

## Dyskusja (odpowiedzi na pytania z polecenia)

### 1. Czy informacje są możliwe do odczytania po zaszyfrowaniu? (ECB vs CBC)

**ECB — tak, zarys obiektu jest w pełni widoczny.** W ECB każdy blok szyfrowany
jest niezależnie, więc identyczne piksele wejściowe dają identyczne piksele
wyjściowe. Jest to deterministyczne odwzorowanie (podstawienie) na wartościach
pikseli — kształty, krawędzie i jednolite obszary zostają zachowane, zmienia się
tylko kolorystyka. W teście: obraz oryginalny i ECB mają **tę samą** liczbę
unikalnych kolorów (np. 183) oraz tę samą „jednolitość” obszarów (97%). To
klasyczny *efekt pingwina ECB*.

**CBC — nie, wynik to czysty szum.** Sprzężenie zwrotne sprawia, że każdy blok
zależy od poprzednich; identyczne piksele wejściowe dają różne wyjściowe. Liczba
unikalnych kolorów rośnie do dziesiątek tysięcy, „jednolitość” spada do 0%.
Żaden zarys nie jest widoczny.

Wniosek: do obrazów ECB **nie nadaje się** — przecieka strukturę. Potrzebny jest
tryb z dyfuzją/randomizacją (CBC, a w praktyce CTR/GCM).

### 2. Kompresja a szyfrowanie — czy obie metody są równoważne?

Testujemy dwa porządki operacji na zdekompresowanych pikselach:

* **A) szyfrowanie → kompresja** (encrypt-then-compress),
* **B) kompresja → szyfrowanie** (compress-then-encrypt).

**Nie są równoważne.** Szyfrogram (zwłaszcza CBC) ma wysoką entropię i jest
praktycznie **nieściśliwy** — w metodzie A kompresja po szyfrowaniu prawie nic
nie daje (współczynnik ≈ 1.0). W metodzie B najpierw kompresujemy (piksele
ściskają się kilkudziesięciokrotnie), a dopiero potem szyfrujemy mały strumień —
wynik jest znacznie mniejszy. Praktyczna zasada kryptografii: **najpierw
kompresja, potem szyfrowanie**.

Ciekawy wyjątek widoczny w eksperymencie: ECB na obrazie o małej liczbie kolorów
pozostaje ściśliwe, bo deterministyczne podstawienie zachowuje mały „alfabet”
wartości. To kolejny dowód, że ECB nie ukrywa statystyki danych.

Uwaga o otwieralności: metoda dająca **otwieralny PNG** to szyfrowanie pikseli
(A na poziomie próbek, z ponownym złożeniem obrazu). Bezpośrednie szyfrowanie
już skompresowanego strumienia `IDAT` psuje format Deflate — taki plik nie
otworzy się w przeglądarce. Dlatego w głównym torze szyfrujemy próbki.

### 3. Porównanie z gotową biblioteką (RSA-OAEP)

Tą samą parą kluczy `(n, e, d)` szyfrujemy ten sam komunikat:

* **własna implementacja (textbook RSA, `c = m^e mod n`)** — deterministyczna:
  ten sam jawny zawsze daje ten sam szyfrogram;
* **biblioteka (PyCryptodome, RSA-OAEP)** — niedeterministyczna: ten sam jawny
  za każdym razem daje **inny** szyfrogram, a wynik różni się od naszego.

**Przyczyna różnic: padding.** OAEP dokłada do komunikatu losowe wypełnienie
(maskowane funkcją skrótu) przed potęgowaniem modulo. Matematyka pod spodem jest
ta sama, ale randomizacja sprawia, że szyfrogram jest semantycznie bezpieczny —
identyczne dane nie zdradzają się identycznym szyfrogramem. To dokładnie ta sama
własność, której brak powoduje „efekt pingwina” w naszym ECB. „Goły” RSA bez
paddingu jest niebezpieczny i służy tu wyłącznie celom dydaktycznym.

### 4. Znaczenie wyboru systemu kryptograficznego dla formatu PNG

* **RSA to szyfr asymetryczny do małych danych** (kluczy/podpisów), nie do masy
  pikseli — jest wolny i powiększa dane. W praktyce obraz szyfruje się szybkim
  szyfrem symetrycznym (np. AES), a RSA służy do bezpiecznego przekazania klucza
  symetrycznego (szyfrowanie hybrydowe).
* **Tryb pracy ma znaczenie krytyczne dla obrazów.** Obrazy mają dużo powtórzeń
  i jednolitych obszarów, więc ECB przecieka strukturę. Trzeba używać trybu z
  dyfuzją i losowym IV (CBC, lepiej CTR/GCM).
* **Format PNG ułatwia zadanie** — jest bezstratny i ma jasny podział na chunki,
  więc możemy zaszyfrować wyłącznie piksele, zostawiając nagłówek i metadane, a
  plik wciąż jest poprawnym PNG. W formatach stratnych (JPEG) byłoby to trudniej,
  bo dane są przeplecione z kodowaniem entropijnym.
