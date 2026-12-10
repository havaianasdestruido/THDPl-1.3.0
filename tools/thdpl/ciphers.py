"""128-bit block ciphers for the PHASE 04 candidate-key hunt.

PHASE 02/03 established a 16-byte block structure whose image of a zero block
is the constant ``PATTERN_A``.  If that structure is a block cipher in ECB
mode -- which the repeated-block runs make probable -- then a *candidate key*
can be verified against the known pair ``E(0^16) == PATTERN_A`` without ever
recovering the key by cryptanalysis.  This module provides the two ciphers
physically plausible for the platform:

* **AES-128/256** -- the SPHE1512 datasheet lists an AES crypto engine
  (PHASE 02, evidence E04/E06), so AES is the primary candidate;
* **SM4** (GB/T 32907-2016) -- the other common 128-bit block cipher in
  Asian SoC SDKs, included so the negative result covers both.

The standard library has no AES, so both ciphers are implemented here in
pure Python.  Correctness is not taken on trust: :func:`selftest` replays the
FIPS-197 (AES), NIST SP 800-38A (ECB) and GB/T 32907 (SM4) example vectors
plus random round-trips, and the PHASE 04 analysis refuses to run the key
hunt unless every vector passes.  Unit tests in ``tests/test_phase04.py``
call the same function.

Key expansion is cached per key (:func:`functools.lru_cache`), because the
hunt reuses each candidate key across several oracles.
"""

from __future__ import annotations

from functools import lru_cache

# --------------------------------------------------------------------------- #
# AES (FIPS-197)
# --------------------------------------------------------------------------- #

_AES_SBOX = bytes.fromhex(
    "637c777bf26b6fc53001672bfed7ab76ca82c97dfa5947f0add4a2af9ca472c0"
    "b7fd9326363ff7cc34a5e5f171d8311504c723c31896059a071280e2eb27b275"
    "09832c1a1b6e5aa0523bd6b329e32f8453d100ed20fcb15b6acbbe394a4c58cf"
    "d0efaafb434d338545f9027f503c9fa851a3408f929d38f5bcb6da2110fff3d2"
    "cd0c13ec5f974417c4a77e3d645d197360814fdc222a908846eeb814de5e0bdb"
    "e0323a0a4906245cc2d3ac629195e479e7c8376d8dd54ea96c56f4ea657aae08"
    "ba78252e1ca6b4c6e8dd741f4bbd8b8a703eb5664803f60e613557b986c11d9e"
    "e1f8981169d98e949b1e87e9ce5528df8ca1890dbfe6426841992d0fb054bb16"
)

_AES_INV_SBOX = bytearray(256)
for _i, _v in enumerate(_AES_SBOX):
    _AES_INV_SBOX[_v] = _i
_AES_INV_SBOX = bytes(_AES_INV_SBOX)

_AES_RCON = (0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36)


def _mul_tables() -> tuple[bytes, bytes, bytes, bytes, bytes, bytes]:
    """Precompute multiplication by 9, 11, 13, 14 in GF(2^8) (MixColumns)."""

    def xtime(a: int) -> int:
        return ((a << 1) ^ 0x1B) & 0xFF if a & 0x80 else a << 1

    def mul(a: int, b: int) -> int:
        r = 0
        for _ in range(8):
            if b & 1:
                r ^= a
            a = xtime(a)
            b >>= 1
        return r

    return (
        bytes(mul(i, 2) for i in range(256)),
        bytes(mul(i, 3) for i in range(256)),
        bytes(mul(i, 9) for i in range(256)),
        bytes(mul(i, 11) for i in range(256)),
        bytes(mul(i, 13) for i in range(256)),
        bytes(mul(i, 14) for i in range(256)),
    )


_MUL2, _MUL3, _MUL9, _MUL11, _MUL13, _MUL14 = _mul_tables()


@lru_cache(maxsize=8192)
def _aes_expand(key: bytes) -> tuple[tuple[int, ...], int]:
    """Expand ``key`` (16 or 32 bytes) to round keys; cached per key."""
    if len(key) not in (16, 32):
        raise ValueError("AES key must be 16 or 32 bytes")
    nk = len(key) // 4
    nr = nk + 6
    w = [list(key[4 * i : 4 * i + 4]) for i in range(nk)]
    for i in range(nk, 4 * (nr + 1)):
        t = list(w[i - 1])
        if i % nk == 0:
            t = t[1:] + t[:1]
            t = [_AES_SBOX[b] for b in t]
            t[0] ^= _AES_RCON[i // nk - 1]
        elif nk > 6 and i % nk == 4:
            t = [_AES_SBOX[b] for b in t]
        w.append([w[i - nk][j] ^ t[j] for j in range(4)])
    flat = tuple(b for word in w for b in word)
    return flat, nr


def aes_encrypt_block(key: bytes, block: bytes) -> bytes:
    """AES-ECB encrypt one 16-byte block (FIPS-197)."""
    if len(block) != 16:
        raise ValueError("AES block must be 16 bytes")
    rk, nr = _aes_expand(key)
    state = list(block)

    def add_round(rnd: int) -> None:
        base = 16 * rnd
        for i in range(16):
            state[i] ^= rk[base + i]

    def sub() -> None:
        for i in range(16):
            state[i] = _AES_SBOX[state[i]]

    def shift() -> None:
        s = state[:]
        for r in range(1, 4):  # column-major state: row r rotates left by r
            for c in range(4):
                state[4 * c + r] = s[4 * ((c + r) % 4) + r]

    def mix() -> None:
        for c in range(4):
            a0, a1, a2, a3 = state[4 * c : 4 * c + 4]
            state[4 * c + 0] = _MUL2[a0] ^ _MUL3[a1] ^ a2 ^ a3
            state[4 * c + 1] = a0 ^ _MUL2[a1] ^ _MUL3[a2] ^ a3
            state[4 * c + 2] = a0 ^ a1 ^ _MUL2[a2] ^ _MUL3[a3]
            state[4 * c + 3] = _MUL3[a0] ^ a1 ^ a2 ^ _MUL2[a3]

    add_round(0)
    for rnd in range(1, nr):
        sub()
        shift()
        mix()
        add_round(rnd)
    sub()
    shift()
    add_round(nr)
    return bytes(state)


def aes_decrypt_block(key: bytes, block: bytes) -> bytes:
    """AES-ECB decrypt one 16-byte block (FIPS-197 inverse cipher)."""
    if len(block) != 16:
        raise ValueError("AES block must be 16 bytes")
    rk, nr = _aes_expand(key)
    state = list(block)

    def add_round(rnd: int) -> None:
        base = 16 * rnd
        for i in range(16):
            state[i] ^= rk[base + i]

    def inv_sub() -> None:
        for i in range(16):
            state[i] = _AES_INV_SBOX[state[i]]

    def inv_shift() -> None:
        s = state[:]
        for r in range(1, 4):
            for c in range(4):
                state[4 * c + r] = s[4 * ((c - r) % 4) + r]

    def inv_mix() -> None:
        for c in range(4):
            a0, a1, a2, a3 = state[4 * c : 4 * c + 4]
            state[4 * c + 0] = _MUL14[a0] ^ _MUL11[a1] ^ _MUL13[a2] ^ _MUL9[a3]
            state[4 * c + 1] = _MUL9[a0] ^ _MUL14[a1] ^ _MUL11[a2] ^ _MUL13[a3]
            state[4 * c + 2] = _MUL13[a0] ^ _MUL9[a1] ^ _MUL14[a2] ^ _MUL11[a3]
            state[4 * c + 3] = _MUL11[a0] ^ _MUL13[a1] ^ _MUL9[a2] ^ _MUL14[a3]

    add_round(nr)
    for rnd in range(nr - 1, 0, -1):
        inv_shift()
        inv_sub()
        add_round(rnd)
        inv_mix()
    inv_shift()
    inv_sub()
    add_round(0)
    return bytes(state)


# --------------------------------------------------------------------------- #
# SM4 (GB/T 32907-2016)
# --------------------------------------------------------------------------- #

#: S-box from GB/T 32907-2016 Annex A (cross-checked during development
#: against the reference implementation in the ``gmssl`` PyPI package and
#: against the standard's published example vector in :func:`selftest`).
_SM4_SBOX = bytes.fromhex(
    "d690e9fecce13db716b614c228fb2c052b679a762abe04c3aa44132649860699"
    "9c4250f491ef987a33540b43edcfac62e4b31ca9c908e89580df94fa758f3fa6"
    "4707a7fcf37317ba83593c19e6854fa8686b81b27164da8bf8eb0f4b70569d35"
    "1e240e5e6358d1a225227c3b01217887d40046579fd327524c3602e7a0c4c89e"
    "eabf8ad240c738b5a3f7f2cef96115a1e0ae5da49b341a55ad933230f58cb1e3"
    "1df6e22e8266ca60c02923ab0d534e6fd5db3745defd8e2f03ff6a726d6c5b51"
    "8d1baf92bbddbc7f11d95c411f105ad80ac13188a5cd7bbd2d74d012b8e5b4b0"
    "8969974a0c96777e65b9f109c56ec68418f07dec3adc4d2079ee5f3ed7cb3948"
)

_SM4_FK = (0xA3B1BAC6, 0x56AA3350, 0x677D9197, 0xB27022DC)
_SM4_CK = (
    0x00070E15, 0x1C232A31, 0x383F464D, 0x545B6269,
    0x70777E85, 0x8C939AA1, 0xA8AFB6BD, 0xC4CBD2D9,
    0xE0E7EEF5, 0xFC030A11, 0x181F262D, 0x343B4249,
    0x50575E65, 0x6C737A81, 0x888F969D, 0xA4ABB2B9,
    0xC0C7CED5, 0xDCE3EAF1, 0xF8FF060D, 0x141B2229,
    0x30373E45, 0x4C535A61, 0x686F767D, 0x848B9299,
    0xA0A7AEB5, 0xBCC3CAD1, 0xD8DFE6ED, 0xF4FB0209,
    0x10171E25, 0x2C333A41, 0x484F565D, 0x646B7279,
)


def _rol32(x: int, n: int) -> int:
    return ((x << n) | (x >> (32 - n))) & 0xFFFFFFFF


def _sm4_tau(y: int) -> int:
    """S-box substitution of the four bytes of a 32-bit word."""
    return (
        (_SM4_SBOX[(y >> 24) & 0xFF] << 24)
        | (_SM4_SBOX[(y >> 16) & 0xFF] << 16)
        | (_SM4_SBOX[(y >> 8) & 0xFF] << 8)
        | _SM4_SBOX[y & 0xFF]
    )


@lru_cache(maxsize=8192)
def _sm4_expand(key: bytes) -> tuple[int, ...]:
    if len(key) != 16:
        raise ValueError("SM4 key must be 16 bytes")
    k = [
        int.from_bytes(key[4 * i : 4 * i + 4], "big") ^ _SM4_FK[i]
        for i in range(4)
    ]
    rk: list[int] = []
    for i in range(32):
        t = _sm4_tau(k[1] ^ k[2] ^ k[3] ^ _SM4_CK[i])
        k = [k[1], k[2], k[3], k[0] ^ (t ^ _rol32(t, 13) ^ _rol32(t, 23))]
        rk.append(k[3])
    return tuple(rk)


def _sm4_crypt(key: bytes, block: bytes, decrypt: bool) -> bytes:
    if len(block) != 16:
        raise ValueError("SM4 block must be 16 bytes")
    rk = _sm4_expand(key)
    if decrypt:
        rk = rk[::-1]
    x = [int.from_bytes(block[4 * i : 4 * i + 4], "big") for i in range(4)]
    for i in range(32):
        t = _sm4_tau(x[i + 1] ^ x[i + 2] ^ x[i + 3] ^ rk[i])
        t = t ^ _rol32(t, 2) ^ _rol32(t, 10) ^ _rol32(t, 18) ^ _rol32(t, 24)
        x.append(x[i] ^ t)
    return b"".join(x[i].to_bytes(4, "big") for i in range(35, 31, -1))


def sm4_encrypt_block(key: bytes, block: bytes) -> bytes:
    """SM4 encrypt one 16-byte block (GB/T 32907-2016)."""
    return _sm4_crypt(key, block, decrypt=False)


def sm4_decrypt_block(key: bytes, block: bytes) -> bytes:
    """SM4 decrypt one 16-byte block (GB/T 32907-2016)."""
    return _sm4_crypt(key, block, decrypt=True)


# --------------------------------------------------------------------------- #
# Self-tests
# --------------------------------------------------------------------------- #


def selftest() -> dict[str, str]:
    """Replay published cipher vectors; raise ``AssertionError`` on failure.

    Returns a mapping of vector name to ``"ok"`` so the analysis can record
    *which* vectors were checked in the evidence JSON.
    """
    results: dict[str, str] = {}

    # FIPS-197 C.1 -- AES-128
    key = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
    pt = bytes.fromhex("00112233445566778899aabbccddeeff")
    ct = bytes.fromhex("69c4e0d86a7b0430d8cdb78070b4c55a")
    assert aes_encrypt_block(key, pt) == ct, "FIPS-197 AES-128 encrypt vector"
    assert aes_decrypt_block(key, ct) == pt, "FIPS-197 AES-128 decrypt vector"
    results["fips197-aes128"] = "ok"

    # FIPS-197 C.3 -- AES-256
    key256 = bytes.fromhex(
        "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
    )
    ct256 = bytes.fromhex("8ea2b7ca516745bfeafc49904b496089")
    assert aes_encrypt_block(key256, pt) == ct256, "FIPS-197 AES-256 encrypt vector"
    assert aes_decrypt_block(key256, ct256) == pt, "FIPS-197 AES-256 decrypt vector"
    results["fips197-aes256"] = "ok"

    # NIST SP 800-38A F.1.1 -- ECB-AES128 first block
    k = bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c")
    p = bytes.fromhex("6bc1bee22e409f96e93d7e117393172a")
    c = bytes.fromhex("3ad77bb40d7a3660a89ecaf32466ef97")
    assert aes_encrypt_block(k, p) == c and aes_decrypt_block(k, c) == p, (
        "NIST SP 800-38A ECB vector"
    )
    results["nist-sp800-38a-ecb"] = "ok"

    # GB/T 32907-2016 example vector -- SM4
    skey = bytes.fromhex("0123456789abcdeffedcba9876543210")
    spt = bytes.fromhex("0123456789abcdeffedcba9876543210")
    sct = bytes.fromhex("681edf34d206965e86b3e94f536e4246")
    assert sm4_encrypt_block(skey, spt) == sct, "GB/T 32907 SM4 encrypt vector"
    assert sm4_decrypt_block(skey, sct) == spt, "GB/T 32907 SM4 decrypt vector"
    results["gbt32907-sm4"] = "ok"

    # Deterministic round-trips (fixed vectors, no RNG in the analysis).
    for cipher, enc, dec, klen in (
        ("aes128", aes_encrypt_block, aes_decrypt_block, 16),
        ("aes256", aes_encrypt_block, aes_decrypt_block, 32),
        ("sm4", sm4_encrypt_block, sm4_decrypt_block, 16),
    ):
        for i in range(4):
            kk = bytes((i * 7 + j) % 256 for j in range(klen))
            bb = bytes((i * 31 + j * 3) % 256 for j in range(16))
            assert dec(kk, enc(kk, bb)) == bb, f"{cipher} round-trip {i}"
        results[f"{cipher}-roundtrip"] = "ok"

    return results
