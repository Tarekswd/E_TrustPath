"""Secret, verifiable draw of the silent adopters (paper, "Who draws the set?"): cryptographic sortition with the verifiable random function
ECVRF-EDWARDS25519-SHA512-TAI of RFC 9381. Every registered AS evaluates it under its own key on a public seed that is drawn after the
keys were registered, and is a member if the output is below share * 2^512. Nobody else can tell, until the AS shows its proof.

shortcut: plain Python integers leak the key by timing; use a constant-time library before any real deployment."""
import hashlib

P = 2**255 - 19
Q = 2**252 + 27742317777372353535851937790883648493
D = -121665 * pow(121666, -1, P) % P
SUITE = b"\x03"
Point = tuple[int, int, int, int]  # extended coordinates X, Y, Z, T with x = X/Z, y = Y/Z, xy = T/Z
ZERO: Point = (0, 1, 1, 0)


def _hash(*parts: bytes) -> bytes:
    return hashlib.sha512(b"".join(parts)).digest()


def _add(a: Point, b: Point) -> Point:
    s, t = (a[1] - a[0]) * (b[1] - b[0]) % P, (a[1] + a[0]) * (b[1] + b[0]) % P
    u, v = 2 * a[3] * b[3] * D % P, 2 * a[2] * b[2] % P
    e, f, g, h = t - s, v - u, v + u, t + s
    return e * f % P, g * h % P, f * g % P, e * h % P


def _mul(n: int, a: Point) -> Point:
    out = ZERO
    while n:
        if n & 1:
            out = _add(out, a)
        a, n = _add(a, a), n >> 1
    return out


def _neg(a: Point) -> Point:
    return -a[0] % P, a[1], a[2], -a[3] % P


def _encode(a: Point) -> bytes:
    z = pow(a[2], -1, P)
    return (a[1] * z % P | (a[0] * z % P & 1) << 255).to_bytes(32, "little")


def _decode(b: bytes) -> Point | None:
    y = int.from_bytes(b, "little")
    sign, y = y >> 255, y & (1 << 255) - 1
    if len(b) != 32 or y >= P:
        return None
    square = (y * y - 1) * pow(D * y * y + 1, -1, P) % P
    x = pow(square, (P + 3) // 8, P)
    if x * x % P != square:
        x = x * pow(2, (P - 1) // 4, P) % P
    if x * x % P != square or (x == 0 and sign):
        return None
    if x & 1 != sign:
        x = P - x
    return x, y, 1, x * y % P


BASE = _decode((4 * pow(5, -1, P) % P).to_bytes(32, "little"))


def _secret(key: bytes) -> tuple[int, bytes]:
    h = _hash(key)
    return int.from_bytes(h[:32], "little") & (1 << 254) - 8 | 1 << 254, h[32:]


def public_key(key: bytes) -> bytes:
    return _encode(_mul(_secret(key)[0], BASE))


def _to_curve(pk: bytes, alpha: bytes) -> Point:
    for i in range(256):
        h = _decode(_hash(SUITE, b"\x01", pk, alpha, bytes([i]), b"\x00")[:32])
        if h is not None and _encode(h := _mul(8, h)) != _encode(ZERO):
            return h
    raise ValueError("no point found")


def _challenge(*points: bytes) -> int:
    return int.from_bytes(_hash(SUITE, b"\x02", *points, b"\x00")[:16], "little")


def _output(gamma: Point) -> bytes:
    return _hash(SUITE, b"\x03", _encode(_mul(8, gamma)), b"\x00")


def prove(key: bytes, alpha: bytes) -> tuple[bytes, bytes]:
    """(output, proof) of the function under the 32-byte secret key on the input alpha."""
    x, prefix = _secret(key)
    pk = _encode(_mul(x, BASE))
    h = _to_curve(pk, alpha)
    gamma, hs = _mul(x, h), _encode(h)
    k = int.from_bytes(_hash(prefix, hs), "little") % Q
    c = _challenge(pk, hs, _encode(gamma), _encode(_mul(k, BASE)), _encode(_mul(k, h)))
    return _output(gamma), _encode(gamma) + c.to_bytes(16, "little") + ((k + c * x) % Q).to_bytes(32, "little")


def verify(pk: bytes, alpha: bytes, proof: bytes) -> bytes | None:
    """The output if the proof is valid, else None. The key is validated, as RFC 9381 asks for keys that are not trusted."""
    y, gamma = _decode(pk), _decode(proof[:32])
    c, s = int.from_bytes(proof[32:48], "little"), int.from_bytes(proof[48:], "little")
    if y is None or gamma is None or len(proof) != 80 or s >= Q or _encode(_mul(8, y)) == _encode(ZERO):
        return None
    h = _to_curve(pk, alpha)
    u = _add(_mul(s, BASE), _neg(_mul(c, y)))
    v = _add(_mul(s, h), _neg(_mul(c, gamma)))
    return _output(gamma) if c == _challenge(pk, _encode(h), proof[:32], _encode(u), _encode(v)) else None


def drawn(output: bytes, share: float) -> bool:
    return int.from_bytes(output, "big") < int(share * 2**64) << 448


def accept(registered: dict[int, bytes], asn: int, seed: bytes, share: float, proof: bytes) -> bool:
    """The collector's check: is this registered AS a member for this seed?"""
    out = verify(registered[asn], seed, proof) if asn in registered else None
    return out is not None and drawn(out, share)
