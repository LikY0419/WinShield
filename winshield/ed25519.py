"""纯 Python RFC 8032 Ed25519 签名与验签（零第三方依赖，用于 update.json 离线签名验证）。"""
from __future__ import annotations

import hashlib
import secrets

_P = 2**255 - 19
_L = 2**252 + 27742317777372353535851937790883648493
_D = (-121665 * pow(121666, _P - 2, _P)) % _P
_I = pow(2, (_P - 1) // 4, _P)


def _inv(z: int) -> int:
    return pow(z, _P - 2, _P)


def _xrecover(y: int) -> int:
    xx = (y * y - 1) * _inv(_D * y * y + 1) % _P
    x = pow(xx, (_P + 3) // 8, _P)
    if (x * x - xx) % _P != 0:
        x = (x * _I) % _P
    if (x * x - xx) % _P != 0:
        raise ValueError("invalid point on ed25519 curve")
    if x % 2 != 0:
        x = _P - x
    return x


_BY = (4 * _inv(5)) % _P
_BX = _xrecover(_BY)
_B = (_BX % _P, _BY % _P, 1, (_BX * _BY) % _P)
_NEUTRAL = (0, 1, 1, 0)


def _point_add(p1: tuple[int, int, int, int], p2: tuple[int, int, int, int]) -> tuple[int, int, int, int]:
    x1, y1, z1, t1 = p1
    x2, y2, z2, t2 = p2
    a = ((y1 - x1) * (y2 - x2)) % _P
    b = ((y1 + x1) * (y2 + x2)) % _P
    c = (2 * _D * t1 * t2) % _P
    d = (2 * z1 * z2) % _P
    e = (b - a) % _P
    f = (d - c) % _P
    g = (d + c) % _P
    h = (b + a) % _P
    return ((e * f) % _P, (g * h) % _P, (f * g) % _P, (e * h) % _P)


def _scalar_mul(s: int, point: tuple[int, int, int, int]) -> tuple[int, int, int, int]:
    res = _NEUTRAL
    addend = point
    k = s
    while k > 0:
        if k & 1:
            res = _point_add(res, addend)
        addend = _point_add(addend, addend)
        k >>= 1
    return res


def _encode_point(point: tuple[int, int, int, int]) -> bytes:
    x, y, z, _ = point
    zi = _inv(z)
    xp = (x * zi) % _P
    yp = (y * zi) % _P
    out = bytearray(yp.to_bytes(32, "little"))
    if xp & 1:
        out[31] |= 0x80
    return bytes(out)


def _decode_point(raw: bytes) -> tuple[int, int, int, int]:
    if not isinstance(raw, (bytes, bytearray)) or len(raw) != 32:
        raise ValueError("public key / point must be 32 bytes")
    y = int.from_bytes(raw, "little") & ((1 << 255) - 1)
    if y >= _P:
        raise ValueError("y coordinate out of range")
    sign_bit = (raw[31] >> 7) & 1
    x = _xrecover(y)
    if x == 0 and sign_bit == 1:
        raise ValueError("non-canonical zero x with sign bit")
    if (x & 1) != sign_bit:
        x = _P - x
    return (x, y, 1, (x * y) % _P)


def _point_equal(p1: tuple[int, int, int, int], p2: tuple[int, int, int, int]) -> bool:
    x1, y1, z1, _ = p1
    x2, y2, z2, _ = p2
    return (x1 * z2 - x2 * z1) % _P == 0 and (y1 * z2 - y2 * z1) % _P == 0


def _clamp_scalar(h_head: bytes) -> int:
    b = bytearray(h_head)
    b[0] &= 248
    b[31] &= 127
    b[31] |= 64
    return int.from_bytes(b, "little")


def generate_keypair() -> tuple[bytes, bytes]:
    """生成 (32 字节私钥 seed, 32 字节公钥)。"""
    seed = secrets.token_bytes(32)
    return seed, public_key_from_seed(seed)


def public_key_from_seed(seed: bytes) -> bytes:
    """从 32 字节私钥 seed 派生 32 字节 Ed25519 公钥。"""
    if not isinstance(seed, (bytes, bytearray)) or len(seed) != 32:
        raise ValueError("Ed25519 private seed must be 32 bytes")
    h = hashlib.sha512(seed).digest()
    a = _clamp_scalar(h[:32])
    return _encode_point(_scalar_mul(a, _B))


def sign(seed: bytes, message: bytes) -> bytes:
    """使用 32 字节私钥 seed 对 message 计算 64 字节 RFC 8032 Ed25519 签名。"""
    if not isinstance(seed, (bytes, bytearray)) or len(seed) != 32:
        raise ValueError("Ed25519 private seed must be 32 bytes")
    h = hashlib.sha512(seed).digest()
    a = _clamp_scalar(h[:32])
    prefix = h[32:]
    pub = _encode_point(_scalar_mul(a, _B))
    r = int.from_bytes(hashlib.sha512(prefix + message).digest(), "little") % _L
    r_point = _encode_point(_scalar_mul(r, _B))
    k = int.from_bytes(hashlib.sha512(r_point + pub + message).digest(), "little") % _L
    s = (r + k * a) % _L
    return r_point + s.to_bytes(32, "little")


def verify(public_key: bytes, message: bytes, signature: bytes) -> bool:
    """使用 32 字节公钥验证 64 字节 RFC 8032 Ed25519 签名；任何非法输入均返回 False。"""
    if (not isinstance(public_key, (bytes, bytearray)) or len(public_key) != 32
            or not isinstance(signature, (bytes, bytearray)) or len(signature) != 64):
        return False
    try:
        a_point = _decode_point(bytes(public_key))
        r_bytes = bytes(signature[:32])
        r_point = _decode_point(r_bytes)
        s = int.from_bytes(signature[32:], "little")
        if s >= _L:
            return False
        k = int.from_bytes(hashlib.sha512(r_bytes + bytes(public_key) + message).digest(), "little") % _L
        lhs = _scalar_mul(s, _B)
        rhs = _point_add(r_point, _scalar_mul(k, a_point))
        return _point_equal(lhs, rhs)
    except Exception:
        return False
