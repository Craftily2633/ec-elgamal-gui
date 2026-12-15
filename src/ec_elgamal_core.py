"""
Elliptic-Curve ElGamal (EC-ElGamal) Core Library
Curve: y^2 = x^3 + a*x + b  (mod p)
"""
import random
import json
from typing import Optional, Tuple, List, Union
from dataclasses import dataclass, asdict


@dataclass
class Point:
    """Elliptic curve point (x, y) or None for point at infinity"""
    x: Optional[int] = None
    y: Optional[int] = None

    def is_infinity(self) -> bool:
        return self.x is None and self.y is None

    def to_tuple(self) -> Optional[Tuple[int, int]]:
        if self.is_infinity():
            return None
        return (self.x, self.y)

    @classmethod
    def from_tuple(cls, t: Optional[Tuple[int, int]]) -> 'Point':
        if t is None:
            return cls()
        return cls(t[0], t[1])

    def __eq__(self, other: 'Point') -> bool:
        if self.is_infinity() and other.is_infinity():
            return True
        if self.is_infinity() or other.is_infinity():
            return False
        return self.x == other.x and self.y == other.y

    def __repr__(self) -> str:
        if self.is_infinity():
            return "O (infinity)"
        return f"({self.x}, {self.y})"


class Curve:
    def __init__(self, a: int, b: int, p: int, G: Tuple[int, int], n: int, name: str = "Custom"):
        self.a, self.b, self.p = a, b, p
        self.G = Point.from_tuple(G)
        self.n = n
        self.name = name

    def is_on_curve(self, P: Point) -> bool:
        if P.is_infinity():
            return True
        return (P.y * P.y - (P.x ** 3 + self.a * P.x + self.b)) % self.p == 0

    def neg(self, P: Point) -> Point:
        if P.is_infinity():
            return Point()
        return Point(P.x, (-P.y) % self.p)

    def add(self, P: Point, Q: Point) -> Point:
        if P.is_infinity():
            return Q
        if Q.is_infinity():
            return P
        if P.x == Q.x and (P.y + Q.y) % self.p == 0:
            return Point()  # P + (-P) = O

        if P == Q:  # point doubling
            lam = (3 * P.x * P.x + self.a) * pow(2 * P.y, -1, self.p)
        else:  # point addition
            lam = (Q.y - P.y) * pow(Q.x - P.x, -1, self.p)

        lam %= self.p
        x3 = (lam * lam - P.x - Q.x) % self.p
        y3 = (lam * (P.x - x3) - P.y) % self.p
        return Point(x3, y3)

    def mul(self, k: int, P: Point) -> Point:
        """Double-and-add: k*P"""
        R = Point()
        while k > 0:
            if k & 1:
                R = self.add(R, P)
            P = self.add(P, P)
            k >>= 1
        return R

    def __repr__(self) -> str:
        return f"Curve({self.name}: y^2 = x^3 + {self.a}x + {self.b} mod {self.p}, G={self.G}, n={self.n})"


# Predefined curves
CURVES = {
    "toy": Curve(a=2, b=2, p=17, G=(5, 1), n=19, name="Toy (Slide Example)"),
    "text": Curve(a=2, b=2, p=151, G=(0, 46), n=157, name="Text Curve (ASCII)"),
    "secp256k1": Curve(
        a=0, b=7, p=0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F,
        G=(0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
           0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8),
        n=0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141,
        name="secp256k1 (Bitcoin)"
    ),
}


def keygen(curve: Curve) -> Tuple[int, Point]:
    """Generate private key d and public key Q = d*G"""
    d = random.randint(1, curve.n - 1)
    Q = curve.mul(d, curve.G)
    return d, Q


def encrypt(curve: Curve, Q: Point, M: Point, k: Optional[int] = None) -> Tuple[Point, Point]:
    """Encrypt point M with public key Q, returns (C1, C2)"""
    if not curve.is_on_curve(M):
        raise ValueError("Message point is not on the curve")
    if k is None:
        k = random.randint(1, curve.n - 1)
    C1 = curve.mul(k, curve.G)
    C2 = curve.add(M, curve.mul(k, Q))
    return C1, C2


def decrypt(curve: Curve, d: int, C1: Point, C2: Point) -> Point:
    """Decrypt (C1, C2) with private key d"""
    if not (curve.is_on_curve(C1) and curve.is_on_curve(C2)):
        raise ValueError("Invalid ciphertext: point not on curve")
    S = curve.mul(d, C1)
    return curve.add(C2, curve.neg(S))


def encode(curve: Curve, m: int) -> Point:
    """Encode integer m as point m*G"""
    return curve.mul(m, curve.G)


def decode(curve: Curve, M: Point) -> Optional[int]:
    """Decode point M to integer m by brute force (only works for small curves)"""
    for m in range(curve.n):
        if curve.mul(m, curve.G) == M:
            return m
    return None


def encrypt_text(curve: Curve, Q: Point, text: str) -> List[Tuple[Point, Point]]:
    """Encrypt each character as ASCII code -> point -> (C1, C2)"""
    ciphertext = []
    for ch in text:
        m = ord(ch)
        if m >= curve.n:
            raise ValueError(f"Character {ch!r} (ASCII {m}) exceeds curve order {curve.n}")
        ciphertext.append(encrypt(curve, Q, encode(curve, m)))
    return ciphertext


def decrypt_text(curve: Curve, d: int, ciphertext: List[Tuple[Point, Point]]) -> str:
    """Decrypt list of (C1, C2) pairs to text"""
    text = ""
    for C1, C2 in ciphertext:
        m = decode(curve, decrypt(curve, d, C1, C2))
        if m is None:
            raise ValueError("Failed to decode point")
        text += chr(m)
    return text


# Serialization helpers
def point_to_dict(p: Point) -> dict:
    if p.is_infinity():
        return {"infinity": True}
    return {"x": p.x, "y": p.y}


def point_from_dict(d: dict) -> Point:
    if d.get("infinity"):
        return Point()
    return Point(d["x"], d["y"])


def ciphertext_to_dict(ct: List[Tuple[Point, Point]]) -> List[dict]:
    return [{"C1": point_to_dict(c1), "C2": point_to_dict(c2)} for c1, c2 in ct]


def ciphertext_from_dict(data: List[dict]) -> List[Tuple[Point, Point]]:
    return [(point_from_dict(item["C1"]), point_from_dict(item["C2"])) for item in data]


def keys_to_dict(d: int, Q: Point) -> dict:
    return {"private_key": d, "public_key": point_to_dict(Q)}


def keys_from_dict(data: dict, curve: Curve) -> Tuple[int, Point]:
    return data["private_key"], point_from_dict(data["public_key"])


if __name__ == "__main__":
    # Worked example on the small curve
    c = CURVES["toy"]
    d = 7
    Q = c.mul(d, c.G)
    C1, C2 = encrypt(c, Q, Point(13, 7), 3)
    print("Encrypt:", C1, C2)
    print("Decrypt:", decrypt(c, d, C1, C2))

    # Text example
    t = CURVES["text"]
    d, Q = keygen(t)
    ciphertext = encrypt_text(t, Q, "Hi Bob")
    print("Encrypt:", ciphertext)
    print("Decrypt:", decrypt_text(t, d, ciphertext))