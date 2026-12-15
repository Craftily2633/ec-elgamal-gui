#!/usr/bin/env python3
"""Test script for EC-ElGamal GUI application"""
import sys
import os

# Set path for imports
sys.path.insert(0, os.path.join(os.path.dirname(__file__), 'src'))

# Test import and basic functionality
try:
    from ec_elgamal_core import (
        Curve, Point, CURVES, keygen, encrypt, decrypt, encrypt_text, decrypt_text,
        encode, decode, ciphertext_to_dict, ciphertext_from_dict
    )
    print("✓ Core module imports OK")
except ImportError as e:
    print(f"✗ Core import failed: {e}")
    sys.exit(1)

# Test core functionality
try:
    # Test with toy curve
    c = CURVES["toy"]
    d, Q = keygen(c)
    print(f"✓ Generated keys: d={d}, Q={Q}")
    
    # Test encryption
    M = Point(13, 7)
    C1, C2 = encrypt(c, Q, M, 3)
    print(f"✓ Encrypted point {M} -> ({C1}, {C2})")
    
    # Test decryption
    M2 = decrypt(c, d, C1, C2)
    print(f"✓ Decrypted -> {M2}")
    assert M == M2, "Decryption failed!"
    
    # Test text encryption
    t = CURVES["text"]
    d2, Q2 = keygen(t)
    ct = encrypt_text(t, Q2, "Hello")
    print(f"✓ Encrypted text 'Hello' -> {len(ct)} ciphertext pairs")
    
    pt = decrypt_text(t, d2, ct)
    print(f"✓ Decrypted text: '{pt}'")
    assert pt == "Hello", "Text decryption failed!"
    
    print("\n✓ All core tests passed!")
    
except Exception as e:
    print(f"✗ Core test failed: {e}")
    import traceback
    traceback.print_exc()
    sys.exit(1)

# Test GUI module can be loaded
try:
    from PyQt6.QtWidgets import QApplication
    print("✓ PyQt6 imports OK")
except ImportError as e:
    print(f"✗ PyQt6 import failed: {e}")
    sys.exit(1)