# EC-ElGamal GUI

A graphical interface for Elliptic Curve ElGamal encryption/decryption.

## Features

- **Multiple Curves**: Toy curve (slide example), Text curve (ASCII encoding), secp256k1 (Bitcoin curve)
- **Key Management**: Generate, export, and import key pairs
- **Encryption**: Encrypt plaintext text or curve points using a public key
- **Decryption**: Decrypt ciphertext using a private key
- **Ciphertext Export**: Save encrypted data to JSON files

## Requirements

- Python 3.11+
- PyQt6

## Installation

```bash
# Clone the repository
git clone <repo-url>
cd ec-elgamal-gui

# Create virtual environment and install dependencies
python3 -m venv venv
./venv/bin/pip install -r requirements.txt

# Run the application
./venv/bin/python src/main.py
```

## Usage

### Keys Tab
1. Select a curve from the dropdown
2. Click "Generate Key Pair" to create a private/public key
3. Copy keys to clipboard or export to JSON

### Encrypt Tab
1. Select the encryption curve
2. Enter the public key (X, Y coordinates)
3. Choose text or point message type
4. Enter your message
5. Click "Encrypt" and export if needed

### Decrypt Tab
1. Select the same curve used for encryption
2. Enter the private key (d)
3. Load or paste the ciphertext JSON
4. Click "Decrypt" and copy the plaintext

## Algorithm

Elliptic Curve ElGamal is a public-key cryptosystem based on elliptic curve mathematics:

- **Encryption**: `C1 = k*G`, `C2 = M + k*Q`
- **Decryption**: `M = C2 - d*C1`

Where:
- `G` is the curve generator point
- `d` is the private key (random integer)
- `Q = d*G` is the public key
- `k` is a random integer for each encryption
- `M` is the message point

## License

MIT License

## Author

Ahmed Salama (ahmed_salama@0002007.xyz)