# BitShare

Secure nearby file sharing over Wi-Fi with real cryptography.

BitShare is an academic prototype built for the Information Security & Cryptography
semester project (BS Computer Science, 7th semester, COMSATS University Islamabad,
Attock Campus). Two laptops on the same Wi-Fi can discover each other, pair with a
6-digit verification code, and exchange files that are encrypted, integrity-checked,
digitally signed, and recorded in a tamper-evident audit chain.

Status: Phase 1 scaffold complete. Crypto, terminal UI, and nearby transfer are
being added in the next phases.

## Planned features

- Full-screen terminal interface built only on the Python standard library
- Wi-Fi device discovery, pairing with a 6-digit verification code, accept/decline
- AES-GCM and ChaCha20-Poly1305 authenticated file encryption
- SHA-256 integrity verification
- RSA-OAEP key wrapping and ECDH P-256 with HKDF key derivation
- RSA-PSS digital signatures and a local X.509 test certificate authority
- Hash-chain audit ledger that detects tampered records
- Offline package mode using outbox/inbox folders

## Requirements

- Python 3.10 or newer (developed with 3.13)
- `cryptography` (installed automatically with the wheel)

## Install

### Wheel (recommended)

Download `bitshare-1.0.0-py3-none-any.whl` from the GitHub Release, then:

```
pip install bitshare-1.0.0-py3-none-any.whl
bitshare
```

### Windows executable

Download `BitShare.exe` from the GitHub Release and run it. Verify the published
SHA-256 checksum before running. No Python installation is required.

Both install methods generate a fresh identity and keys on first run under
`data/keys/`. Never copy the `data/` folder between laptops.

## Development

```
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
python -m compileall .
python -m unittest discover tests
```

Run the app during development with:

```
python -m bitshare.cli
```

## Project layout

```
bitshare/
  iscrypto/   encryption, hashing, public-key crypto, signatures, certificates
  nearby/     discovery, pairing, trust store, transfer session
  ui/         terminal rendering, widgets, theme, navigation
data/         sample input, keys, outbox, inbox, ledger, trusted peers
tests/        crypto and nearby integration tests
scripts/      local build helpers
```

## Security notes

- Real files are protected only with authenticated encryption (AES-GCM or
  ChaCha20-Poly1305). Classical ciphers and ElGamal are educational only.
- A fresh random key and nonce are generated for every file; nonces are never reused.
- Private keys are generated locally and protected at rest with a passphrase.
- No secret keys are hard-coded in the source code.
- This is an academic prototype, not a production file-sharing service.

## Limitations

- Works on the same Wi-Fi/LAN subnet only; networks with client isolation need a
  manual IP address.
- Windows Firewall prompts once for UDP and TCP access on first run.
- Desktop only; there is no Android or iOS client.
- No NAT traversal or internet relay.
- Bluetooth is intentionally not used because Bluetooth Classic sockets are not
  reliably supported by Python on Windows.
