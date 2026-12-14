# BitShare

BitShare is a secure nearby file sharing prototype for the Information Security and
Cryptography semester project at COMSATS University Islamabad, Attock Campus. It is a
project by **Hafiz Muhammad Ali**.

Two laptops on the same Wi-Fi can discover each other, compare a six digit verification
code, pair, and exchange files that are encrypted, integrity checked, digitally signed,
and recorded in a local audit ledger. The same terminal application also contains a
Crypto Lab that demonstrates every task in the course brief.

## Quick start

```powershell
git clone https://github.com/Muhammad-Ali006/BitShare.git
cd BitShare
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
python -m bitshare
```

On first run, BitShare asks for a display name and a password of at least eight
characters. It creates an RSA key pair, a local test certificate authority, a user
certificate, and the protected key store under `data/keys/`.

The application stores runtime data in `./data` relative to the current working
directory. Run it from a writable folder, or choose another location:

```powershell
python -m bitshare --data-dir C:\Users\Ali\BitShareData
```

Do not copy the `data` folder between laptops. Each laptop must create its own identity
and ledger.

## Main features

| Feature | What it does | Main algorithms and libraries |
|---|---|---|
| Scan and send | Finds nearby devices, pairs with a peer, and sends an encrypted file | UDP discovery, TCP transfer, JSON framing, AES-GCM or ChaCha20-Poly1305, RSA-OAEP, RSA-PSS, SHA-256 |
| Receive a file | Listens for an offer, checks the sender and file, saves the file, and records the event | TCP server, X.509 certificate check, RSA-PSS verification, SHA-256, `socket`, `threading` |
| Trusted devices | Shows paired devices and allows a pinned device to be removed | Certificate fingerprints, trust on first use, JSON trust store |
| Crypto Lab | Runs the eight graded demonstrations from the course brief | Caesar, Vigenère, AES-GCM, ChaCha20-Poly1305, SHA-256, RSA-OAEP, ElGamal, ECDH P-256, HKDF, RSA-PSS, X.509, finite fields |
| Audit ledger | Shows transfer events and proves that a changed block breaks the chain | SHA-256 hash chain |
| Offline packages | Creates and opens a signed encrypted file package without a live connection | RSA-OAEP, AES-GCM or ChaCha20-Poly1305, RSA-PSS, X.509 |
| Identity and certificate | Shows the local certificate and exports it for offline use | RSA 2048, X.509 test CA, password protected key storage |
| Help and task map | Explains the graded tasks, transfer steps, data folders, and keyboard controls | Terminal UI only |

## How to use

### Send a file

1. On the receiving laptop, choose **Receive a file**. It listens on TCP port 37021.
2. On the sending laptop, choose **Scan and send a file**.
3. Wait for the peer to appear, or press `M` and enter the receiver address.
4. Select the peer and press `P` to pair.
5. Compare the six digit code on both laptops, then confirm.
6. Press `S`, choose the file, check the SHA-256 value, and confirm the send.
7. The receiver checks the sender certificate, signature, file size, and hashes before
   saving the file to `data/inbox/`.

Discovery uses UDP port 37020. If the devices cannot find each other, allow BitShare
through Windows Firewall, use the manual IP option, or check that the Wi-Fi network does
not block communication between clients.

### Receive a file

Choose **Receive a file** and wait for an incoming offer. The screen shows the sender
name, certificate fingerprint, file name, size, trust status, and verification code.
Press `Y` to accept or `N` to decline. After a successful transfer, BitShare asks
whether the sender should be trusted for future transfers and records the event in the
local ledger.

### Trusted devices

The **Trusted devices** screen lists paired devices by name and certificate fingerprint.
A device becomes trusted after a successful pairing or after the user confirms a sender
during a transfer. Press `D` to remove a device from the trusted list. Removing trust
does not delete received files or ledger events.

### Crypto Lab

The Crypto Lab contains one screen for each graded task:

- **Task 1:** Caesar and Vigenère encryption and decryption.
- **Task 2:** AES-256-GCM and ChaCha20-Poly1305 file encryption, correct decryption,
  wrong key rejection, and tampered ciphertext rejection.
- **Task 3:** SHA-256 comparison before and after a file modification.
- **Task 4:** RSA-OAEP session key wrapping and an educational ElGamal demonstration.
- **Task 5:** ECDH P-256 key agreement with HKDF-SHA256 and an RSA versus ECC comparison.
- **Task 6:** RSA-PSS signature verification and local X.509 certificate checking.
- **Task 7:** Hash chain validation and tamper detection.
- **Task 8:** GCD, extended GCD, modular inverse, modular exponentiation, primality
  testing, and finite field arithmetic.

The **Security test summary** page lists the negative tests used by the project.

### Audit ledger

Every successful transfer and every offline package event is appended to
`data/ledger.json`. Each block stores the previous block hash and its own hash. If an
earlier block is changed, the next block no longer matches and the ledger validation
fails. The audit screen demonstrates this on a temporary copy of the ledger.

### Offline packages

Offline mode is an extra feature. Export your certificate from **Identity and
certificate**, send the `.pem` file to the other person, and import it while creating a
package. The sender creates a `.pkg` file that is encrypted for the recipient
certificate and signed by the sender. The recipient opens the package, verifies the
sender fingerprint, and saves the file to `data/inbox/`.

### Identity and certificate

The identity screen shows the certificate subject, issuer, fingerprint, and validity
period. The certificate can be exported to `data/outbox/` for offline use. Private keys
remain encrypted with the password chosen during first run.

## Screenshots

The complete set is in `docs/screenshots/`.

![Task 2 file encryption and decryption](docs/screenshots/03-encryption.png)

**Figure 1: Task 2, file encryption and decryption.** AES-GCM result with correct
decryption, wrong key rejection, and tampered ciphertext rejection.

![Task 3 SHA-256 integrity check](docs/screenshots/04-hash.png)

**Figure 2: Task 3, SHA-256 integrity check.** The modified file produces a different
digest.

![Task 6 signature and certificate check](docs/screenshots/07-signature.png)

**Figure 3: Task 6, signature and certificate check.** RSA-PSS verification and local
X.509 certificate status.

![Task 7 hash chain validation](docs/screenshots/08-ledger.png)

**Figure 4: Task 7, hash chain validation.** The ledger validates and the tampered copy
is rejected.

![Scan for nearby devices](docs/screenshots/10-scan.png)

**Figure 5: Scan and send.** A discovered peer with address, fingerprint, trust status,
and pairing code.

![File received](docs/screenshots/14-inbox.png)

**Figure 6: Receive a file.** A successful transfer saved to the receiver inbox.

## System workflow

```text
First run
  name and password -> protected key store -> RSA key pair -> local test CA -> certificate

Discovery
  UDP announcement on port 37020
  manual probe -> peer name, address, port, and certificate fingerprint

Pairing
  both certificates -> six digit verification code
  matching code -> pin the peer fingerprint in the trust store

Send
  TCP connection on port 37021
  HELLO -> OFFER -> ACCEPT or DECLINE -> PAYLOAD -> DONE -> COMPLETE
  package = encrypted file + wrapped key + signed manifest
  receiver verifies certificate, fingerprint, signature, package hash, and file hash
  file saved to inbox -> ledger block appended

Offline
  recipient certificate + file -> signed encrypted package in outbox
  recipient opens package -> verifies sender fingerprint -> file saved to inbox
```

## Algorithms and libraries

| Area | Implementation |
|---|---|
| Classical ciphers | Caesar shift and Vigenère keyword cipher |
| File encryption | AES-256-GCM and ChaCha20-Poly1305 with a fresh key and nonce |
| Integrity | SHA-256 for the plaintext, encrypted payload, and package |
| Key wrapping | RSA-OAEP with a 2048 bit RSA key |
| Key agreement | ECDH over NIST P-256 and HKDF-SHA256 |
| Digital signature | RSA-PSS with SHA-256 |
| Certificates | X.509 user certificate and local test CA |
| Audit | SHA-256 hash chain with previous hash links |
| Mathematics | GCD, extended GCD, modular inverse, modular exponentiation, primality test, finite field GF(p) |
| Language | Python 3.10 or newer |
| Cryptography library | `cryptography` 42 or newer |
| Standard library | `socket`, `threading`, `json`, `hashlib`, `secrets`, `argparse`, `pathlib`, `unittest` |
| Interface | Full screen terminal UI built with the Python standard library |

## Install

### From source

```powershell
git clone https://github.com/Muhammad-Ali006/BitShare.git
cd BitShare
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
python -m bitshare
```

### From a wheel

Download `bitshare-1.0.0-py3-none-any.whl` from the GitHub Releases page, then run:

```powershell
pip install bitshare-1.0.0-py3-none-any.whl
bitshare
```

### Windows executable

Download `BitShare.exe` from the GitHub Releases page, check it against
`SHA256SUMS.txt`, and run it. Python is not required for the executable.

## Build and test

```powershell
python -m compileall -q bitshare
python -m unittest discover tests -v
```

The automated suite covers authenticated encryption, wrong key and tampered ciphertext
failures, RSA-OAEP, ElGamal, ECDH, signatures, certificates, ledger tampering, package
tampering, discovery, pairing, trust storage, framing limits, loopback transfers,
declined offers, untrusted peers, wrong fingerprints, form input, and application event
logging. The suite passes.

For a non-interactive demonstration and evidence file:

```powershell
python -m bitshare.demo --file data/sample.txt --output docs/evidence/demo_transcript.txt
```

### Release build

```powershell
python -m pip install pyinstaller build
.\scripts\build_release.ps1
```

The build script runs the tests, creates the wheel, creates the Windows executable, and
writes `dist/SHA256SUMS.txt`. Release files are published on GitHub Releases.

## Project layout

```text
bitshare/
  __main__.py        starts python -m bitshare
  cli.py             arguments, identity unlock, screen lifecycle
  app.py             main menu, scan, send, receive, trust, ledger, offline screens
  lab.py             Crypto Lab demonstrations
  demo.py            non-interactive evidence runner
  paths.py           data folder layout
  storage.py         atomic file writes
  iscrypto/          ciphers, hashes, RSA, ECC, signatures, certificates, ledger
  nearby/            discovery, pairing, protocol, trust, transfer
  ui/                terminal screen, theme, widgets, forms, key decoding
tests/               crypto, UI, nearby, config, and application tests
docs/
  evidence/          demonstration transcript
  screenshots/       captured application screenshots
  report/            COMSATS project report source
scripts/             release build and executable entry point
data/                sample input and generated runtime files
```

## Troubleshooting

| Problem | Check |
|---|---|
| Peer does not appear | Same Wi-Fi or LAN, firewall allows UDP 37020 and TCP 37021, client isolation disabled |
| Could not connect | Receiver must be on the Receive screen, or use manual IP with the correct port |
| Port already in use | Close another BitShare instance using the same ports |
| Wrong password | Use the password chosen when the identity was created |
| Certificate invalid | Create a fresh identity if the local test certificate has expired |
| Ledger error | Restore `data/ledger.json` from backup or reset the demo data |
| Trust store error | Restore `data/trusted_peers.json` or delete it to pair again |
| Terminal display looks wrong | Use Windows Terminal or PowerShell, or run with `--no-color` |

Reset local demo state without deleting source files:

```powershell
Remove-Item -Recurse -Force data\keys, data\inbox, data\outbox, data\evidence
Remove-Item -Force data\ledger.json, data\trusted_peers.json
```

## Limitations

- Works on the same Wi-Fi or LAN subnet only. There is no internet relay or NAT traversal.
- Supports one transfer session at a time.
- Uses a local test CA and trust on first use, not a public key infrastructure.
- Does not provide certificate revocation or a central user directory.
- The audit ledger is local to each machine, not a distributed blockchain.
- The interface is desktop terminal only.
- Bluetooth is not used because Python Bluetooth Classic support is not reliable on Windows.

## License

MIT. See `LICENSE`.
