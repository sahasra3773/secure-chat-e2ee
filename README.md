# Secure Chat App — End-to-End Encryption (RSA + AES)

This is a minimal educational project that demonstrates **true end‑to‑end encryption** with a hybrid scheme:
- **AES‑GCM** to encrypt each message
- **RSA‑OAEP (2048 / SHA‑256)** to **wrap** the AES key for the recipient

All encryption/decryption happens **in the browser** using the Web Crypto API. The Flask server (with Flask‑SocketIO) only relays and stores **encrypted blobs**. It **cannot decrypt** your messages, which matches the intent of apps like Signal/WhatsApp.

> Note: Your original spec named Python's `cryptography` library. Because the server must never see plaintext, the crypto is in the browser. The server uses Python only for networking and storing ciphertext. You can extend the server to add integrity/signature features if you want to practice with `cryptography` in Python—just keep private keys client‑side.

## Features
- User generates an RSA key pair in the browser; public key is registered on the server.
- Messages are encrypted with fresh AES‑256‑GCM keys and IVs.
- The AES key is wrapped with the recipient's RSA public key.
- Real‑time delivery via Socket.IO (rooms per‑user).
- Encrypted history saved in SQLite (ciphertext only).

## Quick Start

```bash
# 1) Python env
python -m venv .venv
source .venv/bin/activate  # Windows: .venv\Scripts\activate

# 2) Install deps
pip install -r requirements.txt

# 3) Run
python -m secure_chat.app
# Open http://localhost:5000 in two different browsers or tabs.
```

## How it works (flow)

1. **Key generation (client)**: Uses WebCrypto to create RSA‑OAEP keypair. Private key is stored in `localStorage` (for demo). Export/import buttons let you back up/restore the private key.
2. **Registration**: Client posts `username` + **public key JWK** to `/api/register`. Server stores it.
3. **Sending a message**:
   - Client requests recipient's public key from `/api/pubkey/:username`.
   - Client generates a fresh AES‑GCM key, encrypts plaintext → ciphertext + IV.
   - Client wraps the AES key with recipient’s RSA‑OAEP public key.
   - Client sends `{ciphertext_b64, iv_b64, wrapped_key_b64, sender, recipient, timestamp}` over Socket.IO.
4. **Server**: Stores the encrypted payload in SQLite and relays it to the recipient’s room. **No decryption** on server.
5. **Receiving (client)**: Recipient uses their **private** RSA key to unwrap AES key, then decrypts ciphertext.

## Security notes (for learning)
- For production, store private keys in **IndexedDB** or the Web Crypto **secure key store**, not localStorage. Use a passphrase to encrypt backups.
- Add **sender authentication** with digital signatures (e.g., RSA‑PSS) to prevent spoofing and provide authenticity.
- Add **forward secrecy** by doing per‑session ECDH (X25519 / P‑256) and deriving message keys (Double Ratchet is what Signal uses).
- Handle key rotation, user identity keys vs. one‑time pre‑keys, and safety‑number verification for MITM resistance.
- Consider end‑to‑end **attachments** via streaming encryption and chunking.

## API (minimal)
- `POST /api/register` → `{ username, publicKeyJwk }`
- `GET  /api/pubkey/<username>` → `{ username, publicKeyJwk }`
- `GET  /api/history?me=<me>&with=<user>` → Encrypted messages (as saved).

## Folder Structure
```
secure_chat/
  __init__.py
  app.py
  models.py
  config.py
  templates/index.html
  static/js/{chat.js, crypto_utils.js}
  static/css/style.css
requirements.txt
README.md
.env.example
```

Enjoy hacking! 🔐
