# Genamind Crypto Core 🛡️

**genamind-crypto-core** is the open-source cryptographic engine powering the [Genamind](https://genamind.com) ecosystem. 

Dedicated to absolute privacy and zero-knowledge architecture, this library provides a high-level wrapper around the industry-standard **Signal Protocol**, utilizing `@wireapp/proteus`. 

---

## 🔒 Security Architecture

In alignment with **Kerckhoffs's principle**, we believe that the security of a communication system should depend entirely on the secrecy of the keys, not the obscurity of the code. This repository contains the exact cryptographic logic used in Genamind production.

### Features
* **Double Ratchet Algorithm:** Per-message forward secrecy and future secrecy (self-healing).
* **X3DH (Extended Triple Diffie-Hellman):** Asynchronous offline key agreement.
* **Device-Local Key Generation:** Cryptographic Identity KeyPairs (Ed25519) and PreKeys (Curve25519) are generated locally in the browser/device and never transmitted over the internet.
* **Zero-Knowledge Backend:** The database only stores or transmits `ChaCha20-Poly1305` authenticated encrypted payloads. 

---

## 🚀 Usage

This package provides two primary modules:
1. `SignalProtocol`: Raw Double Ratchet cryptography primitives.
2. `SignalService`: A high-level IndexedDB wrapper for managing sessions, PreKey bundles, and Web Crypto logic.

### Installation

```bash
npm install genamind-crypto-core @wireapp/proteus
```

### Example

```typescript
import { 
    initializeE2E, 
    encryptForPeer, 
    decryptFromPeer 
} from 'genamind-crypto-core';

// 1. Initialize local identity returning a base64 public key
await initializeE2E(myUserId, sessionToken);

// 2. Encrypt text (Double Ratchet Session)
const encryptedMessage = await encryptForPeer(
    myUserId,
    bobId,
    bobPublicKey, 
    "Top secret AI prompt!"
);

// 3. Decrypt text on receiver side
const plaintext = await decryptFromPeer(
    bobId,
    myUserId,
    myPublicKey,
    encryptedMessage
);
```

## 🤝 Open Source Commitment

Genamind is committed to protecting user data. While our server infrastructure, AI reasoning models, and business logic remain proprietary to protect commercial integrity, our encryption core will always remain open for community audit.

**License:** MIT
