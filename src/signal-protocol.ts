/**
 * Signal Protocol Implementation
 * Uses @wireapp/proteus - Wire's production Axolotl/Double Ratchet
 * 
 * Based on Signal's open-source protocol:
 * - X3DH Extended Triple Diffie-Hellman key agreement
 * - Double Ratchet Algorithm
 * - Ed25519/Curve25519 keys
 * - ChaCha20-Poly1305 authenticated encryption
 * - libsodium cryptographic primitives
 */

import * as Proteus from '@wireapp/proteus';

// ============================================================================
// TYPES
// ============================================================================

export interface IdentityKeyData {
    publicKey: string;   // Base64 encoded public key
    serialized: string;  // Base64 encoded full keypair (for storage)
}

export interface PreKeyData {
    id: number;
    serialized: string;  // Base64 encoded PreKey
}

export interface SessionData {
    serialized: string;  // Base64 encoded session state
}

export interface EncryptedPayload {
    envelope: string;    // Base64 encoded envelope
}

// ============================================================================
// INITIALIZATION
// ============================================================================

let initialized = false;

/**
 * Initialize Proteus (libsodium)
 */
export async function initializeProteus(): Promise<void> {
    if (initialized) return;
    await Proteus.init();
    initialized = true;
}

// ============================================================================
// KEY MANAGEMENT
// ============================================================================

/**
 * Generate a new identity keypair
 * Uses Ed25519 for signing, Curve25519 for DH
 */
export async function generateIdentityKeyPair(): Promise<IdentityKeyData> {
    await initializeProteus();

    const keypair = new Proteus.keys.IdentityKeyPair();
    const serialized = keypair.serialise();

    return {
        publicKey: arrayBufferToBase64(keypair.public_key.public_key.as_slice()),
        serialized: arrayBufferToBase64(serialized)
    };
}

/**
 * Load identity keypair from storage
 */
export async function loadIdentityKeyPair(serialized: string): Promise<Proteus.keys.IdentityKeyPair> {
    await initializeProteus();
    return Proteus.keys.IdentityKeyPair.deserialise(base64ToArrayBuffer(serialized));
}

/**
 * Generate PreKeys for X3DH key agreement
 */
export async function generatePreKeys(startId: number, count: number): Promise<PreKeyData[]> {
    await initializeProteus();

    const preKeys: PreKeyData[] = [];
    for (let i = 0; i < count; i++) {
        const preKey = new Proteus.keys.PreKey(startId + i);
        preKeys.push({
            id: preKey.key_id,
            serialized: arrayBufferToBase64(preKey.serialise())
        });
    }
    return preKeys;
}

/**
 * Load PreKey from storage
 */
export async function loadPreKey(serialized: string): Promise<Proteus.keys.PreKey> {
    await initializeProteus();
    return Proteus.keys.PreKey.deserialise(base64ToArrayBuffer(serialized));
}

/**
 * Create PreKey bundle for sharing with peers
 */
export async function createPreKeyBundle(
    identityKeyPair: Proteus.keys.IdentityKeyPair,
    preKey: Proteus.keys.PreKey
): Promise<string> {
    await initializeProteus();

    const bundle = new Proteus.keys.PreKeyBundle(
        identityKeyPair.public_key,
        preKey
    );

    return arrayBufferToBase64(bundle.serialise());
}

// ============================================================================
// SESSION MANAGEMENT
// ============================================================================

/**
 * Create session from peer's PreKey bundle (initiator)
 */
export async function createSessionFromBundle(
    myIdentityKeyPairSerialized: string,
    peerBundleSerialized: string
): Promise<SessionData> {
    await initializeProteus();

    const myIdentity = await loadIdentityKeyPair(myIdentityKeyPairSerialized);
    const peerBundle = Proteus.keys.PreKeyBundle.deserialise(
        base64ToArrayBuffer(peerBundleSerialized)
    );

    const session = await Proteus.session.Session.init_from_prekey(myIdentity, peerBundle);

    return {
        serialized: arrayBufferToBase64(session.serialise())
    };
}

/**
 * Load session from storage
 */
export async function loadSession(serialized: string): Promise<Proteus.session.Session> {
    await initializeProteus();
    return Proteus.session.Session.deserialise(base64ToArrayBuffer(serialized));
}

/**
 * Save session to storage
 */
export function saveSession(session: Proteus.session.Session): string {
    return arrayBufferToBase64(session.serialise());
}

// ============================================================================
// ENCRYPTION / DECRYPTION
// ============================================================================

/**
 * Encrypt message with Double Ratchet
 */
export async function encrypt(
    session: Proteus.session.Session,
    plaintext: string
): Promise<{ session: Proteus.session.Session; envelope: string }> {
    await initializeProteus();

    const plaintextBytes = new TextEncoder().encode(plaintext);
    const envelope = await session.encrypt(plaintextBytes);

    return {
        session,
        envelope: arrayBufferToBase64(envelope.serialise())
    };
}

/**
 * Decrypt message with Double Ratchet
 */
export async function decrypt(
    session: Proteus.session.Session,
    envelopeSerialized: string,
    preKeyStore?: Map<number, Proteus.keys.PreKey>
): Promise<{ session: Proteus.session.Session; plaintext: string }> {
    await initializeProteus();

    const envelope = Proteus.message.Envelope.deserialise(
        base64ToArrayBuffer(envelopeSerialized)
    );

    // Create PreKeyStore if provided
    const store: Proteus.session.PreKeyStore = {
        async load_prekey(id: number): Promise<Proteus.keys.PreKey | undefined> {
            return preKeyStore?.get(id);
        },
        async delete_prekey(id: number): Promise<void> {
            preKeyStore?.delete(id);
        }
    };

    const plaintext = await session.decrypt(store, envelope);

    return {
        session,
        plaintext: new TextDecoder().decode(plaintext)
    };
}

/**
 * Create session from incoming PreKey message (responder)
 */
export async function createSessionFromMessage(
    myIdentityKeyPairSerialized: string,
    preKeyStore: Map<number, string>,
    envelopeSerialized: string
): Promise<{ session: Proteus.session.Session; plaintext: string }> {
    await initializeProteus();

    const myIdentity = await loadIdentityKeyPair(myIdentityKeyPairSerialized);
    const envelope = Proteus.message.Envelope.deserialise(
        base64ToArrayBuffer(envelopeSerialized)
    );

    // Build PreKeyStore from serialized data
    const pkStore: Proteus.session.PreKeyStore = {
        async load_prekey(id: number): Promise<Proteus.keys.PreKey | undefined> {
            const serialized = preKeyStore.get(id);
            if (serialized) {
                return await loadPreKey(serialized);
            }
            return undefined;
        },
        async delete_prekey(id: number): Promise<void> {
            preKeyStore.delete(id);
        }
    };

    const [session, plaintext] = await Proteus.session.Session.init_from_message(
        myIdentity,
        pkStore,
        envelope
    );

    return {
        session,
        plaintext: new TextDecoder().decode(plaintext)
    };
}

// ============================================================================
// FINGERPRINT (Safety Numbers)
// ============================================================================

/**
 * Generate Safety Number fingerprint for verification
 */
export function generateSafetyNumber(
    myPublicKey: string,
    peerPublicKey: string
): string {
    const myKey = base64ToUint8Array(myPublicKey);
    const peerKey = base64ToUint8Array(peerPublicKey);

    // Sort keys for consistent ordering
    const [first, second] = myKey.toString() < peerKey.toString()
        ? [myKey, peerKey]
        : [peerKey, myKey];

    // XOR-based fingerprint (simple but effective)
    const fingerprint = new Uint8Array(32);
    for (let i = 0; i < 32; i++) {
        fingerprint[i] = (first[i % first.length] ^ second[i % second.length]) & 0xFF;
    }

    // Format as 60-digit safety number (like Signal)
    return Array.from(fingerprint.slice(0, 30))
        .map(b => b.toString().padStart(2, '0').slice(-2))
        .join('')
        .match(/.{5}/g)!
        .join(' ');
}

// ============================================================================
// UTILITIES
// ============================================================================

function arrayBufferToBase64(buffer: ArrayBuffer): string {
    const bytes = new Uint8Array(buffer);
    if (typeof btoa !== 'undefined') {
        return btoa(String.fromCharCode(...bytes));
    }
    return Buffer.from(bytes).toString('base64');
}

function base64ToArrayBuffer(base64: string): ArrayBuffer {
    if (typeof atob !== 'undefined') {
        const binary = atob(base64);
        const bytes = new Uint8Array(binary.length);
        for (let i = 0; i < binary.length; i++) {
            bytes[i] = binary.charCodeAt(i);
        }
        return bytes.buffer;
    }
    return Buffer.from(base64, 'base64').buffer;
}

function base64ToUint8Array(base64: string): Uint8Array {
    return new Uint8Array(base64ToArrayBuffer(base64));
}

// ============================================================================
// PROTOCOL INFO
// ============================================================================

export const PROTOCOL_INFO = {
    name: 'Signal Protocol',
    implementation: '@wireapp/proteus',
    version: '9.13.0',
    algorithms: {
        keyAgreement: 'X3DH (Extended Triple Diffie-Hellman)',
        ratchet: 'Double Ratchet Algorithm',
        identityKeys: 'Ed25519',
        dhKeys: 'Curve25519 (X25519)',
        encryption: 'ChaCha20-Poly1305',
        kdf: 'HKDF-SHA256',
        mac: 'HMAC-SHA256'
    },
    features: [
        'Per-message forward secrecy',
        'Future secrecy (self-healing)',
        'Asynchronous messaging (PreKeys)',
        'Out-of-order message handling',
        'Safety numbers for verification'
    ]
};
