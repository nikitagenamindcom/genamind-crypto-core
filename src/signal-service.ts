/**
 * Signal E2E Service
 * High-level API for Signal Protocol encryption
 * Uses @wireapp/proteus (Wire's open-source implementation)
 * 
 * SINGLE SOURCE for E2E encryption in Genamind
 */

import * as SignalProtocol from './signal-protocol';
import { apiFetch } from '../../genamind-app/src/lib/utils/apiFetch'; // MOCK reference for open-source example

const DB_NAME = 'genamind_signal';
const DB_VERSION = 1;
const STORES = {
    identity: 'identity',
    prekeys: 'prekeys',
    sessions: 'sessions'
};

// ============================================================================
// DATABASE
// ============================================================================

let db: IDBDatabase | null = null;

async function openDB(): Promise<IDBDatabase> {
    if (db) return db;

    return new Promise((resolve, reject) => {
        const request = indexedDB.open(DB_NAME, DB_VERSION);

        request.onerror = () => reject(request.error);
        request.onsuccess = () => {
            db = request.result;
            resolve(db);
        };

        request.onupgradeneeded = (event) => {
            const database = (event.target as IDBOpenDBRequest).result;
            if (!database.objectStoreNames.contains(STORES.identity)) {
                database.createObjectStore(STORES.identity, { keyPath: 'id' });
            }
            if (!database.objectStoreNames.contains(STORES.prekeys)) {
                database.createObjectStore(STORES.prekeys, { keyPath: 'id' });
            }
            if (!database.objectStoreNames.contains(STORES.sessions)) {
                database.createObjectStore(STORES.sessions, { keyPath: 'peerId' });
            }
        };
    });
}

// ============================================================================
// KEY PROVIDER INTERFACE
// ============================================================================

export interface SignalKeyProvider {
    /**
     * Upload the locally generated public key to your central server.
     */
    uploadPublicKey: (publicKey: string, sessionToken?: string) => Promise<void>;

    /**
     * Fetch a peer's public key from your central server.
     * Return null if the peer doesn't support E2E.
     */
    getPeerPublicKey: (peerId: number, sessionToken?: string) => Promise<string | null>;
}

let keyProvider: SignalKeyProvider | null = null;

export function setKeyProvider(provider: SignalKeyProvider) {
    keyProvider = provider;
}

// ============================================================================
// IDENTITY MANAGEMENT
// ============================================================================

interface StoredIdentity {
    id: number;
    publicKey: string;
    serialized: string;
    preKeyCounter: number;
    createdAt: string;
}

/**
 * Initialize E2E for user - generates identity if needed
 */
export async function initializeE2E(userId: number, sessionToken?: string): Promise<boolean> {
    try {
        await SignalProtocol.initializeProteus();
        const database = await openDB();

        // Check if identity exists
        const existing = await getItem<StoredIdentity>(database, STORES.identity, userId);

        if (existing) {
            console.log('[SignalService] Identity exists');
            return true;
        }

        // Generate new identity
        const identity = await SignalProtocol.generateIdentityKeyPair();

        // Store locally
        await setItem(database, STORES.identity, {
            id: userId,
            publicKey: identity.publicKey,
            serialized: identity.serialized,
            preKeyCounter: 0,
            createdAt: new Date().toISOString()
        });

        // Generate initial PreKeys
        const preKeys = await SignalProtocol.generatePreKeys(1, 100);
        for (const pk of preKeys) {
            await setItem(database, STORES.prekeys, pk);
        }

        // Upload public key to server via dependency injection
        if (keyProvider) {
            await keyProvider.uploadPublicKey(identity.publicKey, sessionToken);
        } else {
            console.warn('[SignalService] No keyProvider set. Public key was not uploaded.');
        }

        console.log('[SignalService] E2E initialized');
        return true;
    } catch (error) {
        console.error('[SignalService] Init failed:', error);
        return false;
    }
}

// ============================================================================
// MESSAGE ENCRYPTION
// ============================================================================

export interface EncryptedMessage {
    envelope: string;
    v: 2;  // Version 2 = Signal Protocol
}

interface CanEncryptResult {
    canEncrypt: boolean;
    reason?: string;
}

/**
 * Check if we can encrypt for a peer
 */
export async function canEncrypt(
    userId: number,
    peerId: number,
    token?: string
): Promise<CanEncryptResult> {
    if (!keyProvider) {
        return { canEncrypt: false, reason: 'Key provider not configured' };
    }

    // Check if we have initialized E2E
    if (!db) {
        return { canEncrypt: false, reason: 'E2E not initialized locally' };
    }

    // Fetch peer key via injected provider (the provider handles "bots" returning null)
    const peerKey = await keyProvider.getPeerPublicKey(peerId, token);
    if (!peerKey) {
        return { canEncrypt: false, reason: 'Peer has no E2E public key on server' };
    }

    return { canEncrypt: true };
}

/**
 * Encrypt message for peer
 */
export async function encryptForPeer(
    userId: number,
    peerId: number,
    peerPublicKey: string,
    plaintext: string
): Promise<EncryptedMessage | null> {
    try {
        const database = await openDB();

        // Get or create session
        let sessionData = await getItem<{ peerId: number; serialized: string }>(
            database, STORES.sessions, peerId
        );

        if (!sessionData) {
            // Get our identity
            const identity = await getItem<StoredIdentity>(database, STORES.identity, userId);
            if (!identity) throw new Error('No identity');

            // Get a PreKey for bundle (simplified - in production would get from peer)
            const preKey = await getItem<{ id: number; serialized: string }>(
                database, STORES.prekeys, 1
            );

            if (!preKey) throw new Error('No PreKeys available');

            // Create session from peer's PreKey bundle
            // For now, we'll use a simplified approach
            const myIdentity = await SignalProtocol.loadIdentityKeyPair(identity.serialized);
            const bundle = await SignalProtocol.createPreKeyBundle(
                myIdentity,
                await SignalProtocol.loadPreKey(preKey.serialized)
            );

            const newSessionData = await SignalProtocol.createSessionFromBundle(
                identity.serialized,
                bundle
            );
            sessionData = { peerId, serialized: newSessionData.serialized };
            await setItem(database, STORES.sessions, sessionData);
        }

        // Load session and encrypt
        const session = await SignalProtocol.loadSession(sessionData.serialized);
        const result = await SignalProtocol.encrypt(session, plaintext);

        // Save updated session
        await setItem(database, STORES.sessions, {
            peerId,
            serialized: SignalProtocol.saveSession(result.session)
        });

        return { envelope: result.envelope, v: 2 };
    } catch (error) {
        console.error('[SignalService] Encrypt failed:', error);
        return null;
    }
}

/**
 * Decrypt message from peer
 */
export async function decryptFromPeer(
    userId: number,
    peerId: number,
    peerPublicKey: string,
    encrypted: EncryptedMessage
): Promise<string | null> {
    try {
        const database = await openDB();

        // Get session
        let sessionData = await getItem<{ peerId: number; serialized: string }>(
            database, STORES.sessions, peerId
        );

        if (!sessionData) {
            // Create session from incoming message
            const identity = await getItem<StoredIdentity>(database, STORES.identity, userId);
            if (!identity) throw new Error('No identity');

            // Get PreKey store
            const preKeyStore = new Map<number, string>();
            const tx = database.transaction(STORES.prekeys, 'readonly');
            const store = tx.objectStore(STORES.prekeys);
            const allKeys = await getAllItems<{ id: number; serialized: string }>(store);
            for (const pk of allKeys) {
                preKeyStore.set(pk.id, pk.serialized);
            }

            const result = await SignalProtocol.createSessionFromMessage(
                identity.serialized,
                preKeyStore,
                encrypted.envelope
            );

            await setItem(database, STORES.sessions, {
                peerId,
                serialized: SignalProtocol.saveSession(result.session)
            });

            return result.plaintext;
        }

        // Load session and decrypt
        const session = await SignalProtocol.loadSession(sessionData.serialized);
        const result = await SignalProtocol.decrypt(session, encrypted.envelope);

        // Save updated session
        await setItem(database, STORES.sessions, {
            peerId,
            serialized: SignalProtocol.saveSession(result.session)
        });

        return result.plaintext;
    } catch (error) {
        console.error('[SignalService] Decrypt failed:', error);
        return null;
    }
}

/**
 * Generate safety number for verification
 */
export async function getSafetyNumber(
    userId: number,
    peerPublicKey: string
): Promise<string | null> {
    try {
        const database = await openDB();
        const identity = await getItem<StoredIdentity>(database, STORES.identity, userId);
        if (!identity) return null;

        return SignalProtocol.generateSafetyNumber(identity.publicKey, peerPublicKey);
    } catch {
        return null;
    }
}

// ============================================================================
// DATABASE HELPERS
// ============================================================================

function getItem<T>(db: IDBDatabase, store: string, key: number): Promise<T | null> {
    return new Promise((resolve, reject) => {
        const tx = db.transaction(store, 'readonly');
        const request = tx.objectStore(store).get(key);
        request.onsuccess = () => resolve(request.result || null);
        request.onerror = () => reject(request.error);
    });
}

function setItem(db: IDBDatabase, store: string, value: unknown): Promise<void> {
    return new Promise((resolve, reject) => {
        const tx = db.transaction(store, 'readwrite');
        const request = tx.objectStore(store).put(value);
        request.onsuccess = () => resolve();
        request.onerror = () => reject(request.error);
    });
}

function getAllItems<T>(store: IDBObjectStore): Promise<T[]> {
    return new Promise((resolve, reject) => {
        const request = store.getAll();
        request.onsuccess = () => resolve(request.result);
        request.onerror = () => reject(request.error);
    });
}
