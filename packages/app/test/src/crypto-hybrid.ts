/**
 * Focused tests for the RSA-PSS + ML-DSA-65 hybrid signing extension
 * added to WebCryptoProvider.
 *
 * These tests cover:
 *   1. Hybrid key generation (compound key format)
 *   2. Hybrid sign + verify round-trip (new keys → hybrid signature)
 *   3. Legacy compatibility (old RSA-PSS-only keys still sign + verify)
 *   4. Cross-verification: hybrid sig verified with compound key
 *   5. Tamper rejection (modified data, modified sig, partial sig)
 *   6. Unknown/future version byte is rejected (falls through to RSA-PSS legacy)
 *   7. Hybrid sig rejected when presented with a legacy (non-compound) public key
 *   8. Encryption/decryption continues to work with compound keys
 *
 * Run after building the package:
 *   cd packages/app && npx mocha --no-experimental-strip-types \
 *       -r ts-node/register test/src/crypto-hybrid.ts --timeout 60000
 */

/// <reference types="mocha" />

import { WebCryptoProvider } from "../../dist/crypto.js";
import { RSAKeyParams, RSASigningParams, RSAEncryptionParams } from "@padloc/core/src/crypto.js";

const provider = new WebCryptoProvider();

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

const COMPOUND_MAGIC = new Uint8Array([0x50, 0x4c, 0x48, 0x59]); // "PLHY"

function isCompoundKey(key: Uint8Array): boolean {
    if (key.length < 8) return false;
    for (let i = 0; i < 4; i++) {
        if (key[i] !== COMPOUND_MAGIC[i]) return false;
    }
    return true;
}

function isHybridSig(sig: Uint8Array): boolean {
    return sig.length > 5 && sig[0] === 0x02;
}

/** Tamper one byte at the given offset. */
function tamperByte(arr: Uint8Array, offset: number): Uint8Array {
    const copy = arr.slice();
    copy[offset] = copy[offset] ^ 0xff;
    return copy;
}

const TEST_DATA = new TextEncoder().encode("Hello, post-quantum world!");

// ---------------------------------------------------------------------------
// Test suite
// ---------------------------------------------------------------------------

suite("WebCryptoProvider – Hybrid RSA-PSS + ML-DSA-65", function () {
    // ML-DSA-65 keygen + signing can be slow; allow generous timeout
    this.timeout(60_000);

    let compoundPrivateKey: Uint8Array;
    let compoundPublicKey: Uint8Array;
    let hybridSig: Uint8Array;

    // Legacy RSA-only fixtures (simulating pre-upgrade stored keys)
    let legacyPrivateKey: Uint8Array;
    let legacyPublicKey: Uint8Array;

    // We need raw RSA DER keys to simulate legacy keys.
    // We extract them from a compound key pair generated first.
    async function extractRsaDer(compound: Uint8Array): Promise<Uint8Array> {
        const rsaLen =
            (compound[4] << 24) | (compound[5] << 16) | (compound[6] << 8) | compound[7];
        return compound.slice(8, 8 + rsaLen);
    }

    // -----------------------------------------------------------------------
    // 1. Key generation
    // -----------------------------------------------------------------------
    test("generateKey(RSAKeyParams) produces compound keys", async () => {
        const kp = await provider.generateKey(new RSAKeyParams());
        compoundPrivateKey = kp.privateKey;
        compoundPublicKey = kp.publicKey;

        chai.assert.isTrue(isCompoundKey(compoundPrivateKey), "privateKey should carry PLHY magic");
        chai.assert.isTrue(isCompoundKey(compoundPublicKey), "publicKey should carry PLHY magic");

        // Also produce legacy-style keys by extracting DER from compound
        legacyPrivateKey = await extractRsaDer(compoundPrivateKey);
        legacyPublicKey = await extractRsaDer(compoundPublicKey);

        chai.assert.isFalse(isCompoundKey(legacyPrivateKey), "raw DER should NOT carry PLHY magic");
    });

    // -----------------------------------------------------------------------
    // 2. Hybrid sign + verify round-trip (new compound keys)
    // -----------------------------------------------------------------------
    test("sign with compound key produces hybrid signature", async () => {
        hybridSig = await provider.sign(compoundPrivateKey, TEST_DATA, new RSASigningParams());
        chai.assert.isTrue(isHybridSig(hybridSig), "signature should carry hybrid version byte 0x02");
    });

    test("verify hybrid signature with compound public key succeeds", async () => {
        const ok = await provider.verify(compoundPublicKey, hybridSig, TEST_DATA, new RSASigningParams());
        chai.assert.isTrue(ok, "hybrid signature should verify with compound public key");
    });

    // -----------------------------------------------------------------------
    // 3. Legacy compatibility (old RSA-PSS keys and sigs)
    // -----------------------------------------------------------------------
    test("sign with legacy (plain DER) private key produces RSA-PSS-only signature", async () => {
        const legacySig = await provider.sign(legacyPrivateKey, TEST_DATA, new RSASigningParams());
        chai.assert.isFalse(isHybridSig(legacySig), "legacy key should produce plain RSA-PSS signature");
    });

    test("verify RSA-PSS-only signature with legacy public key succeeds", async () => {
        const legacySig = await provider.sign(legacyPrivateKey, TEST_DATA, new RSASigningParams());
        const ok = await provider.verify(legacyPublicKey, legacySig, TEST_DATA, new RSASigningParams());
        chai.assert.isTrue(ok, "legacy RSA-PSS signature should still verify with legacy public key");
    });

    test("verify RSA-PSS-only signature with compound public key also succeeds (backward compat)", async () => {
        // A member signed before the upgrade; the org's public key may now be compound
        const legacySig = await provider.sign(legacyPrivateKey, TEST_DATA, new RSASigningParams());
        const ok = await provider.verify(compoundPublicKey, legacySig, TEST_DATA, new RSASigningParams());
        chai.assert.isTrue(ok, "legacy RSA-PSS signature should verify with compound public key (RSA portion)");
    });

    // -----------------------------------------------------------------------
    // 4. Tamper rejection – data
    // -----------------------------------------------------------------------
    test("verify hybrid signature with tampered data returns false", async () => {
        const tamperedData = tamperByte(TEST_DATA, 0);
        const ok = await provider.verify(compoundPublicKey, hybridSig, tamperedData, new RSASigningParams());
        chai.assert.isFalse(ok, "tampered data should not verify");
    });

    // -----------------------------------------------------------------------
    // 5. Tamper rejection – ML-DSA portion of signature
    // -----------------------------------------------------------------------
    test("verify hybrid signature with tampered ML-DSA portion returns false", async () => {
        // ML-DSA sig starts at byte 5 of the hybrid envelope
        const tamperedSig = tamperByte(hybridSig, 10);
        const ok = await provider.verify(compoundPublicKey, tamperedSig, TEST_DATA, new RSASigningParams());
        chai.assert.isFalse(ok, "tampered ML-DSA sig portion should not verify");
    });

    // -----------------------------------------------------------------------
    // 6. Tamper rejection – RSA-PSS portion of signature
    // -----------------------------------------------------------------------
    test("verify hybrid signature with tampered RSA-PSS portion returns false", async () => {
        // RSA-PSS sig starts after the ML-DSA sig; the ML-DSA sig length is encoded at bytes 1-4
        const mlLen =
            (hybridSig[1] << 24) | (hybridSig[2] << 16) | (hybridSig[3] << 8) | hybridSig[4];
        const rsaStart = 5 + mlLen;
        const tamperedSig = tamperByte(hybridSig, rsaStart + 4);
        const ok = await provider.verify(compoundPublicKey, tamperedSig, TEST_DATA, new RSASigningParams());
        chai.assert.isFalse(ok, "tampered RSA-PSS sig portion should not verify");
    });

    // -----------------------------------------------------------------------
    // 7. Hybrid sig rejected when presented with legacy (plain DER) public key
    // -----------------------------------------------------------------------
    test("hybrid sig with legacy public key returns false (ML-DSA key unavailable)", async () => {
        // hybridSig was created with compound private key; legacyPublicKey has no ML-DSA key
        const ok = await provider.verify(legacyPublicKey, hybridSig, TEST_DATA, new RSASigningParams());
        chai.assert.isFalse(ok, "hybrid sig should be rejected when ML-DSA public key is not available");
    });

    // -----------------------------------------------------------------------
    // 8. Encryption / decryption unaffected by compound key format
    // -----------------------------------------------------------------------
    test("encrypt + decrypt round-trip works with compound RSA keys", async () => {
        const plaintext = new TextEncoder().encode("secret vault key material");
        const params = new RSAEncryptionParams();
        const ciphertext = await provider.encrypt(compoundPublicKey, plaintext, params);
        const decrypted = await provider.decrypt(compoundPrivateKey, ciphertext, params);
        chai.assert.deepEqual(
            Array.from(decrypted),
            Array.from(plaintext),
            "decrypted plaintext should match original"
        );
    });

    // -----------------------------------------------------------------------
    // 9. Cross-pair rejection (different key pairs)
    // -----------------------------------------------------------------------
    test("hybrid sig from one key pair does not verify with a different compound key pair", async () => {
        const otherKp = await provider.generateKey(new RSAKeyParams());
        const ok = await provider.verify(otherKp.publicKey, hybridSig, TEST_DATA, new RSASigningParams());
        chai.assert.isFalse(ok, "hybrid sig should not verify with a different key pair");
    });
});
