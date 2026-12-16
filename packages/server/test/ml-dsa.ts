/**
 * Focused ML-DSA (CRYSTALS-Dilithium / NIST FIPS 204) tests for NodeCryptoProvider.
 *
 * These tests cover:
 *  - Key-pair generation for all three ML-DSA variants
 *  - Sign / verify round-trip
 *  - Tamper rejection (message, signature byte, wrong key)
 *  - Context domain-separation
 *
 * Run: cd packages/server && npm test
 * Or directly: cd packages/server/test && mocha --no-experimental-strip-types -r ts-node/register ml-dsa.ts --timeout 30000
 */
import { test, suite } from "mocha";
import { assert } from "chai";
import { NodeCryptoProvider } from "../src/crypto/node";
import { MLDSAKeyParams, MLDSASigningParams } from "@padloc/core/src/crypto";
import { stringToBytes } from "@padloc/core/src/encoding";

const provider = new NodeCryptoProvider();

// NIST FIPS 204 Table 2 — expected byte sizes for each variant
const VARIANT_SIZES: Record<string, { publicKey: number; secretKey: number; signature: number }> = {
    "ml-dsa44": { publicKey: 1312, secretKey: 2560, signature: 2420 },
    "ml-dsa65": { publicKey: 1952, secretKey: 4032, signature: 3309 },
    "ml-dsa87": { publicKey: 2592, secretKey: 4896, signature: 4627 },
};

suite("NodeCryptoProvider — ML-DSA (FIPS 204) post-quantum signatures", () => {
    // ------------------------------------------------------------------ //
    // Key generation                                                       //
    // ------------------------------------------------------------------ //

    for (const variant of ["ml-dsa44", "ml-dsa65", "ml-dsa87"] as const) {
        test(`generateMLDSAKey produces correct key sizes (${variant})`, async () => {
            const params = new MLDSAKeyParams();
            params.variant = variant;

            const { privateKey, publicKey } = await provider.generateMLDSAKey!(params);
            const sizes = VARIANT_SIZES[variant];

            assert(publicKey instanceof Uint8Array, "publicKey must be Uint8Array");
            assert.equal(publicKey.length, sizes.publicKey,
                `${variant} public key: expected ${sizes.publicKey} bytes, got ${publicKey.length}`);

            assert(privateKey instanceof Uint8Array, "privateKey must be Uint8Array");
            assert.equal(privateKey.length, sizes.secretKey,
                `${variant} secret key: expected ${sizes.secretKey} bytes, got ${privateKey.length}`);
        });

        test(`generateMLDSAKey produces different keys on each call (${variant})`, async () => {
            const params = new MLDSAKeyParams();
            params.variant = variant;

            const kp1 = await provider.generateMLDSAKey!(params);
            const kp2 = await provider.generateMLDSAKey!(params);

            // Two independent key-pairs should not share the same public key bytes
            const same = kp1.publicKey.length === kp2.publicKey.length &&
                kp1.publicKey.every((b, i) => b === kp2.publicKey[i]);
            assert(!same, `Two consecutive keygen calls for ${variant} returned the same key — CSPRNG is not randomising`);
        });
    }

    // ------------------------------------------------------------------ //
    // Sign / verify round-trip                                             //
    // ------------------------------------------------------------------ //

    test("signMLDSA + verifyMLDSA round-trip succeeds (ml-dsa65)", async () => {
        const keyParams = new MLDSAKeyParams();
        const sigParams = new MLDSASigningParams();
        const message = stringToBytes("Hello, post-quantum world!");

        const { privateKey, publicKey } = await provider.generateMLDSAKey!(keyParams);
        const signature = await provider.signMLDSA!(privateKey, message, sigParams);

        assert(signature instanceof Uint8Array, "Signature must be Uint8Array");
        assert(signature.length > 0, "Signature must not be empty");

        const valid = await provider.verifyMLDSA!(publicKey, signature, message, sigParams);
        assert.isTrue(valid, "Signature must verify successfully against the matching public key");
    });

    test("signMLDSA + verifyMLDSA round-trip succeeds for empty message (ml-dsa65)", async () => {
        const keyParams = new MLDSAKeyParams();
        const sigParams = new MLDSASigningParams();
        const message = new Uint8Array(0);

        const { privateKey, publicKey } = await provider.generateMLDSAKey!(keyParams);
        const signature = await provider.signMLDSA!(privateKey, message, sigParams);
        const valid = await provider.verifyMLDSA!(publicKey, signature, message, sigParams);
        assert.isTrue(valid, "Signature over empty message must verify");
    });

    test("signMLDSA + verifyMLDSA round-trip succeeds for large message (ml-dsa65)", async () => {
        const keyParams = new MLDSAKeyParams();
        const sigParams = new MLDSASigningParams();
        const message = new Uint8Array(65536).fill(0xab);

        const { privateKey, publicKey } = await provider.generateMLDSAKey!(keyParams);
        const signature = await provider.signMLDSA!(privateKey, message, sigParams);
        const valid = await provider.verifyMLDSA!(publicKey, signature, message, sigParams);
        assert.isTrue(valid, "Signature over 64 KiB message must verify");
    });

    // ------------------------------------------------------------------ //
    // Tamper rejection                                                     //
    // ------------------------------------------------------------------ //

    test("verifyMLDSA rejects tampered message (ml-dsa65)", async () => {
        const keyParams = new MLDSAKeyParams();
        const sigParams = new MLDSASigningParams();
        const message = stringToBytes("Authentic message");

        const { privateKey, publicKey } = await provider.generateMLDSAKey!(keyParams);
        const signature = await provider.signMLDSA!(privateKey, message, sigParams);

        const tampered = stringToBytes("Tampered message!!");
        const valid = await provider.verifyMLDSA!(publicKey, signature, tampered, sigParams);
        assert.isFalse(valid, "Verification against a tampered message must return false");
    });

    test("verifyMLDSA rejects single flipped bit in signature (ml-dsa65)", async () => {
        const keyParams = new MLDSAKeyParams();
        const sigParams = new MLDSASigningParams();
        const message = stringToBytes("Authentic message");

        const { privateKey, publicKey } = await provider.generateMLDSAKey!(keyParams);
        const signature = await provider.signMLDSA!(privateKey, message, sigParams);

        // Flip one byte in the middle of the signature
        const corrupted = new Uint8Array(signature);
        corrupted[Math.floor(corrupted.length / 2)] ^= 0xff;

        const valid = await provider.verifyMLDSA!(publicKey, corrupted, message, sigParams);
        assert.isFalse(valid, "Verification with a single flipped byte in the signature must return false");
    });

    test("verifyMLDSA rejects truncated signature (ml-dsa65)", async () => {
        const keyParams = new MLDSAKeyParams();
        const sigParams = new MLDSASigningParams();
        const message = stringToBytes("Authentic message");

        const { privateKey, publicKey } = await provider.generateMLDSAKey!(keyParams);
        const signature = await provider.signMLDSA!(privateKey, message, sigParams);

        const truncated = signature.slice(0, signature.length - 32);
        let threw = false;
        try {
            const valid = await provider.verifyMLDSA!(publicKey, truncated, message, sigParams);
            if (!valid) threw = true; // false return also counts as rejection
        } catch {
            threw = true;
        }
        assert.isTrue(threw, "Verification with a truncated signature must either return false or throw");
    });

    test("verifyMLDSA rejects signature verified against wrong public key (ml-dsa65)", async () => {
        const keyParams = new MLDSAKeyParams();
        const sigParams = new MLDSASigningParams();
        const message = stringToBytes("Authentic message");

        const { privateKey } = await provider.generateMLDSAKey!(keyParams);
        const { publicKey: wrongPublicKey } = await provider.generateMLDSAKey!(keyParams);

        const signature = await provider.signMLDSA!(privateKey, message, sigParams);
        const valid = await provider.verifyMLDSA!(wrongPublicKey, signature, message, sigParams);
        assert.isFalse(valid, "Verification with the wrong public key must return false");
    });

    // ------------------------------------------------------------------ //
    // Context / domain separation                                          //
    // ------------------------------------------------------------------ //

    test("verifyMLDSA rejects signature when context differs from signing context (ml-dsa65)", async () => {
        const keyParams = new MLDSAKeyParams();
        const message = stringToBytes("Authentic message");

        const { privateKey, publicKey } = await provider.generateMLDSAKey!(keyParams);

        const sigParamsA = new MLDSASigningParams();
        sigParamsA.context = stringToBytes("domain-A");
        const signature = await provider.signMLDSA!(privateKey, message, sigParamsA);

        const sigParamsB = new MLDSASigningParams();
        sigParamsB.context = stringToBytes("domain-B");
        const valid = await provider.verifyMLDSA!(publicKey, signature, message, sigParamsB);
        assert.isFalse(valid, "Verification with a different context string must return false");
    });

    test("verifyMLDSA rejects signature when non-empty context used for signing but empty for verification (ml-dsa65)", async () => {
        const keyParams = new MLDSAKeyParams();
        const message = stringToBytes("Authentic message");

        const { privateKey, publicKey } = await provider.generateMLDSAKey!(keyParams);

        const sigParams = new MLDSASigningParams();
        sigParams.context = stringToBytes("some-context");
        const signature = await provider.signMLDSA!(privateKey, message, sigParams);

        const noContextParams = new MLDSASigningParams();
        // context defaults to empty Uint8Array
        const valid = await provider.verifyMLDSA!(publicKey, signature, message, noContextParams);
        assert.isFalse(valid, "Verification with empty context against a non-empty signing context must return false");
    });

    // ------------------------------------------------------------------ //
    // All-variants round-trip                                              //
    // ------------------------------------------------------------------ //

    for (const variant of ["ml-dsa44", "ml-dsa65", "ml-dsa87"] as const) {
        test(`sign/verify round-trip for ${variant}`, async () => {
            const keyParams = new MLDSAKeyParams();
            keyParams.variant = variant;
            const sigParams = new MLDSASigningParams();
            sigParams.variant = variant;

            const { privateKey, publicKey } = await provider.generateMLDSAKey!(keyParams);
            const message = stringToBytes(`Test message for ${variant}`);
            const signature = await provider.signMLDSA!(privateKey, message, sigParams);

            const sizes = VARIANT_SIZES[variant];
            assert.equal(signature.length, sizes.signature,
                `${variant} signature: expected ${sizes.signature} bytes, got ${signature.length}`);

            const valid = await provider.verifyMLDSA!(publicKey, signature, message, sigParams);
            assert.isTrue(valid, `${variant} signature must verify`);
        });
    }
});
