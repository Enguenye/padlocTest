/**
 * Focused tests for NodeCryptoProvider hardening:
 *  - algorithm-agility guard (unknown hash / cipher names are rejected)
 *  - minimum PBKDF2 iteration enforcement
 *  - minimum RSA modulus length enforcement
 *  - tamper-rejection: modified ciphertext must not decrypt
 *  - unknown algorithm passed to sign/verify must throw
 *
 * These supplement the shared cryptoProviderSpec in packages/server/test/crypto.ts.
 */
import { test, suite } from "mocha";
import { assert } from "chai";
import { NodeCryptoProvider } from "../src/crypto/node";
import {
    HashParams,
    AESKeyParams,
    AESEncryptionParams,
    PBKDF2Params,
    RSAKeyParams,
    HMACParams,
    HMACKeyParams,
    RSASigningParams,
} from "@padloc/core/src/crypto";

const provider = new NodeCryptoProvider();

suite("NodeCryptoProvider – algorithm hardening", () => {
    // ------------------------------------------------------------------ hash
    test("hash rejects an unknown algorithm name", async () => {
        let threw = false;
        try {
            await provider.hash(new Uint8Array(8), { algorithm: "MD5" } as any as HashParams);
        } catch {
            threw = true;
        }
        assert.isTrue(threw, "hash() must reject unknown algorithm names");
    });

    test("hash rejects algorithm injection via separator confusion", async () => {
        let threw = false;
        try {
            // An attacker-controlled string that could mutate the OpenSSL id.
            await provider.hash(new Uint8Array(8), { algorithm: "SHA-256; md5()" } as any as HashParams);
        } catch {
            threw = true;
        }
        assert.isTrue(threw, "hash() must reject algorithm strings containing separators");
    });

    // -------------------------------------------------------------- PBKDF2
    test("deriveKey rejects an iteration count below the minimum", async () => {
        const params = new PBKDF2Params();
        params.iterations = 1;
        params.salt = new Uint8Array(16);
        let threw = false;
        try {
            await provider.deriveKey(new Uint8Array(8), params);
        } catch {
            threw = true;
        }
        assert.isTrue(threw, "deriveKey() must reject iteration counts below 100 000");
    });

    test("deriveKey rejects an unknown hash algorithm", async () => {
        const params = new PBKDF2Params();
        params.iterations = 100_000;
        params.salt = new Uint8Array(16);
        (params as any).hash = "MD5";
        let threw = false;
        try {
            await provider.deriveKey(new Uint8Array(8), params);
        } catch {
            threw = true;
        }
        assert.isTrue(threw, "deriveKey() must reject unknown hash algorithms");
    });

    // ------------------------------------------------ AES-GCM tamper rejection
    test("decrypt (AES-GCM) rejects tampered ciphertext", async () => {
        const key = await provider.generateKey(new AESKeyParams());
        const params = new AESEncryptionParams();
        params.iv = await provider.randomBytes(12);
        params.additionalData = await provider.randomBytes(8);
        const plaintext = new Uint8Array([1, 2, 3, 4, 5, 6, 7, 8]);
        const ciphertext = await provider.encrypt(key, plaintext, params);

        // Flip a bit in the ciphertext body (before the 16-byte GCM auth tag).
        const tampered = new Uint8Array(ciphertext);
        tampered[0] ^= 0xff;

        let threw = false;
        try {
            await provider.decrypt(key, tampered, params);
        } catch {
            threw = true;
        }
        assert.isTrue(threw, "decrypt() must throw on tampered ciphertext (auth tag mismatch)");
    });

    test("decrypt (AES-GCM) rejects an unknown algorithm name", async () => {
        const key = await provider.generateKey(new AESKeyParams());
        const params = new AESEncryptionParams();
        (params as any).algorithm = "AES-CTR";
        params.iv = await provider.randomBytes(12);
        params.additionalData = new Uint8Array(0);
        let threw = false;
        try {
            await provider.encrypt(key, new Uint8Array(8), params);
        } catch {
            threw = true;
        }
        assert.isTrue(threw, "encrypt() must reject unknown AES mode AES-CTR");
    });

    // -------------------------------------------------- RSA key size guard
    test("generateKey (RSA) rejects a modulus length below 2048", async () => {
        const params = new RSAKeyParams();
        (params as any).modulusLength = 1024;
        let threw = false;
        try {
            await provider.generateKey(params);
        } catch {
            threw = true;
        }
        assert.isTrue(threw, "generateKey() must reject RSA modulus < 2048 bits");
    });

    // ------------------------------------------------- HMAC unknown hash
    test("sign (HMAC) rejects an unknown hash algorithm", async () => {
        const key = await provider.generateKey(new HMACKeyParams());
        const params = new HMACParams();
        (params as any).hash = "MD5";
        let threw = false;
        try {
            await provider.sign(key, new Uint8Array(8), params);
        } catch {
            threw = true;
        }
        assert.isTrue(threw, "sign() must reject unknown HMAC hash algorithms");
    });

    // ------------------------------------------------- RSA-PSS unknown hash
    test("sign (RSA-PSS) rejects an unknown hash algorithm", async () => {
        // Generate a valid RSA key pair first.
        const { privateKey } = await provider.generateKey(new RSAKeyParams());
        const params = new RSASigningParams();
        (params as any).hash = "MD5";
        let threw = false;
        try {
            await provider.sign(privateKey, new Uint8Array(8), params);
        } catch {
            threw = true;
        }
        assert.isTrue(threw, "sign() must reject unknown RSA-PSS hash algorithms");
    });

    test("verify (RSA-PSS) rejects an unknown hash algorithm", async () => {
        const { publicKey } = await provider.generateKey(new RSAKeyParams());
        const params = new RSASigningParams();
        (params as any).hash = "MD5";
        let threw = false;
        try {
            await provider.verify(publicKey, new Uint8Array(64), new Uint8Array(8), params);
        } catch {
            threw = true;
        }
        assert.isTrue(threw, "verify() must reject unknown RSA-PSS hash algorithms");
    });
});
