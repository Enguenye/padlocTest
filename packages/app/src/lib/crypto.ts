import {
    CryptoProvider,
    PBKDF2Params,
    AESKey,
    RSAPublicKey,
    RSAPrivateKey,
    HMACKey,
    SymmetricKey,
    AESKeyParams,
    RSAKeyParams,
    HMACParams,
    HMACKeyParams,
    AESEncryptionParams,
    RSAEncryptionParams,
    HashParams,
    RSASigningParams,
} from "@padloc/core/src/crypto";
import { Err, ErrorCode } from "@padloc/core/src/error";
import SJCLProvider from "@padloc/core/src/sjcl";
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa";

// ---------------------------------------------------------------------------
// Hybrid RSA-PSS + ML-DSA-65 key and signature format
// ---------------------------------------------------------------------------
//
// Key compound format (Uint8Array):
//   MAGIC (4 bytes): 0x50 0x4C 0x48 0x59  ("PLHY")
//   RSA_LEN (4 bytes, big-endian uint32): byte length of the RSA DER key
//   RSA_KEY (RSA_LEN bytes): DER-encoded SPKI (public) or PKCS8 (private)
//   ML_DSA_KEY (remaining bytes): ML-DSA-65 public key (1952 bytes) or
//                                  secret key (4032 bytes)
//
// Compound keys are written by generateKey when RSAKeyParams is used.
// Legacy plain DER keys are detected by the absence of the magic header
// and handled by the legacy (RSA-PSS-only) path.
//
// Signature versioned envelope:
//   VERSION_LEGACY (implicit, no envelope): raw RSA-PSS bytes
//   VERSION_HYBRID (0x02): [0x02 | ML_DSA_LEN (4 bytes BE) | ML-DSA-65 sig | RSA-PSS sig]
//
// A hybrid signature is valid ONLY when both sub-signatures verify.
// verify() accepts both legacy and hybrid envelopes for backward compatibility.
// ---------------------------------------------------------------------------

const COMPOUND_KEY_MAGIC = new Uint8Array([0x50, 0x4c, 0x48, 0x59]); // "PLHY"
const SIG_VERSION_HYBRID = 0x02;

/** Returns true when `key` carries the compound PLHY header */
function isCompoundKey(key: Uint8Array): boolean {
    if (key.length < 8) return false;
    for (let i = 0; i < 4; i++) {
        if (key[i] !== COMPOUND_KEY_MAGIC[i]) return false;
    }
    return true;
}

/** Build a compound key from a raw RSA DER key and an ML-DSA key blob */
function buildCompoundKey(rsaKey: Uint8Array, mlDsaKey: Uint8Array): Uint8Array {
    const rsaLen = rsaKey.length;
    const result = new Uint8Array(4 + 4 + rsaLen + mlDsaKey.length);
    result.set(COMPOUND_KEY_MAGIC, 0);
    // RSA_LEN as 4-byte big-endian
    result[4] = (rsaLen >>> 24) & 0xff;
    result[5] = (rsaLen >>> 16) & 0xff;
    result[6] = (rsaLen >>> 8) & 0xff;
    result[7] = rsaLen & 0xff;
    result.set(rsaKey, 8);
    result.set(mlDsaKey, 8 + rsaLen);
    return result;
}

/** Extract the RSA DER part from a compound key */
function extractRsaKey(compoundKey: Uint8Array): Uint8Array {
    const rsaLen = (compoundKey[4] << 24) | (compoundKey[5] << 16) | (compoundKey[6] << 8) | compoundKey[7];
    return compoundKey.slice(8, 8 + rsaLen);
}

/** Extract the ML-DSA key part from a compound key */
function extractMlDsaKey(compoundKey: Uint8Array): Uint8Array {
    const rsaLen = (compoundKey[4] << 24) | (compoundKey[5] << 16) | (compoundKey[6] << 8) | compoundKey[7];
    return compoundKey.slice(8 + rsaLen);
}

/** Build a hybrid signature envelope from ML-DSA and RSA-PSS signatures */
function buildHybridSig(mlDsaSig: Uint8Array, rsaPssSig: Uint8Array): Uint8Array {
    const mlLen = mlDsaSig.length;
    const result = new Uint8Array(1 + 4 + mlLen + rsaPssSig.length);
    result[0] = SIG_VERSION_HYBRID;
    result[1] = (mlLen >>> 24) & 0xff;
    result[2] = (mlLen >>> 16) & 0xff;
    result[3] = (mlLen >>> 8) & 0xff;
    result[4] = mlLen & 0xff;
    result.set(mlDsaSig, 5);
    result.set(rsaPssSig, 5 + mlLen);
    return result;
}

/** Returns true when `sig` carries the hybrid version marker */
function isHybridSig(sig: Uint8Array): boolean {
    return sig.length > 5 && sig[0] === SIG_VERSION_HYBRID;
}

/** Extract ML-DSA and RSA-PSS parts from a hybrid signature envelope */
function splitHybridSig(sig: Uint8Array): { mlDsaSig: Uint8Array; rsaPssSig: Uint8Array } {
    const mlLen = (sig[1] << 24) | (sig[2] << 16) | (sig[3] << 8) | sig[4];
    const mlDsaSig = sig.slice(5, 5 + mlLen);
    const rsaPssSig = sig.slice(5 + mlLen);
    return { mlDsaSig, rsaPssSig };
}

const webCrypto = globalThis.crypto && globalThis.crypto.subtle;

export class WebCryptoProvider implements CryptoProvider {
    async randomBytes(n: number): Promise<Uint8Array> {
        const bytes = globalThis.crypto.getRandomValues(new Uint8Array(n));
        return bytes;
    }

    async hash(input: Uint8Array, params: HashParams): Promise<Uint8Array> {
        const bytes = await webCrypto.digest({ name: params.algorithm }, input);
        return new Uint8Array(bytes);
    }

    generateKey(params: AESKeyParams): Promise<AESKey>;
    generateKey(params: RSAKeyParams): Promise<{ privateKey: RSAPrivateKey; publicKey: RSAPublicKey }>;
    generateKey(params: HMACKeyParams): Promise<HMACKey>;
    async generateKey(params: AESKeyParams | RSAKeyParams | HMACKeyParams) {
        switch (params.algorithm) {
            case "AES":
            case "HMAC":
                return this.randomBytes(params.keySize / 8);
            case "RSA": {
                // Generate classical RSA key pair (used for encryption/decryption)
                const keyPair = (await webCrypto.generateKey(Object.assign(params, { name: "RSA-OAEP" }), true, [
                    "encrypt",
                    "decrypt",
                ])) as CryptoKeyPair;

                const privateKeyDer = await crypto.subtle.exportKey("pkcs8", keyPair.privateKey!);
                const publicKeyDer = await crypto.subtle.exportKey("spki", keyPair.publicKey!);

                // Generate ML-DSA-65 key pair for post-quantum hybrid signing
                const mlDsaSeed = globalThis.crypto.getRandomValues(new Uint8Array(32));
                const mlDsaKeyPair = ml_dsa65.keygen(mlDsaSeed);

                // Build compound keys that embed both RSA and ML-DSA material
                return {
                    privateKey: buildCompoundKey(new Uint8Array(privateKeyDer), mlDsaKeyPair.secretKey),
                    publicKey: buildCompoundKey(new Uint8Array(publicKeyDer), mlDsaKeyPair.publicKey),
                };
            }
            // case "HMAC":
            //     const key = await webCrypto.generateKey(Object.assign({}, params, { name: params.algorithm }), true, [
            //         "sign",
            //         "verify"
            //     ]);
            //     const raw = await webCrypto.exportKey("raw", key);
            //     return new Uint8Array(raw));
        }
    }

    async deriveKey(password: Uint8Array, params: PBKDF2Params): Promise<SymmetricKey> {
        const baseKey = await webCrypto.importKey("raw", password, params.algorithm, false, ["deriveBits"]);

        const key = await webCrypto.deriveBits(
            {
                name: params.algorithm,
                salt: params.salt!,
                iterations: params.iterations,
                hash: params.hash,
            },
            baseKey,
            params.keySize
        );

        return new Uint8Array(key);
    }

    encrypt(key: AESKey, data: Uint8Array, params: AESEncryptionParams): Promise<Uint8Array>;
    encrypt(publicKey: RSAPublicKey, data: Uint8Array, params: RSAEncryptionParams): Promise<Uint8Array>;
    async encrypt(
        key: AESKey | RSAPublicKey,
        data: Uint8Array,
        params: AESEncryptionParams | RSAEncryptionParams
    ): Promise<Uint8Array> {
        switch (params.algorithm) {
            case "AES-GCM":
            case "AES-CCM":
                return this._encryptAES(key, data, params);
            case "RSA-OAEP":
                return this._encryptRSA(key, data, params);
            default:
                throw new Err(ErrorCode.INVALID_ENCRYPTION_PARAMS);
        }
    }

    decrypt(key: AESKey, data: Uint8Array, params: AESEncryptionParams): Promise<Uint8Array>;
    decrypt(publicKey: RSAPublicKey, data: Uint8Array, params: RSAEncryptionParams): Promise<Uint8Array>;
    async decrypt(
        key: AESKey | RSAPublicKey,
        data: Uint8Array,
        params: AESEncryptionParams | RSAEncryptionParams
    ): Promise<Uint8Array> {
        switch (params.algorithm) {
            case "AES-GCM":
            case "AES-CCM":
                return this._decryptAES(key, data, params);
            case "RSA-OAEP":
                return this._decryptRSA(key, data, params);
            default:
                throw new Err(ErrorCode.INVALID_ENCRYPTION_PARAMS);
        }
    }

    async timingSafeEqual(a: Uint8Array, b: Uint8Array): Promise<boolean> {
        const compareKey = await this.generateKey(new HMACKeyParams());
        const hmacA = await this.sign(compareKey, a, new HMACParams());
        const hmacB = await this.sign(compareKey, b, new HMACParams());

        let match = true;

        for (let i = 0; i < hmacA.length; i++) {
            match = match && hmacA[i] === hmacB[i];
        }

        return hmacA.length === hmacB.length && match;
    }

    private async _encryptAES(key: AESKey, data: Uint8Array, params: AESEncryptionParams): Promise<Uint8Array> {
        if (params.algorithm === "AES-CCM") {
            return SJCLProvider.encrypt(key, data, params);
        }

        const k = await webCrypto.importKey("raw", key, params.algorithm, false, ["encrypt"]);

        try {
            const buf = await webCrypto.encrypt(
                {
                    name: params.algorithm,
                    iv: params.iv,
                    additionalData: params.additionalData,
                    tagLength: params.tagSize,
                },
                k,
                data
            );

            return new Uint8Array(buf);
        } catch (e) {
            throw new Err(ErrorCode.ENCRYPTION_FAILED);
        }
    }

    private async _decryptAES(key: AESKey, data: Uint8Array, params: AESEncryptionParams): Promise<Uint8Array> {
        if (params.algorithm === "AES-CCM") {
            return SJCLProvider.decrypt(key, data, params);
        }

        const k = await webCrypto.importKey("raw", key, params.algorithm, false, ["decrypt"]);

        try {
            const buf = await webCrypto.decrypt(
                {
                    name: params.algorithm,
                    iv: params.iv!,
                    additionalData: params.additionalData!,
                    tagLength: params.tagSize,
                },
                k,
                data
            );

            return new Uint8Array(buf);
        } catch (e) {
            throw new Err(ErrorCode.DECRYPTION_FAILED);
        }
    }

    async _encryptRSA(publicKey: RSAPublicKey, key: AESKey, params: RSAEncryptionParams) {
        // Strip compound wrapper — only the RSA DER bytes are needed for encryption
        const rsaPublicKey = isCompoundKey(publicKey) ? extractRsaKey(publicKey) : publicKey;
        const p = Object.assign({}, params, { name: params.algorithm });
        const k = await webCrypto.importKey("spki", rsaPublicKey, p, false, ["encrypt"]);
        try {
            const buf = await webCrypto.encrypt(p, k, key);
            return new Uint8Array(buf);
        } catch (e) {
            throw new Err(ErrorCode.DECRYPTION_FAILED);
        }
    }

    async _decryptRSA(privateKey: RSAPrivateKey, key: AESKey, params: RSAEncryptionParams) {
        // Strip compound wrapper — only the RSA DER bytes are needed for decryption
        const rsaPrivateKey = isCompoundKey(privateKey) ? extractRsaKey(privateKey) : privateKey;
        const p = Object.assign({}, params, { name: params.algorithm });
        const k = await webCrypto.importKey("pkcs8", rsaPrivateKey, p, false, ["decrypt"]);
        try {
            const buf = await webCrypto.decrypt(p, k, key);
            return new Uint8Array(buf);
        } catch (e) {
            throw new Err(ErrorCode.DECRYPTION_FAILED);
        }
    }

    async fingerprint(key: RSAPublicKey): Promise<Uint8Array> {
        // Fingerprint the RSA DER portion only so that compound and legacy
        // keys for the same RSA key pair yield the same fingerprint value.
        const rsaKey = isCompoundKey(key) ? extractRsaKey(key) : key;
        const bytes = await webCrypto.digest("SHA-256", rsaKey);
        return new Uint8Array(bytes);
    }

    async sign(key: HMACKey, data: Uint8Array, params: HMACParams): Promise<Uint8Array>;
    async sign(key: RSAPrivateKey, data: Uint8Array, params: RSASigningParams): Promise<Uint8Array>;
    async sign(
        key: HMACKey | RSAPrivateKey,
        data: Uint8Array,
        params: HMACParams | RSASigningParams
    ): Promise<Uint8Array> {
        switch (params.algorithm) {
            case "HMAC":
                return this._signHMAC(key, data, params);
            case "RSA-PSS":
                // Use the hybrid path when the key carries ML-DSA material;
                // fall back to RSA-PSS-only for keys that pre-date this change.
                return isCompoundKey(key as Uint8Array)
                    ? this._signHybrid(key as RSAPrivateKey, data, params)
                    : this._signRSA(key as RSAPrivateKey, data, params);
            default:
                throw new Err(ErrorCode.NOT_SUPPORTED);
        }
    }

    async verify(key: HMACKey, signature: Uint8Array, data: Uint8Array, params: HMACParams): Promise<boolean>;
    async verify(
        key: RSAPrivateKey,
        signature: Uint8Array,
        data: Uint8Array,
        params: RSASigningParams
    ): Promise<boolean>;
    async verify(
        key: HMACKey | RSAPrivateKey,
        signature: Uint8Array,
        data: Uint8Array,
        params: HMACParams | RSASigningParams
    ): Promise<boolean> {
        switch (params.algorithm) {
            case "HMAC":
                return this._verifyHMAC(key, signature, data, params);
            case "RSA-PSS":
                // Accept both hybrid signatures and legacy RSA-PSS-only signatures
                return this._verifyRSAOrHybrid(key as RSAPublicKey, signature, data, params);
            default:
                throw new Err(ErrorCode.NOT_SUPPORTED);
        }
    }

    private async _signHMAC(key: HMACKey, data: Uint8Array, params: HMACParams): Promise<Uint8Array> {
        // SRP encodes session keys as integers, so leading zero bytes can be absent.
        const p = { name: params.algorithm, hash: params.hash };
        const k = await webCrypto.importKey("raw", key, p, false, ["sign"]);
        const signature = await webCrypto.sign(p, k, data);
        return new Uint8Array(signature);
    }

    private async _verifyHMAC(
        key: HMACKey,
        signature: Uint8Array,
        data: Uint8Array,
        params: HMACParams
    ): Promise<boolean> {
        const p = { name: params.algorithm, hash: params.hash };
        const k = await webCrypto.importKey("raw", key, p, false, ["verify"]);
        return await webCrypto.verify(p, k, signature, data);
    }

    private async _signRSA(key: RSAPrivateKey, data: Uint8Array, params: RSASigningParams): Promise<Uint8Array> {
        // If this is a compound key, extract the RSA portion for the WebCrypto import
        const rsaKey = isCompoundKey(key) ? extractRsaKey(key) : key;
        const p = Object.assign({}, params, { name: params.algorithm });
        const k = await webCrypto.importKey("pkcs8", rsaKey, p, false, ["sign"]);
        const signature = await webCrypto.sign(p, k, data);
        return new Uint8Array(signature);
    }

    /**
     * Produces a hybrid RSA-PSS + ML-DSA-65 signature envelope (version 0x02).
     * Both sub-signatures must verify for the combined signature to be valid.
     * Requires a compound key produced by generateKey(RSAKeyParams).
     */
    private async _signHybrid(key: RSAPrivateKey, data: Uint8Array, params: RSASigningParams): Promise<Uint8Array> {
        // RSA-PSS signature (classical layer)
        const rsaPssSig = await this._signRSA(key, data, params);

        // ML-DSA-65 signature (post-quantum layer)
        const mlDsaSecretKey = extractMlDsaKey(key);
        const mlDsaSig = ml_dsa65.sign(mlDsaSecretKey, data);

        return buildHybridSig(mlDsaSig, rsaPssSig);
    }

    /**
     * Verifies a signature that is either:
     *   - A legacy RSA-PSS-only signature (no version byte envelope), or
     *   - A hybrid RSA-PSS + ML-DSA-65 envelope (version byte 0x02).
     *
     * For hybrid signatures, BOTH sub-signatures must verify.
     * For legacy signatures, RSA-PSS verification alone is sufficient
     * (backward compatibility with existing signed data and peers).
     */
    private async _verifyRSAOrHybrid(
        key: RSAPublicKey,
        signature: Uint8Array,
        data: Uint8Array,
        params: RSASigningParams
    ): Promise<boolean> {
        if (isHybridSig(signature)) {
            // Hybrid path: verify both RSA-PSS and ML-DSA-65
            const { mlDsaSig, rsaPssSig } = splitHybridSig(signature);

            // RSA-PSS verification (extract RSA DER key if compound)
            const rsaPssOk = await this._verifyRSA(key, rsaPssSig, data, params);
            if (!rsaPssOk) return false;

            // ML-DSA-65 verification
            if (!isCompoundKey(key)) {
                // Cannot verify ML-DSA portion without the ML-DSA public key —
                // reject hybrid signatures presented with legacy keys
                return false;
            }
            const mlDsaPublicKey = extractMlDsaKey(key);
            return ml_dsa65.verify(mlDsaPublicKey, data, mlDsaSig);
        }

        // Legacy path: RSA-PSS-only signature
        return this._verifyRSA(key, signature, data, params);
    }

    private async _verifyRSA(
        key: RSAPublicKey,
        signature: Uint8Array,
        data: Uint8Array,
        params: RSASigningParams
    ): Promise<boolean> {
        // Strip compound wrapper — only the RSA DER bytes are needed for WebCrypto
        const rsaKey = isCompoundKey(key) ? extractRsaKey(key) : key;
        const p = Object.assign({}, params, { name: params.algorithm });
        const k = await webCrypto.importKey("spki", rsaKey, p, false, ["verify"]);
        return await webCrypto.verify(p, k, signature, data);
    }
}

export default WebCryptoProvider;
