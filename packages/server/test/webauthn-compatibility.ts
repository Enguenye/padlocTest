import { suite, test } from "mocha";
import { assert } from "chai";
import { createHash, generateKeyPairSync, sign } from "crypto";
import { Auth, Authenticator, AuthRequest, AuthType } from "@padloc/core/src/auth";
import { WebAuthnConfig, WebAuthnServer } from "../src/auth/webauthn";

// Algorithm note: WebAuthn ES256 (COSE algorithm ID -7) mandates ECDSA over the
// P-256 curve using SHA-256 as the digest.  The W3C WebAuthn spec §6.3.3 defines
// the signed message as:  authenticatorData || SHA-256(clientDataJSON).
// Using any other algorithm here would produce a credential that
// @simplewebauthn/server correctly rejects, so the SHA-256/ECDSA-P256 choice
// below is not application-discretionary — it is protocol-mandated.

const rpID = "localhost";
const origin = "https://localhost";
const server = new WebAuthnServer(new WebAuthnConfig({ rpID, origin, rpName: "Padloc" }));

suite("WebAuthn", () => {
    test("generates serializable registration options with the existing account ID", async () => {
        const auth = new Auth("test@example.com");
        auth.account = "existing-account";
        const authenticator = new Authenticator({ type: AuthType.WebAuthnPlatform });
        const options = await server.initAuthenticator(authenticator, auth);
        assert.equal(Buffer.from(options.user.id, "base64url").toString(), auth.account);
        assert.equal(options.rp.id, rpID);
        assert.equal(options.authenticatorSelection?.userVerification, "required");
        assert.equal(JSON.parse(JSON.stringify(authenticator.state)).registrationOptions.challenge, options.challenge);
    });

    test("verifies an assertion using a stored credential and persists its counter", async () => {
        const { privateKey, publicKey } = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
        const jwk = publicKey.export({ format: "jwk" });
        // COSE EC2 / ES256 public key, matching the format already stored by Padloc.
        const coseKey = Buffer.concat([
            Buffer.from("a5010203262001215820", "hex"),
            Buffer.from(jwk.x!, "base64url"),
            Buffer.from("225820", "hex"),
            Buffer.from(jwk.y!, "base64url"),
        ]);
        const credentialID = Buffer.from("existing-credential").toString("base64url");
        const authenticator = new Authenticator({
            type: AuthType.WebAuthnPlatform,
            state: {
                registrationInfo: {
                    credentialID,
                    credentialPublicKey: coseKey.toString("base64url"),
                    counter: 1,
                    aaguid: "00000000-0000-0000-0000-000000000000",
                },
            },
        });
        const request = new AuthRequest();
        const options = await server.initAuthRequest(authenticator, request);
        assert.equal(options.rpId, rpID);
        assert.equal(options.allowCredentials?.[0].id, credentialID);
        const clientData = Buffer.from(JSON.stringify({ type: "webauthn.get", challenge: options.challenge, origin }));
        const authenticatorData = Buffer.concat([
            createHash("sha256").update(rpID).digest(),
            Buffer.from([0x05, 0, 0, 0, 2]),
        ]);
        // ES256 signed message: authenticatorData || SHA-256(clientDataJSON)   (WebAuthn §6.3.3)
        // Node's crypto.sign hashes the message internally when a digest name is
        // supplied as the first argument, producing a DER-encoded ECDSA signature
        // by default.  @simplewebauthn/server v14 expects DER encoding, so the
        // output format must remain "der" (Node EC default).
        //
        // Algorithm rationale: SHA-256 / ECDSA-P256 (COSE ES256, algorithm ID -7)
        // is the algorithm mandated by the W3C WebAuthn specification for P-256
        // credentials.  This is NOT an application-discretionary choice — using any
        // other digest or curve here would produce a credential that the verifier
        // correctly rejects.
        const signedMessage = Buffer.concat([
            authenticatorData,
            createHash("sha256").update(clientData).digest(),
        ]);
        const signature = sign(
            "sha256",         // SHA-256 digest — mandated by COSE ES256 / WebAuthn §6.3.3
            signedMessage,
            { key: privateKey, dsaEncoding: "der" } // DER output required by @simplewebauthn/server
        );
        const response = {
            id: credentialID,
            rawId: credentialID,
            type: "public-key" as const,
            clientExtensionResults: {},
            response: {
                clientDataJSON: clientData.toString("base64url"),
                authenticatorData: authenticatorData.toString("base64url"),
                signature: signature.toString("base64url"),
            },
        };
        const invalidSignature = Buffer.from(signature);
        invalidSignature[invalidSignature.length - 1] ^= 1;
        let rejected = false;
        try {
            await server.verifyAuthRequest(authenticator, request, {
                ...response,
                response: { ...response.response, signature: invalidSignature.toString("base64url") },
            });
        } catch {
            rejected = true;
        }
        assert.isTrue(rejected, "invalid signatures must be rejected");
        assert.equal(authenticator.state.registrationInfo.counter, 1);
        await server.verifyAuthRequest(authenticator, request, response);
        assert.equal(authenticator.state.registrationInfo.counter, 2);
    });

    test("stores a newly registered credential in the existing persistence format", async () => {
        const { publicKey } = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
        const jwk = publicKey.export({ format: "jwk" });
        const coseKey = Buffer.concat([
            Buffer.from("a5010203262001215820", "hex"),
            Buffer.from(jwk.x!, "base64url"),
            Buffer.from("225820", "hex"),
            Buffer.from(jwk.y!, "base64url"),
        ]);
        const auth = new Auth("test@example.com");
        auth.account = "existing-account";
        const authenticator = new Authenticator({ type: AuthType.WebAuthnPlatform });
        const options = await server.initAuthenticator(authenticator, auth);
        const credentialID = Buffer.from("new-credential");
        const credentialLength = Buffer.alloc(2);
        credentialLength.writeUInt16BE(credentialID.length);
        const authenticatorData = Buffer.concat([
            createHash("sha256").update(rpID).digest(),
            Buffer.from([0x45, 0, 0, 0, 0]),
            Buffer.alloc(16),
            credentialLength,
            credentialID,
            coseKey,
        ]);
        const dataLength = Buffer.alloc(2);
        dataLength.writeUInt16BE(authenticatorData.length);
        // CBOR { fmt: "none", attStmt: {}, authData: <bytes> }.
        const attestationObject = Buffer.concat([
            Buffer.from("a363666d74646e6f6e656761747453746d74a068617574684461746159", "hex"),
            dataLength,
            authenticatorData,
        ]);
        await server.activateAuthenticator(authenticator, {
            id: credentialID.toString("base64url"),
            rawId: credentialID.toString("base64url"),
            type: "public-key",
            clientExtensionResults: {},
            response: {
                clientDataJSON: Buffer.from(
                    JSON.stringify({ type: "webauthn.create", challenge: options.challenge, origin })
                ).toString("base64url"),
                attestationObject: attestationObject.toString("base64url"),
            },
        });
        assert.equal(authenticator.state.registrationInfo.credentialID, credentialID.toString("base64url"));
        assert.equal(authenticator.state.registrationInfo.credentialPublicKey, coseKey.toString("base64url"));
        assert.equal(authenticator.state.registrationInfo.counter, 0);
    });

    // ── Algorithm-enforcement test ────────────────────────────────────────────
    // Confirm that the verifier correctly rejects a response whose signature was
    // produced with the wrong algorithm (RSA-SHA256 instead of ECDSA-P256-SHA256).
    // This is a belt-and-braces check: @simplewebauthn/server derives the expected
    // algorithm from the COSE public key stored at enrollment time, so a wrong-
    // algorithm signature can never pass even if the bytes happen to look valid.
    test("rejects a signature produced with the wrong algorithm (RSA instead of ECDSA-P256)", async () => {
        // Enroll with an EC P-256 key pair (ES256 / COSE -7).
        const { privateKey: ecPrivateKey, publicKey: ecPublicKey } = generateKeyPairSync("ec", {
            namedCurve: "prime256v1",
        });
        const jwk = ecPublicKey.export({ format: "jwk" });
        const coseKey = Buffer.concat([
            Buffer.from("a5010203262001215820", "hex"),
            Buffer.from(jwk.x!, "base64url"),
            Buffer.from("225820", "hex"),
            Buffer.from(jwk.y!, "base64url"),
        ]);
        const credentialID = Buffer.from("wrong-algo-credential").toString("base64url");
        const authenticator = new Authenticator({
            type: AuthType.WebAuthnPlatform,
            state: {
                registrationInfo: {
                    credentialID,
                    credentialPublicKey: coseKey.toString("base64url"),
                    counter: 0,
                    aaguid: "00000000-0000-0000-0000-000000000000",
                },
            },
        });
        const request = new AuthRequest();
        const options = await server.initAuthRequest(authenticator, request);

        const clientData = Buffer.from(
            JSON.stringify({ type: "webauthn.get", challenge: options.challenge, origin })
        );
        const authenticatorData = Buffer.concat([
            createHash("sha256").update(rpID).digest(),
            Buffer.from([0x05, 0, 0, 0, 1]),
        ]);
        const signedMessage = Buffer.concat([
            authenticatorData,
            createHash("sha256").update(clientData).digest(),
        ]);

        // Sign with RSA instead of the enrolled EC key — this must be rejected.
        const { privateKey: rsaPrivateKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
        const wrongAlgoSignature = sign("sha256", signedMessage, rsaPrivateKey);

        const response = {
            id: credentialID,
            rawId: credentialID,
            type: "public-key" as const,
            clientExtensionResults: {},
            response: {
                clientDataJSON: clientData.toString("base64url"),
                authenticatorData: authenticatorData.toString("base64url"),
                // RSA-SHA256 signature submitted where ECDSA-P256-SHA256 is expected.
                signature: wrongAlgoSignature.toString("base64url"),
            },
        };

        let rejected = false;
        try {
            await server.verifyAuthRequest(authenticator, request, response);
        } catch {
            rejected = true;
        }
        assert.isTrue(rejected, "wrong-algorithm signatures must be rejected");
        // Counter must not advance on a failed verification.
        assert.equal(authenticator.state.registrationInfo.counter, 0);
    });
});
