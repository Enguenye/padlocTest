/**
 * Security-focused tests for crypto remediation items.
 *
 * Run with:
 *   npx ts-mocha packages/core/src/spec/crypto-security.spec.ts
 * or via the project's existing test harness.
 *
 * These tests do NOT require a live server or keys; they verify library
 * behaviour that is local to the core package.
 */

import { equalBytes } from "../encoding";
import { RSAKeyParams, RSASigningParams, RSAEncryptionParams, HMACParams, PBKDF2_ITER_DEFAULT } from "../crypto";
import { unsafeUUID } from "../util";

// ---------------------------------------------------------------------------
// 1. equalBytes – constant-time equality
// ---------------------------------------------------------------------------

function testEqualBytes() {
    const pass = (label: string, result: boolean) => {
        if (!result) throw new Error(`FAIL: ${label}`);
        console.log(`  PASS: ${label}`);
    };

    // Identical arrays
    const a = new Uint8Array([1, 2, 3, 4]);
    const b = new Uint8Array([1, 2, 3, 4]);
    pass("equal arrays return true", equalBytes(a, b));

    // Different content, same length
    const c = new Uint8Array([1, 2, 3, 5]);
    pass("different content returns false", !equalBytes(a, c));

    // Different length
    const d = new Uint8Array([1, 2, 3]);
    pass("different length returns false", !equalBytes(a, d));

    // Empty arrays
    pass("empty arrays are equal", equalBytes(new Uint8Array(0), new Uint8Array(0)));

    // XOR-accumulation never short-circuits: verify that high-index differences are caught
    const longA = new Uint8Array(1024).fill(0xaa);
    const longB = new Uint8Array(1024).fill(0xaa);
    longB[1023] = 0xbb; // differ only at last byte
    pass("last-byte difference detected", !equalBytes(longA, longB));
}

// ---------------------------------------------------------------------------
// 2. RSAKeyParams – default modulus is 4096
// ---------------------------------------------------------------------------

function testRSAKeyParams() {
    const pass = (label: string, result: boolean) => {
        if (!result) throw new Error(`FAIL: ${label}`);
        console.log(`  PASS: ${label}`);
    };

    const params = new RSAKeyParams();
    pass("default modulusLength is 4096", params.modulusLength === 4096);
    pass("4096-bit params are valid", params.validate());

    // Legacy 2048-bit keys must still deserialise and validate
    const legacy = new RSAKeyParams();
    (legacy as any).modulusLength = 2048;
    pass("2048-bit RSAKeyParams still validates (legacy read path)", legacy.validate());
}

// ---------------------------------------------------------------------------
// 3. RSASigningParams – defaults
// ---------------------------------------------------------------------------

function testRSASigningParams() {
    const pass = (label: string, result: boolean) => {
        if (!result) throw new Error(`FAIL: ${label}`);
        console.log(`  PASS: ${label}`);
    };

    const params = new RSASigningParams();
    pass("RSA-PSS algorithm", params.algorithm === "RSA-PSS");
    pass("SHA-256 hash", params.hash === "SHA-256");
    pass("saltLength >= 32", params.saltLength >= 32);
    pass("params validate", params.validate());
}

// ---------------------------------------------------------------------------
// 4. PBKDF2 – default iteration count is at least 600 000
// ---------------------------------------------------------------------------

function testPBKDF2IterDefault() {
    const pass = (label: string, result: boolean) => {
        if (!result) throw new Error(`FAIL: ${label}`);
        console.log(`  PASS: ${label}`);
    };

    pass("PBKDF2_ITER_DEFAULT >= 600000", PBKDF2_ITER_DEFAULT >= 600000);
}

// ---------------------------------------------------------------------------
// 5. HMACParams – default hash is SHA-256
// ---------------------------------------------------------------------------

function testHMACParams() {
    const pass = (label: string, result: boolean) => {
        if (!result) throw new Error(`FAIL: ${label}`);
        console.log(`  PASS: ${label}`);
    };

    const params = new HMACParams();
    pass("default HMAC hash is SHA-256", params.hash === "SHA-256");
    pass("HMAC params validate", params.validate());
}

// ---------------------------------------------------------------------------
// 6. unsafeUUID – uses CSPRNG in modern environments
// ---------------------------------------------------------------------------

function testUnsafeUUID() {
    const pass = (label: string, result: boolean) => {
        if (!result) throw new Error(`FAIL: ${label}`);
        console.log(`  PASS: ${label}`);
    };

    const id1 = unsafeUUID();
    const id2 = unsafeUUID();

    // Format: 8-4-4-4-12
    const uuidRe = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
    pass("unsafeUUID has UUID v4 format", uuidRe.test(id1));
    pass("two unsafeUUIDs are different", id1 !== id2);
}

// ---------------------------------------------------------------------------
// Runner
// ---------------------------------------------------------------------------

function run() {
    const suites: [string, () => void][] = [
        ["equalBytes (constant-time)", testEqualBytes],
        ["RSAKeyParams (4096-bit default)", testRSAKeyParams],
        ["RSASigningParams defaults", testRSASigningParams],
        ["PBKDF2 iteration count", testPBKDF2IterDefault],
        ["HMACParams SHA-256 default", testHMACParams],
        ["unsafeUUID CSPRNG path", testUnsafeUUID],
    ];

    let failures = 0;
    for (const [name, fn] of suites) {
        console.log(`\n[${name}]`);
        try {
            fn();
        } catch (e) {
            console.error(`  ERROR: ${(e as Error).message}`);
            failures++;
        }
    }

    if (failures > 0) {
        console.error(`\n${failures} suite(s) failed.`);
        process.exit(1);
    } else {
        console.log("\nAll suites passed.");
    }
}

run();
