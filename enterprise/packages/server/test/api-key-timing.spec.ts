/**
 * Tests for constant-time API key comparison in ApiProvisioner.
 *
 * These tests instantiate the provisioner with a mock HTTP request object and
 * verify that:
 *  - A correct key is accepted.
 *  - A wrong key is rejected (401).
 *  - A missing Authorization header is rejected (401).
 *  - Keys of different lengths are rejected without throwing.
 *
 * Run with:
 *   npx ts-mocha enterprise/packages/server/test/api-key-timing.spec.ts
 */

import { IncomingMessage, ServerResponse } from "http";
import { EventEmitter } from "events";
import { Socket } from "net";

// We test via the internal _handleRequest method by subclassing.
// Import is relative from enterprise/packages/server
import { ApiProvisioner, ApiProvisionerConfig } from "../src/provisioning/api";
import { MemoryStorage } from "@padloc/core/src/storage";

// ---------------------------------------------------------------------------
// Minimal mock HTTP objects
// ---------------------------------------------------------------------------

function makeReq(method: string, headers: Record<string, string>): IncomingMessage {
    const socket = new Socket();
    const req = new IncomingMessage(socket);
    req.method = method;
    req.url = "/";
    Object.assign(req.headers, headers);
    return req;
}

function makeRes(): { res: ServerResponse; statusCode: () => number; body: () => string } {
    const ee = new EventEmitter() as any;
    let code = 200;
    let body = "";
    ee.statusCode = 200;
    ee.setHeader = () => {};
    ee.end = (b?: string) => {
        body = b || "";
        code = ee.statusCode;
    };
    ee.write = () => {};
    return {
        res: ee as ServerResponse,
        statusCode: () => code,
        body: () => body,
    };
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

function makeProvisioner(apiKey: string) {
    const config = new ApiProvisionerConfig();
    config.apiKey = apiKey;
    return new ApiProvisioner(config, new MemoryStorage() as any);
}

async function sendRequest(
    provisioner: ApiProvisioner,
    method: string,
    authHeader?: string
): Promise<number> {
    const headers: Record<string, string> = {};
    if (authHeader !== undefined) {
        headers["authorization"] = authHeader;
    }
    const req = makeReq(method, headers);
    const { res, statusCode } = makeRes();
    // Access the protected method via bracket notation to avoid TypeScript access errors.
    await (provisioner as any)._handleRequest(req, res);
    return statusCode();
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

async function runTests() {
    const KEY = "super-secret-api-key-12345";
    const provisioner = makeProvisioner(KEY);

    const pass = (label: string, result: boolean) => {
        if (!result) throw new Error(`FAIL: ${label}`);
        console.log(`  PASS: ${label}`);
    };

    // Correct key → should proceed past the auth check (may 405 on method, not 401)
    {
        const code = await sendRequest(provisioner, "OPTIONS", `Bearer ${KEY}`);
        pass("correct key is not rejected with 401", code !== 401);
    }

    // Wrong key → 401
    {
        const code = await sendRequest(provisioner, "OPTIONS", "Bearer wrong-key");
        pass("wrong key returns 401", code === 401);
    }

    // Missing Authorization header → 401
    {
        const code = await sendRequest(provisioner, "OPTIONS");
        pass("missing auth header returns 401", code === 401);
    }

    // Key with same length but wrong content → 401
    {
        const sameLen = "X".repeat(KEY.length);
        const code = await sendRequest(provisioner, "OPTIONS", `Bearer ${sameLen}`);
        pass("same-length wrong key returns 401", code === 401);
    }

    // Key with different length → 401 (no crash from timingSafeEqual)
    {
        const code = await sendRequest(provisioner, "OPTIONS", "Bearer short");
        pass("shorter wrong key returns 401 without throwing", code === 401);
    }

    // No apiKey configured → all requests pass auth (config.apiKey is undefined)
    {
        const openProvisioner = makeProvisioner("");
        openProvisioner.config.apiKey = undefined;
        const code = await sendRequest(openProvisioner, "OPTIONS", undefined);
        pass("no apiKey configured → auth check skipped", code !== 401);
    }

    console.log("\nAll API key timing tests passed.");
}

runTests().catch((e) => {
    console.error(e);
    process.exit(1);
});
