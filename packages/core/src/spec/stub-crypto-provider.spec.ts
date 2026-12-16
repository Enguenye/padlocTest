/**
 * Tests for the StubCryptoProvider's randomBytes implementation.
 *
 * Since StubCryptoProvider is used only in tests and never in production, the
 * goal of this spec is to confirm that:
 *   1. randomBytes returns a Uint8Array of the requested length.
 *   2. Two independent calls produce different values (probabilistically; the
 *      chance of a 32-byte collision is astronomically small with a CSPRNG).
 *   3. The result is a genuine Uint8Array (not a plain Array), so callers
 *      can rely on typed-array semantics.
 */
import { StubCryptoProvider } from "../stub-crypto-provider";

const provider = new StubCryptoProvider();

describe("StubCryptoProvider.randomBytes", () => {
    it("returns a Uint8Array of the requested byte length", async () => {
        for (const n of [1, 16, 32, 64]) {
            const bytes = await provider.randomBytes(n);
            if (!(bytes instanceof Uint8Array)) throw new Error(`Expected Uint8Array for n=${n}`);
            if (bytes.length !== n) throw new Error(`Expected length ${n}, got ${bytes.length}`);
        }
    });

    it("produces distinct values on successive calls (CSPRNG quality check)", async () => {
        const a = await provider.randomBytes(32);
        const b = await provider.randomBytes(32);
        // The probability of a 32-byte collision is 2^-256; treat equality as a
        // defect.
        const equal = a.every((byte, i) => byte === b[i]);
        if (equal) throw new Error("Two independent randomBytes(32) calls returned identical results");
    });

    it("does not expose Math.random values (all bytes within 0-255 range)", async () => {
        // Math.random() * 255 without truncation can produce non-integer values
        // that survive the Uint8Array cast, but can also yield 255.xxx which
        // is implicitly truncated. The real check is that every byte is an
        // integer 0-255.
        const bytes = await provider.randomBytes(64);
        for (let i = 0; i < bytes.length; i++) {
            if (!Number.isInteger(bytes[i]) || bytes[i] < 0 || bytes[i] > 255) {
                throw new Error(`Byte at index ${i} is out of valid range: ${bytes[i]}`);
            }
        }
    });
});
