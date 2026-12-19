import assert from "node:assert/strict";
import { createHmac, generateKeyPairSync, type KeyObject, sign as nodeSign } from "node:crypto";

import { FishhookError, type FishhookErrorCode } from "../index.js";

/** A clock the tests move by hand. No real waiting anywhere in the suite. */
export function clock(startMs = 1_700_000_000_000): {
	now: () => number;
	set: (ms: number) => void;
} {
	let current = startMs;
	return {
		now: () => current,
		set: (ms: number) => {
			current = ms;
		},
	};
}

/**
 * Asserts a refusal is one of ours and says which one, so a renamed code
 * fails here rather than silently in a consumer's catch block.
 */
export function refusal(code: FishhookErrorCode, header?: string): (error: unknown) => true {
	return (error: unknown) => {
		assert.ok(
			error instanceof FishhookError,
			`expected a FishhookError, received ${String(error)}`,
		);
		assert.equal(error.code, code, error.message);
		if (header !== undefined) assert.equal(error.header, header);
		assert.ok(error.message.startsWith("fishhook-ant: "));
		return true;
	};
}

/** HMAC-SHA256 through node:crypto, independent of the Web Crypto path under test. */
export function hmac(
	secret: string | Uint8Array,
	content: string | Uint8Array,
	encoding: "hex" | "base64",
): string {
	return createHmac("sha256", secret).update(content).digest(encoding);
}

export function ed25519Pair(): { publicKey: Uint8Array; privateKey: KeyObject } {
	const { publicKey, privateKey } = generateKeyPairSync("ed25519");
	const der = publicKey.export({ format: "der", type: "spki" });
	return { publicKey: new Uint8Array(der.subarray(der.length - 32)), privateKey };
}

export function ed25519Sign(privateKey: KeyObject, content: string | Uint8Array): Buffer {
	return nodeSign(null, typeof content === "string" ? Buffer.from(content) : content, privateKey);
}

export const utf8 = (text: string): Uint8Array => new TextEncoder().encode(text);

/** A replay store that remembers forever, the way an atomic Redis `SET NX` would. */
export function memory(): { remember: (key: string) => Promise<boolean>; keys: Set<string> } {
	const keys = new Set<string>();
	return {
		keys,
		remember: async (key: string) => {
			if (keys.has(key)) return false;
			keys.add(key);
			return true;
		},
	};
}
