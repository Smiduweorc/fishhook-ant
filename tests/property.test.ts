import assert from "node:assert/strict";
import { test } from "node:test";
import * as fc from "fast-check";

import { FishhookError, fromUtf8, schemes, Verifier } from "../index.js";
import { hmac } from "./helpers.js";

const T = 1_700_000_000;
const SECRET = "whsec_prop";
const verifier = new Verifier({
	scheme: schemes.stripe,
	key: fromUtf8(SECRET),
	tolerance: 300,
	unsafeAcceptReplays: true,
	now: () => T * 1000,
});
const header = (body: Uint8Array): string =>
	`t=${T},v1=${hmac(SECRET, Buffer.concat([Buffer.from(`${T}.`), body]), "hex")}`;

test("any body, signed correctly, verifies and comes back byte for byte", async () => {
	await fc.assert(
		fc.asyncProperty(fc.uint8Array({ maxLength: 512 }), async (body) => {
			const result = await verifier.verify({
				body,
				headers: { "stripe-signature": header(body) },
			});
			assert.deepEqual(result.body, body);
		}),
	);
});

test("changing any one byte of the body makes a valid delivery fail", async () => {
	await fc.assert(
		fc.asyncProperty(
			fc.uint8Array({ minLength: 1, maxLength: 256 }),
			fc.nat(),
			fc.integer({ min: 1, max: 255 }),
			async (body, at, delta) => {
				const signed = header(body);
				const changed = new Uint8Array(body);
				const i = at % changed.length;
				changed[i] = ((changed[i] as number) + delta) % 256;
				await assert.rejects(
					verifier.verify({ body: changed, headers: { "stripe-signature": signed } }),
					isCode("bad-signature"),
				);
			},
		),
	);
});

test("changing any one hex digit of the signature makes it fail", async () => {
	await fc.assert(
		fc.asyncProperty(fc.uint8Array({ maxLength: 128 }), fc.nat(63), async (body, at) => {
			const signed = header(body);
			const start = signed.indexOf("v1=") + 3 + at;
			const digit = signed[start] as string;
			const swapped =
				signed.slice(0, start) + (digit === "0" ? "1" : "0") + signed.slice(start + 1);
			await assert.rejects(
				verifier.verify({ body, headers: { "stripe-signature": swapped } }),
				isCode("bad-signature"),
			);
		}),
	);
});

test("garbage headers are always a clean refusal, never a pass and never another error", async () => {
	await fc.assert(
		fc.asyncProperty(
			fc.string({ maxLength: 200 }),
			fc.uint8Array({ maxLength: 64 }),
			async (value, body) => {
				await assert.rejects(
					verifier.verify({ body, headers: { "stripe-signature": value } }),
					(error: unknown) => error instanceof FishhookError,
				);
			},
		),
	);
});

test("garbage in every Standard Webhooks header is a clean refusal", async () => {
	const sw = new Verifier({
		scheme: schemes.standardWebhooks,
		key: new Uint8Array(24).fill(3),
		tolerance: 300,
		unsafeAcceptReplays: true,
		now: () => T * 1000,
	});
	await fc.assert(
		fc.asyncProperty(fc.string(), fc.string(), fc.string(), async (id, ts, sig) => {
			await assert.rejects(
				sw.verify({
					body: new Uint8Array(0),
					headers: {
						"webhook-id": id,
						"webhook-timestamp": ts,
						"webhook-signature": sig,
					},
				}),
				(error: unknown) => error instanceof FishhookError,
			);
		}),
	);
});

function isCode(code: string): (error: unknown) => boolean {
	return (error: unknown) => error instanceof FishhookError && error.code === code;
}
