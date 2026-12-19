import assert from "node:assert/strict";
import { test } from "node:test";

import { MAX_TOLERANCE, schemes, Verifier, type VerifierOptions } from "../index.js";
import { refusal } from "./helpers.js";

const key = new Uint8Array(32).fill(1);
const accept = { unsafeAcceptReplays: true } as const;
const build = (options: unknown): Verifier => new Verifier(options as VerifierOptions);

test("the tolerance cap is 300 seconds", () => {
	assert.equal(MAX_TOLERANCE, 300);
});

test("options are required", () => {
	assert.throws(() => build(undefined), refusal("invalid-options"));
	assert.throws(() => build(null), refusal("invalid-options"));
});

test("a misspelled option is refused and named", () => {
	assert.throws(
		() => build({ scheme: schemes.github, key, unsafeAcceptReplay: true }),
		(error: unknown) =>
			refusal("invalid-options")(error) &&
			/unknown key "unsafeAcceptReplay"/.test(String(error)),
	);
});

test("a key that is not bytes is refused, so a hex string is never read as text by accident", () => {
	assert.throws(
		() => build({ scheme: schemes.github, key: "secret", ...accept }),
		refusal("invalid-options"),
	);
	assert.throws(
		() => build({ scheme: schemes.github, key: [1, 2], ...accept }),
		refusal("invalid-options"),
	);
});

test("an empty HMAC key is refused", () => {
	assert.throws(
		() => build({ scheme: schemes.github, key: new Uint8Array(0), ...accept }),
		refusal("invalid-options"),
	);
});

test("an Ed25519 key must be exactly 32 bytes", () => {
	for (const length of [0, 31, 33, 64]) {
		assert.throws(
			() =>
				build({
					scheme: schemes.discord,
					key: new Uint8Array(length),
					tolerance: 300,
					...accept,
				}),
			refusal("invalid-options"),
			String(length),
		);
	}
	assert.doesNotThrow(() =>
		build({ scheme: schemes.discord, key: new Uint8Array(32), tolerance: 300, ...accept }),
	);
});

test("the caller's key is copied, so changing it afterwards changes nothing", async () => {
	const { hmac } = await import("./helpers.js");
	const mutable = new TextEncoder().encode("secret");
	const verifier = build({ scheme: schemes.github, key: mutable, ...accept });
	mutable.fill(0);
	const body = new TextEncoder().encode("{}");
	const result = await verifier.verify({
		body,
		headers: { "x-hub-signature-256": `sha256=${hmac("secret", body, "hex")}` },
	});
	assert.deepEqual(result.body, body);
});

test("a scheme with a timestamp requires a tolerance", () => {
	assert.throws(
		() => build({ scheme: schemes.stripe, key, ...accept }),
		(error: unknown) =>
			refusal("invalid-options")(error) && /tolerance is required/.test(String(error)),
	);
});

test("a scheme without a timestamp refuses a tolerance, which could never apply", () => {
	assert.throws(
		() => build({ scheme: schemes.github, key, tolerance: 300, ...accept }),
		refusal("invalid-options"),
	);
	assert.throws(
		() => build({ scheme: schemes.github, key, unsafeTolerance: 900, ...accept }),
		refusal("invalid-options"),
	);
});

for (const tolerance of [0, -1, 301, 1.5, Number.NaN, Number.POSITIVE_INFINITY, "300", null]) {
	test(`a tolerance of ${String(tolerance)} is refused`, () => {
		assert.throws(
			() => build({ scheme: schemes.stripe, key, tolerance, ...accept }),
			refusal("invalid-options"),
		);
	});
}

test("tolerance accepts the edges 1 and 300", () => {
	assert.doesNotThrow(() => build({ scheme: schemes.stripe, key, tolerance: 1, ...accept }));
	assert.doesNotThrow(() => build({ scheme: schemes.stripe, key, tolerance: 300, ...accept }));
});

test("a tolerance above 300 has to be written as unsafeTolerance", () => {
	assert.doesNotThrow(() =>
		build({ scheme: schemes.stripe, key, unsafeTolerance: 301, ...accept }),
	);
	assert.doesNotThrow(() =>
		build({ scheme: schemes.stripe, key, unsafeTolerance: 86_400, ...accept }),
	);
});

for (const unsafeTolerance of [0, -5, 2.5, Number.NaN, Number.POSITIVE_INFINITY]) {
	test(`an unsafeTolerance of ${String(unsafeTolerance)} is refused`, () => {
		assert.throws(
			() => build({ scheme: schemes.stripe, key, unsafeTolerance, ...accept }),
			refusal("invalid-options"),
		);
	});
}

test("tolerance and unsafeTolerance together are refused", () => {
	assert.throws(
		() =>
			build({ scheme: schemes.stripe, key, tolerance: 300, unsafeTolerance: 600, ...accept }),
		refusal("invalid-options"),
	);
});

test("a replay decision is required", () => {
	assert.throws(
		() => build({ scheme: schemes.github, key }),
		(error: unknown) =>
			refusal("invalid-options")(error) &&
			/rememberReplayKey is required/.test(String(error)),
	);
});

test("unsafeAcceptReplays must be exactly true", () => {
	assert.throws(
		() => build({ scheme: schemes.github, key, unsafeAcceptReplays: false }),
		refusal("invalid-options"),
	);
	assert.throws(
		() => build({ scheme: schemes.github, key, unsafeAcceptReplays: "yes" }),
		refusal("invalid-options"),
	);
});

test("rememberReplayKey must be a function", () => {
	assert.throws(
		() => build({ scheme: schemes.github, key, rememberReplayKey: new Set() }),
		refusal("invalid-options"),
	);
});

test("rememberReplayKey and unsafeAcceptReplays together are refused", () => {
	assert.throws(
		() =>
			build({
				scheme: schemes.github,
				key,
				rememberReplayKey: async () => true,
				unsafeAcceptReplays: true,
			}),
		refusal("invalid-options"),
	);
});

test("now must be a function when given", () => {
	assert.throws(
		() => build({ scheme: schemes.github, key, ...accept, now: 5 }),
		refusal("invalid-options"),
	);
});

test("the clock defaults to Date.now", async () => {
	const { hmac, utf8 } = await import("./helpers.js");
	const body = utf8("{}");
	const verifier = build({
		scheme: schemes.stripe,
		key: utf8("whsec_x"),
		tolerance: 300,
		...accept,
	});
	const fresh = Math.floor(Date.now() / 1000);
	const ok = await verifier.verify({
		body,
		headers: { "stripe-signature": `t=${fresh},v1=${hmac("whsec_x", `${fresh}.{}`, "hex")}` },
	});
	assert.equal(ok.signedAt, fresh * 1000);
	const old = fresh - 3600;
	await assert.rejects(
		verifier.verify({
			body,
			headers: { "stripe-signature": `t=${old},v1=${hmac("whsec_x", `${old}.{}`, "hex")}` },
		}),
		refusal("timestamp-out-of-range"),
	);
});
