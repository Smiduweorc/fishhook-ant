import assert from "node:assert/strict";
import { test } from "node:test";

import { FishhookError, fromUtf8, type Scheme, schemes, Verifier } from "../index.js";
import { clock, hmac, memory, refusal, utf8 } from "./helpers.js";

const SECRET = "whsec_test_secret";
const T = 1_700_000_000;
const body = utf8('{"id":"evt_1","object":"event"}');
const stripeHeader = (t: number | string, sigs: string[], extra = ""): string =>
	[`t=${t}`, ...sigs.map((s) => `v1=${s}`)].join(",") + extra;
const stripeSig = (t: number | string, content: Uint8Array | string = body): string =>
	hmac(
		SECRET,
		typeof content === "string"
			? `${t}.${content}`
			: Buffer.concat([Buffer.from(`${t}.`), content]),
		"hex",
	);

function stripeVerifier(at = T * 1000, extra: Partial<{ tolerance: number }> = {}): Verifier {
	const c = clock(at);
	return new Verifier({
		scheme: schemes.stripe,
		key: fromUtf8(SECRET),
		tolerance: 300,
		unsafeAcceptReplays: true,
		now: c.now,
		...extra,
	});
}

test("a correctly signed delivery is accepted and the body comes back as the same bytes", async () => {
	const result = await stripeVerifier().verify({
		body,
		headers: { "stripe-signature": stripeHeader(T, [stripeSig(T)]) },
	});
	assert.deepEqual(result.body, body);
	assert.equal(result.signedAt, T * 1000);
	assert.equal(result.id, undefined);
	assert.equal(result.replayKey, stripeSig(T));
});

test("headers are read from a Fetch Headers object as well as a plain object", async () => {
	const headers = new Headers({ "Stripe-Signature": stripeHeader(T, [stripeSig(T)]) });
	const result = await stripeVerifier().verify({ body, headers });
	assert.equal(result.signedAt, T * 1000);
});

test("header names are matched without regard to case in a plain object", async () => {
	const result = await stripeVerifier().verify({
		body,
		headers: { "STRIPE-SIGNATURE": stripeHeader(T, [stripeSig(T)]) },
	});
	assert.equal(result.signedAt, T * 1000);
});

test("verify refuses a body that is not bytes, so a parsed object is never verified", async () => {
	const verifier = stripeVerifier();
	for (const bad of [
		{ body: "{}", headers: {} },
		{ body: { a: 1 }, headers: {} },
		{ body, headers: null },
		null,
	]) {
		await assert.rejects(verifier.verify(bad as never), refusal("invalid-options"));
	}
});

// Step 1: the signature header.

test("a missing signature header is missing-header, naming the header", async () => {
	await assert.rejects(
		stripeVerifier().verify({ body, headers: {} }),
		refusal("missing-header", "Stripe-Signature"),
	);
});

test("a header array with one value is read; two values are refused", async () => {
	const value = stripeHeader(T, [stripeSig(T)]);
	await stripeVerifier().verify({ body, headers: { "stripe-signature": [value] } });
	await assert.rejects(
		stripeVerifier().verify({ body, headers: { "stripe-signature": [value, value] } }),
		refusal("malformed-header"),
	);
	await assert.rejects(
		stripeVerifier().verify({ body, headers: { "stripe-signature": [] } }),
		refusal("missing-header"),
	);
});

test("the same header under two spellings in a plain object is refused", async () => {
	const value = stripeHeader(T, [stripeSig(T)]);
	await assert.rejects(
		stripeVerifier().verify({
			body,
			headers: { "stripe-signature": value, "Stripe-Signature": value },
		}),
		refusal("malformed-header"),
	);
});

// Step 2: parsing.

test("a list header with no signature of the expected tag is missing-header", async () => {
	await assert.rejects(
		stripeVerifier().verify({ body, headers: { "stripe-signature": `t=${T}` } }),
		refusal("missing-header"),
	);
	await assert.rejects(
		stripeVerifier().verify({
			body,
			headers: { "stripe-signature": `t=${T},v0=${stripeSig(T)}` },
		}),
		refusal("missing-header"),
	);
});

test("a list entry with no tag is malformed", async () => {
	for (const value of [
		`t=${T},${stripeSig(T)}`,
		`t=${T},,v1=${stripeSig(T)}`,
		`t=${T},=abc,v1=${stripeSig(T)}`,
		"",
	]) {
		await assert.rejects(
			stripeVerifier().verify({ body, headers: { "stripe-signature": value } }),
			refusal("malformed-header"),
			value,
		);
	}
});

test("a signature that is not valid hex is malformed, not a mismatch", async () => {
	for (const sig of ["zz", "abc", "", "0x00"]) {
		await assert.rejects(
			stripeVerifier().verify({
				body,
				headers: { "stripe-signature": stripeHeader(T, [sig]) },
			}),
			refusal("malformed-header"),
			sig,
		);
	}
});

test("uppercase hex decodes to the same signature", async () => {
	const result = await stripeVerifier().verify({
		body,
		headers: { "stripe-signature": stripeHeader(T, [stripeSig(T).toUpperCase()]) },
	});
	assert.equal(result.replayKey, stripeSig(T));
});

test("unknown tags such as Stripe's v0 are ignored", async () => {
	const value = `t=${T},v0=${"ab".repeat(32)},v1=${stripeSig(T)},v0=${"cd".repeat(32)}`;
	const result = await stripeVerifier().verify({ body, headers: { "stripe-signature": value } });
	assert.equal(result.replayKey, stripeSig(T));
});

test("any one of several signatures passes, which is how a sender rotates secrets", async () => {
	const other = hmac("old_secret", `${T}.${new TextDecoder().decode(body)}`, "hex");
	for (const sigs of [
		[other, stripeSig(T)],
		[stripeSig(T), other],
	]) {
		const result = await stripeVerifier().verify({
			body,
			headers: { "stripe-signature": stripeHeader(T, sigs) },
		});
		assert.equal(result.replayKey, stripeSig(T));
	}
});

test("two timestamp entries are refused rather than picked from", async () => {
	const value = `t=${T},t=${T + 1},v1=${stripeSig(T)}`;
	await assert.rejects(
		stripeVerifier().verify({ body, headers: { "stripe-signature": value } }),
		refusal("malformed-header"),
	);
});

test("a single-format header without its prefix is malformed", async () => {
	const verifier = new Verifier({
		scheme: schemes.github,
		key: fromUtf8("s"),
		unsafeAcceptReplays: true,
	});
	const sig = hmac("s", body, "hex");
	await assert.rejects(
		verifier.verify({ body, headers: { "x-hub-signature-256": sig } }),
		refusal("malformed-header"),
	);
	await assert.rejects(
		verifier.verify({ body, headers: { "x-hub-signature-256": `sha1=${sig}` } }),
		refusal("malformed-header"),
	);
	await assert.rejects(
		verifier.verify({ body, headers: { "x-hub-signature-256": "sha256=" } }),
		refusal("malformed-header"),
	);
});

// Step 3: timestamp and id.

test("a missing timestamp is missing-header", async () => {
	await assert.rejects(
		stripeVerifier().verify({ body, headers: { "stripe-signature": `v1=${stripeSig(T)}` } }),
		refusal("missing-header"),
	);
});

for (const t of ["", "-1", "1e9", "17000000.5", " 1700000000", "0x10", "12345678901234567"]) {
	test(`a timestamp of "${t}" is malformed`, async () => {
		await assert.rejects(
			stripeVerifier().verify({
				body,
				headers: { "stripe-signature": stripeHeader(t, [stripeSig(t)]) },
			}),
			refusal("malformed-header"),
		);
	});
}

// Step 4: the signature.

test("a signature over a different body is bad-signature", async () => {
	await assert.rejects(
		stripeVerifier().verify({
			body: utf8('{"id":"evt_2"}'),
			headers: { "stripe-signature": stripeHeader(T, [stripeSig(T)]) },
		}),
		refusal("bad-signature", "Stripe-Signature"),
	);
});

test("a signature over a different timestamp is bad-signature, so the timestamp cannot be moved", async () => {
	await assert.rejects(
		stripeVerifier().verify({
			body,
			headers: { "stripe-signature": stripeHeader(T, [stripeSig(T - 10_000)]) },
		}),
		refusal("bad-signature"),
	);
});

test("a signature made with another secret is bad-signature", async () => {
	const sig = hmac("whsec_other", `${T}.${new TextDecoder().decode(body)}`, "hex");
	await assert.rejects(
		stripeVerifier().verify({ body, headers: { "stripe-signature": stripeHeader(T, [sig]) } }),
		refusal("bad-signature"),
	);
});

test("a truncated signature is bad-signature", async () => {
	await assert.rejects(
		stripeVerifier().verify({
			body,
			headers: { "stripe-signature": stripeHeader(T, [stripeSig(T).slice(0, 32)]) },
		}),
		refusal("bad-signature"),
	);
});

test("a forged delivery with an old timestamp is bad-signature, never timestamp-out-of-range", async () => {
	const old = T - 86_400;
	await assert.rejects(
		stripeVerifier().verify({
			body,
			headers: { "stripe-signature": stripeHeader(old, ["ab".repeat(32)]) },
		}),
		refusal("bad-signature"),
	);
});

test("the refusal message carries no signature or key material", async () => {
	try {
		await stripeVerifier().verify({
			body,
			headers: { "stripe-signature": stripeHeader(T, ["ab".repeat(32)]) },
		});
		assert.fail("expected a refusal");
	} catch (error) {
		assert.ok(error instanceof FishhookError);
		assert.ok(!error.message.includes("abab"));
		assert.ok(!error.message.includes(stripeSig(T)));
		assert.ok(!error.message.includes(SECRET));
	}
});

// Step 5: the tolerance, edges included.

test("the tolerance window includes both edges and excludes one millisecond past them", async () => {
	const header = { "stripe-signature": stripeHeader(T, [stripeSig(T)]) };
	const signed = T * 1000;
	for (const now of [signed, signed + 300_000, signed - 300_000]) {
		await stripeVerifier(now).verify({ body, headers: header });
	}
	for (const now of [signed + 300_001, signed - 300_001]) {
		await assert.rejects(
			stripeVerifier(now).verify({ body, headers: header }),
			refusal("timestamp-out-of-range", "Stripe-Signature"),
		);
	}
});

test("a timestamp from the future beyond the tolerance is refused, so a clock-skewed sender is caught", async () => {
	const future = T + 301;
	await assert.rejects(
		stripeVerifier().verify({
			body,
			headers: { "stripe-signature": stripeHeader(future, [stripeSig(future)]) },
		}),
		refusal("timestamp-out-of-range"),
	);
});

test("unsafeTolerance widens the window to exactly its value", async () => {
	const header = { "stripe-signature": stripeHeader(T, [stripeSig(T)]) };
	const build = (now: number): Verifier =>
		new Verifier({
			scheme: schemes.stripe,
			key: fromUtf8(SECRET),
			unsafeTolerance: 3600,
			unsafeAcceptReplays: true,
			now: () => now,
		});
	await build(T * 1000 + 3_600_000).verify({ body, headers: header });
	await assert.rejects(
		build(T * 1000 + 3_600_001).verify({ body, headers: header }),
		refusal("timestamp-out-of-range"),
	);
});

test("a clock returning NaN refuses rather than accepts", async () => {
	const verifier = new Verifier({
		scheme: schemes.stripe,
		key: fromUtf8(SECRET),
		tolerance: 300,
		unsafeAcceptReplays: true,
		now: () => Number.NaN,
	});
	await assert.rejects(
		verifier.verify({ body, headers: { "stripe-signature": stripeHeader(T, [stripeSig(T)]) } }),
		refusal("timestamp-out-of-range"),
	);
});

test("a millisecond timestamp unit is read as milliseconds", async () => {
	const scheme: Scheme = {
		algorithm: "hmac-sha256",
		signedContent: ["timestamp", { literal: "." }, "body"],
		signature: { format: "single", header: "X-Sig", prefix: "", encoding: "hex" },
		timestamp: { header: "X-Ts", unit: "milliseconds" },
	};
	const ms = T * 1000 + 123;
	const verifier = new Verifier({
		scheme,
		key: fromUtf8("k"),
		tolerance: 1,
		unsafeAcceptReplays: true,
		now: () => ms + 1000,
	});
	const sig = hmac("k", Buffer.concat([Buffer.from(`${ms}.`), body]), "hex");
	const result = await verifier.verify({ body, headers: { "x-sig": sig, "x-ts": String(ms) } });
	assert.equal(result.signedAt, ms);
});

// Step 6: replays.

test("the same delivery twice is replayed the second time", async () => {
	const store = memory();
	const verifier = new Verifier({
		scheme: schemes.stripe,
		key: fromUtf8(SECRET),
		tolerance: 300,
		rememberReplayKey: store.remember,
		now: () => T * 1000,
	});
	const delivery = { body, headers: { "stripe-signature": stripeHeader(T, [stripeSig(T)]) } };
	await verifier.verify(delivery);
	await assert.rejects(verifier.verify(delivery), refusal("replayed"));
	assert.deepEqual([...store.keys], [stripeSig(T)]);
});

test("a replay with the unsigned parts changed still has the same replay key", async () => {
	const store = memory();
	const verifier = new Verifier({
		scheme: schemes.stripe,
		key: fromUtf8(SECRET),
		tolerance: 300,
		rememberReplayKey: store.remember,
		now: () => T * 1000,
	});
	await verifier.verify({
		body,
		headers: { "stripe-signature": stripeHeader(T, [stripeSig(T)]) },
	});
	const reshuffled = `v0=${"00".repeat(32)},v1=${stripeSig(T).toUpperCase()},t=${T}`;
	await assert.rejects(
		verifier.verify({ body, headers: { "stripe-signature": reshuffled } }),
		refusal("replayed"),
	);
});

test("a forged delivery is never remembered, so a forger cannot fill the replay store", async () => {
	const store = memory();
	const verifier = new Verifier({
		scheme: schemes.stripe,
		key: fromUtf8(SECRET),
		tolerance: 300,
		rememberReplayKey: store.remember,
		now: () => T * 1000,
	});
	await assert.rejects(
		verifier.verify({
			body,
			headers: { "stripe-signature": stripeHeader(T, ["ab".repeat(32)]) },
		}),
		refusal("bad-signature"),
	);
	const old = T - 1000;
	await assert.rejects(
		verifier.verify({
			body,
			headers: { "stripe-signature": stripeHeader(old, [stripeSig(old)]) },
		}),
		refusal("timestamp-out-of-range"),
	);
	assert.equal(store.keys.size, 0);
});

test("an error from rememberReplayKey is rethrown unchanged", async () => {
	const mine = new Error("redis is down");
	const verifier = new Verifier({
		scheme: schemes.stripe,
		key: fromUtf8(SECRET),
		tolerance: 300,
		rememberReplayKey: async () => {
			throw mine;
		},
		now: () => T * 1000,
	});
	await assert.rejects(
		verifier.verify({ body, headers: { "stripe-signature": stripeHeader(T, [stripeSig(T)]) } }),
		(error) => error === mine,
	);
});

test("two copies arriving together pass once when the store is atomic", async () => {
	const store = memory();
	const verifier = new Verifier({
		scheme: schemes.stripe,
		key: fromUtf8(SECRET),
		tolerance: 300,
		rememberReplayKey: store.remember,
		now: () => T * 1000,
	});
	const delivery = { body, headers: { "stripe-signature": stripeHeader(T, [stripeSig(T)]) } };
	const results = await Promise.allSettled([
		verifier.verify(delivery),
		verifier.verify(delivery),
	]);
	assert.equal(results.filter((r) => r.status === "fulfilled").length, 1);
	const rejected = results.find((r) => r.status === "rejected");
	assert.ok(rejected !== undefined && refusal("replayed")(rejected.reason));
});

test("with unsafeAcceptReplays the same delivery passes every time", async () => {
	const verifier = stripeVerifier();
	const delivery = { body, headers: { "stripe-signature": stripeHeader(T, [stripeSig(T)]) } };
	for (let i = 0; i < 3; i++) await verifier.verify(delivery);
});

// Signed ids.

const idScheme: Scheme = {
	algorithm: "hmac-sha256",
	signedContent: ["id", { literal: "." }, "body"],
	signature: { format: "single", header: "X-Sig", prefix: "", encoding: "base64" },
	id: { header: "X-Id" },
};
const idVerifier = (): Verifier =>
	new Verifier({ scheme: idScheme, key: fromUtf8("k"), unsafeAcceptReplays: true });
const idSig = (id: string): string =>
	hmac("k", Buffer.concat([Buffer.from(`${id}.`), body]), "base64");

test("a signed id is returned", async () => {
	const result = await idVerifier().verify({
		body,
		headers: { "x-sig": idSig("msg_1"), "x-id": "msg_1" },
	});
	assert.equal(result.id, "msg_1");
});

test("a missing id is missing-header", async () => {
	await assert.rejects(
		idVerifier().verify({ body, headers: { "x-sig": idSig("msg_1") } }),
		refusal("missing-header", "X-Id"),
	);
});

test("an id containing a separator of the scheme is refused, so the signed bytes cannot be split two ways", async () => {
	await assert.rejects(
		idVerifier().verify({ body, headers: { "x-sig": idSig("a.b"), "x-id": "a.b" } }),
		refusal("malformed-header", "X-Id"),
	);
});

test("an id that is empty, has spaces or control characters, or exceeds 256 characters is refused", async () => {
	for (const id of ["", "a b", "a\tb", "é", "x".repeat(257)]) {
		await assert.rejects(
			idVerifier().verify({ body, headers: { "x-sig": idSig(id), "x-id": id } }),
			refusal("malformed-header"),
			id,
		);
	}
	await idVerifier().verify({
		body,
		headers: { "x-sig": idSig("x".repeat(256)), "x-id": "x".repeat(256) },
	});
});

test("an id swapped for another is bad-signature", async () => {
	await assert.rejects(
		idVerifier().verify({ body, headers: { "x-sig": idSig("msg_1"), "x-id": "msg_2" } }),
		refusal("bad-signature"),
	);
});

test("base64 signatures must be standard and padded", async () => {
	const sig = idSig("m");
	const urlSafe = sig.replace(/\+/g, "-").replace(/\//g, "_");
	for (const bad of [
		sig.replace(/=+$/, ""),
		` ${sig}`,
		`${sig}\n`,
		urlSafe === sig ? "a-b_" : urlSafe,
	]) {
		await assert.rejects(
			idVerifier().verify({ body, headers: { "x-sig": bad, "x-id": "m" } }),
			refusal("malformed-header"),
			bad,
		);
	}
});

test("an empty body can be signed and verified", async () => {
	const verifier = new Verifier({
		scheme: schemes.github,
		key: fromUtf8("s"),
		unsafeAcceptReplays: true,
	});
	const empty = new Uint8Array(0);
	const result = await verifier.verify({
		body: empty,
		headers: { "x-hub-signature-256": `sha256=${hmac("s", empty, "hex")}` },
	});
	assert.equal(result.body.length, 0);
});
