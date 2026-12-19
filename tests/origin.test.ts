import assert from "node:assert/strict";
import { test } from "node:test";

import { FishhookError, fromHex, schemes, Verifier } from "../index.js";
import { ed25519Pair, ed25519Sign, memory, refusal, utf8 } from "./helpers.js";

// The two forgeries that started this package: tests against a Discord
// handler sent a real delivery a second time, and deliveries whose signature
// header held nonsense. The handler accepted both.

const T = 1_700_000_000;
const { publicKey, privateKey } = ed25519Pair();
const payload = '{"type":2,"data":{"name":"ping"}}';
const headers = {
	"x-signature-ed25519": ed25519Sign(privateKey, `${T}${payload}`).toString("hex"),
	"x-signature-timestamp": String(T),
};

function handler(): Verifier {
	return new Verifier({
		scheme: schemes.discord,
		key: fromHex(Buffer.from(publicKey).toString("hex")),
		tolerance: 300,
		rememberReplayKey: memory().remember,
		now: () => T * 1000,
	});
}

test("a real Discord delivery sent a second time within the window is refused as replayed", async () => {
	const verifier = handler();
	await verifier.verify({ body: utf8(payload), headers });
	await assert.rejects(verifier.verify({ body: utf8(payload), headers }), refusal("replayed"));
});

test("a real Discord delivery sent again after the window is refused as out of range", async () => {
	const later = new Verifier({
		scheme: schemes.discord,
		key: publicKey,
		tolerance: 300,
		rememberReplayKey: memory().remember,
		now: () => (T + 301) * 1000,
	});
	await assert.rejects(
		later.verify({ body: utf8(payload), headers }),
		refusal("timestamp-out-of-range"),
	);
});

test("nonsense in the Discord signature header is refused before any handler runs", async () => {
	const nonsense = [
		"",
		"lol",
		"deadbeef",
		"0".repeat(128),
		"f".repeat(128),
		"signature",
		"null",
		headers["x-signature-ed25519"].slice(2),
	];
	for (const value of nonsense) {
		await assert.rejects(
			handler().verify({
				body: utf8(payload),
				headers: { ...headers, "x-signature-ed25519": value },
			}),
			(error: unknown) =>
				error instanceof FishhookError &&
				(error.code === "malformed-header" || error.code === "bad-signature"),
			value,
		);
	}
});
