import assert from "node:assert/strict";
import { test } from "node:test";
import { sign as octokitSign, verify as octokitVerify } from "@octokit/webhooks-methods";
import { verifyKey } from "discord-interactions";
import { Webhook } from "standardwebhooks";
import Stripe from "stripe";

import { fromHex, fromUtf8, schemes, standardWebhooksSecret, Verifier } from "../index.js";
import { ed25519Pair, ed25519Sign, hmac, refusal, utf8 } from "./helpers.js";

const T = 1_700_000_000;
const at = (): number => T * 1000;
const payload = '{"id":"evt_1","type":"thing.updated","data":{"n":1}}';
const body = utf8(payload);

// Standard Webhooks

const SW_SECRET = "whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw";

test("standard webhooks: the specification's worked example verifies", async () => {
	const verifier = new Verifier({
		scheme: schemes.standardWebhooks,
		key: standardWebhooksSecret(SW_SECRET),
		tolerance: 300,
		unsafeAcceptReplays: true,
		now: () => 1614265330_000,
	});
	const result = await verifier.verify({
		body: utf8('{"test": 2432232314}'),
		headers: {
			"webhook-id": "msg_p5jXN8AQM9LWM0D4loKWxJek",
			"webhook-timestamp": "1614265330",
			"webhook-signature": "v1,g0hM9SsE+OTPJTGt/tmIKtSyZlE3uFJELVlNIOLJ1OE=",
		},
	});
	assert.equal(result.id, "msg_p5jXN8AQM9LWM0D4loKWxJek");
	assert.equal(result.signedAt, 1614265330_000);
});

test("standard webhooks: a delivery signed by the reference library verifies, with rotation entries", async () => {
	const signed = new Webhook(SW_SECRET).sign("msg_1", new Date(T * 1000), payload);
	const verifier = new Verifier({
		scheme: schemes.standardWebhooks,
		key: standardWebhooksSecret(SW_SECRET),
		tolerance: 300,
		unsafeAcceptReplays: true,
		now: at,
	});
	const headers = {
		"webhook-id": "msg_1",
		"webhook-timestamp": String(T),
		"webhook-signature": `v1,${"A".repeat(43)}= ${signed} v1a,${"B".repeat(86)}==`,
	};
	const result = await verifier.verify({ body, headers });
	assert.equal(result.id, "msg_1");
});

test("standard webhooks: what the reference library refuses, fishhook-ant refuses", async () => {
	const wh = new Webhook(SW_SECRET);
	const signed = wh.sign("msg_1", new Date(T * 1000), payload);
	const verifier = new Verifier({
		scheme: schemes.standardWebhooks,
		key: standardWebhooksSecret(SW_SECRET),
		tolerance: 300,
		unsafeAcceptReplays: true,
		now: at,
	});
	const headers = {
		"webhook-id": "msg_2",
		"webhook-timestamp": String(T),
		"webhook-signature": signed,
	};
	assert.throws(() => wh.verify(payload, headers));
	await assert.rejects(verifier.verify({ body, headers }), refusal("bad-signature"));
});

test("standard webhooks: the secret must carry its whsec_ prefix", () => {
	assert.throws(
		() => standardWebhooksSecret("MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw"),
		refusal("invalid-options"),
	);
	assert.throws(() => standardWebhooksSecret("whsec_not base64"), refusal("invalid-options"));
});

test("standard webhooks with Ed25519: a v1a signature verifies and a v1 one is not a candidate", async () => {
	const { publicKey, privateKey } = ed25519Pair();
	const sig = ed25519Sign(privateKey, `msg_1.${T}.${payload}`).toString("base64");
	const verifier = new Verifier({
		scheme: schemes.standardWebhooksEd25519,
		key: publicKey,
		tolerance: 300,
		unsafeAcceptReplays: true,
		now: at,
	});
	await verifier.verify({
		body,
		headers: {
			"webhook-id": "msg_1",
			"webhook-timestamp": String(T),
			"webhook-signature": `v1a,${sig}`,
		},
	});
	await assert.rejects(
		verifier.verify({
			body,
			headers: {
				"webhook-id": "msg_1",
				"webhook-timestamp": String(T),
				"webhook-signature": `v1,${sig}`,
			},
		}),
		refusal("missing-header"),
	);
});

// Stripe

test("stripe: a header from Stripe's own test helper verifies, and Stripe accepts what we accept", async () => {
	const secret = "whsec_test_stripe";
	const stripe = new Stripe("sk_test_unused");
	const header = await stripe.webhooks.generateTestHeaderStringAsync({
		payload,
		secret,
		timestamp: T,
	});
	const verifier = new Verifier({
		scheme: schemes.stripe,
		key: fromUtf8(secret),
		tolerance: 300,
		unsafeAcceptReplays: true,
		now: at,
	});
	const result = await verifier.verify({ body, headers: { "stripe-signature": header } });
	assert.equal(result.signedAt, T * 1000);
	await stripe.webhooks.constructEventAsync(payload, header, secret, Number.MAX_SAFE_INTEGER);
});

// Discord

test("discord: a signature discord-interactions accepts, fishhook-ant accepts, and both refuse a changed body", async () => {
	const { publicKey, privateKey } = ed25519Pair();
	const hex = Buffer.from(publicKey).toString("hex");
	const sig = ed25519Sign(privateKey, `${T}${payload}`).toString("hex");
	assert.equal(await verifyKey(payload, sig, String(T), hex), true);
	const verifier = new Verifier({
		scheme: schemes.discord,
		key: fromHex(hex),
		tolerance: 300,
		unsafeAcceptReplays: true,
		now: at,
	});
	await verifier.verify({
		body,
		headers: { "x-signature-ed25519": sig, "x-signature-timestamp": String(T) },
	});

	const changed = payload.replace("1}", "2}");
	assert.equal(await verifyKey(changed, sig, String(T), hex), false);
	await assert.rejects(
		verifier.verify({
			body: utf8(changed),
			headers: { "x-signature-ed25519": sig, "x-signature-timestamp": String(T) },
		}),
		refusal("bad-signature"),
	);
});

test("discord: a public key that is not hex is refused", () => {
	assert.throws(() => fromHex("not hex"), refusal("invalid-options"));
	assert.throws(() => fromHex("abc"), refusal("invalid-options"));
});

// GitHub

test("github: a signature from @octokit/webhooks-methods verifies, and octokit accepts what we accept", async () => {
	const secret = "It's a Secret to Everybody";
	const header = await octokitSign(secret, payload);
	assert.equal(await octokitVerify(secret, payload, header), true);
	const verifier = new Verifier({
		scheme: schemes.github,
		key: fromUtf8(secret),
		unsafeAcceptReplays: true,
	});
	const result = await verifier.verify({ body, headers: { "x-hub-signature-256": header } });
	assert.equal(result.signedAt, undefined);
});

test("github: the documentation's worked example verifies", async () => {
	const verifier = new Verifier({
		scheme: schemes.github,
		key: fromUtf8("It's a Secret to Everybody"),
		unsafeAcceptReplays: true,
	});
	await verifier.verify({
		body: utf8("Hello, World!"),
		headers: {
			"x-hub-signature-256":
				"sha256=757107ea0eb2509fc211221cce984b8a37570b6d7586c22c46f4379c8b043e17",
		},
	});
});

test("github: the SHA-1 header alone is missing-header; it is never read", async () => {
	const verifier = new Verifier({
		scheme: schemes.github,
		key: fromUtf8("s"),
		unsafeAcceptReplays: true,
	});
	await assert.rejects(
		verifier.verify({ body, headers: { "x-hub-signature": "sha1=0000" } }),
		refusal("missing-header"),
	);
});

// Slack, Shopify, Linear: no first-party verifier to cross-check, so these
// follow each provider's documented formula through node:crypto.

// The worked example from Slack's documentation, with its own signature:
// https://docs.slack.dev/authentication/verifying-requests-from-slack
test("slack: the documented example verifies", async () => {
	const signedAt = 1_531_420_618;
	const example = utf8(
		"token=xyzz0WbapA4vBCDEFasx0q6G&team_id=T1DC2JH3J&team_domain=testteamnow&channel_id=G8PSS9T3V&channel_name=foobar&user_id=U2CERLKJA&user_name=roadrunner&command=%2Fwebhook-collect&text=&response_url=https%3A%2F%2Fhooks.slack.com%2Fcommands%2FT1DC2JH3J%2F397700885554%2F96rGlfmibIGlgcZRskXaIFfN&trigger_id=398738663015.47445629121.803a0bc887a14d10d2c447fce8b6703c",
	);
	const verifier = new Verifier({
		scheme: schemes.slack,
		key: fromUtf8("8f742231b10e8888abcd99yyyzzz85a5"),
		tolerance: 300,
		unsafeAcceptReplays: true,
		now: () => signedAt * 1000,
	});
	await verifier.verify({
		body: example,
		headers: {
			"x-slack-request-timestamp": String(signedAt),
			"x-slack-signature":
				"v0=a2114d57b48eac39b9ad189dd8316235a7b4a8d21a10bd27519666489c69b503",
		},
	});
});

test("slack: v0:timestamp:body, hex, with the v0= prefix", async () => {
	const secret = "8f742231b10e8888abcd99yyyzzz85a5";
	const sig = `v0=${hmac(secret, `v0:${T}:${payload}`, "hex")}`;
	const verifier = new Verifier({
		scheme: schemes.slack,
		key: fromUtf8(secret),
		tolerance: 300,
		unsafeAcceptReplays: true,
		now: at,
	});
	await verifier.verify({
		body,
		headers: { "x-slack-signature": sig, "x-slack-request-timestamp": String(T) },
	});
	await assert.rejects(
		verifier.verify({
			body,
			headers: { "x-slack-signature": sig, "x-slack-request-timestamp": String(T + 1) },
		}),
		refusal("bad-signature"),
	);
});

test("shopify: the body, base64, no prefix", async () => {
	const sig = hmac("shpss_secret", payload, "base64");
	const verifier = new Verifier({
		scheme: schemes.shopify,
		key: fromUtf8("shpss_secret"),
		unsafeAcceptReplays: true,
	});
	await verifier.verify({ body, headers: { "x-shopify-hmac-sha256": sig } });
	// Hex digits are also base64 characters, so a hex signature decodes and then fails to match.
	await assert.rejects(
		verifier.verify({
			body,
			headers: { "x-shopify-hmac-sha256": hmac("shpss_secret", payload, "hex") },
		}),
		refusal("bad-signature"),
	);
});

test("linear: the body, hex, no prefix", async () => {
	const sig = hmac("lin_wh_secret", payload, "hex");
	const verifier = new Verifier({
		scheme: schemes.linear,
		key: fromUtf8("lin_wh_secret"),
		unsafeAcceptReplays: true,
	});
	await verifier.verify({ body, headers: { "linear-signature": sig } });
	await assert.rejects(
		verifier.verify({ body, headers: { "linear-signature": `sha256=${sig}` } }),
		refusal("malformed-header"),
	);
});

test("fromBase64 decodes padded base64 and refuses anything else", () => {
	assert.deepEqual(fromBase64Bytes("AAEC"), [0, 1, 2]);
	assert.throws(() => fromBase64Bytes("AAE"), refusal("invalid-options"));
});

import { fromBase64 } from "../index.js";

function fromBase64Bytes(text: string): number[] {
	return [...fromBase64(text)];
}

test("standard webhooks: a v1a entry is not a candidate for the v1 scheme, so tags match exactly", async () => {
	const verifier = new Verifier({
		scheme: schemes.standardWebhooks,
		key: standardWebhooksSecret(SW_SECRET),
		tolerance: 300,
		unsafeAcceptReplays: true,
		now: at,
	});
	const signed = new Webhook(SW_SECRET)
		.sign("msg_1", new Date(T * 1000), payload)
		.slice("v1,".length);
	await assert.rejects(
		verifier.verify({
			body,
			headers: {
				"webhook-id": "msg_1",
				"webhook-timestamp": String(T),
				"webhook-signature": `v1a,${signed}`,
			},
		}),
		refusal("missing-header"),
	);
});
