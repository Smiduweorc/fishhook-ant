import type { Scheme } from "./scheme.js";

/**
 * Standard Webhooks with HMAC-SHA256 (`v1`). Signs `id.timestamp.body`. The
 * key is the secret through `standardWebhooksSecret`.
 */
export const standardWebhooks: Scheme = Object.freeze({
	algorithm: "hmac-sha256",
	signedContent: Object.freeze([
		"id",
		{ literal: "." },
		"timestamp",
		{ literal: "." },
		"body",
	] as const),
	signature: Object.freeze({
		format: "list",
		header: "webhook-signature",
		entrySeparator: " ",
		tagSeparator: ",",
		tag: "v1",
		encoding: "base64",
	} as const),
	timestamp: Object.freeze({ header: "webhook-timestamp", unit: "seconds" } as const),
	id: Object.freeze({ header: "webhook-id" }),
});

/**
 * Standard Webhooks with Ed25519 (`v1a`). The key is the sender's 32-byte
 * public key.
 */
export const standardWebhooksEd25519: Scheme = Object.freeze({
	...standardWebhooks,
	algorithm: "ed25519",
	signature: Object.freeze({ ...standardWebhooks.signature, tag: "v1a" }),
});

/**
 * Stripe. Signs `timestamp.body`; the timestamp is the `t=` entry of
 * `Stripe-Signature`. The key is the `whsec_` secret through `fromUtf8`, used
 * whole as text.
 */
export const stripe: Scheme = Object.freeze({
	algorithm: "hmac-sha256",
	signedContent: Object.freeze(["timestamp", { literal: "." }, "body"] as const),
	signature: Object.freeze({
		format: "list",
		header: "Stripe-Signature",
		entrySeparator: ",",
		tagSeparator: "=",
		tag: "v1",
		encoding: "hex",
	} as const),
	timestamp: Object.freeze({ signatureTag: "t", unit: "seconds" } as const),
});

/** Slack. Signs `v0:timestamp:body`. The key is the signing secret through `fromUtf8`. */
export const slack: Scheme = Object.freeze({
	algorithm: "hmac-sha256",
	signedContent: Object.freeze([
		{ literal: "v0:" },
		"timestamp",
		{ literal: ":" },
		"body",
	] as const),
	signature: Object.freeze({
		format: "single",
		header: "X-Slack-Signature",
		prefix: "v0=",
		encoding: "hex",
	} as const),
	timestamp: Object.freeze({ header: "X-Slack-Request-Timestamp", unit: "seconds" } as const),
});

/**
 * Discord interactions. Ed25519 over the timestamp followed by the body. The
 * key is the application's public key through `fromHex`.
 */
export const discord: Scheme = Object.freeze({
	algorithm: "ed25519",
	signedContent: Object.freeze(["timestamp", "body"] as const),
	signature: Object.freeze({
		format: "single",
		header: "X-Signature-Ed25519",
		prefix: "",
		encoding: "hex",
	} as const),
	timestamp: Object.freeze({ header: "X-Signature-Timestamp", unit: "seconds" } as const),
});

/**
 * GitHub. Signs the body only, so a replay cannot be told from a delivery by
 * time. The key is the webhook secret through `fromUtf8`. The SHA-1
 * `X-Hub-Signature` header is not read.
 */
export const github: Scheme = Object.freeze({
	algorithm: "hmac-sha256",
	signedContent: Object.freeze(["body"] as const),
	signature: Object.freeze({
		format: "single",
		header: "X-Hub-Signature-256",
		prefix: "sha256=",
		encoding: "hex",
	} as const),
});

/**
 * Shopify. Signs the body only. The key is the app's client secret through
 * `fromUtf8`. The topic is in the unsigned `X-Shopify-Topic` header: if one
 * route takes several topics, set `replayKeyHeader`.
 */
export const shopify: Scheme = Object.freeze({
	algorithm: "hmac-sha256",
	signedContent: Object.freeze(["body"] as const),
	signature: Object.freeze({
		format: "single",
		header: "X-Shopify-Hmac-SHA256",
		prefix: "",
		encoding: "base64",
	} as const),
});

/**
 * Linear. Signs the body only; its `webhookTimestamp` is a field inside the
 * body, which this package does not parse. Check it after verification. The
 * key is the signing secret through `fromUtf8`.
 */
export const linear: Scheme = Object.freeze({
	algorithm: "hmac-sha256",
	signedContent: Object.freeze(["body"] as const),
	signature: Object.freeze({
		format: "single",
		header: "Linear-Signature",
		prefix: "",
		encoding: "hex",
	} as const),
});
