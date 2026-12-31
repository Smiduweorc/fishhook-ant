import { FishhookError } from "./errors.js";

/** Signature algorithms. Both are in Web Crypto, so nothing is hand-rolled. */
export type Algorithm = "hmac-sha256" | "ed25519";

/** How signature bytes are written in a header. */
export type Encoding = "hex" | "base64";

/**
 * One piece of the bytes the sender signed. `id` and `timestamp` are the
 * header values exactly as received; `body` is the raw request body; a
 * literal is its UTF-8 bytes.
 */
export type SignedPart = "id" | "timestamp" | "body" | { literal: string };

/**
 * Where the signature is and how it is written.
 *
 * `single`: the header holds one signature after a fixed prefix (`sha256=`,
 * `v0=`, or `""` for none).
 *
 * `list`: the header holds entries split by `entrySeparator`, each a tag and a
 * value split at the first `tagSeparator`. Entries whose tag is `tag` are
 * candidate signatures and the delivery passes if any one verifies, which is
 * how senders rotate secrets. Entries with other tags are ignored. Standard
 * Webhooks is `" "` and `","`; Stripe is `","` and `"="`.
 */
export type SignatureFormat =
	| { format: "single"; header: string; prefix: string; encoding: Encoding }
	| {
			format: "list";
			header: string;
			entrySeparator: string;
			tagSeparator: string;
			tag: string;
			encoding: Encoding;
	  };

/**
 * Where the signed timestamp is: its own header, or an entry with this tag in
 * a `list` signature header (Stripe's `t=`). The value must be decimal digits.
 */
export type TimestampSource =
	| { header: string; unit: "seconds" | "milliseconds" }
	| { signatureTag: string; unit: "seconds" | "milliseconds" };

/**
 * How one sender signs a delivery. The presets in `schemes` are values of this
 * type and go through the same checks as one you write.
 *
 * `signedContent` must contain `body` exactly once, `timestamp` exactly once
 * when `timestamp` is set and never otherwise, and the same for `id`. An `id`
 * that is not signed is not read at all: a header anyone can change is not
 * evidence of anything.
 */
export interface Scheme {
	algorithm: Algorithm;
	signedContent: readonly SignedPart[];
	signature: SignatureFormat;
	timestamp?: TimestampSource;
	id?: { header: string };
}

const TOKEN = /^[!#$%&'*+.^_`|~0-9A-Za-z-]+$/;

function fail(message: string): never {
	throw new FishhookError("invalid-options", message);
}

function isObject(value: unknown): value is Record<string, unknown> {
	return typeof value === "object" && value !== null && !Array.isArray(value);
}

/** A misspelled key is a refusal naming it, never a silently ignored field. */
export function onlyKeys(
	value: Record<string, unknown>,
	allowed: readonly string[],
	where: string,
): void {
	for (const key of Object.keys(value)) {
		if (!allowed.includes(key)) fail(`${where} has an unknown key "${key}"`);
	}
}

export function headerName(value: unknown, where: string): string {
	if (typeof value !== "string" || !TOKEN.test(value)) fail(`${where} must be a header name`);
	return value;
}

function nonEmpty(value: unknown, where: string): string {
	if (typeof value !== "string" || value === "") fail(`${where} must be a non-empty string`);
	return value;
}

function encoding(value: unknown, where: string): void {
	if (value !== "hex" && value !== "base64") fail(`${where} must be "hex" or "base64"`);
}

function unit(value: unknown, where: string): void {
	if (value !== "seconds" && value !== "milliseconds")
		fail(`${where} must be "seconds" or "milliseconds"`);
}

/**
 * Checks a scheme completely, so a mistake fails when the verifier is built
 * and not on the first delivery. Returns the literals, which an `id` may not
 * contain.
 */
export function validateScheme(scheme: unknown): readonly string[] {
	if (!isObject(scheme)) fail("scheme is required");
	onlyKeys(scheme, ["algorithm", "signedContent", "signature", "timestamp", "id"], "scheme");

	if (scheme.algorithm !== "hmac-sha256" && scheme.algorithm !== "ed25519") {
		fail('scheme.algorithm must be "hmac-sha256" or "ed25519"');
	}

	const signature = scheme.signature;
	if (!isObject(signature)) fail("scheme.signature is required");
	if (signature.format === "single") {
		onlyKeys(signature, ["format", "header", "prefix", "encoding"], "scheme.signature");
		headerName(signature.header, "scheme.signature.header");
		if (typeof signature.prefix !== "string")
			fail('scheme.signature.prefix must be a string; pass "" for none');
	} else if (signature.format === "list") {
		onlyKeys(
			signature,
			["format", "header", "entrySeparator", "tagSeparator", "tag", "encoding"],
			"scheme.signature",
		);
		headerName(signature.header, "scheme.signature.header");
		const entry = nonEmpty(signature.entrySeparator, "scheme.signature.entrySeparator");
		const tag = nonEmpty(signature.tagSeparator, "scheme.signature.tagSeparator");
		if (entry.includes(tag) || tag.includes(entry)) {
			fail("scheme.signature separators must not contain each other");
		}
		nonEmpty(signature.tag, "scheme.signature.tag");
	} else {
		fail('scheme.signature.format must be "single" or "list"');
	}
	encoding(signature.encoding, "scheme.signature.encoding");

	const timestamp = scheme.timestamp;
	if (timestamp !== undefined) {
		if (!isObject(timestamp)) fail("scheme.timestamp must be an object");
		if ("signatureTag" in timestamp) {
			onlyKeys(timestamp, ["signatureTag", "unit"], "scheme.timestamp");
			if (signature.format !== "list")
				fail("scheme.timestamp.signatureTag needs a list signature format");
			const tag = nonEmpty(timestamp.signatureTag, "scheme.timestamp.signatureTag");
			if (tag === signature.tag)
				fail("scheme.timestamp.signatureTag must differ from scheme.signature.tag");
		} else {
			onlyKeys(timestamp, ["header", "unit"], "scheme.timestamp");
			headerName(timestamp.header, "scheme.timestamp.header");
		}
		unit(timestamp.unit, "scheme.timestamp.unit");
	}

	const id = scheme.id;
	if (id !== undefined) {
		if (!isObject(id)) fail("scheme.id must be an object");
		onlyKeys(id, ["header"], "scheme.id");
		headerName(id.header, "scheme.id.header");
	}

	if (!Array.isArray(scheme.signedContent)) fail("scheme.signedContent must be an array");
	const count = { id: 0, timestamp: 0, body: 0 };
	const literals: string[] = [];
	for (const part of scheme.signedContent as unknown[]) {
		if (part === "id" || part === "timestamp" || part === "body") {
			count[part]++;
		} else if (isObject(part)) {
			onlyKeys(part, ["literal"], "a scheme.signedContent literal");
			literals.push(nonEmpty(part.literal, "a scheme.signedContent literal"));
		} else {
			fail('scheme.signedContent parts are "id", "timestamp", "body" or { literal }');
		}
	}
	if (count.body !== 1) fail("scheme.signedContent must contain body exactly once");
	if (count.timestamp !== (timestamp === undefined ? 0 : 1)) {
		fail(
			"scheme.signedContent must contain timestamp exactly once when scheme.timestamp is set, and never otherwise",
		);
	}
	if (count.id !== (id === undefined ? 0 : 1)) {
		fail(
			"scheme.signedContent must contain id exactly once when scheme.id is set, and never otherwise",
		);
	}
	return literals;
}
