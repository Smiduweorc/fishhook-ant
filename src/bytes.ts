import { FishhookError } from "./errors.js";

const HEX = /^(?:[0-9a-fA-F]{2})*$/;
const BASE64 = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;

/** Decodes hex, either case. Returns `undefined` for anything else. */
export function decodeHex(text: string): Uint8Array | undefined {
	if (!HEX.test(text)) return undefined;
	const out = new Uint8Array(text.length / 2);
	for (let i = 0; i < out.length; i++) {
		out[i] = Number.parseInt(text.slice(i * 2, i * 2 + 2), 16);
	}
	return out;
}

/**
 * Decodes standard base64 with padding. Returns `undefined` for anything
 * else, including the URL-safe alphabet, missing padding and whitespace,
 * which `atob` would quietly accept.
 */
export function decodeBase64(text: string): Uint8Array | undefined {
	if (!BASE64.test(text)) return undefined;
	const binary = atob(text);
	const out = new Uint8Array(binary.length);
	for (let i = 0; i < binary.length; i++) out[i] = binary.charCodeAt(i);
	return out;
}

export function toHex(bytes: Uint8Array): string {
	let out = "";
	for (const byte of bytes) out += byte.toString(16).padStart(2, "0");
	return out;
}

export function concat(parts: readonly Uint8Array[]): Uint8Array<ArrayBuffer> {
	let length = 0;
	for (const part of parts) length += part.length;
	const out = new Uint8Array(length);
	let offset = 0;
	for (const part of parts) {
		out.set(part, offset);
		offset += part.length;
	}
	return out;
}

/**
 * Key bytes from hex, as Discord shows an application's public key.
 * Throws `invalid-options` if the text is not hex.
 */
export function fromHex(text: string): Uint8Array {
	const bytes = decodeHex(text);
	if (bytes === undefined) throw new FishhookError("invalid-options", "key is not valid hex");
	return bytes;
}

/** Key bytes from standard padded base64. Throws `invalid-options` otherwise. */
export function fromBase64(text: string): Uint8Array {
	const bytes = decodeBase64(text);
	if (bytes === undefined) throw new FishhookError("invalid-options", "key is not valid base64");
	return bytes;
}

/**
 * Key bytes from a secret used as text, as Stripe, Slack, GitHub, Shopify and
 * Linear use theirs: the UTF-8 bytes of the string exactly as shown.
 */
export function fromUtf8(text: string): Uint8Array {
	return new TextEncoder().encode(text);
}

/**
 * Key bytes from a Standard Webhooks secret: the `whsec_` prefix removed and
 * the rest base64-decoded, as the specification says. Stripe secrets also
 * start with `whsec_` but are used as text; use {@link fromUtf8} for those.
 */
export function standardWebhooksSecret(secret: string): Uint8Array {
	if (!secret.startsWith("whsec_")) {
		throw new FishhookError("invalid-options", "a Standard Webhooks secret starts with whsec_");
	}
	return fromBase64(secret.slice("whsec_".length));
}
