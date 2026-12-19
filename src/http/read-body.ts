import { FishhookError } from "../errors.js";
import type { Verified, Verifier } from "../verifier.js";

/** Options for {@link verifyRequest}. */
export interface RequestOptions {
	/**
	 * The largest body accepted, in bytes. Required: the body is read into
	 * memory before it can be verified, so without a ceiling anyone can make
	 * you buffer as much as they send. Set it above the largest delivery your
	 * sender documents (Stripe and GitHub both cap theirs) and no higher.
	 */
	maxBodyBytes: number;
}

/**
 * Reads a Fetch `Request` body once, as bytes, with a ceiling, and verifies
 * it. Use the returned `body` instead of reading the request again; a
 * request whose body was already read is refused with `body-unavailable`,
 * because a framework that parsed it first may have changed it.
 */
export async function verifyRequest(
	verifier: Verifier,
	request: Request,
	options: RequestOptions,
): Promise<Verified> {
	if (typeof options !== "object" || options === null) {
		throw new FishhookError(
			"invalid-options",
			"options are required; maxBodyBytes has no default",
		);
	}
	for (const key of Object.keys(options)) {
		if (key !== "maxBodyBytes")
			throw new FishhookError("invalid-options", `options has an unknown key "${key}"`);
	}
	const { maxBodyBytes } = options;
	if (!Number.isSafeInteger(maxBodyBytes) || maxBodyBytes < 1) {
		throw new FishhookError(
			"invalid-options",
			`maxBodyBytes must be a whole number of bytes, at least 1, received ${String(maxBodyBytes)}`,
		);
	}
	const body = await readBody(request, maxBodyBytes);
	return verifier.verify({ body, headers: request.headers });
}

async function readBody(request: Request, maxBodyBytes: number): Promise<Uint8Array> {
	if (request.bodyUsed) {
		throw new FishhookError(
			"body-unavailable",
			"the request body was already read; verify before anything parses it",
		);
	}
	const declared = request.headers.get("content-length");
	if (declared !== null && /^[0-9]+$/.test(declared) && Number(declared) > maxBodyBytes) {
		await request.body?.cancel();
		throw new FishhookError(
			"body-too-large",
			`body is larger than maxBodyBytes (${maxBodyBytes})`,
			"content-length",
		);
	}
	if (request.body === null) return new Uint8Array(0);

	const reader = request.body.getReader();
	const chunks: Uint8Array[] = [];
	let length = 0;
	for (;;) {
		const { done, value } = await reader.read();
		if (done) break;
		length += value.length;
		if (length > maxBodyBytes) {
			await reader.cancel();
			throw new FishhookError(
				"body-too-large",
				`body is larger than maxBodyBytes (${maxBodyBytes})`,
			);
		}
		chunks.push(value);
	}
	const out = new Uint8Array(length);
	let offset = 0;
	for (const chunk of chunks) {
		out.set(chunk, offset);
		offset += chunk.length;
	}
	return out;
}
