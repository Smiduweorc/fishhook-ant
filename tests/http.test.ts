import assert from "node:assert/strict";
import { test } from "node:test";
import { verifyRequest } from "../http.js";
import { fromUtf8, schemes, Verifier } from "../index.js";
import { hmac, refusal } from "./helpers.js";

const verifier = new Verifier({
	scheme: schemes.github,
	key: fromUtf8("s"),
	unsafeAcceptReplays: true,
});
const payload = '{"action":"opened"}';
const request = (body: string | null, extra: Record<string, string> = {}): Request =>
	new Request("https://example.com/hook", {
		method: "POST",
		body,
		headers: { "x-hub-signature-256": `sha256=${hmac("s", payload, "hex")}`, ...extra },
	});

test("a Request is read once, as bytes, and verified", async () => {
	const result = await verifyRequest(verifier, request(payload), { maxBodyBytes: 1024 });
	assert.equal(new TextDecoder().decode(result.body), payload);
});

test("a body exactly at maxBodyBytes is read; one byte more is body-too-large", async () => {
	const size = new TextEncoder().encode(payload).length;
	await verifyRequest(verifier, request(payload), { maxBodyBytes: size });
	await assert.rejects(
		verifyRequest(verifier, request(payload), { maxBodyBytes: size - 1 }),
		refusal("body-too-large"),
	);
});

test("a streamed body with no content-length is cut off at the ceiling", async () => {
	let pulled = 0;
	const stream = new ReadableStream<Uint8Array>({
		pull(controller) {
			pulled++;
			controller.enqueue(new Uint8Array(100));
		},
	});
	const req = new Request("https://example.com/hook", {
		method: "POST",
		body: stream,
		duplex: "half",
	} as RequestInit);
	await assert.rejects(
		verifyRequest(verifier, req, { maxBodyBytes: 250 }),
		refusal("body-too-large"),
	);
	assert.ok(pulled <= 4, `read ${pulled} chunks`);
});

test("a declared content-length over the ceiling is refused before reading", async () => {
	const req = request(payload, { "content-length": "999999" });
	await assert.rejects(
		verifyRequest(verifier, req, { maxBodyBytes: 1024 }),
		refusal("body-too-large", "content-length"),
	);
});

test("a request whose body was already read is body-unavailable", async () => {
	const req = request(payload);
	await req.text();
	await assert.rejects(
		verifyRequest(verifier, req, { maxBodyBytes: 1024 }),
		refusal("body-unavailable"),
	);
});

test("a request with no body verifies as an empty body", async () => {
	const req = new Request("https://example.com/hook", {
		method: "POST",
		headers: { "x-hub-signature-256": `sha256=${hmac("s", "", "hex")}` },
	});
	const result = await verifyRequest(verifier, req, { maxBodyBytes: 1 });
	assert.equal(result.body.length, 0);
});

test("maxBodyBytes is required and validated", async () => {
	for (const options of [
		undefined,
		{},
		{ maxBodyBytes: 0 },
		{ maxBodyBytes: -1 },
		{ maxBodyBytes: 1.5 },
		{ maxBodyBytes: Number.POSITIVE_INFINITY },
		{ maxBodyBytes: 10, maxBytes: 10 },
	]) {
		await assert.rejects(
			verifyRequest(verifier, request(payload), options as never),
			refusal("invalid-options"),
			JSON.stringify(options),
		);
	}
});

test("a wrong signature through the adapter is bad-signature", async () => {
	await assert.rejects(
		verifyRequest(verifier, request('{"action":"closed"}'), { maxBodyBytes: 1024 }),
		refusal("bad-signature"),
	);
});
