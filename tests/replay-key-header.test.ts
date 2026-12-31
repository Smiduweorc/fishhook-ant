import assert from "node:assert/strict";
import { test } from "node:test";

import { FishhookError, fromUtf8, type ReplayKeyHeader, schemes, Verifier } from "../index.js";
import { hmac, memory, refusal, utf8 } from "./helpers.js";

const SECRET = "shpss_test";
const body = utf8('{"id":1}');
const TOPIC: ReplayKeyHeader = {
	name: "X-Shopify-Topic",
	values: ["orders/create", "orders/updated"],
};

function shopify(store = memory(), replayKeyHeader: ReplayKeyHeader | undefined = TOPIC) {
	return new Verifier({
		scheme: schemes.shopify,
		key: fromUtf8(SECRET),
		rememberReplayKey: store.remember,
		...(replayKeyHeader === undefined ? {} : { replayKeyHeader }),
	});
}

const signature = hmac(SECRET, body, "base64");
const delivery = (topic?: string, sig = signature) => ({
	body,
	headers: { "x-shopify-hmac-sha256": sig, "x-shopify-topic": topic },
});

test("two topics with the same body both pass, and each only once", async () => {
	const verifier = shopify();
	const first = await verifier.verify(delivery("orders/create"));
	const second = await verifier.verify(delivery("orders/updated"));
	const hex = Buffer.from(signature, "base64").toString("hex");
	assert.equal(first.replayKey, `${hex}:orders/create`);
	assert.equal(second.replayKey, `${hex}:orders/updated`);
	await assert.rejects(verifier.verify(delivery("orders/create")), refusal("replayed"));
	await assert.rejects(verifier.verify(delivery("orders/updated")), refusal("replayed"));
});

test("without the option the second topic is refused and the key is the signature alone", async () => {
	const verifier = new Verifier({
		scheme: schemes.shopify,
		key: fromUtf8(SECRET),
		rememberReplayKey: memory().remember,
	});
	const { replayKey } = await verifier.verify(delivery("orders/create"));
	assert.equal(replayKey, Buffer.from(signature, "base64").toString("hex"));
	await assert.rejects(verifier.verify(delivery("orders/updated")), refusal("replayed"));
});

test("a topic that is missing, changed or repeated is refused and leaves no key", async () => {
	const store = memory();
	const verifier = shopify(store);
	const name = "X-Shopify-Topic";
	await assert.rejects(verifier.verify(delivery()), refusal("missing-header", name));
	for (const topic of ["orders/delete", "Orders/Create", "orders/create ", ""]) {
		await assert.rejects(verifier.verify(delivery(topic)), refusal("malformed-header", name));
	}
	const twice = new Headers({ "x-shopify-hmac-sha256": signature });
	twice.append(name, "orders/create");
	twice.append(name, "orders/updated");
	await assert.rejects(
		verifier.verify({ body, headers: twice }),
		refusal("malformed-header", name),
	);
	assert.equal(store.keys.size, 0);
});

test("a forged delivery is bad-signature whatever its topic", async () => {
	const forged = hmac("other", body, "base64");
	await assert.rejects(
		shopify().verify(delivery("orders/delete", forged)),
		refusal("bad-signature"),
	);
});

test("changing the list afterwards does not change the verifier", async () => {
	const values = ["orders/create"];
	const verifier = shopify(memory(), { name: TOPIC.name, values });
	values.push("orders/delete");
	await assert.rejects(verifier.verify(delivery("orders/delete")), refusal("malformed-header"));
});

for (const [what, value] of [
	["null", null],
	["no values", { name: "x-topic" }],
	["an empty list", { name: "x-topic", values: [] }],
	["a string for the list", { name: "x-topic", values: "orders/create" }],
	["an empty value", { name: "x-topic", values: [""] }],
	["a value with a space", { name: "x-topic", values: ["a b"] }],
	["a value that is not a string", { name: "x-topic", values: [1] }],
	["a bad header name", { name: "x topic", values: ["a"] }],
	["an unknown key", { name: "x-topic", values: ["a"], unsafe: true }],
] as const) {
	test(`replayKeyHeader refuses ${what}`, () => {
		assert.throws(
			() => shopify(memory(), value as unknown as ReplayKeyHeader),
			(error) => error instanceof FishhookError && error.code === "invalid-options",
		);
	});
}
