import assert from "node:assert/strict";
import { test } from "node:test";

import { type Scheme, type SignedPart, schemes, Verifier } from "../index.js";
import { refusal } from "./helpers.js";

const key = new Uint8Array(32).fill(7);
const build = (scheme: unknown): Verifier =>
	new Verifier({
		scheme: scheme as Scheme,
		key,
		unsafeAcceptReplays: true,
		...(hasTimestamp(scheme) ? { tolerance: 300 } : {}),
	} as never);
const hasTimestamp = (scheme: unknown): boolean =>
	typeof scheme === "object" &&
	scheme !== null &&
	(scheme as { timestamp?: unknown }).timestamp !== undefined;

const bodyOnly = {
	algorithm: "hmac-sha256",
	signedContent: ["body"],
	signature: { format: "single", header: "X-Sig", prefix: "", encoding: "hex" },
};

test("every preset passes the same checks as a scheme you write", () => {
	for (const [name, scheme] of Object.entries(schemes)) {
		assert.doesNotThrow(() => build(scheme), name);
	}
});

test("a minimal body-only scheme is accepted", () => {
	assert.doesNotThrow(() => build(bodyOnly));
});

test("presets are frozen so one caller cannot change another's scheme", () => {
	assert.throws(() => {
		(schemes.github as { algorithm: string }).algorithm = "ed25519";
	}, TypeError);
	assert.throws(() => {
		(schemes.stripe.signature as { header: string }).header = "X";
	}, TypeError);
});

const bad: [string, unknown][] = [
	["a missing scheme", undefined],
	["a scheme that is not an object", "github"],
	["an unknown key in the scheme", { ...bodyOnly, algorithim: "hmac-sha256" }],
	["an unknown algorithm", { ...bodyOnly, algorithm: "hmac-sha1" }],
	["a signed content that is not an array", { ...bodyOnly, signedContent: "body" }],
	["signed content without the body", { ...bodyOnly, signedContent: [{ literal: "x" }] }],
	["signed content with the body twice", { ...bodyOnly, signedContent: ["body", "body"] }],
	["an unknown signed part", { ...bodyOnly, signedContent: ["body", "url"] }],
	["an empty literal", { ...bodyOnly, signedContent: ["body", { literal: "" }] }],
	[
		"a literal with an unknown key",
		{ ...bodyOnly, signedContent: ["body", { literal: ".", x: 1 }] },
	],
	[
		"a signed timestamp with no timestamp source",
		{ ...bodyOnly, signedContent: ["timestamp", "body"] },
	],
	[
		"a timestamp source that is not signed",
		{ ...bodyOnly, timestamp: { header: "X-Ts", unit: "seconds" } },
	],
	[
		"a timestamp signed twice",
		{
			...bodyOnly,
			signedContent: ["timestamp", "timestamp", "body"],
			timestamp: { header: "X-Ts", unit: "seconds" },
		},
	],
	["a signed id with no id source", { ...bodyOnly, signedContent: ["id", "body"] }],
	["an id source that is not signed", { ...bodyOnly, id: { header: "X-Id" } }],
	[
		"an id source that is not an object",
		{ ...bodyOnly, signedContent: ["id", "body"], id: "X-Id" },
	],
	[
		"an id source with an unknown key",
		{ ...bodyOnly, signedContent: ["id", "body"], id: { header: "X-Id", signed: true } },
	],
	["a missing signature", { ...bodyOnly, signature: undefined }],
	[
		"an unknown signature format",
		{ ...bodyOnly, signature: { ...bodyOnly.signature, format: "multi" } },
	],
	[
		"an unknown key in a single signature",
		{ ...bodyOnly, signature: { ...bodyOnly.signature, tag: "v1" } },
	],
	[
		"a missing prefix",
		{ ...bodyOnly, signature: { format: "single", header: "X-Sig", encoding: "hex" } },
	],
	[
		"a header name with a space",
		{ ...bodyOnly, signature: { ...bodyOnly.signature, header: "X Sig" } },
	],
	["an empty header name", { ...bodyOnly, signature: { ...bodyOnly.signature, header: "" } }],
	[
		"an unknown encoding",
		{ ...bodyOnly, signature: { ...bodyOnly.signature, encoding: "base64url" } },
	],
	[
		"a list with an empty entry separator",
		{
			...bodyOnly,
			signature: {
				format: "list",
				header: "X-Sig",
				entrySeparator: "",
				tagSeparator: "=",
				tag: "v1",
				encoding: "hex",
			},
		},
	],
	[
		"a list whose separators contain each other",
		{
			...bodyOnly,
			signature: {
				format: "list",
				header: "X-Sig",
				entrySeparator: ",",
				tagSeparator: ",=",
				tag: "v1",
				encoding: "hex",
			},
		},
	],
	[
		"a list with an empty tag",
		{
			...bodyOnly,
			signature: {
				format: "list",
				header: "X-Sig",
				entrySeparator: ",",
				tagSeparator: "=",
				tag: "",
				encoding: "hex",
			},
		},
	],
	[
		"a timestamp tag on a single signature",
		{
			...bodyOnly,
			signedContent: ["timestamp", "body"],
			timestamp: { signatureTag: "t", unit: "seconds" },
		},
	],
	[
		"a timestamp tag equal to the signature tag",
		{ ...schemes.stripe, timestamp: { signatureTag: "v1", unit: "seconds" } },
	],
	[
		"a timestamp with an unknown unit",
		{
			...bodyOnly,
			signedContent: ["timestamp", "body"],
			timestamp: { header: "X-Ts", unit: "minutes" },
		},
	],
	[
		"a timestamp with an unknown key",
		{
			...bodyOnly,
			signedContent: ["timestamp", "body"],
			timestamp: { header: "X-Ts", unit: "seconds", skew: 5 },
		},
	],
	[
		"a timestamp that is not an object",
		{ ...bodyOnly, signedContent: ["timestamp", "body"], timestamp: "X-Ts" },
	],
];

for (const [what, scheme] of bad) {
	test(`a scheme with ${what} is refused when the verifier is built`, () => {
		assert.throws(() => build(scheme), refusal("invalid-options"));
	});
}

test("a misspelled scheme key is named in the refusal", () => {
	assert.throws(
		() => build({ ...bodyOnly, signedContnet: ["body"] }),
		/unknown key "signedContnet"/,
	);
});

test("changing your scheme object after building the verifier changes nothing", async () => {
	const { hmac, utf8 } = await import("./helpers.js");
	const scheme = {
		algorithm: "hmac-sha256" as const,
		signedContent: ["body"] as SignedPart[],
		signature: {
			format: "single" as const,
			header: "X-Sig",
			prefix: "",
			encoding: "hex" as const,
		},
	};
	const verifier = new Verifier({ scheme, key: utf8("k"), unsafeAcceptReplays: true });
	scheme.signedContent.splice(0, 1, { literal: "fixed" });
	scheme.signature.header = "X-Other";
	const body = utf8("{}");
	await verifier.verify({ body, headers: { "x-sig": hmac("k", body, "hex") } });
	await assert.rejects(
		verifier.verify({ body: utf8("forged"), headers: { "x-sig": hmac("k", "fixed", "hex") } }),
		refusal("bad-signature"),
	);
});
