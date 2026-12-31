import { concat, decodeBase64, decodeHex, toHex } from "./bytes.js";
import { FishhookError } from "./errors.js";
import { type HeaderSource, readHeader } from "./headers.js";
import { headerName, onlyKeys, type Scheme, validateScheme } from "./scheme.js";

/** The largest `tolerance`, in seconds: the window Stripe, Slack and Standard Webhooks recommend. */
export const MAX_TOLERANCE = 300;

/**
 * Called once per verified delivery with its replay key, before your handler
 * runs. Record the key and return `true` if it is new, or `false` if your
 * handler already finished this delivery, which is then refused as `replayed`.
 *
 * Recording the key and learning whether it was new MUST be one atomic
 * operation, or two copies arriving together both pass. In Redis that is
 * `SET key value NX GET PX ...`. In Postgres, `INSERT ... ON CONFLICT DO NOTHING`
 * is not enough: an expired row still conflicts, so after a crash every resend
 * is refused. Use `ON CONFLICT (key) DO UPDATE ... WHERE hooks.expires_at <=
 * now()`, with your table's name for `hooks`.
 *
 * If it throws, the error is rethrown unchanged and the delivery is refused.
 * Throw your own error for a key whose handler is still running, and answer it
 * with a 503. After the handler, mark the key as done, or delete it if the
 * handler failed. The README has this as a complete example.
 *
 * How long to keep a finished key:
 *
 * - For a scheme with a timestamp, at least twice the tolerance. A timestamp
 *   may be that far behind or ahead of your clock, so one delivery can pass
 *   for that long.
 * - For a scheme without one, a delivery is accepted again as soon as its key
 *   is gone, however old it is. Keep the key at least until the sender has
 *   stopped retrying, and longer if an old delivery could still do harm.
 */
export type RememberReplayKey = (replayKey: string) => Promise<boolean>;

/** How far a signed timestamp may be from now. One of the two, or neither for a scheme without a timestamp. */
export type ToleranceChoice =
	| {
			/**
			 * How far the signed timestamp may be from now, either way, in whole
			 * seconds, 1 to 300. Required for a scheme with a timestamp and refused
			 * for one without. Allow for clock drift between you and the sender
			 * plus their delivery delay; providers recommend 300.
			 */
			tolerance: number;
			unsafeTolerance?: never;
	  }
	| {
			/**
			 * A tolerance above 300 seconds, in seconds. Every captured delivery
			 * stays replayable for this long, so `rememberReplayKey` has to keep
			 * keys at least twice as long.
			 */
			unsafeTolerance: number;
			tolerance?: never;
	  }
	| { tolerance?: never; unsafeTolerance?: never };

/** How replays are caught. One of the two is required. */
export type ReplayChoice =
	| { rememberReplayKey: RememberReplayKey; unsafeAcceptReplays?: never }
	| {
			/**
			 * Accept a valid delivery however many times it arrives. For a scheme
			 * without a timestamp, a delivery captured once is accepted forever.
			 * Use it only if something after `verify` refuses repeats, such as a
			 * mycocepurus-smithii ledger, or if repeats do no harm.
			 */
			unsafeAcceptReplays: true;
			rememberReplayKey?: never;
	  };

/**
 * A header that becomes part of the replay key, with the values you accept.
 *
 * Set it when the sender can send one body for several events and names the
 * event only in a header, as Shopify does with `X-Shopify-Topic`. Without it,
 * the second of those deliveries is refused as `replayed`.
 *
 * The header is not signed, so whoever captured a delivery can change it. That
 * is why the values are a list: the same body is accepted at most once for each
 * of them. List only the events this route handles.
 */
export interface ReplayKeyHeader {
	/** The header's name, in any case. */
	name: string;
	/**
	 * Accepted values, compared exactly. A delivery with another value is
	 * refused as `malformed-header`, and one without the header as
	 * `missing-header`.
	 */
	values: readonly string[];
}

/** Everything a {@link Verifier} needs. Nothing is defaulted except the clock. */
export type VerifierOptions = {
	/** How the sender signs. A preset from `schemes`, or your own. */
	scheme: Scheme;
	/**
	 * The HMAC secret or the Ed25519 public key, as bytes. Use `fromUtf8`,
	 * `fromHex`, `fromBase64` or `standardWebhooksSecret`; the preset's doc
	 * comment says which.
	 */
	key: Uint8Array;
	/** Tells apart deliveries that have the same body. See {@link ReplayKeyHeader}. */
	replayKeyHeader?: ReplayKeyHeader;
	/** Milliseconds since the epoch. Defaults to `Date.now`. */
	now?: () => number;
} & ToleranceChoice &
	ReplayChoice;

/** A delivery that passed every check. */
export interface Verified {
	/** The body exactly as received and signed. Parse this, and nothing else. */
	body: Uint8Array;
	/** The signed delivery ID, for schemes that sign one. */
	id: string | undefined;
	/** The signed timestamp in milliseconds since the epoch, for schemes that sign one. */
	signedAt: number | undefined;
	/**
	 * The verified signature as lowercase hex, followed by `:` and the header's
	 * value when `replayKeyHeader` is set. The same delivery always gives
	 * the same key and a forger cannot produce a second valid one for it, so
	 * this is what to deduplicate on. A delivery ID that is not signed can be
	 * changed by whoever replays it.
	 *
	 * After your handler, mark this key as done in your store, or delete it if
	 * the handler failed; see {@link RememberReplayKey}.
	 */
	replayKey: string;
}

/** What to verify: the raw body bytes and the request headers. */
export interface Delivery {
	body: Uint8Array;
	headers: HeaderSource;
}

const TIMESTAMP = /^[0-9]{1,16}$/;
const ID = /^[\x21-\x7e]{1,256}$/;
const HEADER_VALUE = /^[\x21-\x7e]{1,256}$/;
const encoder = new TextEncoder();

function replayKeyHeader(
	value: ReplayKeyHeader | undefined,
): { name: string; values: ReadonlySet<string> } | undefined {
	if (value === undefined) return undefined;
	if (typeof value !== "object" || value === null) {
		throw new FishhookError("invalid-options", "replayKeyHeader must be { name, values }");
	}
	onlyKeys(value as unknown as Record<string, unknown>, ["name", "values"], "replayKeyHeader");
	const name = headerName(value.name, "replayKeyHeader.name");
	const { values } = value;
	if (
		!Array.isArray(values) ||
		values.length === 0 ||
		!values.every((item) => typeof item === "string" && HEADER_VALUE.test(item))
	) {
		throw new FishhookError(
			"invalid-options",
			"replayKeyHeader.values must list at least one value, each 1 to 256 printable ASCII characters without spaces",
		);
	}
	return { name, values: new Set(values) };
}

/**
 * Verifies deliveries from one sender with one key. Construct it once, next to
 * the route it protects. Holds no state between deliveries; replay memory is
 * yours, through `rememberReplayKey`.
 *
 * Every delivery goes through the same steps, and the first that fails is the
 * refusal:
 *
 * | Step | Refusal |
 * | --- | --- |
 * | signature header present, once | `missing-header`, `malformed-header` |
 * | header parses, signatures decode | `malformed-header` |
 * | timestamp and id present and well formed | `missing-header`, `malformed-header` |
 * | one candidate signature verifies over the signed bytes | `bad-signature` |
 * | signed timestamp within the tolerance, edges included | `timestamp-out-of-range` |
 * | `replayKeyHeader`, when set, has a listed value | `missing-header`, `malformed-header` |
 * | `rememberReplayKey` says the key is new | `replayed` |
 *
 * The signature is checked before the timestamp so that a forged delivery is
 * always `bad-signature`, and keys are remembered only for deliveries that
 * passed, so a forger cannot fill your replay store.
 */
export class Verifier {
	readonly #scheme: Scheme;
	readonly #literals: readonly string[];
	readonly #keyBytes: Uint8Array<ArrayBuffer>;
	readonly #toleranceMs: number | undefined;
	readonly #remember: RememberReplayKey | undefined;
	readonly #replayKeyHeader: { name: string; values: ReadonlySet<string> } | undefined;
	readonly #now: () => number;
	#key: Promise<CryptoKey> | undefined;

	constructor(options: VerifierOptions) {
		if (typeof options !== "object" || options === null) {
			throw new FishhookError("invalid-options", "options are required");
		}
		onlyKeys(
			options as unknown as Record<string, unknown>,
			[
				"scheme",
				"key",
				"now",
				"tolerance",
				"unsafeTolerance",
				"rememberReplayKey",
				"unsafeAcceptReplays",
				"replayKeyHeader",
			],
			"options",
		);
		this.#literals = validateScheme(options.scheme);
		// A private copy: a caller changing their scheme object later must not
		// get around the checks above. A scheme is plain data, so JSON copies it.
		this.#scheme = JSON.parse(JSON.stringify(options.scheme)) as Scheme;

		if (!(options.key instanceof Uint8Array)) {
			throw new FishhookError(
				"invalid-options",
				"key must be a Uint8Array; use fromUtf8, fromHex or fromBase64",
			);
		}
		if (this.#scheme.algorithm === "ed25519" && options.key.length !== 32) {
			throw new FishhookError(
				"invalid-options",
				`an Ed25519 public key is 32 bytes, received ${options.key.length}`,
			);
		}
		if (options.key.length === 0) {
			throw new FishhookError("invalid-options", "key is empty");
		}
		this.#keyBytes = new Uint8Array(options.key);

		const { tolerance, unsafeTolerance } = options;
		if (tolerance !== undefined && unsafeTolerance !== undefined) {
			throw new FishhookError(
				"invalid-options",
				"pass tolerance or unsafeTolerance, not both",
			);
		}
		if (this.#scheme.timestamp === undefined) {
			if (tolerance !== undefined || unsafeTolerance !== undefined) {
				throw new FishhookError(
					"invalid-options",
					"this scheme signs no timestamp, so a tolerance cannot apply",
				);
			}
			this.#toleranceMs = undefined;
		} else if (tolerance !== undefined) {
			if (!Number.isInteger(tolerance) || tolerance < 1 || tolerance > MAX_TOLERANCE) {
				throw new FishhookError(
					"invalid-options",
					`tolerance must be whole seconds from 1 to ${MAX_TOLERANCE}, received ${String(tolerance)}; use unsafeTolerance for more`,
				);
			}
			this.#toleranceMs = tolerance * 1000;
		} else if (unsafeTolerance !== undefined) {
			if (!Number.isInteger(unsafeTolerance) || unsafeTolerance < 1) {
				throw new FishhookError(
					"invalid-options",
					`unsafeTolerance must be whole seconds, at least 1, received ${String(unsafeTolerance)}`,
				);
			}
			this.#toleranceMs = unsafeTolerance * 1000;
		} else {
			throw new FishhookError(
				"invalid-options",
				`tolerance is required for a scheme with a timestamp; pass whole seconds up to ${MAX_TOLERANCE}`,
			);
		}

		const { rememberReplayKey, unsafeAcceptReplays } = options;
		if (rememberReplayKey !== undefined && unsafeAcceptReplays !== undefined) {
			throw new FishhookError(
				"invalid-options",
				"pass rememberReplayKey or unsafeAcceptReplays, not both",
			);
		}
		if (rememberReplayKey !== undefined) {
			if (typeof rememberReplayKey !== "function") {
				throw new FishhookError("invalid-options", "rememberReplayKey must be a function");
			}
			this.#remember = rememberReplayKey;
		} else if (unsafeAcceptReplays === true) {
			this.#remember = undefined;
		} else {
			throw new FishhookError(
				"invalid-options",
				"rememberReplayKey is required; pass unsafeAcceptReplays: true to accept a delivery every time it arrives",
			);
		}

		this.#replayKeyHeader = replayKeyHeader(options.replayKeyHeader);

		if (options.now !== undefined && typeof options.now !== "function") {
			throw new FishhookError("invalid-options", "now must be a function");
		}
		this.#now = options.now ?? Date.now;
	}

	/** Resolves with the verified delivery, or rejects with a {@link FishhookError}. */
	async verify(delivery: Delivery): Promise<Verified> {
		if (
			typeof delivery !== "object" ||
			delivery === null ||
			!(delivery.body instanceof Uint8Array)
		) {
			throw new FishhookError(
				"invalid-options",
				"verify needs { body: Uint8Array, headers }",
			);
		}
		if (typeof delivery.headers !== "object" || delivery.headers === null) {
			throw new FishhookError(
				"invalid-options",
				"verify needs { body: Uint8Array, headers }",
			);
		}
		const scheme = this.#scheme;
		const { body, headers } = delivery;

		const { candidates, tagged } = this.#signatures(headers);
		const timestamp = this.#timestamp(headers, tagged);
		const id = this.#id(headers);

		const signed = concat(
			scheme.signedContent.map((part) => {
				if (part === "body") return body;
				if (part === "timestamp") return encoder.encode(timestamp);
				if (part === "id") return encoder.encode(id);
				return encoder.encode(part.literal);
			}),
		);

		const key = await this.#importKey();
		const algorithm = scheme.algorithm === "ed25519" ? { name: "Ed25519" } : { name: "HMAC" };
		let matched: Uint8Array | undefined;
		for (const candidate of candidates) {
			if (await crypto.subtle.verify(algorithm, key, candidate, signed)) {
				matched = candidate;
				break;
			}
		}
		if (matched === undefined) {
			throw new FishhookError(
				"bad-signature",
				"signature does not match",
				scheme.signature.header,
			);
		}

		let signedAt: number | undefined;
		if (timestamp !== undefined && scheme.timestamp !== undefined) {
			signedAt = Number(timestamp) * (scheme.timestamp.unit === "seconds" ? 1000 : 1);
			const skew = Math.abs(this.#now() - signedAt);
			if (!(skew <= (this.#toleranceMs as number))) {
				throw new FishhookError(
					"timestamp-out-of-range",
					"signed timestamp is outside the tolerance",
					this.#timestampHeader(),
				);
			}
		}

		const replayKey = toHex(matched) + this.#replayKeySuffix(headers);
		if (this.#remember !== undefined && !(await this.#remember(replayKey))) {
			throw new FishhookError("replayed", "this delivery was already accepted");
		}

		return { body, id, signedAt, replayKey };
	}

	#replayKeySuffix(headers: HeaderSource): string {
		const source = this.#replayKeyHeader;
		if (source === undefined) return "";
		const { name, values } = source;
		const value = readHeader(headers, name);
		if (value === undefined)
			throw new FishhookError("missing-header", `${name} is missing`, name);
		if (!values.has(value)) {
			throw new FishhookError(
				"malformed-header",
				`${name} is not one of replayKeyHeader.values`,
				name,
			);
		}
		return `:${value}`;
	}

	#importKey(): Promise<CryptoKey> {
		this.#key ??=
			this.#scheme.algorithm === "ed25519"
				? crypto.subtle.importKey("raw", this.#keyBytes, { name: "Ed25519" }, false, [
						"verify",
					])
				: crypto.subtle.importKey(
						"raw",
						this.#keyBytes,
						{ name: "HMAC", hash: "SHA-256" },
						false,
						["verify"],
					);
		return this.#key;
	}

	#signatures(headers: HeaderSource): {
		candidates: Uint8Array<ArrayBuffer>[];
		tagged: Map<string, string>;
	} {
		const format = this.#scheme.signature;
		const name = format.header;
		const value = readHeader(headers, name);
		if (value === undefined)
			throw new FishhookError("missing-header", `${name} is missing`, name);

		const raw: string[] = [];
		const tagged = new Map<string, string>();
		if (format.format === "single") {
			if (!value.startsWith(format.prefix)) {
				throw new FishhookError(
					"malformed-header",
					`${name} does not start with the expected prefix`,
					name,
				);
			}
			raw.push(value.slice(format.prefix.length));
		} else {
			for (const entry of value.split(format.entrySeparator)) {
				const at = entry.indexOf(format.tagSeparator);
				if (at <= 0)
					throw new FishhookError(
						"malformed-header",
						`${name} has an entry with no tag`,
						name,
					);
				const tag = entry.slice(0, at);
				const rest = entry.slice(at + format.tagSeparator.length);
				if (tag === format.tag) {
					raw.push(rest);
				} else if (tagged.has(tag) && tag === this.#timestampTag()) {
					throw new FishhookError(
						"malformed-header",
						`${name} repeats the ${tag} entry`,
						name,
					);
				} else if (!tagged.has(tag)) {
					tagged.set(tag, rest);
				}
			}
			if (raw.length === 0) {
				throw new FishhookError(
					"missing-header",
					`${name} has no ${format.tag} signature`,
					name,
				);
			}
		}

		const candidates = raw.map((text) => {
			const bytes = format.encoding === "hex" ? decodeHex(text) : decodeBase64(text);
			if (bytes === undefined || bytes.length === 0) {
				throw new FishhookError(
					"malformed-header",
					`${name} holds a signature that is not ${format.encoding}`,
					name,
				);
			}
			return new Uint8Array(bytes);
		});
		return { candidates, tagged };
	}

	#timestampTag(): string | undefined {
		const source = this.#scheme.timestamp;
		return source !== undefined && "signatureTag" in source ? source.signatureTag : undefined;
	}

	#timestampHeader(): string {
		const source = this.#scheme.timestamp;
		if (source === undefined || !("header" in source)) return this.#scheme.signature.header;
		return source.header;
	}

	#timestamp(headers: HeaderSource, tagged: Map<string, string>): string | undefined {
		const source = this.#scheme.timestamp;
		if (source === undefined) return undefined;
		const name = this.#timestampHeader();
		const value =
			"header" in source
				? readHeader(headers, source.header)
				: tagged.get(source.signatureTag);
		if (value === undefined)
			throw new FishhookError("missing-header", `${name} has no timestamp`, name);
		if (!TIMESTAMP.test(value)) {
			throw new FishhookError(
				"malformed-header",
				`${name} timestamp is not decimal digits`,
				name,
			);
		}
		return value;
	}

	#id(headers: HeaderSource): string | undefined {
		const source = this.#scheme.id;
		if (source === undefined) return undefined;
		const value = readHeader(headers, source.header);
		if (value === undefined)
			throw new FishhookError("missing-header", `${source.header} is missing`, source.header);
		if (!ID.test(value) || this.#literals.some((literal) => value.includes(literal))) {
			throw new FishhookError(
				"malformed-header",
				`${source.header} is not a valid id`,
				source.header,
			);
		}
		return value;
	}
}
