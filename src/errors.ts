/**
 * Why a delivery or a configuration was refused.
 *
 * `invalid-options` is a bad argument to the constructor, `verify`,
 * `verifyRequest` or a key helper such as `fromHex`. It is a mistake in your
 * code, so let it throw. For every other code, do not run the handler.
 *
 * `replayed` means `rememberReplayKey` returned `false`. If it does that only
 * for deliveries your handler finished, answer with a 2xx, or the sender may
 * keep sending. Answer the rest with a 4xx. `body-unavailable` and
 * `body-too-large` come from `verifyRequest`; `body-unavailable` usually means
 * something in your code read the body first.
 */
export type FishhookErrorCode =
	| "invalid-options"
	| "missing-header"
	| "malformed-header"
	| "bad-signature"
	| "timestamp-out-of-range"
	| "replayed"
	| "body-unavailable"
	| "body-too-large";

/**
 * Everything this package throws, so a consumer can tell a refused delivery
 * from their own code failing without matching on message text. An error
 * thrown by your `rememberReplayKey` is rethrown unchanged.
 *
 * Messages name the header involved and never include a signature, a key or
 * the expected value.
 */
export class FishhookError extends Error {
	override readonly name = "FishhookError";
	readonly code: FishhookErrorCode;
	/** The header the refusal is about, when there is one. */
	readonly header: string | undefined;

	constructor(code: FishhookErrorCode, message: string, header?: string) {
		super(`fishhook-ant: ${message}`);
		this.code = code;
		this.header = header;
	}
}
