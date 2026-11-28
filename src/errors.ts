/**
 * Why a delivery or a configuration was refused.
 *
 * `invalid-options` is a bad constructor argument and belongs in your code.
 * `body-unavailable` and `body-too-large` come from the HTTP adapter. The rest
 * are about the delivery: answer them with a 4xx and do not run the handler.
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
