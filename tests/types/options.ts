// Compiled by `tsc -p tests/tsconfig.json`, never run. Each `@ts-expect-error`
// is the assertion: if the line ever compiles, the type check fails.
import { schemes, Verifier } from "../../index.js";

const key = new Uint8Array(32);

// @ts-expect-error a replay decision is required
new Verifier({ scheme: schemes.github, key });

// @ts-expect-error unsafeAcceptReplays only takes true
new Verifier({ scheme: schemes.github, key, unsafeAcceptReplays: false });

// @ts-expect-error not both replay choices
new Verifier({
	scheme: schemes.github,
	key,
	unsafeAcceptReplays: true,
	rememberReplayKey: async () => true,
});

// @ts-expect-error not both tolerances
new Verifier({
	scheme: schemes.stripe,
	key,
	tolerance: 300,
	unsafeTolerance: 600,
	unsafeAcceptReplays: true,
});

// @ts-expect-error the key is bytes, never a string
new Verifier({ scheme: schemes.github, key: "secret", unsafeAcceptReplays: true });

new Verifier({ scheme: schemes.stripe, key, tolerance: 300, rememberReplayKey: async () => true });
