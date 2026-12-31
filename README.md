# fishhook-ant

![Fishhook ant logo](./assets/logo.png)

Checks that a webhook delivery was signed by its sender, over the raw body, before your handler sees it. Presets for Standard Webhooks, Stripe, Slack, Discord, GitHub, Shopify and Linear; any other sender that signs with HMAC-SHA256 or Ed25519 can be described as a scheme.

Requires Node 26 or later, or Bun. No runtime dependencies; the cryptography is Web Crypto.

```sh
npm install fishhook-ant
```

```ts
import { FishhookError, fromUtf8, schemes, Verifier } from "fishhook-ant";
import { verifyRequest } from "fishhook-ant/http";
import { createClient } from "redis";
import { handleEvent } from "./events.js"; // your code

const redis = await createClient({ url: process.env.REDIS_URL }).on("error", console.error).connect();

class StillRunning extends Error {}

const stripe = new Verifier({
	scheme: schemes.stripe,
	key: fromUtf8(process.env.STRIPE_WEBHOOK_SECRET!),
	tolerance: 300,
	rememberReplayKey: async (key) => {
		// Saves "busy" if the key is new. Returns the value that was there before, or null.
		const before = await redis.set(`hook:${key}`, "busy", {
			condition: "NX",
			GET: true,
			expiration: { type: "PX", value: 60_000 }, // longer than your slowest handler
		});
		if (before === "busy") throw new StillRunning();
		return before === null;
	},
});

export async function POST(request: Request): Promise<Response> {
	let delivery;
	try {
		delivery = await verifyRequest(stripe, request, { maxBodyBytes: 1_000_000 });
	} catch (error) {
		if (error instanceof StillRunning) return new Response(null, { status: 503 });
		if (!(error instanceof FishhookError) || error.code === "invalid-options") throw error;
		return new Response(null, { status: error.code === "replayed" ? 200 : 400 });
	}

	const key = `hook:${delivery.replayKey}`;
	try {
		await handleEvent(JSON.parse(new TextDecoder().decode(delivery.body)));
	} catch (error) {
		await redis.del(key);
		throw error; // your framework must answer this with a 5xx
	}
	await redis.set(key, "done", { expiration: { type: "PX", value: 600_000 } });
	return new Response(null, { status: 204 });
}
```

The example uses version 6 of the [`redis`](https://www.npmjs.com/package/redis) package and needs Redis 7.0 or later.

A refused delivery throws a `FishhookError` whose `code` says why. Do not run the handler for it. How to answer depends on the code:

- `replayed`: your handler already finished this delivery. Answer with a 2xx, or the sender may keep sending it.
- `invalid-options`: a mistake in your code. Let it throw.
- Every other code: answer with a 4xx.

The replay key is the verified signature. The example saves it as `busy` before your handler runs, and as `done` when the handler succeeds. If the handler fails, the key is deleted so the sender can try again. After a crash, `busy` expires and the next resend runs.

Your handler can still run twice, for example if it takes longer than the `busy` time, so make that safe. Stripe signs each retry again, so a retry is not refused as `replayed`: use the event's `id` to recognise it.

[guides/retries.md](guides/retries.md) lists every case, and has a version for slow handlers, how long to keep keys, and an example with mycocepurus-smithii.

There are no defaults for the key, the tolerance or the replay store. Anything that loosens a check is named `unsafe*`, so `grep -rnE "unsafe[A-Z]" .` finds every loosened choice in a codebase:

- `unsafeTolerance`: a timestamp window above 300 seconds.
- `unsafeAcceptReplays: true`: accept the same delivery every time it arrives.

Not included:

- Remembering replay keys. That is your store, behind `rememberReplayKey`.
- Running a handler once when the sender retries an event. Use mycocepurus-smithii; [guides/retries.md](guides/retries.md) has an example.
- Out-of-order events and deleted entities coming back. Use burying-beetle.
- Twilio, SendGrid, AWS SNS, and plain shared-secret headers (Telegram, GitLab's secret token). [guides/boundaries.md](guides/boundaries.md) says why and where each goes.

## Known quirks

- GitHub, Shopify and Linear sign no timestamp, so `tolerance` is refused for them and replays are caught only by `rememberReplayKey`. Once a key expires from your store, anyone who captured that delivery can send it again and it is accepted. Keep these keys much longer than 10 minutes, and at least until the sender has stopped retrying.
- Shopify sends the topic only in a header it does not sign. If one route takes several topics, set `replayKeyHeader`, or two topics with the same body count as one delivery. See [guides/retries.md](guides/retries.md).
- Linear's `webhookTimestamp` is inside the JSON body. Check it yourself after verification.
- Frameworks that parse JSON before your route runs change the bytes, and the signature fails. Read the raw body, or use `fishhook-ant/http`, which refuses a request whose body was already read.
- The presets follow each provider's documentation as of November 2026 and only GitHub's has been checked against real deliveries. The others have not.

## Guides

- [Retries and failed handlers](guides/retries.md)
- [Boundaries](guides/boundaries.md)
- API reference: smiduweorc.github.io/fishhook-ant

To report a vulnerability, see [SECURITY.md](SECURITY.md).

## Licence and lore

ISC.

Fishhook ants (*Polyrhachis*) carry hooked spines on their backs, and whatever grabs one gets hooked. This one exists because LLM-written tests against one of our projects sent replayed deliveries and deliveries with nonsense signatures, and the handlers accepted both.

Yes, the hooks look terribly drawn, I know. It looks like they added a plane tail to it.
