# Retries and failed handlers

Most senders try again when your handler fails, when your answer is late, or
when your process crashes. This guide shows how to let those retries through and
still refuse a delivery you already handled.

The verifier passes each delivery's replay key to `rememberReplayKey` before
your handler runs. Save two states under that key:

| Saved under the key | What `rememberReplayKey` does | Your answer |
| --- | --- | --- |
| nothing | saves "busy" with a short expiry, returns `true` | the handler runs: 2xx if it succeeds, 5xx if it throws |
| busy | throws your own error, which `verify` passes on unchanged | 503 |
| done | returns `false`, so `verify` throws `replayed` | 2xx |

When the handler succeeds, change the key to "done" with a long expiry. When it
throws, delete the key. After a crash, "busy" expires by itself and the next
resend runs.

Do not answer `replayed` with a 2xx if your store only records that a key was
seen. After a crash the key is still there, so the sender is told that the
event was handled when it was not.

## A complete example

The README has a shorter version. In that one, an attempt that takes longer than
the "busy" time can delete the key of a newer attempt. Here each attempt saves
its own random ID in place of the word "busy", and a failed attempt deletes the
key only if it still holds that ID.

It uses version 6 of the `redis` package and needs Redis 7.0 or later.
`handleEvent` is your own function.

```ts
import { FishhookError, fromUtf8, schemes, Verifier } from "fishhook-ant";
import { verifyRequest } from "fishhook-ant/http";
import { createClient } from "redis";
import { handleEvent } from "./events.js"; // your code

const BUSY_MS = 60_000; // longer than your slowest handler
const DONE_MS = 30 * 24 * 60 * 60 * 1000; // see "How long to keep keys"
const MAX_BODY_BYTES = 25 * 1024 * 1024; // GitHub sends at most 25 MB

const redis = await createClient({ url: process.env.REDIS_URL }).on("error", console.error).connect();
const secret = fromUtf8(process.env.GITHUB_WEBHOOK_SECRET!);

class StillRunning extends Error {}

// One verifier per attempt, so that rememberReplayKey knows the attempt's ID.
function verifierFor(attempt: string): Verifier {
	return new Verifier({
		scheme: schemes.github,
		key: secret,
		rememberReplayKey: async (key) => {
			// Saves the ID if the key is new. Returns the value that was there before, or null.
			const before = await redis.set(`hook:${key}`, attempt, {
				condition: "NX",
				GET: true,
				expiration: { type: "PX", value: BUSY_MS },
			});
			if (before !== null && before !== "done") throw new StillRunning();
			return before === null;
		},
	});
}

// Redis runs a script as one operation, so the key cannot change between GET and DEL.
const DELETE_IF_MINE = `
if redis.call("GET", KEYS[1]) == ARGV[1] then
	return redis.call("DEL", KEYS[1])
end
return 0`;

export async function POST(request: Request): Promise<Response> {
	const attempt = crypto.randomUUID();
	let delivery;
	try {
		delivery = await verifyRequest(verifierFor(attempt), request, { maxBodyBytes: MAX_BODY_BYTES });
	} catch (error) {
		if (error instanceof StillRunning) return new Response(null, { status: 503 });
		if (!(error instanceof FishhookError) || error.code === "invalid-options") throw error;
		return new Response(null, { status: error.code === "replayed" ? 200 : 400 });
	}

	const key = `hook:${delivery.replayKey}`;
	try {
		await handleEvent(JSON.parse(new TextDecoder().decode(delivery.body)));
	} catch (error) {
		await redis.eval(DELETE_IF_MINE, { keys: [key], arguments: [attempt] });
		throw error; // your framework must answer this with a 5xx
	}
	// Written even if a newer attempt holds the key, because the work is done.
	await redis.set(key, "done", { expiration: { type: "PX", value: DONE_MS } });
	return new Response(null, { status: 204 });
}
```

`SET` with `NX` and `GET` saves the key and returns the old value in one
operation. If you split it into `SET NX` and then `GET`, the key can expire
between them and `GET` returns nothing.

## When the handler can still run twice

- It takes longer than the "busy" time and another copy arrives.
- The process dies after the work, but before "done" is saved.
- Redis fails over to a replica that had not received the key yet.
- The work succeeds and saving "done" fails. The example then throws, so the
  sender tries again.

So write the handler so that running it twice gives the same result. If all its
work is in one database, you can instead insert the replay key into a table with
a unique index, in the same transaction as the work. If the insert finds the key
already there, skip the work.

Stripe, GitHub, Shopify and Slack advise answering quickly and doing slow work
in the background. If you put the event on a queue, the handler is only the step
that adds it to the queue, and "busy" can be short. The queue then has to retry
the job.

## How long to keep keys

If the sender signs a timestamp, keep "done" for at least twice the tolerance.
A timestamp may be that far behind or ahead of your clock, so one delivery can
pass the check for that long. With `tolerance: 300`, that is 10 minutes.

GitHub, Shopify and Linear sign no timestamp. Once the key is gone, anyone who
captured the delivery can send it again and it is accepted, however old it is.
Keep "done" at least until the sender has stopped retrying, and longer if an old
delivery could still do harm. The 30 days in the example are our choice, not a
number from GitHub.

| Sender | Sends a failed delivery again |
| --- | --- |
| [Stripe](https://docs.stripe.com/webhooks) | for up to 3 days, with a new signature each time |
| [GitHub](https://docs.github.com/en/webhooks/testing-and-troubleshooting-webhooks/redelivering-webhooks) | only when you ask for it, for 3 days |
| [Shopify](https://shopify.dev/docs/apps/build/webhooks/subscribe/https) | up to 8 times in 4 hours |
| [Linear](https://linear.app/developers/webhooks) | up to 3 times: after 1 minute, 1 hour and 6 hours |

These are from the providers' documentation in December 2026.

GitHub does not resend by itself. If the handler failed or the process crashed,
the event is lost unless you redeliver it.

The replay key catches a retry only if the signature is the same. Stripe's is
always new. Shopify says its signature can change between retries, and Linear
does not say. To handle a retried event once, use an ID from the signed body,
such as `id` in a Stripe event.

## Different events with the same body

For GitHub, Shopify and Linear the replay key depends only on the body and the
secret, so two deliveries with the same body count as one. Shopify names the
topic only in the `X-Shopify-Topic` header. If one route takes several topics
and two of them send the same body, the second is refused as `replayed` and its
event is lost.

`replayKeyHeader` makes the topic part of the replay key:

```ts
import { fromUtf8, type RememberReplayKey, schemes, Verifier } from "fishhook-ant";

declare const rememberReplayKey: RememberReplayKey; // as in the example above

const shopify = new Verifier({
	scheme: schemes.shopify,
	key: fromUtf8(process.env.SHOPIFY_CLIENT_SECRET!),
	rememberReplayKey,
	replayKeyHeader: { name: "X-Shopify-Topic", values: ["orders/create", "orders/updated"] },
});
```

A delivery with a topic that is not listed is refused as `malformed-header`.
The signature does not cover the topic, so someone who captured a delivery can
send it again under another listed topic. It is accepted once for each, so list
only the topics the route handles. If that is too many, give each topic its own
route and list one topic there.

## With mycocepurus-smithii

[mycocepurus-smithii](https://github.com/Smiduweorc/mycocepurus-smithii) does the
"busy" and "done" part for you. This example uses version 3.

```ts
import { FishhookError, fromUtf8, schemes, Verifier } from "fishhook-ant";
import { verifyRequest } from "fishhook-ant/http";
import { Ledger, MemoryStore, MycocepurusError, storeAnything } from "mycocepurus-smithii";
import { handleEvent } from "./events.js"; // your code

const MAX_BODY_BYTES = 25 * 1024 * 1024; // GitHub sends at most 25 MB

const github = new Verifier({
	scheme: schemes.github,
	key: fromUtf8(process.env.GITHUB_WEBHOOK_SECRET!),
	unsafeAcceptReplays: true, // the ledger below catches them
});

const ledger = new Ledger<null>({
	store: new MemoryStore({ maxEntries: 10_000 }), // for one process and for tests
	retainFor: 30 * 24 * 60 * 60 * 1000, // how long "done" is kept
	leaseFor: 60_000, // how long "busy" is kept: longer than your slowest handler
	maxKeyLength: 128, // a replay key is 64 characters, or 128 with Ed25519; replayKeyHeader adds to it
	shouldStore: storeAnything,
});

export async function POST(request: Request): Promise<Response> {
	let delivery;
	try {
		delivery = await verifyRequest(github, request, { maxBodyBytes: MAX_BODY_BYTES });
	} catch (error) {
		if (!(error instanceof FishhookError) || error.code === "invalid-options") throw error;
		return new Response(null, { status: 400 });
	}

	const { body, replayKey } = delivery;
	try {
		await ledger.run({ scope: "github", key: replayKey, fingerprint: replayKey }, async () => {
			await handleEvent(JSON.parse(new TextDecoder().decode(body)));
			return null;
		});
	} catch (error) {
		if (error instanceof MycocepurusError && error.code === "in-flight") {
			return new Response(null, { status: 503 });
		}
		throw error; // your framework must answer this with a 5xx
	}
	return new Response(null, { status: 204 });
}
```

`unsafeAcceptReplays: true` is safe here because every verified delivery goes
through `ledger.run`, which does not run the handler again for a key it finished
within `retainFor`. Without the ledger, anyone who captured a delivery could
send it again and your handler would run each time.

`MemoryStore` forgets its keys when the process restarts, and drops the least
recently used ones above `maxEntries`. A forgotten delivery is accepted again.
In production, write a store on Redis or Postgres; the package's README says
what it has to do.

The handler can still run twice in the cases listed above. One detail differs: if
saving the result fails, the ledger reports it through `onEvent` and does not
throw, so the sender gets a 2xx.

For Stripe, use the event's `id` from the verified body as `key` and
`fingerprint`. It stays the same when Stripe signs a retry again.
