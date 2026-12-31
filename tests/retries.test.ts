import assert from "node:assert/strict";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { type TestContext, test } from "node:test";
import { pathToFileURL } from "node:url";

import { hmac, refusal } from "./helpers.js";

// Runs the Redis examples in README.md and guides/retries.md as they are
// written there. Only their imports are replaced, by the package source, the
// Redis below and a handler each test supplies.

const SECRET = "whsec_test_secret";
const START = 1_700_000_000_000;
const BUSY_MS = 60_000;
const BODY = '{"id":"evt_1"}';

interface SetOptions {
	condition?: "NX";
	GET?: boolean;
	expiration: { type: "PX"; value: number };
}

/** The commands the examples use, with expiry on the test's clock. */
class FakeRedis {
	readonly #entries = new Map<string, { value: string; expiresAt: number }>();
	/** Set to make every write of "done" fail. */
	failDone: Error | undefined;
	/** Set to make every command fail. */
	down: Error | undefined;

	on(): this {
		return this;
	}

	async connect(): Promise<this> {
		return this;
	}

	#get(key: string): string | null {
		const entry = this.#entries.get(key);
		return entry !== undefined && Date.now() < entry.expiresAt ? entry.value : null;
	}

	async set(key: string, value: string, options: SetOptions): Promise<string | null> {
		if (this.down !== undefined) throw this.down;
		if (value === "done" && this.failDone !== undefined) throw this.failDone;
		const before = this.#get(key);
		if (options.condition !== "NX" || before === null) {
			this.#entries.set(key, { value, expiresAt: Date.now() + options.expiration.value });
		}
		return options.GET === true ? before : "OK";
	}

	async del(key: string): Promise<number> {
		return this.#entries.delete(key) ? 1 : 0;
	}

	/** Stands in for the guide's one script: delete the key if it holds the argument. */
	async eval(
		script: string,
		{ keys, arguments: args }: { keys: string[]; arguments: string[] },
	): Promise<number> {
		assert.match(script, /"GET", KEYS\[1\]\) == ARGV\[1\][\s\S]*"DEL", KEYS\[1\]/);
		const key = keys[0] as string;
		return this.#get(key) === args[0] ? this.del(key) : 0;
	}
}

interface Server {
	post: (headers?: Record<string, string>) => Promise<Response>;
	redis: FakeRedis;
	/** What the handler does next. Replace it to fail, hang or wait. */
	handle: () => Promise<void>;
	/** How many times the handler started. */
	runs: number;
	advance: (ms: number) => void;
}

interface Example {
	name: string;
	file: string;
	doneMs: number;
	headers: () => Record<string, string>;
}

const readme: Example = {
	name: "README",
	file: "README.md",
	doneMs: 600_000,
	headers: () => {
		const t = START / 1000;
		return { "stripe-signature": `t=${t},v1=${hmac(SECRET, `${t}.${BODY}`, "hex")}` };
	},
};
const guide: Example = {
	name: "guide",
	file: "guides/retries.md",
	doneMs: 30 * 24 * 60 * 60 * 1000,
	headers: () => ({ "x-hub-signature-256": `sha256=${hmac(SECRET, BODY, "hex")}` }),
};

const root = new URL("../", import.meta.url);

async function serve(t: TestContext, example: Example, secret = SECRET): Promise<Server> {
	const markdown = (await readFile(new URL(example.file, root), "utf8")).replaceAll("\r\n", "\n");
	let source = /```ts\n([\s\S]*?)```/.exec(markdown)?.[1];
	assert.ok(source !== undefined, `${example.file} has no ts example`);

	const directory = await mkdtemp(join(tmpdir(), "fishhook-example-"));
	const realNow = Date.now;
	const environment = { ...process.env };
	t.after(async () => {
		Date.now = realNow;
		process.env = environment;
		await rm(directory, { recursive: true, force: true });
	});

	let now = START;
	Date.now = () => now;
	process.env.STRIPE_WEBHOOK_SECRET = secret;
	process.env.GITHUB_WEBHOOK_SECRET = secret;

	const redis = new FakeRedis();
	const server: Server = {
		redis,
		runs: 0,
		handle: async () => {},
		advance: (ms) => {
			now += ms;
		},
		post: async (headers = example.headers()) =>
			module.POST(
				new Request("https://example.com/hook", { method: "POST", body: BODY, headers }),
			),
	};
	(globalThis as Record<string, unknown>).example = {
		createClient: () => redis,
		handleEvent: async (event: unknown) => {
			assert.deepEqual(event, { id: "evt_1" });
			server.runs++;
			await server.handle();
		},
	};
	await writeFile(
		join(directory, "stubs.mts"),
		"export const { createClient, handleEvent } = (globalThis as any).example;\n",
	);
	for (const [from, to] of [
		["fishhook-ant", new URL("index.ts", root).href],
		["fishhook-ant/http", new URL("http.ts", root).href],
		["redis", "./stubs.mts"],
		["./events.js", "./stubs.mts"],
	] as const) {
		assert.ok(source.includes(`from "${from}"`), `the example does not import ${from}`);
		source = source.replace(`from "${from}"`, `from "${to}"`);
	}
	const path = join(directory, "example.mts");
	await writeFile(path, source);
	const module = (await import(pathToFileURL(path).href)) as {
		POST: (request: Request) => Promise<Response>;
	};
	return server;
}

function gate(): { opened: Promise<void>; open: () => void; fail: (error: Error) => void } {
	let open = (): void => {};
	let fail = (_error: Error): void => {};
	const opened = new Promise<void>((resolve, reject) => {
		open = resolve;
		fail = reject;
	});
	return { opened, open, fail };
}

/** Waits until the handler has started `count` times. */
async function started(server: Server, count: number): Promise<void> {
	// Web Crypto runs on another thread, so this waits by time and not by turns of
	// the event loop. performance.now() because the tests replace Date.
	const deadline = performance.now() + 4_000;
	while (server.runs < count && performance.now() < deadline) {
		await new Promise((resolve) => setImmediate(resolve));
	}
	assert.equal(server.runs, count);
}

for (const example of [readme, guide]) {
	test(`${example.name} example: a resend after success gets a 2xx and does not run the handler`, async (t) => {
		const server = await serve(t, example);
		assert.equal((await server.post()).status, 204);
		// Past the busy time, so only "done" can be what refuses it.
		server.advance(BUSY_MS + 1);
		assert.equal((await server.post()).status, 200);
		assert.equal(server.runs, 1);
	});

	test(`${example.name} example: a resend runs at once after the handler threw, and the error is the handler's`, async (t) => {
		const server = await serve(t, example);
		const failure = new Error("database is down");
		server.handle = async () => {
			throw failure;
		};
		await assert.rejects(server.post(), (error) => error === failure);
		server.handle = async () => {};
		assert.equal((await server.post()).status, 204);
		assert.equal((await server.post()).status, 200);
		assert.equal(server.runs, 2);
	});

	test(`${example.name} example: after a crash a resend gets a 503 until busy expires, then runs`, async (t) => {
		const server = await serve(t, example);
		server.handle = () => new Promise(() => {});
		void server.post();
		await started(server, 1);
		server.handle = async () => {};

		server.advance(BUSY_MS - 1);
		assert.equal((await server.post()).status, 503);
		assert.equal(server.runs, 1);
		server.advance(1);
		assert.equal((await server.post()).status, 204);
		assert.equal((await server.post()).status, 200);
		assert.equal(server.runs, 2);
	});

	test(`${example.name} example: of two copies at once, one runs and the other gets a 503`, async (t) => {
		const server = await serve(t, example);
		const { opened, open } = gate();
		server.handle = () => opened;
		const copies = [server.post(), server.post()];
		assert.equal((await Promise.race(copies)).status, 503);
		open();
		const statuses = (await Promise.all(copies)).map((response) => response.status);
		assert.deepEqual(statuses.sort(), [204, 503]);
		assert.equal(server.runs, 1);
	});

	test(`${example.name} example: a forged delivery gets a 400 and does not run the handler`, async (t) => {
		const server = await serve(t, example);
		const headers = Object.fromEntries(
			Object.entries(example.headers()).map(([name, value]) => [
				name,
				value.replace(/[0-9a-f]{64}$/, "0".repeat(64)),
			]),
		);
		assert.equal((await server.post(headers)).status, 400);
		assert.equal(server.runs, 0);
	});

	test(`${example.name} example: an error from Redis is not turned into a refusal`, async (t) => {
		const server = await serve(t, example);
		server.redis.down = new Error("redis is down");
		await assert.rejects(server.post(), (error) => error === server.redis.down);
		assert.equal(server.runs, 0);
	});

	test(`${example.name} example: if saving done fails, the handler runs again once busy expires`, async (t) => {
		const server = await serve(t, example);
		server.redis.failDone = new Error("redis is down");
		await assert.rejects(server.post(), (error) => error === server.redis.failDone);
		server.redis.failDone = undefined;
		assert.equal((await server.post()).status, 503);
		server.advance(BUSY_MS);
		assert.equal((await server.post()).status, 204);
		assert.equal(server.runs, 2);
	});
}

test("README example: done outlasts the time in which the signed timestamp is accepted", async (t) => {
	const server = await serve(t, readme);
	// The clock starts 300 seconds behind the signed timestamp.
	server.advance(-300_000);
	assert.equal((await server.post()).status, 204);
	server.advance(readme.doneMs - 1);
	assert.equal((await server.post()).status, 200);
	server.advance(2);
	assert.equal((await server.post()).status, 400);
	assert.equal(server.runs, 1);
});

test("guide example: a mistake in the options is thrown, not answered with a 4xx", async (t) => {
	const server = await serve(t, guide, "");
	await assert.rejects(server.post(), refusal("invalid-options"));
	assert.equal(server.runs, 0);
});

test("guide example: a delivery without a timestamp is accepted again once its key expires", async (t) => {
	const server = await serve(t, guide);
	await server.post();
	server.advance(guide.doneMs - 1);
	assert.equal((await server.post()).status, 200);
	server.advance(1);
	assert.equal((await server.post()).status, 204);
	assert.equal(server.runs, 2);
});

test("guide example: an attempt that outlasts busy and fails leaves the newer attempt's key alone", async (t) => {
	const server = await serve(t, guide);
	const slow = gate();
	const newer = gate();
	server.handle = () => slow.opened;
	const first = server.post();
	await started(server, 1);
	server.advance(BUSY_MS);
	server.handle = () => newer.opened;
	const second = server.post();
	await started(server, 2);

	const failure = new Error("too slow");
	slow.fail(failure);
	await assert.rejects(first, (error) => error === failure);
	assert.equal((await server.post()).status, 503);
	newer.open();
	assert.equal((await second).status, 204);
	assert.equal((await server.post()).status, 200);
	assert.equal(server.runs, 2);
});

test("guide example: done stays when an attempt that outlasted busy succeeds and the newer one fails", async (t) => {
	const server = await serve(t, guide);
	const slow = gate();
	const newer = gate();
	server.handle = () => slow.opened;
	const first = server.post();
	await started(server, 1);
	server.advance(BUSY_MS);
	server.handle = () => newer.opened;
	const second = server.post();
	await started(server, 2);

	slow.open();
	assert.equal((await first).status, 204);
	newer.fail(new Error("conflict"));
	await assert.rejects(second);
	assert.equal((await server.post()).status, 200);
	assert.equal(server.runs, 2);
});
