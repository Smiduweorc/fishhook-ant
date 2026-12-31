import { FishhookError } from "./errors.js";

/**
 * Request headers: a Fetch `Headers`, or a plain object such as Node's
 * `IncomingHttpHeaders`. Names are matched without regard to case.
 */
export type HeaderSource =
	| { get(name: string): string | null }
	| Readonly<Record<string, string | readonly string[] | undefined>>;

/**
 * One header's value, `undefined` when absent. In a plain object, a header sent
 * more than once is refused. A Fetch `Headers` has already joined the copies
 * with a comma, so they arrive here as one value and the scheme's own parsing
 * decides: a Stripe header sent twice still parses, a GitHub one is malformed.
 */
export function readHeader(headers: HeaderSource, name: string): string | undefined {
	if (typeof headers.get === "function") {
		return (headers as { get(name: string): string | null }).get(name) ?? undefined;
	}
	const lower = name.toLowerCase();
	let found: string | readonly string[] | undefined;
	let seen = false;
	for (const [key, value] of Object.entries(
		headers as Record<string, string | readonly string[] | undefined>,
	)) {
		if (key.toLowerCase() !== lower || value === undefined) continue;
		if (seen)
			throw new FishhookError("malformed-header", `${name} was sent more than once`, name);
		seen = true;
		found = value;
	}
	if (found === undefined || typeof found === "string") return found;
	if (found.length === 0) return undefined;
	if (found.length > 1)
		throw new FishhookError("malformed-header", `${name} was sent more than once`, name);
	return found[0];
}
