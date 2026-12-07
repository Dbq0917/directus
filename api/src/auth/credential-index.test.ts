import { appendFile, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, beforeEach, describe, expect, test, vi } from 'vitest';
import { CredentialIndex, type CredentialIndexEntry } from './credential-index.js';

const logger = vi.hoisted(() => ({
	warn: vi.fn(),
}));

vi.mock('../logger/index.js', () => ({
	useLogger: () => logger,
}));

const dirs: string[] = [];

async function tempIndexPath(): Promise<string> {
	const dir = await mkdtemp(join(tmpdir(), 'directus-credential-index-'));
	dirs.push(dir);
	return join(dir, 'credential-index.json');
}

function entry(overrides: Partial<CredentialIndexEntry> = {}): CredentialIndexEntry {
	return {
		user: 'user-id',
		role: 'role-id',
		roles: ['role-id'],
		admin: false,
		app: true,
		expiresAt: null,
		...overrides,
	};
}

beforeEach(() => {
	logger.warn.mockClear();
});

afterEach(async () => {
	for (const dir of dirs.splice(0)) {
		await rm(dir, { recursive: true, force: true });
	}
});

describe('CredentialIndex', () => {
	test('shares entries between instances and expires them', async () => {
		const path = await tempIndexPath();
		const first = new CredentialIndex({ path });
		const second = new CredentialIndex({ path });

		await first.store('token', entry({ expiresAt: Date.now() + 60_000 }));

		expect(await second.get('token')).toEqual(entry({ expiresAt: expect.any(Number) }));
		expect(await second.lookup('token', Date.now() + 61_000)).toEqual({ status: 'miss' });
		expect(await second.get('other-token')).toBeUndefined();
	});

	test('treats legacy or torn index files as a miss and upgrades them on write', async () => {
		const path = await tempIndexPath();

		await writeFile(path, JSON.stringify({ version: 1, credentials: { token: entry() } }));

		const index = new CredentialIndex({ path });
		expect(await index.lookup('token')).toEqual({ status: 'miss' });

		await index.store('token', entry());

		const document = JSON.parse(await readFile(path, 'utf8'));
		expect(document.version).toBe(2);

		const tornPath = await tempIndexPath();
		await writeFile(tornPath, '{"version":2,"generation":0,"entries":');

		const torn = new CredentialIndex({ path: tornPath });
		expect(await torn.lookup('token')).toEqual({ status: 'miss' });

		await torn.store('token', entry());
		expect(await torn.get('token')).toBeDefined();
	});

	test('does not lose entries when multiple instances write concurrently', async () => {
		const path = await tempIndexPath();
		const writers = Array.from({ length: 12 }, () => new CredentialIndex({ path }));

		await Promise.all(
			writers.map((writer, position) =>
				writer.store(`token-${position}`, entry({ user: `user-${position}`, role: `role-${position}` })),
			),
		);

		const reader = new CredentialIndex({ path });

		for (let position = 0; position < writers.length; position++) {
			expect(await reader.get(`token-${position}`)).toMatchObject({
				user: `user-${position}`,
				role: `role-${position}`,
			});
		}
	});

	test('propagates session revocation across instances even after clearing the index', async () => {
		const path = await tempIndexPath();
		const first = new CredentialIndex({ path });
		const second = new CredentialIndex({ path });

		await first.store('token', entry({ session: 'session-token' }));

		expect(await second.get('token')).toBeDefined();

		await first.revokeSession('session-token', Date.now() + 60_000);

		expect(await second.lookup('token')).toEqual({ status: 'revoked' });
		expect(await second.isSessionRevoked('session-token')).toBe(true);

		await first.clear();

		await first.store('token', entry({ session: 'session-token' }));

		expect(await second.lookup('token')).toEqual({ status: 'revoked' });
	});

	test('repairs a torn revocation tail before appending a new tombstone', async () => {
		const path = await tempIndexPath();
		const index = new CredentialIndex({ path });

		await index.store('token', entry({ session: 'session-token' }));
		await appendFile(`${path}.revoked`, '{"v":1,"hash":"partial');

		await index.revokeSession('session-token');

		expect(await index.lookup('token')).toEqual({ status: 'revoked' });
	});

	test('rejects a stale write after an invalidation bumped the generation', async () => {
		const path = await tempIndexPath();
		const index = new CredentialIndex({ path });

		const generation = await index.getGeneration();
		await index.clear();

		expect(await index.store('token', entry(), { expectedGeneration: generation })).toBe(false);
		expect(await index.get('token')).toBeUndefined();

		expect(await index.store('token', entry())).toBe(true);
		expect(await index.get('token')).toBeDefined();
	});

	test('recovers a lock abandoned by a dead or timed-out owner', async () => {
		const path = await tempIndexPath();
		const index = new CredentialIndex({ path, staleLockMs: 1 });

		await writeFile(
			`${path}.lock`,
			JSON.stringify({ pid: process.pid, nonce: 'abandoned', createdAt: Date.now() - 1000 }),
		);

		await expect(index.store('token', entry())).resolves.toBe(true);
		expect(await index.get('token')).toBeDefined();
	});
});
