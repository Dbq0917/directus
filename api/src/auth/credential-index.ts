import { createHash, randomUUID } from 'node:crypto';
import { open, readFile, stat, truncate, unlink } from 'node:fs/promises';
import { join, resolve } from 'node:path';
import { useEnv } from '@directus/env';
import type { Accountability } from '@directus/types';
import { useLogger } from '../logger/index.js';
import { writeFileAtomic } from '../utils/write-file-atomic.js';

const INDEX_VERSION = 2;
const REVOCATION_VERSION = 1;
const DEFAULT_LOCK_TIMEOUT_MS = 10_000;
const DEFAULT_STALE_LOCK_MS = 30_000;
const LOCK_RETRY_MS = 15;

export type CredentialIdentity = Pick<
	Accountability,
	'user' | 'role' | 'roles' | 'admin' | 'app' | 'share' | 'session' | 'oauth'
>;

export interface CredentialIndexEntry extends Partial<CredentialIdentity> {
	expiresAt: number | null;
}

export type CredentialLookupResult =
	| { status: 'hit'; entry: CredentialIndexEntry }
	| { status: 'miss' }
	| { status: 'revoked' };

interface SerializedCredentialIndex {
	version: typeof INDEX_VERSION;
	generation: number;
	updatedAt: number;
	entries: Record<string, CredentialIndexEntry>;
}

interface RevocationRecord {
	v: typeof REVOCATION_VERSION;
	hash: string;
	expiresAt: number | null;
}

interface RevocationCache {
	inode: number;
	offset: number;
	revoked: Map<string, number | null>;
}

interface LockRecord {
	pid: number;
	nonce: string;
	createdAt: number;
}

export interface CredentialIndexOptions {
	path: string;
	enabled?: boolean;
	lockTimeoutMs?: number;
	staleLockMs?: number;
}

export interface StoreOptions {
	expectedGeneration?: number;
}

function hashCredential(value: string): string {
	return createHash('sha256').update(value).digest('hex');
}

function createEmptyIndex(generation = 0): SerializedCredentialIndex {
	return {
		version: INDEX_VERSION,
		generation,
		updatedAt: Date.now(),
		entries: {},
	};
}

function isRecord(value: unknown): value is Record<string, unknown> {
	return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function isCredentialIndexEntry(value: unknown): value is CredentialIndexEntry {
	if (!isRecord(value)) return false;
	if (value['expiresAt'] !== null && typeof value['expiresAt'] !== 'number') return false;
	if (value['roles'] !== undefined && !Array.isArray(value['roles'])) return false;
	if (value['oauth'] !== undefined && !isRecord(value['oauth'])) return false;

	return true;
}

function parseIndex(content: string): SerializedCredentialIndex | undefined {
	let value: unknown;

	try {
		value = JSON.parse(content);
	} catch {
		return undefined;
	}

	if (!isRecord(value) || value['version'] !== INDEX_VERSION || !isRecord(value['entries'])) return undefined;

	const entries: Record<string, CredentialIndexEntry> = {};

	for (const [key, entry] of Object.entries(value['entries'])) {
		if (isCredentialIndexEntry(entry)) {
			entries[key] = entry;
		}
	}

	return {
		version: INDEX_VERSION,
		generation: typeof value['generation'] === 'number' ? value['generation'] : 0,
		updatedAt: typeof value['updatedAt'] === 'number' ? value['updatedAt'] : 0,
		entries,
	};
}

function sanitizeEntry(entry: CredentialIndexEntry): CredentialIndexEntry {
	const sanitized: CredentialIndexEntry = {
		expiresAt: entry.expiresAt ?? null,
	};

	if (entry.user !== undefined) sanitized.user = entry.user;
	if (entry.role !== undefined) sanitized.role = entry.role;
	if (entry.roles !== undefined) sanitized.roles = [...entry.roles];
	if (entry.admin !== undefined) sanitized.admin = entry.admin;
	if (entry.app !== undefined) sanitized.app = entry.app;
	if (entry.share !== undefined) sanitized.share = entry.share;
	if (entry.session !== undefined) sanitized.session = entry.session;

	if (entry.oauth !== undefined) {
		sanitized.oauth = {
			client: entry.oauth.client,
			scopes: [...entry.oauth.scopes],
			aud: [...entry.oauth.aud],
		};
	}

	return sanitized;
}

function isProcessAlive(pid: number): boolean {
	try {
		process.kill(pid, 0);
		return true;
	} catch (error) {
		return (error as NodeJS.ErrnoException).code === 'EPERM';
	}
}

function delay(ms: number): Promise<void> {
	return new Promise((resolveDelay) => setTimeout(resolveDelay, ms));
}

/**
 * Shared, crash-safe cache of credential -> accountability resolutions.
 *
 * Entries are only written after a successful database lookup, and invalidations are
 * generation-guarded so a lookup that started before an invalidation can't resurrect stale data.
 * Revocations live in an append-only sidecar log and are checked independently from cache hits.
 */
export class CredentialIndex {
	readonly path: string;
	readonly revocationPath: string;
	readonly enabled: boolean;

	private readonly lockPath: string;
	private readonly lockTimeoutMs: number;
	private readonly staleLockMs: number;
	private readonly logger: ReturnType<typeof useLogger>;

	private memoryIndex: { signature: string; index: SerializedCredentialIndex } | undefined;
	private memoryRevocations: RevocationCache | undefined;

	constructor(options: CredentialIndexOptions) {
		this.path = resolve(options.path);
		this.revocationPath = `${this.path}.revoked`;
		this.lockPath = `${this.path}.lock`;
		this.enabled = options.enabled ?? true;
		this.lockTimeoutMs = options.lockTimeoutMs ?? DEFAULT_LOCK_TIMEOUT_MS;
		this.staleLockMs = options.staleLockMs ?? DEFAULT_STALE_LOCK_MS;
		this.logger = useLogger();
	}

	async getGeneration(): Promise<number> {
		if (!this.enabled) return 0;
		return (await this.loadIndex()).generation;
	}

	/**
	 * Look up a cached identity. A revoked session is reported explicitly, so callers
	 * never fall back to the database for a credential that has already been revoked.
	 */
	async lookup(token: string, now = Date.now()): Promise<CredentialLookupResult> {
		if (!this.enabled) return { status: 'miss' };

		const index = await this.loadIndex();
		const entry = index.entries[hashCredential(token)];

		if (!entry) return { status: 'miss' };
		if (entry.expiresAt !== null && entry.expiresAt <= now) return { status: 'miss' };

		if (entry.session && (await this.isSessionRevoked(entry.session, now))) {
			return { status: 'revoked' };
		}

		return { status: 'hit', entry: sanitizeEntry(entry) };
	}

	async get(token: string, now = Date.now()): Promise<CredentialIndexEntry | undefined> {
		const result = await this.lookup(token, now);
		return result.status === 'hit' ? result.entry : undefined;
	}

	/**
	 * Store an identity after a database lookup. When `expectedGeneration` is supplied,
	 * the write is skipped if an invalidation happened while the lookup was in flight.
	 */
	async store(token: string, entry: CredentialIndexEntry, options: StoreOptions = {}): Promise<boolean> {
		if (!this.enabled) return false;

		return this.withLock(async () => {
			const current = await this.readIndex();

			if (options.expectedGeneration !== undefined && options.expectedGeneration !== current.generation) {
				return false;
			}

			const now = Date.now();
			const entries = Object.fromEntries(
				Object.entries(current.entries).filter(
					([, currentEntry]) => currentEntry.expiresAt === null || currentEntry.expiresAt > now,
				),
			);

			entries[hashCredential(token)] = sanitizeEntry(entry);

			await this.writeIndex({
				version: INDEX_VERSION,
				generation: current.generation,
				updatedAt: now,
				entries,
			});

			return true;
		});
	}

	async set(token: string, entry: CredentialIndexEntry, options: StoreOptions = {}): Promise<boolean> {
		return this.store(token, entry, options);
	}

	async delete(token: string): Promise<void> {
		if (!this.enabled) return;

		await this.withLock(async () => {
			const current = await this.readIndex();
			delete current.entries[hashCredential(token)];

			await this.writeIndex({
				...current,
				updatedAt: Date.now(),
			});
		});
	}

	/**
	 * Invalidate every cached identity. The generation bump also prevents in-flight
	 * database resolutions from writing their pre-invalidation result back into the index.
	 * Revocation tombstones are intentionally left intact.
	 */
	async clear(): Promise<void> {
		if (!this.enabled) return;

		await this.withLock(async () => {
			const current = await this.readIndex();

			await this.writeIndex({
				version: INDEX_VERSION,
				generation: current.generation + 1,
				updatedAt: Date.now(),
				entries: {},
			});
		});
	}

	/**
	 * Durably revoke a session. This is checked on every lookup, including lookups that
	 * would otherwise hit an already cached entry.
	 */
	async revokeSession(session: string, expiresAt: number | null = null): Promise<void> {
		if (!this.enabled) return;

		const hash = hashCredential(session);
		const record: RevocationRecord = {
			v: REVOCATION_VERSION,
			hash,
			expiresAt,
		};

		await this.withLock(async () => {
			await this.repairRevocationLog();

			const handle = await open(this.revocationPath, 'a', 0o600);

			try {
				await handle.writeFile(`${JSON.stringify(record)}\n`, 'utf8');
				await handle.sync();
			} finally {
				await handle.close();
			}
		});

		const revocations = await this.loadRevocations();
		revocations.revoked.set(hash, expiresAt);
	}

	async revoke(session: string, expiresAt: number | null = null): Promise<void> {
		return this.revokeSession(session, expiresAt);
	}

	async isSessionRevoked(session: string, now = Date.now()): Promise<boolean> {
		if (!this.enabled) return false;

		const revocations = await this.loadRevocations();
		const hash = hashCredential(session);
		const expiresAt = revocations.revoked.get(hash);

		if (expiresAt === undefined) return false;
		if (expiresAt !== null && expiresAt <= now) {
			revocations.revoked.delete(hash);
			return false;
		}

		return true;
	}

	private async loadIndex(): Promise<SerializedCredentialIndex> {
		let signature: string;

		try {
			const file = await stat(this.path);
			signature = `${file.ino}:${file.size}:${file.mtimeMs}`;
		} catch (error) {
			if ((error as NodeJS.ErrnoException).code !== 'ENOENT') {
				this.logger.warn(error, `[credential-index] Couldn't stat ${this.path}`);
			}

			signature = 'missing';
		}

		if (this.memoryIndex?.signature === signature) {
			return this.memoryIndex.index;
		}

		const index = await this.readIndex();
		this.memoryIndex = { signature, index };
		return index;
	}

	private async readIndex(): Promise<SerializedCredentialIndex> {
		let content: string;

		try {
			content = await readFile(this.path, 'utf8');
		} catch (error) {
			if ((error as NodeJS.ErrnoException).code === 'ENOENT') {
				return createEmptyIndex();
			}

			this.logger.warn(error, `[credential-index] Couldn't read ${this.path}`);
			return createEmptyIndex();
		}

		const index = parseIndex(content);

		if (!index) {
			// Legacy, truncated, or otherwise unreadable indexes are treated as a miss.
			// Authentication then falls back to the database and the next write upgrades it.
			this.logger.warn(`[credential-index] Ignoring unreadable credential index at ${this.path}`);
			return createEmptyIndex();
		}

		return index;
	}

	private async writeIndex(index: SerializedCredentialIndex): Promise<void> {
		await writeFileAtomic(this.path, `${JSON.stringify(index)}\n`, 0o600);
		this.memoryIndex = undefined;
	}

	private async loadRevocations(): Promise<RevocationCache> {
		let file;

		try {
			file = await stat(this.revocationPath);
		} catch (error) {
			if ((error as NodeJS.ErrnoException).code !== 'ENOENT') {
				this.logger.warn(error, `[credential-index] Couldn't stat ${this.revocationPath}`);
			}

			this.memoryRevocations = { inode: 0, offset: 0, revoked: new Map() };
			return this.memoryRevocations;
		}

		const cached = this.memoryRevocations;

		if (!cached || cached.inode !== file.ino || file.size < cached.offset) {
			this.memoryRevocations = { inode: file.ino, offset: 0, revoked: new Map() };
		}

		const revocations = this.memoryRevocations!;

		if (file.size === revocations.offset) {
			return revocations;
		}

		let content: string;

		try {
			content = await readFile(this.revocationPath, 'utf8');
		} catch (error) {
			this.logger.warn(error, `[credential-index] Couldn't read ${this.revocationPath}`);
			revocations.offset = file.size;
			return revocations;
		}

		const pending = content.slice(revocations.offset);
		const lastNewline = pending.lastIndexOf('\n');

		if (lastNewline === -1) {
			return revocations;
		}

		const complete = pending.slice(0, lastNewline + 1);

		for (const line of complete.split('\n')) {
			if (!line.trim()) continue;

			try {
				const record = JSON.parse(line) as Partial<RevocationRecord>;

				if (
					record.v !== REVOCATION_VERSION ||
					typeof record.hash !== 'string' ||
					(record.expiresAt !== null && typeof record.expiresAt !== 'number')
				) {
					continue;
				}

				revocations.revoked.set(record.hash, record.expiresAt ?? null);
			} catch {
				// A torn line from an interrupted writer is ignored. New records remain
				// readable because each record is a complete JSON line.
			}
		}

		revocations.offset += lastNewline + 1;
		return revocations;
	}

	private async repairRevocationLog(): Promise<void> {
		let content: string;

		try {
			content = await readFile(this.revocationPath, 'utf8');
		} catch (error) {
			if ((error as NodeJS.ErrnoException).code === 'ENOENT') return;
			throw error;
		}

		const lastNewline = content.lastIndexOf('\n');
		const validLength = lastNewline + 1;

		if (validLength < content.length) {
			await truncate(this.revocationPath, validLength);
		}
	}

	private async withLock<T>(callback: () => Promise<T>): Promise<T> {
		const deadline = Date.now() + this.lockTimeoutMs;
		const nonce = randomUUID();

		while (true) {
			try {
				const handle = await open(this.lockPath, 'wx', 0o600);
				const record: LockRecord = { pid: process.pid, nonce, createdAt: Date.now() };

				try {
					await handle.writeFile(JSON.stringify(record), 'utf8');
					await handle.sync();
				} finally {
					await handle.close();
				}

				break;
			} catch (error) {
				if ((error as NodeJS.ErrnoException).code !== 'EEXIST') {
					throw error;
				}

				await this.breakStaleLock();

				if (Date.now() >= deadline) {
					throw new Error(`Timed out acquiring credential index lock at ${this.lockPath}`);
				}

				await delay(LOCK_RETRY_MS);
			}
		}

		try {
			return await callback();
		} finally {
			await this.releaseLock(nonce);
		}
	}

	private async breakStaleLock(): Promise<void> {
		let content: string;

		try {
			content = await readFile(this.lockPath, 'utf8');
		} catch (error) {
			if ((error as NodeJS.ErrnoException).code === 'ENOENT') return;
			throw error;
		}

		let record: Partial<LockRecord> | undefined;

		try {
			record = JSON.parse(content) as Partial<LockRecord>;
		} catch {
			record = undefined;
		}

		const createdAt = typeof record?.createdAt === 'number' ? record.createdAt : undefined;
		const pid = typeof record?.pid === 'number' ? record.pid : undefined;

		let stale = createdAt !== undefined && Date.now() - createdAt > this.staleLockMs;

		if (!stale && pid !== undefined) {
			// A live owner is never preempted. A dead owner (for example after SIGKILL)
			// can be cleared immediately, regardless of the timestamp.
			stale = !isProcessAlive(pid);
		}

		if (stale) {
			await unlink(this.lockPath).catch((error: NodeJS.ErrnoException) => {
				if (error.code !== 'ENOENT') throw error;
			});
		}
	}

	private async releaseLock(nonce: string): Promise<void> {
		let content: string;

		try {
			content = await readFile(this.lockPath, 'utf8');
		} catch (error) {
			if ((error as NodeJS.ErrnoException).code === 'ENOENT') return;
			throw error;
		}

		try {
			const record = JSON.parse(content) as Partial<LockRecord>;
			if (record.nonce !== nonce) return;
		} catch {
			return;
		}

		await unlink(this.lockPath).catch((error: NodeJS.ErrnoException) => {
			if (error.code !== 'ENOENT') throw error;
		});
	}
}

export const _cache: { index: CredentialIndex | undefined } = {
	index: undefined,
};

/**
 * Returns the process-wide credential index. Tests may point it at an explicit path;
 * otherwise it lives in the instance's temp directory.
 */
export function getCredentialIndex(): CredentialIndex {
	if (_cache.index) return _cache.index;

	const env = useEnv();
	const configuredPath = typeof env['AUTH_CREDENTIAL_INDEX_PATH'] === 'string' ? env['AUTH_CREDENTIAL_INDEX_PATH'].trim() : '';
	const isTest = process.env['NODE_ENV'] === 'test' || process.env['VITEST'] === 'true';
	const enabled =
		configuredPath.length > 0 ? true : env['AUTH_CREDENTIAL_INDEX_ENABLED'] !== false && isTest === false;
	const path = configuredPath.length > 0 ? configuredPath : join(env['TEMP_PATH'] ?? './node_modules/.directus', 'auth', 'credential-index.json');

	_cache.index = new CredentialIndex({ path, enabled });
	return _cache.index;
}
