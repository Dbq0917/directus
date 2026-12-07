import { randomUUID } from 'node:crypto';
import { chmod, mkdir, open, rename, rm } from 'node:fs/promises';
import { dirname } from 'node:path';

/**
 * Write a file via a same-directory temporary file, so readers only ever see a complete
 * previous or new version. The file and its directory entry are flushed before returning.
 */
export async function writeFileAtomic(path: string, data: string, mode = 0o600): Promise<void> {
	await mkdir(dirname(path), { recursive: true, mode: 0o700 });

	const temporaryPath = `${path}.${process.pid}.${randomUUID()}.tmp`;
	let handle: Awaited<ReturnType<typeof open>> | undefined;

	try {
		handle = await open(temporaryPath, 'wx', mode);
		await handle.writeFile(data, 'utf8');
		await handle.sync();
		await handle.close();
		handle = undefined;

		await rename(temporaryPath, path);
		await chmod(path, mode);

		// Directory fsync makes the rename itself power-loss durable. Some platforms don't
		// support it, which must not turn an otherwise successful write into a failure.
		try {
			const directoryHandle = await open(dirname(path), 'r');

			try {
				await directoryHandle.sync();
			} finally {
				await directoryHandle.close();
			}
		} catch {
			// Best effort, see above.
		}
	} catch (error) {
		await handle?.close().catch(() => undefined);
		await rm(temporaryPath, { force: true }).catch(() => undefined);
		throw error;
	}
}
