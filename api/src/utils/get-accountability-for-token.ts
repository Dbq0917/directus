import { ErrorCode, InvalidCredentialsError, isDirectusError } from '@directus/errors';
import type { Accountability } from '@directus/types';
import { getCredentialIndex, type CredentialIndexEntry } from '../auth/credential-index.js';
import getDatabase from '../database/index.js';
import { useLogger } from '../logger/index.js';
import { fetchRolesTree } from '../permissions/lib/fetch-roles-tree.js';
import { fetchGlobalAccess } from '../permissions/modules/fetch-global-access/fetch-global-access.js';
import { createDefaultAccountability } from '../permissions/utils/create-default-accountability.js';
import { getSecret } from './get-secret.js';
import isDirectusJWT from './is-directus-jwt.js';
import { verifyAccessJWT } from './jwt.js';
import { parseOAuthScope } from './parse-oauth-scope.js';
import { verifySessionJWT } from './verify-session-jwt.js';

const logger = useLogger();

function applyCachedIdentity(accountability: Accountability, entry: CredentialIndexEntry): Accountability {
	accountability.user = entry.user ?? null;
	accountability.role = entry.role ?? null;
	accountability.roles = entry.roles ? [...entry.roles] : [];
	accountability.admin = entry.admin ?? false;
	accountability.app = entry.app ?? false;

	if (entry.share !== undefined) accountability.share = entry.share;
	if (entry.session !== undefined) accountability.session = entry.session;

	if (entry.oauth !== undefined) {
		accountability.oauth = {
			client: entry.oauth.client,
			scopes: [...entry.oauth.scopes],
			aud: [...entry.oauth.aud],
		};
	}

	return accountability;
}

function toCachedIdentity(accountability: Accountability, expiresAt: number | null): CredentialIndexEntry {
	return {
		user: accountability.user,
		role: accountability.role,
		roles: [...accountability.roles],
		admin: accountability.admin,
		app: accountability.app,
		expiresAt,
		...(accountability.share !== undefined && { share: accountability.share }),
		...(accountability.session !== undefined && { session: accountability.session }),
		...(accountability.oauth !== undefined && {
			oauth: {
				client: accountability.oauth.client,
				scopes: [...accountability.oauth.scopes],
				aud: [...accountability.oauth.aud],
			},
		}),
	};
}

async function remember(
	token: string,
	accountability: Accountability,
	expiresAt: number | null,
	generation: number,
): Promise<void> {
	try {
		await getCredentialIndex().store(token, toCachedIdentity(accountability, expiresAt), {
			expectedGeneration: generation,
		});
	} catch (error) {
		logger.warn(error, '[credential-index] Could not cache credential');
	}
}

export async function getAccountabilityForToken(
	token?: string | null,
	accountability?: Accountability,
): Promise<Accountability> {
	if (!accountability) {
		accountability = createDefaultAccountability();
	}

	const database = getDatabase();

	if (token) {
		if (isDirectusJWT(token)) {
			const payload = verifyAccessJWT(token, getSecret());
			const expiresAt = typeof payload['exp'] === 'number' ? payload['exp'] * 1000 : null;
			const credentialIndex = getCredentialIndex();

			if (payload.session && (await credentialIndex.isSessionRevoked(payload.session))) {
				throw new InvalidCredentialsError();
			}

			const generation = await credentialIndex.getGeneration();
			const cached = await credentialIndex.lookup(token);

			if (cached.status === 'revoked') {
				throw new InvalidCredentialsError();
			}

			if (cached.status === 'hit') {
				return applyCachedIdentity(accountability, cached.entry);
			}

			try {
				if ('session' in payload) {
					const { oauth_client } = await verifySessionJWT(payload);
					accountability.session = payload.session;

					if (oauth_client !== null) {
						let aud: string[];

						if (Array.isArray(payload.aud)) {
							aud = payload.aud;
						} else if (payload.aud) {
							aud = [String(payload.aud)];
						} else {
							aud = [];
						}

						accountability.oauth = {
							client: oauth_client,
							scopes: parseOAuthScope(payload.scope),
							aud,
						};
					}
				}

				if (payload.share) accountability.share = payload.share;

				if (payload.id) accountability.user = payload.id;

				accountability.role = payload.role;
				accountability.roles = await fetchRolesTree(payload.role, { knex: database });

				const { admin, app } = await fetchGlobalAccess(accountability, { knex: database });

				accountability.admin = admin;
				accountability.app = app;
			} catch (error) {
				if (payload.session && isDirectusError(error, ErrorCode.InvalidCredentials)) {
					await credentialIndex.revokeSession(payload.session, expiresAt);
				}

				throw error;
			}

			await remember(token, accountability, expiresAt, generation);
		} else {
			const credentialIndex = getCredentialIndex();
			const generation = await credentialIndex.getGeneration();
			const cached = await credentialIndex.lookup(token);

			if (cached.status === 'hit') {
				return applyCachedIdentity(accountability, cached.entry);
			}

			const user = await database
				.select('directus_users.id', 'directus_users.role')
				.from('directus_users')
				.where({
					'directus_users.token': token,
					status: 'active',
				})
				.first();

			if (!user) {
				throw new InvalidCredentialsError();
			}

			accountability.user = user.id;
			accountability.role = user.role;
			accountability.roles = await fetchRolesTree(user.role, { knex: database });

			const { admin, app } = await fetchGlobalAccess(accountability, { knex: database });

			accountability.admin = admin;
			accountability.app = app;

			await remember(token, accountability, null, generation);
		}
	}

	return accountability;
}
