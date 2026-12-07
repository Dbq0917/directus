import { defineConfig } from 'vitest/config';

export default defineConfig({
	test: {
		include: ['src/auth/credential-index.test.ts'],
	},
});
