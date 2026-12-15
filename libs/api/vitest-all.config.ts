import { fileURLToPath } from 'node:url';
import { defineConfig, configDefaults } from 'vitest/config';
import { playwright } from '@vitest/browser-playwright';

export default defineConfig({
   resolve: {
      // Browser mode resolves a relative alias target against the importing file, so these are absolute
      alias: {
         '@qcrypt/crypto/consts': fileURLToPath(new URL('../crypto/src/lib/cipher.consts.ts', import.meta.url)),
         '@qcrypt/crypto': fileURLToPath(new URL('../crypto/src/index.ts', import.meta.url)),
      },
   },
   test: {
      exclude: [
         ...configDefaults.exclude,
         'tmp/**',
         // This spec imports node:crypto and reads process.env, which browsers lack
         'libs/api/src/lib/webauthn.spec.ts',
      ],
      globals: true,
      include: ['libs/api/src/**/*.spec.ts'],
      testTimeout: 60000,
      browser: {
         enabled: true,
         headless: true,
         screenshotFailures: false,
         provider: playwright(),
         instances: [{ browser: 'chromium' }, { browser: 'firefox' }, { browser: 'webkit' }],
      },
   },
});
