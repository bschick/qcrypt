import { defineConfig, configDefaults } from 'vitest/config';
import { playwright } from '@vitest/browser-playwright';

export default defineConfig({
   test: {
      exclude: [
         ...configDefaults.exclude,
         'tmp/**',
         // These specs read repo files with node:fs, which browsers lack
         'libs/crypto/src/lib/crux-manifest.spec.ts',
         'libs/crypto/src/lib/sodium.spec.ts',
         // Vitest browser mode cannot load a mocked module again after its factory throws
         'libs/crypto/src/lib/zxcvbn-retry.spec.ts',
      ],
      globals: true,
      include: ['libs/crypto/src/**/*.spec.ts'],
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
