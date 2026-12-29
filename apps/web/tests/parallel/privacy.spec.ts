import { expect, test, type Locator, type Page } from '@playwright/test';
import {
   testWithAuth,
   fillPwdAndAccept,
   setSwitch,
   toggleCredentials,
   downloadFileAccess,
   pickerFileAccess,
   clickFileMenuItem,
   decryptToFile,
   encryptToFile,
   selectClearFile,
   type FileAccess,
} from '.././common';

const PASSWORD = 'Xk7$pLm2#qRw9';
const SECRET = 'attack at dawn';
// Decrypting at this Hash Iterations value takes several seconds, which leaves time to hide the window or sign out
// before the decryption ends
const SLOW_ICOUNT = '20000000';
// Parallel workers share the CPU, which can make one slow encryption or decryption take tens of seconds
const SLOW_TIMEOUT = 60000;

const FILE_ACCESS: [string, (page: Page) => Promise<FileAccess>][] = [
   ['downloads', downloadFileAccess],
   ['pickers', pickerFileAccess],
];

function spinner(page: Page): Locator {
   return page.locator('app-core mat-progress-spinner');
}

function signinHeading(page: Page): Locator {
   return page.getByRole('heading', { name: /Quick Crypt Sign In/ });
}

function clearMessage(page: Page): Locator {
   return page.locator('div:has(> textarea#clearInput) > div');
}

function cipherMessage(page: Page): Locator {
   return page.locator('div:has(> textarea#cipherInput) > div');
}

function clearedNote(page: Page): Locator {
   return page.locator('div:has(> textarea#clearInput) > div.warnBox');
}

// The page's benchmark replaces an unsaved count when it finishes, so the count is saved before it is filled in
async function setIcount(page: Page, userId: string, icount: string): Promise<void> {
   await page.evaluate(([key, value]) => localStorage.setItem(key, value), [`${userId}icount`, icount]);
   await page.getByRole('button', { name: 'Advanced Options' }).click();
   await page.getByLabel('Hash Iterations').fill(icount);
   await page.keyboard.press('Tab');
}

async function doEncrypt(page: Page, heading: RegExp): Promise<void> {
   await page.locator('textarea#clearInput').fill(SECRET);
   await page.getByRole('button', { name: 'Encrypt Text' }).click();
   await fillPwdAndAccept(page, heading, PASSWORD, undefined, 'enc', async () => {});
   await expect(page.locator('textarea#cipherInput')).not.toBeEmpty({ timeout: SLOW_TIMEOUT });
}

// Returns while the encryption is still running
async function startEncrypt(page: Page, heading: RegExp, target: 'text' | 'file'): Promise<void> {
   if (target === 'text') {
      await page.getByRole('button', { name: 'Encrypt Text' }).click();
   } else {
      await clickFileMenuItem(page, 'clear', 'Encrypt to File');
   }
   await fillPwdAndAccept(page, heading, PASSWORD, undefined, 'enc', async () => {});
   await expect(spinner(page)).toBeVisible();
}

// Returns while the decryption is still running
async function startDecrypt(page: Page, heading: RegExp, target: 'text' | 'file'): Promise<void> {
   if (target === 'text') {
      await page.getByRole('button', { name: 'Decrypt Text' }).click();
   } else {
      await clickFileMenuItem(page, 'cipher', 'Decrypt to File');
   }
   await fillPwdAndAccept(page, heading, PASSWORD, undefined, 'dec', async () => {});
   await expect(spinner(page)).toBeVisible();
}

// Opens a tab that shares the signed-in session, with its passkey panel open so a test can sign out at once
async function openSecondTab(page: Page): Promise<Page> {
   const page2 = await page.context().newPage();
   await page2.goto('/');
   await expect(page2.getByRole('button', { name: 'Encryption Mode' })).toBeVisible({ timeout: 10000 });
   await toggleCredentials(page2);
   return page2;
}

async function setHidden(page: Page, hidden: boolean): Promise<void> {
   await page.evaluate((value) => {
      Object.defineProperty(document, 'hidden', { configurable: true, value });
      document.dispatchEvent(new Event('visibilitychange'));
   }, hidden);
}

test.describe('hiding the window or signing out during an operation', () => {
   testWithAuth('a decryption that ends while the window is hidden shows the cleared note', async ({ authFixture }) => {
      const { page } = authFixture;
      test.setTimeout(180000);
      const testUser = await authFixture.createTestUser(authFixture.memAuthenticator());
      const heading = new RegExp(testUser.userName);
      const clearInput = page.locator('textarea#clearInput');

      await setIcount(page, testUser.userId, SLOW_ICOUNT);
      await doEncrypt(page, heading);
      await setSwitch(page.getByRole('switch', { name: 'Clear When Hidden' }), true);
      await startDecrypt(page, heading, 'text');
      await setHidden(page, true);
      await expect(spinner(page)).toBeHidden({ timeout: SLOW_TIMEOUT });
      await expect(clearInput).toHaveValue('');
      await expect(clearedNote(page)).toBeVisible();

      await setHidden(page, false);
      await startDecrypt(page, heading, 'text');
      await expect(clearInput).toHaveValue(SECRET, { timeout: SLOW_TIMEOUT });
   });

   testWithAuth('a decryption that ends after the window is shown again shows clear text', async ({ authFixture }) => {
      const { page } = authFixture;
      test.setTimeout(120000);
      const testUser = await authFixture.createTestUser(authFixture.memAuthenticator());
      const heading = new RegExp(testUser.userName);

      await setIcount(page, testUser.userId, SLOW_ICOUNT);
      await doEncrypt(page, heading);
      await setSwitch(page.getByRole('switch', { name: 'Clear When Hidden' }), true);
      await startDecrypt(page, heading, 'text');
      await setHidden(page, true);
      await setHidden(page, false);
      await expect(page.locator('textarea#clearInput')).toHaveValue(SECRET, { timeout: SLOW_TIMEOUT });
      await expect(clearedNote(page)).toBeHidden();
   });

   testWithAuth('hiding the window replaces clear text with the cleared note', async ({ authFixture }) => {
      const { page } = authFixture;
      await authFixture.createTestUser(authFixture.memAuthenticator());
      const clearInput = page.locator('textarea#clearInput');

      await clearInput.fill(SECRET);
      await page.getByRole('button', { name: 'Advanced Options' }).click();
      await setSwitch(page.getByRole('switch', { name: 'Clear When Hidden' }), true);
      await expect(clearInput).toHaveValue(SECRET);
      await expect(clearedNote(page)).toBeHidden();

      await setHidden(page, true);
      await expect(clearInput).toHaveValue('');
      await expect(clearedNote(page)).toBeVisible();
   });

   testWithAuth('hiding the window during encryption shows the cleared note and encrypts', async ({ authFixture }) => {
      const { page } = authFixture;
      test.setTimeout(120000);
      const testUser = await authFixture.createTestUser(authFixture.memAuthenticator());
      const heading = new RegExp(testUser.userName);
      const clearInput = page.locator('textarea#clearInput');

      await clearInput.fill(SECRET);
      await setIcount(page, testUser.userId, SLOW_ICOUNT);
      await setSwitch(page.getByRole('switch', { name: 'Clear When Hidden' }), true);
      await startEncrypt(page, heading, 'text');
      await expect(clearInput).toHaveValue(SECRET);
      await expect(clearedNote(page)).toBeHidden();

      await setHidden(page, true);
      await expect(page.locator('textarea#cipherInput')).not.toBeEmpty({ timeout: SLOW_TIMEOUT });
      await expect(clearInput).toHaveValue('');
      await expect(clearedNote(page)).toBeVisible();
   });

   testWithAuth('hiding the window replaces a selected clear file with the cleared note', async ({ authFixture }) => {
      const { page } = authFixture;
      const files = await downloadFileAccess(page);
      await authFixture.createTestUser(authFixture.memAuthenticator());

      await selectClearFile(page, files, 'secret.txt', new TextEncoder().encode(SECRET));
      await page.getByRole('button', { name: 'Advanced Options' }).click();
      await setSwitch(page.getByRole('switch', { name: 'Clear When Hidden' }), true);
      await expect(clearMessage(page)).toBeVisible();
      await expect(clearedNote(page)).toBeHidden();

      await setHidden(page, true);
      await expect(clearedNote(page)).toBeVisible();

      await setHidden(page, false);
      await page.getByRole('button', { name: 'Encrypt Text' }).click();
      await expect(page.locator('div:has(> textarea#cipherInput) > div.errorBox')).toBeVisible();
   });

   testWithAuth(
      'a decryption to a picked file that ends while the window is hidden saves it and shows the cleared note',
      async ({ authFixture }) => {
         const { page } = authFixture;
         test.setTimeout(180000);
         const files = await pickerFileAccess(page);
         const testUser = await authFixture.createTestUser(authFixture.memAuthenticator());
         const heading = new RegExp(testUser.userName);

         await setIcount(page, testUser.userId, SLOW_ICOUNT);
         await doEncrypt(page, heading);
         await setSwitch(page.getByRole('switch', { name: 'Clear When Hidden' }), true);
         const decrypted = await files.save(async () => {
            await startDecrypt(page, heading, 'file');
            await setHidden(page, true);
         });
         expect(new TextDecoder().decode(decrypted)).toBe(SECRET);
         await expect(clearedNote(page)).toBeVisible();
      },
   );

   testWithAuth('decrypted text shows after the cache timer fires during decryption', async ({ authFixture }) => {
      const { page } = authFixture;
      test.setTimeout(120000);
      const testUser = await authFixture.createTestUser(authFixture.memAuthenticator());
      const heading = new RegExp(testUser.userName);

      await setIcount(page, testUser.userId, SLOW_ICOUNT);
      await doEncrypt(page, heading);
      await page.getByLabel('Cache Time (secs)').fill('1');
      await page.keyboard.press('Tab');
      await startDecrypt(page, heading, 'text');
      await expect(page.locator('textarea#clearInput')).toHaveValue(SECRET, { timeout: SLOW_TIMEOUT });
   });

   testWithAuth('signing out in another tab while decrypting keeps the clear text empty', async ({ authFixture }) => {
      const { page } = authFixture;
      test.setTimeout(180000);
      const testUser = await authFixture.createTestUser(authFixture.memAuthenticator());
      const heading = new RegExp(testUser.userName);
      const clearInput = page.locator('textarea#clearInput');

      await setIcount(page, testUser.userId, SLOW_ICOUNT);
      await doEncrypt(page, heading);

      const page2 = await openSecondTab(page);
      await startDecrypt(page, heading, 'text');
      await page2.getByRole('button', { name: /Sign out/ }).click();
      await expect(signinHeading(page)).toBeVisible();
      await expect(spinner(page)).toBeHidden({ timeout: 1000 });
      await expect(clearInput).toHaveValue('');
      await expect(clearMessage(page)).toBeHidden();
   });

   testWithAuth('signing out in another tab while encrypting keeps the cipher armor empty', async ({ authFixture }) => {
      const { page } = authFixture;
      test.setTimeout(120000);
      const testUser = await authFixture.createTestUser(authFixture.memAuthenticator());
      const heading = new RegExp(testUser.userName);

      await setIcount(page, testUser.userId, SLOW_ICOUNT);
      await page.locator('textarea#clearInput').fill(SECRET);

      const page2 = await openSecondTab(page);
      await startEncrypt(page, heading, 'text');
      await page2.getByRole('button', { name: /Sign out/ }).click();
      await expect(signinHeading(page)).toBeVisible();
      await expect(spinner(page)).toBeHidden({ timeout: 1000 });
      await expect(page.locator('textarea#cipherInput')).toHaveValue('');
      await expect(cipherMessage(page)).toBeHidden();
      await expect(clearMessage(page)).toBeHidden();
   });

   testWithAuth('leaving the page stops a decryption', async ({ authFixture }) => {
      const { page } = authFixture;
      test.setTimeout(240000);
      const testUser = await authFixture.createTestUser(authFixture.memAuthenticator());
      const heading = new RegExp(testUser.userName);
      const decryptedToast = page.getByText('Data decrypted');

      await setIcount(page, testUser.userId, '10000000');
      await doEncrypt(page, heading);
      await startDecrypt(page, heading, 'text');
      const started = Date.now();
      await expect(decryptedToast).toBeVisible({ timeout: SLOW_TIMEOUT });
      const decryptMs = Date.now() - started;
      await expect(decryptedToast).toBeHidden();

      await startDecrypt(page, heading, 'text');
      await page.getByRole('button', { name: 'Help' }).click();
      await page.getByRole('menuitem', { name: 'Overview' }).click();
      await expect(page).toHaveURL(/help\/overview/);
      // The toast closes after 2 seconds, so checking only at the end of the wait could miss it
      await expect(decryptedToast.waitFor({ timeout: 2 * decryptMs })).rejects.toThrow();
   });

   testWithAuth('signing out in another tab closes the password dialog', async ({ authFixture }) => {
      const { page } = authFixture;
      test.setTimeout(60000);
      const testUser = await authFixture.createTestUser(authFixture.memAuthenticator());
      await doEncrypt(page, new RegExp(testUser.userName));

      const page2 = await openSecondTab(page);
      await page.getByRole('button', { name: 'Decrypt Text' }).click();
      const passwordInput = page.locator('input#password');
      await expect(passwordInput).toBeVisible();
      await page2.getByRole('button', { name: /Sign out/ }).click();
      await expect(signinHeading(page)).toBeVisible();
      await expect(passwordInput).toHaveCount(0);
   });

   testWithAuth('signing out in another tab closes the cipher armor info dialog', async ({ authFixture }) => {
      const { page } = authFixture;
      test.setTimeout(60000);
      const testUser = await authFixture.createTestUser(authFixture.memAuthenticator());
      await doEncrypt(page, new RegExp(testUser.userName));

      const page2 = await openSecondTab(page);
      await page.getByRole('button', { name: 'Info', exact: true }).click();
      const infoHeading = page.getByRole('heading', { name: 'Cipher Armor Info' });
      await expect(infoHeading).toBeVisible();
      await page2.getByRole('button', { name: /Sign out/ }).click();
      await expect(signinHeading(page)).toBeVisible();
      await expect(infoHeading).toHaveCount(0);
   });

   testWithAuth('signing out in another tab closes the passkey removal dialog', async ({ authFixture }) => {
      const { page } = authFixture;
      test.setTimeout(60000);
      await authFixture.createTestUser(authFixture.memAuthenticator());

      const page2 = await openSecondTab(page);
      await toggleCredentials(page);
      await page.locator('table.credtable tbody tr').getByRole('button', { name: 'Delete' }).click();
      const removeHeading = page.getByRole('heading', { name: 'Remove Passkey?' });
      await expect(removeHeading).toBeVisible();
      await page2.getByRole('button', { name: /Sign out/ }).click();
      await expect(signinHeading(page)).toBeVisible();
      await expect(removeHeading).toHaveCount(0);
   });

   for (const [label, fileAccess] of FILE_ACCESS) {
      testWithAuth(
         `signing out in another tab while decrypting to a file saves nothing (${label})`,
         async ({ authFixture }) => {
            const { page } = authFixture;
            test.setTimeout(180000);
            const files = await fileAccess(page);
            const testUser = await authFixture.createTestUser(authFixture.memAuthenticator());
            const heading = new RegExp(testUser.userName);

            await setIcount(page, testUser.userId, SLOW_ICOUNT);
            await doEncrypt(page, heading);
            const decrypted = await decryptToFile(page, files, heading, PASSWORD);
            expect(new TextDecoder().decode(decrypted)).toBe(SECRET);

            const page2 = await openSecondTab(page);
            await files.expectNoSave(async () => {
               await startDecrypt(page, heading, 'file');
               await page2.getByRole('button', { name: /Sign out/ }).click();
               await expect(signinHeading(page)).toBeVisible();
               await expect(spinner(page)).toBeHidden({ timeout: 1000 });
            });
            await expect(clearMessage(page)).toBeHidden();
         },
      );

      testWithAuth(
         `signing out in another tab while encrypting to a file saves nothing (${label})`,
         async ({ authFixture }) => {
            const { page } = authFixture;
            test.setTimeout(180000);
            const files = await fileAccess(page);
            const testUser = await authFixture.createTestUser(authFixture.memAuthenticator());
            const heading = new RegExp(testUser.userName);

            await setIcount(page, testUser.userId, SLOW_ICOUNT);
            await page.locator('textarea#clearInput').fill(SECRET);
            const encrypted = await encryptToFile(page, files, heading, PASSWORD);
            expect(encrypted.length).toBeGreaterThan(0);

            const page2 = await openSecondTab(page);
            await files.expectNoSave(async () => {
               await startEncrypt(page, heading, 'file');
               await page2.getByRole('button', { name: /Sign out/ }).click();
               await expect(signinHeading(page)).toBeVisible();
               await expect(spinner(page)).toBeHidden({ timeout: 1000 });
            });
            await expect(cipherMessage(page)).toBeHidden();
            await expect(clearMessage(page)).toBeHidden();
         },
      );
   }
});
