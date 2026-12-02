import { expect, test } from '@playwright/test';
import { testWithAuth, fillPwdAndAccept, setSwitch } from '.././common';

const TEXT_AREA_TIP = 'To encrypt some data, type or paste text here';
const ENCRYPT_TIP = 'When you have finished entering text, click the Encrypt button';
const PASSWORD = 'Xk7$pLm2#qRw9';

test.describe('main page', () => {
   testWithAuth('help bubbles follow whether there is clear text', async ({ authFixture }) => {
      const { page } = authFixture;
      await authFixture.createTestUser(authFixture.memAuthenticator());

      const textAreaBubble = page.locator('.bubble--visible', { hasText: TEXT_AREA_TIP });
      const encryptBubble = page.locator('.bubble--visible', { hasText: ENCRYPT_TIP });
      await expect(textAreaBubble).toBeVisible({ timeout: 10000 });

      const clearInput = page.locator('textarea#clearInput');
      await clearInput.pressSequentially('secret');
      await expect(encryptBubble).toBeVisible();
      await expect(textAreaBubble).toHaveCount(0);

      await clearInput.selectText();
      await clearInput.press('Backspace');
      await expect(textAreaBubble).toBeVisible();
      await expect(encryptBubble).toHaveCount(0);
   });

   testWithAuth('help bubbles follow clear text that hiding the window erases', async ({ authFixture }) => {
      const { page } = authFixture;
      const testUser = await authFixture.createTestUser(authFixture.memAuthenticator());

      const textAreaBubble = page.locator('.bubble--visible', { hasText: TEXT_AREA_TIP });
      const encryptBubble = page.locator('.bubble--visible', { hasText: ENCRYPT_TIP });
      await expect(textAreaBubble).toBeVisible({ timeout: 10000 });

      await page.getByRole('button', { name: 'Advanced Options' }).click();
      await setSwitch(page.getByRole('switch', { name: 'Clear When Hidden' }), true);

      const clearInput = page.locator('textarea#clearInput');
      await clearInput.pressSequentially('secret');
      await expect(encryptBubble).toBeVisible();
      await page.getByRole('button', { name: 'Encrypt Text' }).click();
      await expect(page.getByRole('heading', { name: new RegExp(testUser.userName) })).toBeVisible();

      // Report the window as hidden while the password dialog is open
      await page.evaluate(() => {
         Object.defineProperty(document, 'hidden', { configurable: true, value: true });
         document.dispatchEvent(new Event('visibilitychange'));
      });
      await expect(clearInput).toHaveValue('');
      await expect(textAreaBubble).toHaveCount(0);
      await expect(encryptBubble).toHaveCount(0);

      await page.getByRole('dialog').getByRole('button', { name: 'Close' }).click();
      await expect(textAreaBubble).toBeVisible();
      await expect(encryptBubble).toHaveCount(0);
   });

   testWithAuth('a cached password counts down and is flushed when its time runs out', async ({ authFixture }) => {
      const { page } = authFixture;
      const testUser = await authFixture.createTestUser(authFixture.memAuthenticator());

      await page.getByRole('button', { name: 'Advanced Options' }).click();
      await page.getByLabel('Cache Time (secs)').fill('4');

      const clearInput = page.locator('textarea#clearInput');
      await clearInput.fill('secret');
      await page.getByRole('button', { name: 'Encrypt Text' }).click();
      await fillPwdAndAccept(page, new RegExp(testUser.userName), PASSWORD, undefined, 'enc', async () => {});
      await expect(page.locator('textarea#cipherInput')).not.toBeEmpty({ timeout: 10000 });

      const flush = page.locator('button.clear-button');
      await expect(flush).toBeVisible();
      await expect(flush).toHaveText(/\((4|3)\)/);
      await expect(flush).toHaveText(/\(1\)/, { timeout: 6000 });
      await expect(flush).toBeHidden({ timeout: 6000 });
      await expect(clearInput).toHaveValue('');
   });

   testWithAuth('URL text loads with a warning that clears once the text is erased', async ({ authFixture }) => {
      const { page } = authFixture;
      const testUser = await authFixture.createTestUser(authFixture.memAuthenticator());

      const clearInput = page.locator('textarea#clearInput');
      const cipherInput = page.locator('textarea#cipherInput');
      await clearInput.fill('secret');
      await page.getByRole('button', { name: 'Encrypt Text' }).click();
      await fillPwdAndAccept(page, new RegExp(testUser.userName), PASSWORD, undefined, 'enc', async () => {});
      await expect(cipherInput).not.toBeEmpty({ timeout: 10000 });
      const armor = await cipherInput.inputValue();

      const linkText = 'hello from a link';
      await page.goto(`/?cleartext=${encodeURIComponent(linkText)}&cipherarmor=${encodeURIComponent(armor)}`);
      await expect(clearInput).toHaveValue(linkText, { timeout: 10000 });
      await expect(cipherInput).toHaveValue(armor);
      const warnings = page.getByRole('button', { name: 'Warning' });
      await expect(warnings).toHaveCount(2);

      await clearInput.selectText();
      await clearInput.press('Backspace');
      await expect(warnings).toHaveCount(1);

      await cipherInput.selectText();
      await cipherInput.press('Backspace');
      await expect(warnings).toHaveCount(0);
   });

   testWithAuth('URL param text displays as sent', async ({ authFixture }) => {
      const { page } = authFixture;
      await authFixture.createTestUser(authFixture.memAuthenticator());
      const clearInput = page.locator('textarea#clearInput');
      const cipherInput = page.locator('textarea#cipherInput');

      await page.goto('/?cleartext=plain%20text');
      await expect(clearInput).toHaveValue('plain text', { timeout: 10000 });

      // '%41bc' must load as typed rather than as 'Abc'
      const linkText = '100% %41bc';
      await page.goto(`/?cleartext=${encodeURIComponent(linkText)}`);
      await expect(clearInput).toHaveValue(linkText, { timeout: 10000 });

      await page.goto('/?cleartext=100%25');
      await expect(clearInput).toHaveValue('100%', { timeout: 10000 });

      const armor = '{"ct":"AQIDBA","reminder":"decrypt with quick crypt"}';
      await page.goto(`/?cipherarmor=${encodeURIComponent(armor)}`);
      await expect(cipherInput).toHaveValue(armor, { timeout: 10000 });
   });

   testWithAuth('Invalid URL param cipherarmor displays expected error', async ({ authFixture }) => {
      const { page } = authFixture;
      await authFixture.createTestUser(authFixture.memAuthenticator());
      const cipherError = page.locator('div:has(> textarea#cipherInput) > .errorBox');

      for (const armor of ['{"ct":123}', '{"ct":']) {
         await page.goto(`/?cipherarmor=${encodeURIComponent(armor)}`);
         await expect(cipherError).toBeVisible({ timeout: 10000 });
      }
   });

   testWithAuth('a later loop rejects a password used in an earlier loop', async ({ authFixture }) => {
      const { page } = authFixture;
      const testUser = await authFixture.createTestUser(authFixture.memAuthenticator());
      const heading = new RegExp(testUser.userName);
      const loopPasswords = [PASSWORD, 'Bv4!tNe8@zYs1', 'Hq3%wJc6&mUd5'];
      const loopPrompt = (loop: number) => async () => {
         await expect(page.getByText(`loop ${loop} of 3`)).toBeVisible({ timeout: 10000 });
      };

      await page.getByRole('button', { name: 'Advanced Options' }).click();
      await page.locator('input[name="loops"]').fill('3');
      await page.keyboard.press('Tab');

      const cipherInput = page.locator('textarea#cipherInput');
      await page.locator('textarea#clearInput').fill('secret');
      await page.getByRole('button', { name: 'Encrypt Text' }).click();
      await fillPwdAndAccept(page, heading, loopPasswords[0], undefined, 'enc', loopPrompt(1));
      await fillPwdAndAccept(page, heading, loopPasswords[1], undefined, 'enc', loopPrompt(2));

      await loopPrompt(3)();
      const passwordInput = page.locator('input#password');
      await passwordInput.fill(loopPasswords[0]);
      await page.getByRole('button', { name: 'Accept' }).click();
      // A rejected password should keep the prompt open and return focus to the password field
      await expect(passwordInput).toBeFocused();
      await expect(page.getByText('loop 3 of 3')).toBeVisible();
      await expect(cipherInput).toBeEmpty();

      await fillPwdAndAccept(page, heading, loopPasswords[2], undefined, 'enc', loopPrompt(3));
      await expect(cipherInput).not.toBeEmpty({ timeout: 10000 });
   });
});
