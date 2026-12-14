import { test, expect, type Locator, type Page, type Response, type Route } from '@playwright/test';
import { testWithAuth, toggleCredentials, waitForApiResponse } from '.././common';

// Answers requests of one method with 409 without sending them to the server, so nothing is stored.
// The API is on another origin, so the browser reports a network error unless the CORS headers are set.
async function answerConflict(route: Route, method: string): Promise<void> {
   if (route.request().method() === method) {
      await route.fulfill({
         status: 409,
         headers: {
            'access-control-allow-origin': route.request().headers()['origin'],
            'access-control-allow-credentials': 'true',
         },
         body: 'Conflicted with another request',
      });
   } else {
      await route.continue();
   }
}

function passkeyRows(page: Page): Locator {
   return page.locator('table.credtable tbody tr');
}

function activeRow(page: Page): Locator {
   return passkeyRows(page).filter({ has: page.locator('td.current-pk') });
}

function otherRow(page: Page): Locator {
   return passkeyRows(page).filter({ hasNot: page.locator('td.current-pk') });
}

function apiCall(method: string, path: RegExp): (response: Response) => boolean {
   return (response) => response.request().method() === method && path.test(new URL(response.url()).pathname);
}

const isUserGet = apiCall('GET', /\/v1\/user$/);
const isUserPatch = apiCall('PATCH', /\/v1\/user$/);
const isPasskeyDelete = apiCall('DELETE', /\/v1\/passkeys\/[^/]+$/);
const isPasskeyPatch = apiCall('PATCH', /\/v1\/passkeys\/[^/]+$/);
const isPasskeyVerify = apiCall('POST', /\/v1\/passkeys\/verify$/);
const isRecoveryKeyPut = apiCall('PUT', /\/v1\/recover3\/key$/);

test.describe('conflicts', () => {
   testWithAuth(
      'reloads the passkeys and shows an error when another tab changed them before a passkey delete was confirmed',
      async ({ authFixture }) => {
         const { page } = authFixture;
         test.setTimeout(90000);

         const authenticator1 = authFixture.memAuthenticator();
         const testUser = await authFixture.createTestUser(authenticator1);
         await toggleCredentials(page);
         await authFixture.addPasskey(testUser.userId, authFixture.memAuthenticator(), async () => {
            await page.getByRole('button', { name: /New Passkey/ }).click();
         });
         await expect(passkeyRows(page)).toHaveCount(2);

         const page2 = await page.context().newPage();
         await page2.goto('/');
         await expect(page2.getByRole('button', { name: 'Encryption Mode' })).toBeVisible({ timeout: 10000 });
         await toggleCredentials(page2);
         await expect(passkeyRows(page2)).toHaveCount(2);

         // The second tab's dialog opens while two passkeys are listed, so its delete is sent with last=false,
         // but by then the first tab has deleted the other passkey
         await activeRow(page2).getByRole('button', { name: 'Delete' }).click();
         await otherRow(page).getByRole('button', { name: 'Delete' }).click();
         const deleted = waitForApiResponse(page, isPasskeyDelete);
         await page.getByRole('button', { name: 'Yes' }).click();
         expect((await deleted).status()).toBe(200);
         await expect(passkeyRows(page)).toHaveCount(1);

         const refused = waitForApiResponse(page2, isPasskeyDelete);
         const reloaded = waitForApiResponse(page2, isUserGet);
         await page2.getByRole('button', { name: 'Yes' }).click();
         expect((await refused).status()).toBe(409);
         expect((await reloaded).status()).toBe(200);
         await expect(page2.locator('mat-sidenav .error-msg')).toContainText('Passkey not deleted, try again');
         await expect(passkeyRows(page2)).toHaveCount(1);
         await expect(page2.getByRole('heading', { name: /Quick Crypt Sign In/ })).not.toBeVisible();

         // The second tab's dialog opens while one passkey is listed, so its delete is sent with last=true,
         // but by then the first tab has added another passkey
         await passkeyRows(page2).getByRole('button', { name: 'Delete' }).click();
         await page2.locator('input#confirmInput').fill(testUser.userName);
         await authFixture.addPasskey(testUser.userId, authFixture.memAuthenticator(), async () => {
            await page.getByRole('button', { name: /New Passkey/ }).click();
         });
         await expect(passkeyRows(page)).toHaveCount(2);

         const refusedLast = waitForApiResponse(page2, isPasskeyDelete);
         await authFixture.passkeyAuth(
            authenticator1,
            async () => {
               await page2.getByRole('button', { name: 'Yes' }).click();
            },
            { page: page2 },
         );
         expect((await refusedLast).status()).toBe(409);
         await expect(page2.locator('mat-sidenav .error-msg')).toContainText('Passkey not deleted, try again');
         await expect(passkeyRows(page2)).toHaveCount(2);
         await expect(page2.getByRole('heading', { name: /Quick Crypt Sign In/ })).not.toBeVisible();

         await page2.close();
      },
   );

   testWithAuth('reloads the passkeys and shows an error when adding a passkey conflicts', async ({ authFixture }) => {
      const { page } = authFixture;
      test.setTimeout(60000);

      await authFixture.createTestUser(authFixture.memAuthenticator());
      await toggleCredentials(page);

      await page.route('**/v1/passkeys/verify', (route) => answerConflict(route, 'POST'));
      const refused = waitForApiResponse(page, isPasskeyVerify);
      const reloaded = waitForApiResponse(page, isUserGet);
      await authFixture.expectPasskeyRejected(authFixture.memAuthenticator(), async () => {
         await page.getByRole('button', { name: /New Passkey/ }).click();
      });
      expect((await refused).status()).toBe(409);
      expect((await reloaded).status()).toBe(200);

      await expect(page.locator('mat-sidenav .error-msg')).toContainText('Passkey not created, try again');
      await expect(passkeyRows(page)).toHaveCount(1);
      await expect(page.getByRole('heading', { name: /Quick Crypt Sign In/ })).not.toBeVisible();
   });

   testWithAuth(
      'keeps the entered user name and shows an error when a user name change conflicts',
      async ({ authFixture }) => {
         const { page } = authFixture;

         await authFixture.createTestUser(authFixture.memAuthenticator());
         await toggleCredentials(page);
         const nameInput = page.locator('mat-sidenav input').first();

         await page.route('**/v1/user', (route) => answerConflict(route, 'PATCH'));
         const entered = `PWTesty_conf_${Math.floor(Math.random() * 100)}`;
         await nameInput.click();
         await nameInput.fill(entered);
         const [refused] = await Promise.all([waitForApiResponse(page, isUserPatch), nameInput.press('Enter')]);
         expect(refused.status()).toBe(409);

         await expect(page.locator('mat-sidenav .error-msg')).toContainText('Name change failed, try again');
         await expect(nameInput).toHaveValue(entered);
         await expect(nameInput).toBeFocused();
         await expect(page.getByRole('heading', { name: /Quick Crypt Sign In/ })).not.toBeVisible();
      },
   );

   testWithAuth(
      'keeps the entered passkey description and shows an error when a description change conflicts',
      async ({ authFixture }) => {
         const { page } = authFixture;

         await authFixture.createTestUser(authFixture.memAuthenticator());
         await toggleCredentials(page);
         const descInput = page.locator('mat-sidenav input').nth(1);

         await page.route('**/v1/passkeys/*', (route) => answerConflict(route, 'PATCH'));
         const entered = `Conflicted${Math.floor(Math.random() * 100)}`;
         await descInput.click();
         await descInput.fill(entered);
         const [refused] = await Promise.all([waitForApiResponse(page, isPasskeyPatch), descInput.press('Enter')]);
         expect(refused.status()).toBe(409);

         await expect(page.locator('mat-sidenav .error-msg')).toContainText('Description change failed, try again');
         await expect(descInput).toHaveValue(entered);
         await expect(descInput).toBeFocused();
         await expect(page.getByRole('heading', { name: /Quick Crypt Sign In/ })).not.toBeVisible();
      },
   );

   testWithAuth(
      'stays on the page with an error when replacing recovery words conflicts, and replaces them on the next try',
      async ({ authFixture }) => {
         const { page } = authFixture;
         test.setTimeout(60000);

         const authenticator = authFixture.memAuthenticator();
         await authFixture.createTestUser(authenticator);
         await toggleCredentials(page);
         await page.getByRole('button', { name: /Replace recovery words/ }).click();
         await expect(page).toHaveURL(/\/regenrecovery$/);

         await page.route('**/v1/recover3/key', (route) => answerConflict(route, 'PUT'));
         const refused = waitForApiResponse(page, isRecoveryKeyPut);
         await authFixture.passkeyAuth(authenticator, async () => {
            await page.getByRole('button', { name: /Generate new recovery words/ }).click();
         });
         expect((await refused).status()).toBe(409);

         // The client retries once after a failed replacement, and the retry conflicts too
         const refusedRetry = waitForApiResponse(page, isRecoveryKeyPut);
         expect((await refusedRetry).status()).toBe(409);
         await expect(page.locator('app-regenrecovery .error-msg')).toContainText(
            'Could not replace recovery words, try again',
         );
         await expect(page).toHaveURL(/\/regenrecovery$/);

         await page.unroute('**/v1/recover3/key');
         const replaced = waitForApiResponse(page, isRecoveryKeyPut);
         await authFixture.passkeyAuth(authenticator, async () => {
            await page.getByRole('button', { name: /Generate new recovery words/ }).click();
         });
         expect((await replaced).status()).toBe(200);
         await expect(page).toHaveURL(/\/showrecovery$/, { timeout: 10000 });
      },
   );
});
