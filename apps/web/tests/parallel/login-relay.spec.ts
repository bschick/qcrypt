/* MIT License

Copyright (c) 2026 Brad Schick

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE. */

/* Between the tests in this file and authenticator.service.spec.ts (unit) we attempt
to assert most of the meaninful actions in this table
+-------------------------------------------------------+--------------------------+--------------------------------+-------------------------------------+------------------------------------------------+-------------------------------------------------------------------------------------+-----------------------------------------------+
| Sender Action                                         | recipient at /welcome    | recipient at login - same user | recipient at login - different user | recipient active session PK1 - same user       | recipient active session PK2 - same user                                            | recipient active session PKx - different user |
+-------------------------------------------------------+--------------------------+--------------------------------+-------------------------------------+------------------------------------------------+-------------------------------------------------------------------------------------+-----------------------------------------------+
| forget user                                           | forget local             | forget local                   | forget local                        | forget local                                   | forget local                                                                        | forget local                                  |
| msg: kind                                             |                          |                                |                                     |                                                |                                                                                     |                                               |
| keystore: deleted                                     |                          |                                |                                     |                                                |                                                                                     |                                               |
+-------------------------------------------------------+--------------------------+--------------------------------+-------------------------------------+------------------------------------------------+-------------------------------------------------------------------------------------+-----------------------------------------------+
| logout local                                          | no action                | no action                      | no action                           | no action                                      | no action                                                                           | no action                                     |
| msg: none                                             |                          |                                |                                     |                                                |                                                                                     |                                               |
| keystore: no change                                   |                          |                                |                                     |                                                |                                                                                     |                                               |
+-------------------------------------------------------+--------------------------+--------------------------------+-------------------------------------+------------------------------------------------+-------------------------------------------------------------------------------------+-----------------------------------------------+
| logout global                                         | stop pending sign in     | stop pending sign in           | stop pending sign in                | version >=: logout local                       | version >=: logout local                                                            | (unreachable w/o dropped messages)            |
| msg: kind, pkid, version                              |                          |                                |                                     | version <: no action                           | version <: no action                                                                | version >=: logout local                      |
| keystore: no change                                   |                          |                                |                                     |                                                |                                                                                     | version <: no action                          |
+-------------------------------------------------------+--------------------------+--------------------------------+-------------------------------------+------------------------------------------------+-------------------------------------------------------------------------------------+-----------------------------------------------+
| login w/ PK1                                          | forget local             | no action                      | navigate to /welcome                | version >: store sessionState and GET /session | version > AND                                                                       | version >: forget local                       |
| msg: kind, pkid, version, userCredEnc, userCredExpiry | (due to simplified code) |                                |                                     | version <=: no action                          | PK1 known: switch current PK, store sessionState, GET /sessio                       | version <=: no action                         |
| keystore: (re)created                                 |                          |                                |                                     |                                                | PK1 unknown: logout local, go back to login page (unreachable w/o dropped messages) |                                               |
|                                                       |                          |                                |                                     |                                                +-------------------------------------------------------------------------------------+                                               |
|                                                       |                          |                                |                                     |                                                | version <=: no action                                                               |                                               |
+-------------------------------------------------------+--------------------------+--------------------------------+-------------------------------------+------------------------------------------------+-------------------------------------------------------------------------------------+-----------------------------------------------+
| PK created w/ current PK1                             | no action                | no action                      | no action                           | refresh userInfo                               | PK1 known: refresh userInfo                                                         | no action                                     |
| msg: kind, pkid                                       |                          |                                |                                     |                                                | PK1 unknown: no action                                                              |                                               |
| keystore: no change                                   |                          |                                |                                     |                                                |                                                                                     |                                               |
+-------------------------------------------------------+--------------------------+--------------------------------+-------------------------------------+------------------------------------------------+-------------------------------------------------------------------------------------+-----------------------------------------------+
*/

import { test, expect } from '@playwright/test';
import {
   testWithAuth,
   toggleCredentials,
   deleteFirstPasskey,
   deleteLastPasskey,
   expectActiveServerSession,
} from '.././common';

test.describe('login relay', () => {
   testWithAuth('reload preserves session in the same tab', async ({ authFixture }) => {
      const { page } = authFixture;
      test.setTimeout(75000);

      await authFixture.createTestUser(authFixture.memAuthenticator());
      await expect(page.getByRole('button', { name: 'Encryption Mode' })).toBeVisible();

      await page.reload();
      await expect(page).toHaveURL(/\/$/);

      await expect(page.getByRole('button', { name: 'Encryption Mode' })).toBeVisible();
      await expect(page.getByRole('heading', { name: /Quick Crypt Sign In/ })).not.toBeVisible();
   });

   testWithAuth('second tab restores via peer relay without prompting', async ({ authFixture }) => {
      const { page: page1 } = authFixture;
      test.setTimeout(75000);

      await authFixture.createTestUser(authFixture.memAuthenticator());
      await expect(page1.getByRole('button', { name: 'Encryption Mode' })).toBeVisible();

      const page2 = await page1.context().newPage();
      await page2.goto('/');
      await expect(page2).toHaveURL(/\/$/);

      await expect(page2.getByRole('button', { name: 'Encryption Mode' })).toBeVisible();
      await expect(page2.getByRole('heading', { name: /Quick Crypt Sign In/ })).not.toBeVisible();

      // page1 should keep its session alive.
      await expect(page1.getByRole('button', { name: 'Encryption Mode' })).toBeVisible();
   });

   testWithAuth('reloading either tab keeps both signed in', async ({ authFixture }) => {
      const { page: page1 } = authFixture;
      test.setTimeout(60000);

      await authFixture.createTestUser(authFixture.memAuthenticator());
      await expect(page1.getByRole('button', { name: 'Encryption Mode' })).toBeVisible();

      const page2 = await page1.context().newPage();
      await page2.goto('/');
      await expect(page2).toHaveURL(/\/$/);
      await expect(page2.getByRole('button', { name: 'Encryption Mode' })).toBeVisible();

      await page1.reload();
      await expect(page1).toHaveURL(/\/$/);
      await expect(page1.getByRole('button', { name: 'Encryption Mode' })).toBeVisible();
      await expect(page1.getByRole('heading', { name: /Quick Crypt Sign In/ })).not.toBeVisible();

      await expect(page2.getByRole('button', { name: 'Encryption Mode' })).toBeVisible();

      await page2.reload();
      await expect(page2).toHaveURL(/\/$/);
      await expect(page2.getByRole('button', { name: 'Encryption Mode' })).toBeVisible();
      await expect(page2.getByRole('heading', { name: /Quick Crypt Sign In/ })).not.toBeVisible();
   });

   testWithAuth('navigate away then back via history keeps session', async ({ authFixture }) => {
      const { page } = authFixture;
      test.setTimeout(75000);

      await authFixture.createTestUser(authFixture.memAuthenticator());
      await expect(page.getByRole('button', { name: 'Encryption Mode' })).toBeVisible();

      await page.goto('about:blank');
      await page.goBack();
      await expect(page).toHaveURL(/\/$/);

      await expect(page.getByRole('button', { name: 'Encryption Mode' })).toBeVisible();
      await expect(page.getByRole('heading', { name: /Quick Crypt Sign In/ })).not.toBeVisible();
   });

   testWithAuth('navigate away then re-navigate to qcrypt keeps session', async ({ authFixture }) => {
      const { page } = authFixture;
      test.setTimeout(75000);

      await authFixture.createTestUser(authFixture.memAuthenticator());
      await expect(page.getByRole('button', { name: 'Encryption Mode' })).toBeVisible();

      await page.goto('about:blank');
      await page.goto('/');
      await expect(page).toHaveURL(/\/$/);

      await expect(page.getByRole('button', { name: 'Encryption Mode' })).toBeVisible();
      await expect(page.getByRole('heading', { name: /Quick Crypt Sign In/ })).not.toBeVisible();
   });

   testWithAuth('peer fresh-login then tab reload restores via updated relay', async ({ authFixture }) => {
      const { page: page1 } = authFixture;
      test.setTimeout(60000);

      const authenticator = authFixture.memAuthenticator();
      const testUser = await authFixture.createTestUser(authenticator);
      await expect(page1.getByRole('button', { name: 'Encryption Mode' })).toBeVisible();

      const page2 = await page1.context().newPage();
      await page2.goto('/');
      await expect(page2).toHaveURL(/\/$/);
      await expect(page2.getByRole('button', { name: 'Encryption Mode' })).toBeVisible();

      await toggleCredentials(page1);
      await page1.getByRole('button', { name: /Sign out/ }).click();
      await expect(page1.getByRole('heading', { name: /Quick Crypt Sign In/ })).toBeVisible();

      // page2 should have received logout message
      await expect(page2.getByRole('heading', { name: /Quick Crypt Sign In/ })).toBeVisible();

      await authFixture.passkeyAuth(authenticator, async () => {
         await page1.getByRole('button', { name: new RegExp(`Sign in as ${testUser.userName}`) }).click();
      });
      await expect(page1.getByRole('button', { name: 'Encryption Mode' })).toBeVisible();

      // page2 should not react to the login broadcast — it's the same user we already know.
      await page2.waitForTimeout(500);
      await expect(page2.getByRole('heading', { name: /Quick Crypt Sign In/ })).toBeVisible();
      await expect(page2.getByRole('button', { name: new RegExp(`Sign in as ${testUser.userName}`) })).toBeVisible();

      // page2 reload with same user — must restablish new session and relay creds from page1.
      await page2.reload();
      await expect(page2).toHaveURL(/\/$/);
      await expect(page2.getByRole('button', { name: 'Encryption Mode' })).toBeVisible();
      await expect(page2.getByRole('heading', { name: /Quick Crypt Sign In/ })).not.toBeVisible();
      await expectActiveServerSession(page1, testUser.userName);
      await expectActiveServerSession(page2, testUser.userName);
   });

   testWithAuth('sign out in one tab fans out to peers', async ({ authFixture }) => {
      const { page: page1 } = authFixture;
      test.setTimeout(75000);

      await authFixture.createTestUser(authFixture.memAuthenticator());
      await expect(page1.getByRole('button', { name: 'Encryption Mode' })).toBeVisible();

      const page2 = await page1.context().newPage();
      await page2.goto('/');
      await expect(page2).toHaveURL(/\/$/);
      await expect(page2.getByRole('button', { name: 'Encryption Mode' })).toBeVisible();

      const page3 = await page1.context().newPage();
      await page3.goto('/');
      await expect(page3).toHaveURL(/\/$/);
      await expect(page3.getByRole('button', { name: 'Encryption Mode' })).toBeVisible();

      await toggleCredentials(page2);
      await page2.getByRole('button', { name: /Sign out/ }).click();

      await expect(page3.getByRole('heading', { name: /Quick Crypt Sign In/ })).toBeVisible();
      await expect(page2.getByRole('heading', { name: /Quick Crypt Sign In/ })).toBeVisible();
      await expect(page1.getByRole('heading', { name: /Quick Crypt Sign In/ })).toBeVisible();
   });

   testWithAuth('forget user in one tab fans out peers to /welcome', async ({ authFixture }) => {
      const { page: page1 } = authFixture;
      test.setTimeout(75000);

      await authFixture.createTestUser(authFixture.memAuthenticator());
      await expect(page1.getByRole('button', { name: 'Encryption Mode' })).toBeVisible();

      const page2 = await page1.context().newPage();
      await page2.goto('/');
      await expect(page2).toHaveURL(/\/$/);
      await expect(page2.getByRole('button', { name: 'Encryption Mode' })).toBeVisible();

      await toggleCredentials(page2);
      await page2.getByRole('button', { name: /Sign out/ }).click();
      await page2.getByRole('button', { name: /Sign in as a different user/ }).click();
      await expect(page2).toHaveURL(/\/welcome$/);

      await expect(page1).toHaveURL(/\/welcome$/);
      await expect(page1.getByText('Easy, Trustworthy Personal Encryption')).toBeVisible();
   });

   testWithAuth('sign in logs out tabs with a different user', async ({ authFixture }) => {
      const { page: page1 } = authFixture;
      test.setTimeout(75000);

      const authA = authFixture.memAuthenticator();
      const _userA = await authFixture.createTestUser(authA);
      await expect(page1.getByRole('button', { name: 'Encryption Mode' })).toBeVisible();

      await toggleCredentials(page1);
      await page1.getByRole('button', { name: /Sign out/ }).click();
      await page1.getByRole('button', { name: /Sign in as a different user/ }).click();
      await expect(page1).toHaveURL(/\/welcome$/);

      const authB = authFixture.memAuthenticator();
      const userB = await authFixture.createTestUser(authB);
      await expect(page1.getByRole('button', { name: 'Encryption Mode' })).toBeVisible();

      await toggleCredentials(page1);
      await page1.getByRole('button', { name: /Sign out/ }).click();
      await page1.getByRole('button', { name: /Sign in as a different user/ }).click();
      await expect(page1).toHaveURL(/\/welcome$/);

      // A second tab shares the same context-wide emulator; point each sign-in at the
      // authenticator holding that user's passkey.
      const page2 = await page1.context().newPage();
      await page2.goto('/welcome', { waitUntil: 'domcontentloaded' });

      // sign in page1 as userA
      await authFixture.passkeyAuth(authA, async () => {
         await page1.getByRole('button', { name: 'I have used Quick Crypt' }).click();
      });
      await expect(page1.getByRole('button', { name: 'Encryption Mode' })).toBeVisible();

      // sign in page2 as userB
      await authFixture.passkeyAuth(
         authB,
         async () => {
            await page2.getByRole('button', { name: 'I have used Quick Crypt' }).click();
         },
         { page: page2 },
      );
      await expect(page2.getByRole('button', { name: 'Encryption Mode' })).toBeVisible();

      await expect(page1).toHaveURL(/\/welcome$/, { timeout: 10000 });
      await expect(page1.getByText('Easy, Trustworthy Personal Encryption')).toBeVisible();
      await expectActiveServerSession(page2, userB.userName);

      // Deleting userB's only passkey removes the account; untrack it so cleanup
      // doesn't try to re-auth a credential we no longer hold.
      await deleteFirstPasskey(page2, userB.userName, (trigger) =>
         authFixture.passkeyAuth(authB, trigger, { page: page2 }),
      );
      authFixture.untrackUser(userB.userId);
   });

   testWithAuth('new passkey from peer refreshes credentials view', async ({ authFixture }) => {
      const { page: page1 } = authFixture;
      test.setTimeout(60000);

      const testUser = await authFixture.createTestUser(authFixture.memAuthenticator());
      await expect(page1.getByRole('button', { name: 'Encryption Mode' })).toBeVisible();
      await toggleCredentials(page1);
      const tableBody1 = page1.locator('table.credtable tbody');
      await expect(tableBody1.locator('tr')).toHaveCount(1);

      const page2 = await page1.context().newPage();
      await page2.goto('/');
      await expect(page2).toHaveURL(/\/$/);
      await expect(page2.getByRole('button', { name: 'Encryption Mode' })).toBeVisible();

      await toggleCredentials(page2);
      const tableBody2 = page2.locator('table.credtable tbody');
      await expect(tableBody2.locator('tr')).toHaveCount(1);

      await authFixture.addPasskey(testUser.userId, authFixture.memAuthenticator(), async () => {
         await page1.getByRole('button', { name: /New Passkey/ }).click();
      });

      await expect(tableBody1.locator('tr')).toHaveCount(2);
      await expect(tableBody2.locator('tr')).toHaveCount(2);
      await expectActiveServerSession(page2);
   });

   testWithAuth('deleted passkey from peer refreshes credentials view', async ({ authFixture }) => {
      const { page: page1 } = authFixture;
      test.setTimeout(60000);

      const testUser = await authFixture.createTestUser(authFixture.memAuthenticator());
      await expect(page1.getByRole('button', { name: 'Encryption Mode' })).toBeVisible();
      await toggleCredentials(page1);
      const tableBody1 = page1.locator('table.credtable tbody');
      await expect(tableBody1.locator('tr')).toHaveCount(1);

      await authFixture.addPasskey(testUser.userId, authFixture.memAuthenticator(), async () => {
         await page1.getByRole('button', { name: /New Passkey/ }).click();
      });
      await expect(tableBody1.locator('tr')).toHaveCount(2);

      const page2 = await page1.context().newPage();
      await page2.goto('/');
      await expect(page2).toHaveURL(/\/$/);
      await expect(page2.getByRole('button', { name: 'Encryption Mode' })).toBeVisible();

      await toggleCredentials(page2);
      const tableBody2 = page2.locator('table.credtable tbody');
      await expect(tableBody2.locator('tr')).toHaveCount(2);

      await deleteLastPasskey(page1);

      await expect(tableBody1.locator('tr')).toHaveCount(1);
      await expect(tableBody2.locator('tr')).toHaveCount(1);
      await expectActiveServerSession(page1);
      await expectActiveServerSession(page2);
   });

   testWithAuth('switch passkey within same user propagates to peer', async ({ authFixture }) => {
      const { page: page1 } = authFixture;
      test.setTimeout(75000);

      const auth1 = authFixture.memAuthenticator();
      const testUser = await authFixture.createTestUser(auth1);
      await expect(page1.getByRole('button', { name: 'Encryption Mode' })).toBeVisible();

      await toggleCredentials(page1);
      const auth2 = authFixture.memAuthenticator();
      await authFixture.addPasskey(testUser.userId, auth2, async () => {
         await page1.getByRole('button', { name: /New Passkey/ }).click();
      });
      await expect(page1.locator('table.credtable tbody').locator('tr')).toHaveCount(2);

      await page1.getByRole('button', { name: /Sign out/ }).click();
      await expect(page1.getByRole('heading', { name: /Quick Crypt Sign In/ })).toBeVisible();

      const page2 = await page1.context().newPage();
      await page2.goto('/');
      await expect(page2).toHaveURL(/\/$/);
      await expect(page2.getByRole('heading', { name: /Quick Crypt Sign In/ })).toBeVisible();

      // page2 signs in with the first passkey
      await authFixture.passkeyAuth(
         auth1,
         async () => {
            await page2.getByRole('button', { name: new RegExp(`Sign in as ${testUser.userName}`) }).click();
         },
         { page: page2 },
      );
      await expect(page2.getByRole('button', { name: 'Encryption Mode' })).toBeVisible();

      await toggleCredentials(page2);
      const page2Rows = page2.locator('table.credtable tbody tr');
      await expect(page2Rows).toHaveCount(2);
      const page2HighlightedIndex = async () =>
         page2.evaluate(() => {
            const rows = Array.from(document.querySelectorAll('table.credtable tbody tr'));
            return rows.findIndex((row) => row.querySelector('td.current-pk') !== null);
         });
      const firstHighlighted = await page2HighlightedIndex();
      expect(firstHighlighted).toBeGreaterThanOrEqual(0);

      // page1 signs in with the second passkey
      await authFixture.passkeyAuth(auth2, async () => {
         await page1.getByRole('button', { name: new RegExp(`Sign in as ${testUser.userName}`) }).click();
      });
      await expect(page1.getByRole('button', { name: 'Encryption Mode' })).toBeVisible();

      await expect.poll(page2HighlightedIndex).not.toBe(firstHighlighted);
      await expect(page2.getByRole('button', { name: 'Encryption Mode' })).toBeVisible();
      await expectActiveServerSession(page1, testUser.userName);
      await expectActiveServerSession(page2, testUser.userName);
   });

   testWithAuth('login as different user navigates peer sign-in dialog to /welcome', async ({ authFixture }) => {
      const { page: page1 } = authFixture;
      test.setTimeout(90000);

      const authA = authFixture.memAuthenticator();
      const _userA = await authFixture.createTestUser(authA);
      await expect(page1.getByRole('button', { name: 'Encryption Mode' })).toBeVisible();

      await toggleCredentials(page1);
      await page1.getByRole('button', { name: /Sign out/ }).click();
      await page1.getByRole('button', { name: /Sign in as a different user/ }).click();
      await expect(page1).toHaveURL(/\/welcome$/);

      const authB = authFixture.memAuthenticator();
      const userB = await authFixture.createTestUser(authB);
      await expect(page1.getByRole('button', { name: 'Encryption Mode' })).toBeVisible();

      await toggleCredentials(page1);
      await page1.getByRole('button', { name: /Sign out/ }).click();
      await page1.getByRole('button', { name: /Sign in as a different user/ }).click();
      await expect(page1).toHaveURL(/\/welcome$/);

      const page2 = await page1.context().newPage();
      await page2.goto('/welcome');
      await authFixture.passkeyAuth(
         authB,
         async () => {
            await page2.getByRole('button', { name: 'I have used Quick Crypt' }).click();
         },
         { page: page2 },
      );
      await expect(page2.getByRole('button', { name: 'Encryption Mode' })).toBeVisible();

      await toggleCredentials(page2);
      await page2.getByRole('button', { name: /Sign out/ }).click();
      await expect(page2.getByRole('button', { name: new RegExp(`Sign in as ${userB.userName}`) })).toBeVisible();

      await authFixture.passkeyAuth(authA, async () => {
         await page1.getByRole('button', { name: 'I have used Quick Crypt' }).click();
      });
      await expect(page1.getByRole('button', { name: 'Encryption Mode' })).toBeVisible();

      await expect(page2).toHaveURL(/\/welcome$/, { timeout: 15000 });
   });

   testWithAuth('peer at sign-in dialog ignores broadcasts from same user', async ({ authFixture }) => {
      const { page: page1 } = authFixture;
      test.setTimeout(60000);

      const authenticator = authFixture.memAuthenticator();
      const testUser = await authFixture.createTestUser(authenticator);
      await expect(page1.getByRole('button', { name: 'Encryption Mode' })).toBeVisible();

      const page2 = await page1.context().newPage();
      await page2.goto('/');
      await expect(page2).toHaveURL(/\/$/);
      await expect(page2.getByRole('button', { name: 'Encryption Mode' })).toBeVisible();

      // page1 signs out → page2 opens sign-in dialog.
      await toggleCredentials(page1);
      await page1.getByRole('button', { name: /Sign out/ }).click();
      await expect(page1.getByRole('heading', { name: /Quick Crypt Sign In/ })).toBeVisible();
      await expect(page2.getByRole('heading', { name: /Quick Crypt Sign In/ })).toBeVisible();

      // page1 signs back in → page2 at dialog should not react.
      await authFixture.passkeyAuth(authenticator, async () => {
         await page1.getByRole('button', { name: new RegExp(`Sign in as ${testUser.userName}`) }).click();
      });
      await expect(page1.getByRole('button', { name: 'Encryption Mode' })).toBeVisible();
      await page2.waitForTimeout(500);
      await expect(page2.getByRole('button', { name: new RegExp(`Sign in as ${testUser.userName}`) })).toBeVisible();

      // page1 signs out again → page2 still at dialog should not react.
      await toggleCredentials(page1);
      await page1.getByRole('button', { name: /Sign out/ }).click();
      await expect(page1.getByRole('heading', { name: /Quick Crypt Sign In/ })).toBeVisible();
      await page2.waitForTimeout(500);
      await expect(page2.getByRole('button', { name: new RegExp(`Sign in as ${testUser.userName}`) })).toBeVisible();
   });

   testWithAuth('sign out stops a sign in under way in another tab', async ({ authFixture }) => {
      const { page: page1 } = authFixture;
      test.setTimeout(60000);

      const authenticator = authFixture.memAuthenticator();
      const testUser = await authFixture.createTestUser(authenticator);
      const page2 = await page1.context().newPage();
      await page2.goto('/');
      await expect(page2.getByRole('button', { name: 'Encryption Mode' })).toBeVisible();

      const signInName = new RegExp(`Sign in as ${testUser.userName}`);
      const signIn1 = page1.getByRole('button', { name: signInName });
      const signIn2 = page2.getByRole('button', { name: signInName });

      await toggleCredentials(page1);
      await page1.getByRole('button', { name: /Sign out/ }).click();
      await expect(signIn2).toBeVisible();
      await authFixture.passkeyAuth(authenticator, () => signIn1.click(), { page: page1 });
      await expect(page1.getByRole('button', { name: 'Encryption Mode' })).toBeVisible();

      // page1 signs out after the server accepts page2's sign-in and before page2 gets the reply.
      await page2.route('**/v1/auth/verify', async (route) => {
         const response = await route.fetch();
         await toggleCredentials(page1);
         await page1.getByRole('button', { name: /Sign out/ }).click();
         await expect(signIn1).toBeVisible();
         await route.fulfill({ response });
      });
      await authFixture.passkeyAuth(authenticator, () => signIn2.click(), { page: page2 });
      await expect(page2.getByRole('progressbar')).toBeHidden();

      // The sign-in dialog can also cover a live session, so only a reload proves the session ended.
      await page2.reload();
      await expect(signIn2).toBeVisible();
   });

   testWithAuth('cold start with no live peer prompts for sign in', async ({ authFixture }) => {
      const { page: page1 } = authFixture;
      test.setTimeout(75000);

      await authFixture.createTestUser(authFixture.memAuthenticator());
      await expect(page1.getByRole('button', { name: 'Encryption Mode' })).toBeVisible();

      // Unload qcrypt from page1 so it stops responding on the broadcast channel
      await page1.goto('about:blank');

      const page2 = await page1.context().newPage();
      await page2.goto('/');
      await expect(page2).toHaveURL(/\/$/);

      await expect(page2.getByRole('heading', { name: /Quick Crypt Sign In/ })).toBeVisible();
   });
});
