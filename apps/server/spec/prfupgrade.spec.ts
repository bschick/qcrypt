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

import { describe, it, afterEach, expect } from 'vitest';
import type WebAuthnEmulator from 'nid-webauthn-emulator';
import * as api from '@qcrypt/api';
import { bytesToBase64, base64ToBytes, getRandom } from '@qcrypt/crypto';
import { createHandle } from '../../web/src/app/services/credentialtag';
import {
   addPasskey,
   createCredential,
   expectListedPasskeys,
   expectPasskeyDeleted,
   getIsolatedWebAuthnEmulator,
   getJson,
   postJson,
   postPasskeyVerify,
   putJson,
   prfDecrypt,
   prfEncrypt,
   readPrfOutput,
   registerTestUser,
   setSessionSigner,
   PRF_EXTENSION,
   RP_ORIGIN,
   type TestUser,
} from './common';
import { recover3Body, recoverAccount3, recoveryKeyBody } from './recovery.suite';

// The account a test created. user holds its current session, passkey and recovery secret, and
// credIds every passkey the account has.
type Account = { user: TestUser; credIds: string[] };

// A passkey created before tagging holds the user id text alone as its handle
type StartHandle = 'untagged' | 'tagged';

// An authenticator keeps one passkey per handle, so a new passkey on the reused authenticator
// replaces a starting passkey whose handle is the same
type NewAuthenticator = 'reused' | 'isolated';

// The running test's account, which afterEach deletes
let current: Account | undefined;

async function registerUpgradable(handle: StartHandle): Promise<Account> {
   const untagged = (userId: string) => bytesToBase64(new TextEncoder().encode(userId));
   const user = await registerTestUser(false, undefined, {
      latentPrf: true,
      handle: handle === 'tagged' ? createHandle : untagged,
   });
   current = { user, credIds: [user.credId] };
   return current;
}

// Deletes the first passkey last, because deleting an account's last passkey deletes the account
async function deleteAccount(account: Account): Promise<void> {
   const { user } = account;
   setSessionSigner(user.userId, user.userCred);
   for (const credId of [...account.credIds].reverse()) {
      await expectPasskeyDeleted(credId, user.csrf, user.cookie);
   }
}

function expectListed(account: Account, credIds: string[]) {
   return expectListedPasskeys('/v1/user', credIds, account.user.csrf, account.user.cookie);
}

async function replaceWords(account: Account): Promise<void> {
   const { user } = account;
   const secret = api.recoverySecret(getRandom(api.RECOVERYID_BYTES), user.userId);
   const res = await putJson(
      '/v1/recover3/key',
      await recoveryKeyBody(user, secret),
      { 'x-csrf-token': user.csrf },
      user.cookie,
   );
   expect(res.status).toBe(200);
   user.recoverySecret = secret;
}

function getUpgradeOptions(account: Account) {
   return getJson('/v1/prfupgrade/options', { 'x-csrf-token': account.user.csrf }, account.user.cookie);
}

// Creates the new passkey under the tagged handle, as the browser does, and returns the verify
// request that would register it
async function createPrfPasskey(
   account: Account,
   options: PublicKeyCredentialCreationOptionsJSON,
   authenticator: NewAuthenticator,
): Promise<{ body: api.PrfUpgradeVerifyRequest; emulator: WebAuthnEmulator; prfOutput: Uint8Array }> {
   const { user } = account;
   const userCred = base64ToBytes(user.userCred);
   const emulator = authenticator === 'reused' ? user.emulator : getIsolatedWebAuthnEmulator('hmac-secret-mc');
   const { attestation, prfOutput } = createCredential(
      emulator,
      { ...options, user: { ...options.user, id: createHandle(user.userId, userCred) } },
      true,
   );

   const recoveryTimestamp = String(Date.now());
   const body = api.makePrfUpgradeVerifyRequest(attestation as api.RegistrationFields, {
      challenge: options.challenge,
      passkeyUserCredEnc: await prfEncrypt(userCred.slice(0), prfOutput.slice(0), user.userId),
      recoveryUserCredEnc: await prfEncrypt(userCred.slice(0), user.recoverySecret.slice(0), user.userId),
      recoveryTimestamp,
      recoverySignature: api.createPrfUpgradeRecoveryProof(
         user.recoverySecret,
         user.userId,
         recoveryTimestamp,
         options.challenge,
         api.getUserCredPubKey(userCred),
      ),
   });
   return { body, emulator, prfOutput };
}

async function doPrfUpgrade(account: Account, authenticator: NewAuthenticator): Promise<void> {
   const optionsRes = await getUpgradeOptions(account);
   expect(optionsRes.status).toBe(200);

   const { body, emulator, prfOutput } = await createPrfPasskey(account, optionsRes.data, authenticator);
   const verifyRes = await postPasskeyVerify(
      account.user,
      body,
      account.user.csrf,
      account.user.cookie,
      '/v1/prfupgrade/verify',
   );
   expect(verifyRes.status).toBe(200);
   expect(verifyRes.data.prf).toBe(true);
   expect(verifyRes.data.pkId).toBe(body.id);
   expect(verifyRes.data.userCred).toBeUndefined();
   expect(verifyRes.cookie).toBeTruthy();

   account.user = {
      ...account.user,
      prf: true,
      credId: body.id,
      cookie: verifyRes.cookie,
      csrf: verifyRes.data.csrf,
      emulator,
      passkeyUserCredEnc: body.passkeyUserCredEnc,
      prfOutput,
   };
   account.credIds = [body.id];
}

// Sends the user id as the passkey's handle, as the browser does. credId selects the passkey,
// because sign-in options omit any passkey the server has deleted.
async function signIn(account: Account, emulator: WebAuthnEmulator, credId: string) {
   const { user } = account;
   const optsRes = await postJson('/v1/auth/options', { userId: user.userId }, {}, '');
   expect(optsRes.status).toBe(200);

   const assertion = emulator.getJSON(RP_ORIGIN, {
      ...optsRes.data,
      allowCredentials: [{ id: credId, type: 'public-key' }],
      challenge: optsRes.data.challenge,
      extensions: PRF_EXTENSION,
   });
   const verifyRes = await postJson(
      '/v1/auth/verify',
      { ...assertion, response: { ...assertion.response, userHandle: user.userId }, challenge: optsRes.data.challenge },
      {},
      '',
   );
   if (verifyRes.status === 200) {
      user.cookie = verifyRes.cookie;
      user.csrf = verifyRes.data.csrf;
   }
   return { verifyRes, prfOutput: readPrfOutput(assertion.clientExtensionResults) };
}

async function expectPrfSignIn(account: Account): Promise<void> {
   const { user } = account;
   const { verifyRes, prfOutput } = await signIn(account, user.emulator, user.credId);
   expect(verifyRes.status).toBe(200);
   expect(verifyRes.data.prf).toBe(true);
   expect(verifyRes.data.userCred).toBeUndefined();
   expect(prfOutput).not.toBeNull();

   const decrypted = await prfDecrypt(verifyRes.data.passkeyUserCredEnc, prfOutput!, user.userId);
   expect(bytesToBase64(decrypted)).toBe(user.userCred);
}

describe('PRF upgrade of a no-PRF account', () => {
   afterEach(async () => {
      if (current) {
         const account = current;
         current = undefined;
         await deleteAccount(account);
      }
      setSessionSigner(undefined);
   });

   describe.each([
      { handle: 'untagged', authenticator: 'reused' },
      { handle: 'untagged', authenticator: 'isolated' },
      { handle: 'tagged', authenticator: 'reused' },
      { handle: 'tagged', authenticator: 'isolated' },
   ] as const)('$handle starting passkey, $authenticator authenticator for the new passkey', (start) => {
      it('leaves only the new passkey, which signs in as PRF', async () => {
         const account = await registerUpgradable(start.handle);
         await replaceWords(account);
         await doPrfUpgrade(account, start.authenticator);
         await expectListed(account, [account.user.credId]);

         await expectPrfSignIn(account);
         await expectListed(account, [account.user.credId]);
      });

      it('the starting passkey can no longer sign in', async () => {
         const account = await registerUpgradable(start.handle);
         const { emulator, credId } = account.user;
         const before = await signIn(account, emulator, credId);
         expect(before.verifyRes.status).toBe(200);

         await replaceWords(account);
         await doPrfUpgrade(account, start.authenticator);
         if (start.handle === 'tagged' && start.authenticator === 'reused') {
            // The new passkey has the starting passkey's handle, so the authenticator holds only the new one
            await expect(signIn(account, emulator, credId)).rejects.toMatchObject({ name: 'NotAllowedError' });
         } else {
            const after = await signIn(account, emulator, credId);
            expect(after.verifyRes.status).toBe(401);
         }
      });
   });

   describe('tagged starting passkey, reused authenticator for the new passkey', () => {
      it('completes a restarted prf upgrade after the first is abandoned', async () => {
         const account = await registerUpgradable('tagged');
         const { emulator, credId } = account.user;
         await replaceWords(account);

         // The first upgrade's new passkey replaces the starting passkey on the authenticator. That
         // upgrade then ends without sending its verify.
         const firstOptions = await getUpgradeOptions(account);
         expect(firstOptions.status).toBe(200);
         await createPrfPasskey(account, firstOptions.data, 'reused');
         await expect(signIn(account, emulator, credId)).rejects.toMatchObject({ name: 'NotAllowedError' });

         // The restarted upgrade runs from scratch in the same session, with new options and another
         // new passkey
         await doPrfUpgrade(account, 'reused');
         await expectListed(account, [account.user.credId]);
         await expectPrfSignIn(account);
      });
   });

   describe('untagged starting passkey, reused authenticator for the new passkey', () => {
      it('refuses recover3 with the replaced recovery words and recovers as PRF with the new ones', async () => {
         const account = await registerUpgradable('untagged');
         const replacedSecret = account.user.recoverySecret;
         await replaceWords(account);
         await doPrfUpgrade(account, 'reused');

         const stale = await postJson('/v1/recover3', recover3Body(account.user, { secret: replacedSecret }), {}, '');
         expect(stale.status).toBe(401);

         await recoverAccount3(account.user, { keepSession: true });
         account.credIds = [account.user.credId];
         await expectListed(account, [account.user.credId]);
      });

      it('upgrades an account that holds the most passkeys allowed', async () => {
         const account = await registerUpgradable('untagged');
         const { user } = account;
         while (account.credIds.length < api.MAX_PASSKEYS) {
            account.credIds.push(await addPasskey(user, user.csrf, user.cookie));
         }
         const addOptions = await getJson('/v1/passkeys/options', { 'x-csrf-token': user.csrf }, user.cookie);
         expect(addOptions.status).toBe(400);

         await replaceWords(account);
         await doPrfUpgrade(account, 'reused');
         await expectListed(account, [account.user.credId]);
      });
   });
});
