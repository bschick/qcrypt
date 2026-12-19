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
import { USERCRED_ENC_MIN_BYTES } from '../src/consts';
import {
   addPasskey,
   createPrfUpgradePasskey,
   deleteAllPasskeys,
   expectListedPasskeys,
   getIsolatedWebAuthnEmulator,
   getJson,
   postJson,
   postPasskeyVerify,
   putJson,
   prfDecrypt,
   readPrfOutput,
   registerTestUser,
   setSessionSigner,
   PRF_EXTENSION,
   RP_ORIGIN,
   type PrfUpgradePasskey,
   type TestUser,
} from './common';
import { recover3Body, recoverAccount3, recoveryKeyBody } from './recovery.suite';

// The account a test created. user holds its current session, passkey and recovery secret.
type Account = { user: TestUser };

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
   current = { user };
   return current;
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

function postNewPasskeyVerify(account: Account, body: api.PrfUpgradeVerifyRequest) {
   return postPasskeyVerify(account.user, body, account.user.csrf, account.user.cookie, '/v1/prfupgrade/verify');
}

async function doPrfUpgrade(
   account: Account,
   { authenticator = 'reused', passkey }: { authenticator?: NewAuthenticator; passkey?: PrfUpgradePasskey } = {},
): Promise<void> {
   let newPasskey = passkey;
   if (!newPasskey) {
      const optionsRes = await getUpgradeOptions(account);
      expect(optionsRes.status).toBe(200);
      const recoveryPubKey = api.getRecoveryPubKey(account.user.recoverySecret);
      expect(optionsRes.data.recoveryKeyId).toBe(api.getRecoveryKeyId(recoveryPubKey));
      const emulator =
         authenticator === 'reused' ? account.user.emulator : getIsolatedWebAuthnEmulator('hmac-secret-mc');
      newPasskey = await createPrfUpgradePasskey(account.user, optionsRes.data, emulator);
   }

   const { body, emulator, prfOutput } = newPasskey;
   const res = await postNewPasskeyVerify(account, body);
   expect(res.status).toBe(200);
   expect(res.data.prf).toBe(true);
   expect(res.data.pkId).toBe(body.id);
   expect(res.data.userCred).toBeUndefined();
   expect(res.cookie).toBeTruthy();

   account.user = {
      ...account.user,
      prf: true,
      credId: body.id,
      cookie: res.cookie,
      csrf: res.data.csrf,
      emulator,
      passkeyUserCredEnc: body.passkeyUserCredEnc,
      prfOutput,
   };
}

// A "none" attestation has no signature, so the credential id in its authenticator data can be
// replaced with another of the same length
function withCredentialId(body: api.PrfUpgradeVerifyRequest, credId: string): api.PrfUpgradeVerifyRequest {
   const attestation = Buffer.from(base64ToBytes(body.response.attestationObject));
   const fromId = base64ToBytes(body.id);
   const toId = base64ToBytes(credId);
   expect(toId.length).toBe(fromId.length);

   const offset = attestation.indexOf(fromId);
   expect(offset).toBeGreaterThan(0);
   attestation.set(toId, offset);
   return {
      ...body,
      id: credId,
      rawId: credId,
      response: { ...body.response, attestationObject: bytesToBase64(attestation) },
   };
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
         await deleteAllPasskeys(account.user);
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
         await doPrfUpgrade(account, { authenticator: start.authenticator });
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
         await doPrfUpgrade(account, { authenticator: start.authenticator });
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
         await createPrfUpgradePasskey(account.user, firstOptions.data, emulator);
         await expect(signIn(account, emulator, credId)).rejects.toMatchObject({ name: 'NotAllowedError' });

         // The restarted upgrade runs from scratch in the same session, with new options and another
         // new passkey
         await doPrfUpgrade(account);
         await expectListed(account, [account.user.credId]);
         await expectPrfSignIn(account);
      });
   });

   describe('untagged starting passkey, reused authenticator for the new passkey', () => {
      it('refuses recover3 with the replaced recovery words and recovers as PRF with the new ones', async () => {
         const account = await registerUpgradable('untagged');
         const replacedSecret = account.user.recoverySecret;
         await replaceWords(account);
         await doPrfUpgrade(account);

         const stale = await postJson('/v1/recover3', recover3Body(account.user, { secret: replacedSecret }), {}, '');
         expect(stale.status).toBe(401);

         await recoverAccount3(account.user, { keepSession: true });
         await expectListed(account, [account.user.credId]);
      });

      it('upgrades an account that holds the most passkeys allowed', async () => {
         const account = await registerUpgradable('untagged');
         const { user } = account;
         for (let count = 1; count < api.MAX_PASSKEYS; count++) {
            await addPasskey(user, user.csrf, user.cookie);
         }
         const addOptions = await getJson('/v1/passkeys/options', { 'x-csrf-token': user.csrf }, user.cookie);
         expect(addOptions.status).toBe(400);

         await replaceWords(account);
         await doPrfUpgrade(account);
         await expectListed(account, [account.user.credId]);
      });
   });

   describe('rejections', () => {
      it('ends the earlier session and refuses another upgrade', async () => {
         const account = await registerUpgradable('untagged');
         await replaceWords(account);
         const optionsRes = await getUpgradeOptions(account);
         expect(optionsRes.status).toBe(200);
         const unsent = await createPrfUpgradePasskey(account.user, optionsRes.data, account.user.emulator);
         const { cookie, csrf } = account.user;
         await doPrfUpgrade(account);

         const earlier = await getJson('/v1/prfupgrade/options', { 'x-csrf-token': csrf }, cookie);
         expect(earlier.status).toBe(401);
         const options = await getUpgradeOptions(account);
         expect(options.status).toBe(400);
         const another = await postNewPasskeyVerify(account, unsent.body);
         expect(another.status).toBe(400);
         await expectListed(account, [account.user.credId]);
      });

      it('refuses the replaced recovery words or a bad ciphertext, and the challenge stays usable', async () => {
         const account = await registerUpgradable('untagged');
         const replacedSecret = account.user.recoverySecret;
         await replaceWords(account);
         const optionsRes = await getUpgradeOptions(account);
         expect(optionsRes.status).toBe(200);
         const passkey = await createPrfUpgradePasskey(account.user, optionsRes.data, account.user.emulator);
         const { body } = passkey;

         const replacedWordsProof = api.createPrfUpgradeRecoveryProof(
            replacedSecret,
            account.user.userId,
            body.recoveryTimestamp,
            body.challenge,
            api.getUserCredPubKey(base64ToBytes(account.user.userCred)),
         );
         const rejected = [
            { ...body, recoverySignature: replacedWordsProof },
            { ...body, passkeyUserCredEnc: 'not b64 $$$' },
            { ...body, recoveryUserCredEnc: bytesToBase64(getRandom(USERCRED_ENC_MIN_BYTES - 1)) },
         ];
         for (const bad of rejected) {
            const res = await postNewPasskeyVerify(account, bad);
            expect(res.status).toBe(400);
         }

         await doPrfUpgrade(account, { passkey });
      });

      it('refuses a challenge issued before the recovery words were replaced again', async () => {
         const account = await registerUpgradable('untagged');
         await replaceWords(account);
         const staleOptions = await getUpgradeOptions(account);
         expect(staleOptions.status).toBe(200);
         await replaceWords(account);
         const stalePasskey = await createPrfUpgradePasskey(account.user, staleOptions.data, account.user.emulator);
         const refused = await postNewPasskeyVerify(account, stalePasskey.body);
         expect(refused.status).toBe(400);

         const optionsRes = await getUpgradeOptions(account);
         expect(optionsRes.status).toBe(200);
         const passkey = await createPrfUpgradePasskey(account.user, optionsRes.data, account.user.emulator);
         await doPrfUpgrade(account, { passkey });
      });

      it('refuses a new passkey whose id equals one of the account passkeys, and leaves the account unchanged', async () => {
         const account = await registerUpgradable('untagged');
         await replaceWords(account);
         const firstOptions = await getUpgradeOptions(account);
         expect(firstOptions.status).toBe(200);
         const first = await createPrfUpgradePasskey(account.user, firstOptions.data, account.user.emulator);
         const duplicateBody = withCredentialId(first.body, account.user.credId);
         const refused = await postNewPasskeyVerify(account, duplicateBody);
         expect(refused.status).toBe(400);
         await expectListed(account, [account.user.credId]);

         const optionsRes = await getUpgradeOptions(account);
         expect(optionsRes.status).toBe(200);
         const passkey = await createPrfUpgradePasskey(account.user, optionsRes.data, account.user.emulator);
         const sameIdBody = withCredentialId(passkey.body, passkey.body.id);
         await doPrfUpgrade(account, { passkey: { ...passkey, body: sameIdBody } });
      });
   });
});
