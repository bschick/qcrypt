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

import { describe, it, beforeAll, afterAll, afterEach, expect } from 'vitest';
import * as api from '@qcrypt/api';
import { bytesToBase64, getRandom } from '@qcrypt/crypto';
import { USERCRED_BYTES } from '@qcrypt/crypto/consts';
import {
   getJson,
   postJson,
   patchJson,
   deleteJson,
   requestRaw,
   createPrfUpgradePasskey,
   deleteAllPasskeys,
   expectPasskeyDeleted,
   postPasskeyVerify,
   registerNewCredential,
   registerTestUser,
   setSessionSigner,
   type TestUser,
} from './common';

// Full fuzz is hundreds of live requests; gate it so normal runs stay quick.
const FULL_FUZZ = process.env.QC_FULL_FUZZ === 'true';

const badIds = [
   '',
   '<script>alert(0)</script>',
   '42ebNajPIp3leX4K4a0qND',
   0,
   ';24r(%',
   3423409,
   undefined,
   'null',
   '42ebNajPIp3l<seX4K4a0qND42ebNajPIp3leX4K4a0qND42ebNajPIp3leX4K4a0qND',
];
const badIdsSmall = ['', '42ebNajPIp3leX4K4a0qND', 0];
const badNames = ['', 123, null, 0, 'aaa2f3lkmflm2;342ebNajPIp3leX4K4a0qNDfm2;l3rm2;rm;1asdfaaaa'];
const badNamesSmall = ['', 0, 'aaa2f3lkmflm2;342ebNajPIp3leX4K4a0qNDfm2;l3rm2;rm;1asdfaaaa'];

function cartesianProduct(arrOfArr: any[][]): any[][] {
   if (!arrOfArr || arrOfArr.length === 0) {
      return [];
   }
   return arrOfArr.reduce(
      (acc, currentArray) => {
         const newAcc: any[][] = [];
         for (const accItem of acc) {
            for (const item of currentArray) {
               newAcc.push([...accItem, item]);
            }
         }
         return newAcc;
      },
      [[]] as any[][],
   );
}

// request() injects a valid proof and the content hash whenever a cookie is
// passed, so these helpers only need to assemble fuzzed paths and bodies.
async function fuzzGet(cookie: string, csrf: string, pathTemplate: string, pathValues: any[][]) {
   for (const sub of cartesianProduct(pathValues)) {
      let path = pathTemplate;
      for (let pos = 0; pos < sub.length; ++pos) {
         path = path.replace(`{${pos}}`, String(sub[pos]));
      }
      const res = await getJson(path, { 'x-csrf-token': csrf }, cookie);
      expect(res.status).toBeGreaterThanOrEqual(400);
   }
}

async function fuzzDelete(cookie: string, csrf: string, pathTemplate: string, pathValues: any[][]) {
   for (const sub of cartesianProduct(pathValues)) {
      let path = pathTemplate;
      for (let pos = 0; pos < sub.length; ++pos) {
         path = path.replace(`{${pos}}`, String(sub[pos]));
      }
      const res = await deleteJson(path, { 'x-csrf-token': csrf }, cookie);
      expect(res.status).toBeGreaterThanOrEqual(400);
   }
}

async function fuzzPatch(
   cookie: string,
   csrf: string,
   pathTemplate: string,
   pathValues: any[][],
   dataKey: string,
   dataValues: any[],
) {
   pathValues.push(dataValues);
   for (const sub of cartesianProduct(pathValues)) {
      let path = pathTemplate;
      let pos = 0;
      for (; pos < sub.length - 1; ++pos) {
         path = path.replace(`{${pos}}`, String(sub[pos]));
      }
      const data: Record<string, any> = {};
      data[dataKey] = sub[pos];
      const res = await patchJson(path, data, { 'x-csrf-token': csrf }, cookie);
      expect(res.status).toBeGreaterThanOrEqual(400);
   }
}

// Replacement values fill either URL {} positions or, when bodyKeys is given,
// body fields keyed by bodyKeys[].
async function fuzzPost(
   cookie: string,
   csrf: string,
   pathTemplate: string,
   replaceValues: any[][],
   bodyKeys?: string[],
) {
   for (const sub of cartesianProduct(replaceValues)) {
      let path = pathTemplate;
      const data: Record<string, any> = {};
      let pos = 0;
      if (bodyKeys) {
         for (; pos < sub.length; ++pos) {
            data[bodyKeys[pos]] = sub[pos];
         }
      } else {
         for (; pos < sub.length; ++pos) {
            path = path.replace(`{${pos}}`, String(sub[pos]));
         }
      }
      const res = await postJson(path, data, { 'x-csrf-token': csrf }, cookie);
      expect(res.status).toBeGreaterThanOrEqual(400);
   }
}

const challengeFuzzValues = FULL_FUZZ ? badIds : badIdsSmall;
const challengeFuzzTimeout = FULL_FUZZ ? 300000 : 120000;

// The server checks these fields before it consumes the challenge
const checkedBeforeChallenge = ['challenge', 'response', 'response.transports'];

// The server checks these fields only after it consumes the challenge
const checkedAfterChallenge = ['id', 'rawId', 'type', 'response.clientDataJSON', 'response.attestationObject'];

// Returns body with field set to value. A field inside response is named 'response.<key>'. An
// undefined value leaves the field out of the JSON.
function withField<T extends api.PasskeyVerifyRequest>(body: T, field: string, value: unknown): T {
   const key = field.replace(/^response\./, '');
   return key === field ? { ...body, [field]: value } : { ...body, response: { ...body.response, [key]: value } };
}

// Sends a new makeBody() request for each field and value, with the field set to the value. The
// proof signs the unchanged challenge. Any 500 fails, since the server sends 500 only for an
// uncaught exception. Each failure names its field and value, and the remaining requests still run.
async function fuzzChallengeRoute(
   user: TestUser,
   path: string,
   makeBody: () => Promise<api.PasskeyVerifyRequest>,
   fields: string[],
) {
   for (const field of fields) {
      for (const value of challengeFuzzValues) {
         const body = await makeBody();
         const fuzzed = withField(body, field, value);
         const res = await postPasskeyVerify(user, fuzzed, user.csrf, user.cookie, path, body.challenge);
         const label = `${path} ${field}=${JSON.stringify(value) ?? 'undefined'}`;
         expect.soft(res.status, label).toBeGreaterThanOrEqual(400);
         expect.soft(res.status, label).toBeLessThan(500);
      }
   }
}

async function smallFuzz(cookie: string, csrf: string, userId: string) {
   await fuzzPatch(cookie, csrf, `/v1/passkeys/{0}`, [[...badIdsSmall, userId]], 'description', badNamesSmall);

   await fuzzPost(cookie, csrf, `/v1/auth/verify`, [badNamesSmall], ['authenticator']);
}

async function fullFuzz(cookie: string, csrf: string, userId: string) {
   await fuzzPatch(cookie, csrf, `/v1/user`, [], 'userName', badNames);

   await fuzzPatch(cookie, csrf, `/v1/passkeys/{0}`, [[...badIds, userId]], 'description', badNames);

   await fuzzDelete(cookie, csrf, `/v1/passkeys/{0}`, [[...badIds, userId]]);

   let res = await deleteJson(`/v1/user`, { 'x-csrf-token': csrf }, cookie);
   expect(res.status).toBeGreaterThanOrEqual(400);
   res = await deleteJson(`/v1/user`, { 'x-csrf-token': csrf }, cookie);
   expect(res.status).toBe(404);

   await fuzzPost(cookie, csrf, `/v1/reg/verify`, [badNames], ['authenticator']);

   await fuzzPost(cookie, csrf, `/v1/auth/verify`, [badNames], ['authenticator']);

   // These handlers reject on the first bad field, so fuzzing all four at once
   // mostly re-tests the same early exit. Vary one field per call instead, and
   // keep the held fields well-formed so the varied one is what gets rejected.
   const heldTimestamp = String(Date.now());
   const heldNonce = Buffer.alloc(api.CHALLENGE_BYTES).toString('base64url');
   const heldSignature = Buffer.alloc(api.PROOF_SIG_BYTES).toString('base64url');
   const heldUserCred = Buffer.alloc(USERCRED_BYTES).toString('base64url');
   const recover3Keys = ['userId', 'timestamp', 'nonce', 'signature'];
   const confirmKeys = ['userId', 'challenge', 'timestamp', 'signature'];

   const recover3Held = [[userId], [heldTimestamp], [heldNonce], [heldSignature]];
   for (let field = 0; field < recover3Held.length; ++field) {
      const values = recover3Held.map((held, pos) => (pos === field ? badIdsSmall : held));
      await fuzzPost(cookie, csrf, `/v1/recover3/`, values, recover3Keys);
   }

   const confirmHeld = [[userId], [heldNonce], [heldTimestamp], [heldSignature]];
   for (let field = 0; field < confirmHeld.length; ++field) {
      const values = confirmHeld.map((held, pos) => (pos === field ? badIdsSmall : held));
      await fuzzPost(cookie, csrf, `/v1/recover/confirm`, values, confirmKeys);
   }

   const recoverHeld = [[userId], [heldUserCred]];
   const recoverKeys = ['userId', 'userCred'];
   for (let field = 0; field < recoverHeld.length; ++field) {
      const values = recoverHeld.map((held, pos) => (pos === field ? badIdsSmall : held));
      await fuzzPost(cookie, csrf, `/v1/recover`, values, recoverKeys);
   }

   // A signed-in user still has lastCredentialId, which is rejected before any
   // later field is read, so userId is the only one reachable here.
   await fuzzPost(cookie, csrf, `/v1/recover/verify`, [[...badIdsSmall, userId]], ['userId']);

   await fuzzGet(cookie, csrf, `/v1/{0}`, [['fl2i4bNajPIp3leX4K4a0qND', '']]);
}

describe('api fuzzing (authenticated)', () => {
   let userId: string;
   let cookie: string;
   let csrf: string;
   let credId: string;

   beforeAll(async () => {
      ({ userId, cookie, csrf, credId } = await registerTestUser());
   });

   afterAll(async () => {
      if (cookie && credId) {
         await expectPasskeyDeleted(credId, csrf, cookie);
      }
      setSessionSigner(undefined);
   });

   it('small fuzz', async () => {
      await smallFuzz(cookie, csrf, userId);
   }, 60000);

   it.skipIf(!FULL_FUZZ)(
      'full fuzz',
      async () => {
         await fullFuzz(cookie, csrf, userId);
      },
      180000,
   );

   it('returns 404 for HEAD and OPTIONS', async () => {
      const ok = await getJson('/v1/user', { 'x-csrf-token': csrf }, cookie);
      expect(ok.status).toBe(200);

      for (const method of ['HEAD', 'OPTIONS']) {
         const res = await requestRaw(method, '/v1/user');
         expect(res.status).toBe(404);
      }
   });

   it('rejects a JSON body that is not an object', async () => {
      const auth = { 'x-csrf-token': csrf };
      const ok = await patchJson(`/v1/passkeys/${credId}`, { description: 'valid description' }, auth, cookie);
      expect(ok.status).toBe(200);

      for (const json of ['null', '[]', '"text"']) {
         const patchUser = await requestRaw('PATCH', '/v1/user', json, auth, cookie);
         expect(patchUser.status).toBe(400);

         const proved = { ...auth, 'x-challenge-proof': 'signature,timestamp' };
         const addPasskey = await requestRaw('POST', '/v1/passkeys/verify', json, proved, cookie);
         expect(addPasskey.status).toBe(400);

         const prfUpgrade = await requestRaw('POST', '/v1/prfupgrade/verify', json, proved, cookie);
         expect(prfUpgrade.status).toBe(400);

         const authOptions = await requestRaw('POST', '/v1/auth/options', json);
         expect(authOptions.status).toBe(400);
      }
   });
});

describe('api fuzzing (unauthenticated)', () => {
   const fakeCsrf = 'xhBTx1eYZnHVx7GlS4PenA';
   const fakeUserId = '22eba19cIp4leXyK4a3qNB';

   it('small fuzz', async () => {
      await smallFuzz('', fakeCsrf, fakeUserId);
   }, 60000);

   it.skipIf(!FULL_FUZZ)(
      'full fuzz',
      async () => {
         await fullFuzz('', fakeCsrf, fakeUserId);
      },
      180000,
   );
});

describe('api fuzzing (challenge proof routes)', () => {
   let current: TestUser | undefined;

   afterEach(async () => {
      if (current) {
         const user = current;
         current = undefined;
         await deleteAllPasskeys(user);
      }
      setSessionSigner(undefined);
   });

   it(
      'rejects each malformed field of passkeys/verify',
      async () => {
         const user = await registerTestUser(true);
         current = user;
         const path = '/v1/passkeys/verify';
         const newPasskeyBody = async (challenge?: string) => {
            const optionsRes = await getJson('/v1/passkeys/options', { 'x-csrf-token': user.csrf }, user.cookie);
            expect(optionsRes.status).toBe(200);
            const options = { ...optionsRes.data, challenge: challenge ?? optionsRes.data.challenge };
            const { attestation, passkeyUserCredEnc } = await registerNewCredential(user, options);
            return api.makeAddVerifyRequest(attestation as api.RegistrationFields, {
               challenge: options.challenge,
               passkeyUserCredEnc,
            });
         };

         const valid = await newPasskeyBody();
         const added = await postPasskeyVerify(user, valid, user.csrf, user.cookie, path);
         expect(added.status).toBe(200);

         // The server never issued this challenge, so no request carrying it can add a passkey
         const unissued = await newPasskeyBody(bytesToBase64(getRandom(api.CHALLENGE_BYTES)));
         await fuzzChallengeRoute(user, path, async () => unissued, [...checkedBeforeChallenge, 'passkeyUserCredEnc']);
         await fuzzChallengeRoute(user, path, () => newPasskeyBody(), checkedAfterChallenge);
      },
      challengeFuzzTimeout,
   );

   it(
      'rejects each malformed path, method and field of the PRF upgrade',
      async () => {
         const user = await registerTestUser(false, undefined, { latentPrf: true });
         current = user;
         const auth = { 'x-csrf-token': user.csrf };
         const path = '/v1/prfupgrade/verify';
         const upgradeBody = async (challenge?: string) => {
            const optionsRes = await getJson('/v1/prfupgrade/options', auth, user.cookie);
            expect(optionsRes.status).toBe(200);
            const options = { ...optionsRes.data, challenge: challenge ?? optionsRes.data.challenge };
            const { body } = await createPrfUpgradePasskey(user, options, user.emulator);
            return body;
         };

         // The server never issued this challenge, so no request carrying it can complete the upgrade
         const unissued = await upgradeBody(bytesToBase64(getRandom(api.CHALLENGE_BYTES)));

         for (const method of ['POST', 'PUT', 'PATCH', 'DELETE']) {
            const res = await requestRaw(method, '/v1/prfupgrade/options', undefined, auth, user.cookie);
            expect(res.status).toBeGreaterThanOrEqual(400);
            expect(res.status).toBeLessThan(500);
         }
         for (const method of ['GET', 'PUT', 'PATCH', 'DELETE']) {
            const res = await requestRaw(method, path, undefined, auth, user.cookie);
            expect(res.status).toBeGreaterThanOrEqual(400);
            expect(res.status).toBeLessThan(500);
         }
         await fuzzGet(user.cookie, user.csrf, '/v1/prfupgrade/{0}', [challengeFuzzValues]);
         await fuzzGet(user.cookie, user.csrf, '/v1/prfupgrade/options/{0}', [challengeFuzzValues]);

         const upgradeFields = ['passkeyUserCredEnc', 'recoveryUserCredEnc', 'recoveryTimestamp', 'recoverySignature'];
         await fuzzChallengeRoute(user, path, async () => unissued, [...checkedBeforeChallenge, ...upgradeFields]);
         await fuzzChallengeRoute(user, path, () => upgradeBody(), checkedAfterChallenge);

         // An upgraded account cannot upgrade again, so the valid request comes last
         const valid = await upgradeBody();
         const upgraded = await postPasskeyVerify(user, valid, user.csrf, user.cookie, path);
         expect(upgraded.status).toBe(200);
         expect(upgraded.data.prf).toBe(true);
         current = { ...user, credId: valid.id, cookie: upgraded.cookie, csrf: upgraded.data.csrf };
      },
      challengeFuzzTimeout,
   );
});
