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

import { describe, it, beforeAll, afterAll, expect } from 'vitest';
import * as api from '@qcrypt/api';
import WebAuthnEmulator from 'nid-webauthn-emulator';
import {
   addPasskey,
   registerTestUser,
   registerNewCredential,
   deleteJson,
   expectPasskeyDeleted,
   expectListedPasskeys,
   getJson,
   getIsolatedWebAuthnEmulator,
   makeChallengeProofHeaders,
   makeNonceProofHeaders,
   patchJson,
   postJson,
   postPasskeyVerify,
   setSessionSigner,
   RP_ORIGIN,
   type TestUser,
} from './common';
import { PROOF_SKEW_MS } from '../src/consts';
import jwtPkg from 'jsonwebtoken';
import { randomBytes } from 'node:crypto';
import { isoBase64URL, isoCBOR } from '@simplewebauthn/server/helpers';

// Requests an auth challenge and posts an assertion for it. Returns the assertion that was sent so
// a caller can replay it.
async function postAuthVerify(
   emulator: WebAuthnEmulator,
   optionsBody: Record<string, unknown>,
   cookie: string,
): Promise<{ res: Awaited<ReturnType<typeof postJson>>; body: Record<string, unknown> }> {
   const optsRes = await postJson(`/v1/auth/options`, optionsBody, {}, '');
   expect(optsRes.status).toBe(200);

   const assertion = emulator.getJSON(RP_ORIGIN, { ...optsRes.data, challenge: optsRes.data.challenge });
   const body = { ...assertion, challenge: optsRes.data.challenge };
   const res = await postJson(`/v1/auth/verify`, body, {}, cookie);
   return { res, body };
}

// This function adds unused padding to an attestation object to artificially inflate the size of a
// registration, to support testing of the server's attestation length limit.
function withExtensionPadding(attestationObject: string, padBytes: number): string {
   const decoded = isoCBOR.decodeFirst<Map<string, unknown>>(isoBase64URL.toBuffer(attestationObject));
   expect(decoded.get('fmt')).toBe('none');
   const authData = decoded.get('authData') as Uint8Array;

   // The extensions map follows the public key, which starts after the 2-byte credential id length at
   // offset 53. A PRF passkey's authenticator data already has an extensions map, so the padding joins it.
   const keyStart = 55 + ((authData[53] << 8) | authData[54]);
   const extStart = keyStart + isoCBOR.encode(isoCBOR.decodeFirst(authData.slice(keyStart))).byteLength;
   const extensions =
      authData[32] & 0x80 ? isoCBOR.decodeFirst<Map<string, unknown>>(authData.slice(extStart)) : new Map();
   extensions.set('pad', new Uint8Array(padBytes));
   const encoded = isoCBOR.encode(extensions as Parameters<typeof isoCBOR.encode>[0]);

   const padded = new Uint8Array(extStart + encoded.byteLength);
   padded.set(authData.slice(0, extStart));
   padded[32] |= 0x80;
   padded.set(encoded, extStart);
   decoded.set('authData', padded);
   return isoBase64URL.fromBuffer(isoCBOR.encode(decoded as Parameters<typeof isoCBOR.encode>[0]));
}

// The full authorized-API contract, run against a PRF or a no-PRF account. Only the parts that
// legitimately differ by mode (the add-passkey ciphertext) branch, via registerNewCredential.
export function coreSuite(prf: boolean): void {
   const label = prf ? 'PRF' : 'no-PRF';

   describe(`QuickCrypt WebAuthn Full API Suite (${label})`, () => {
      // Shared state
      // Labelled rather than derived: usernames are capped at UNAME_MAX_LEN (31) and one test
      // appends "_upd", so this one needs the room.
      let testUser: string;
      let user: TestUser;
      let userId: string;
      let credId: string; // pkId
      let sessCookie: string = '';
      let csrfToken: string = '';
      let userCred: string;
      let emulator: WebAuthnEmulator;

      beforeAll(async () => {
         user = await registerTestUser(prf, 'core');
         ({ userId, userName: testUser, userCred, cookie: sessCookie, csrf: csrfToken, credId, emulator } = user);
      });

      describe('User & Session Management', () => {
         it('should fetch current session details', async () => {
            const res = await expectListedPasskeys('/v1/session', [credId], csrfToken, sessCookie);
            expect(res.data.verified).toBe(true);
            expect(res.data.userId).toBe(userId);
            expect(res.data.userName).toBe(testUser);
            expect(res.data.csrf).toBeDefined();
            expect(res.data.userCred).toBeUndefined();
            // Update CSRF in case it rotated (though usually static per session)
            if (res.data.csrf) {
               csrfToken = res.data.csrf;
            }
         });

         it('should fetch user info', async () => {
            const res = await getJson(`/v1/user`, { 'x-csrf-token': csrfToken }, sessCookie);
            expect(res.status).toBe(200);
            expect(res.data.userName).toBe(testUser);
         });

         it('should update username (PATCH)', async () => {
            const newName = `${testUser}_upd`;
            let res = await patchJson(`/v1/user`, { userName: newName }, { 'x-csrf-token': csrfToken }, sessCookie);
            expect(res.status).toBe(200);
            expect(res.data.userName).toBe(newName);

            // put it back
            res = await patchJson(`/v1/user`, { userName: testUser }, { 'x-csrf-token': csrfToken }, sessCookie);
            expect(res.status).toBe(200);
            expect(res.data.userName).toBe(testUser);
         });

         it('should sanitize and bound username on PATCH', async () => {
            // Markup is stripped, leaving the text content
            let res = await patchJson(
               `/v1/user`,
               { userName: '<script>all</script> good' },
               { 'x-csrf-token': csrfToken },
               sessCookie,
            );
            expect(res.status).toBe(200);
            expect(res.data.userName).toBe('all good');

            // Over-length name is rejected
            res = await patchJson(
               `/v1/user`,
               { userName: 'as0df9ufwefowifljop20w934fsldfklsdjflasdfkasoifjw0f9jw9f' },
               { 'x-csrf-token': csrfToken },
               sessCookie,
            );
            expect(res.status).toBe(400);

            res = await patchJson(`/v1/user`, { userName: testUser }, { 'x-csrf-token': csrfToken }, sessCookie);
            expect(res.status).toBe(200);
            expect(res.data.userName).toBe(testUser);
         });

         it('should sanitize and validate passkey description on PATCH', async () => {
            // Markup is stripped from the description
            let res = await patchJson(
               `/v1/passkeys/${credId}`,
               { description: '567345 <b>5 > <a a' },
               { 'x-csrf-token': csrfToken },
               sessCookie,
            );
            expect(res.status).toBe(200);
            expect(res.data.authenticators[0].description).toBe('567345 5');

            // Non-string description is rejected
            res = await patchJson(
               `/v1/passkeys/${credId}`,
               { description: 5673455 },
               { 'x-csrf-token': csrfToken },
               sessCookie,
            );
            expect(res.status).toBe(400);
         });

         it('should add and remove passkey', async () => {
            // Get passkey registration options
            const optsRes = await getJson(`/v1/passkeys/options`, { 'x-csrf-token': csrfToken }, sessCookie);
            expect(optsRes.status).toBe(200);

            const { attestation, passkeyUserCredEnc } = await registerNewCredential(user, optsRes.data);

            // Verify passkey *with wrong userId* (it should just be ignored)
            const verifyBody: Record<string, any> = {
               ...attestation,
               userId: 'De9RClwTFhA6aChuBzDK2g',
               challenge: optsRes.data.challenge,
            };
            if (passkeyUserCredEnc) {
               verifyBody.passkeyUserCredEnc = passkeyUserCredEnc;
            }
            const verifyRes = await postPasskeyVerify(
               user,
               verifyBody as { challenge: string },
               csrfToken,
               sessCookie,
               `/v1/passkeys/verify?usercred=true`, // old flag that should be ignored
            );

            expect(verifyRes.status).toBe(200);
            expect(verifyRes.data.verified).toBe(true);
            expect(verifyRes.data.userId).toBe(userId);

            // An add does not re-login, so the response carries neither userCred nor its ciphertext.
            expect(verifyRes.data.userCred).toBeUndefined();
            expect(verifyRes.data.passkeyUserCredEnc).toBeUndefined();

            const delRes = await deleteJson(
               `/v1/passkeys/${attestation.id}`,
               { 'x-csrf-token': csrfToken },
               sessCookie,
            );
            expect(delRes.status).toBe(200);
         });

         it("should reject a passkey add with another account's challenge", async () => {
            const other = await registerTestUser(prf);
            try {
               const otherOpts = await getJson('/v1/passkeys/options', { 'x-csrf-token': other.csrf }, other.cookie);
               expect(otherOpts.status).toBe(200);

               setSessionSigner(userId, userCred);
               const stolen = await registerNewCredential(user, otherOpts.data);
               const stolenRes = await postPasskeyVerify(
                  user,
                  api.makeAddVerifyRequest(stolen.attestation as api.RegistrationFields, {
                     challenge: otherOpts.data.challenge,
                     passkeyUserCredEnc: stolen.passkeyUserCredEnc,
                  }),
                  csrfToken,
                  sessCookie,
               );
               expect(stolenRes.status).toBe(400);

               // The rejection left the challenge unused, so the account it was issued to can still use it
               setSessionSigner(other.userId, other.userCred);
               const added = await registerNewCredential(other, otherOpts.data);
               const addedRes = await postPasskeyVerify(
                  other,
                  api.makeAddVerifyRequest(added.attestation as api.RegistrationFields, {
                     challenge: otherOpts.data.challenge,
                     passkeyUserCredEnc: added.passkeyUserCredEnc,
                  }),
                  other.csrf,
                  other.cookie,
               );
               expect(addedRes.status).toBe(200);
               await expectPasskeyDeleted(added.attestation.id, other.csrf, other.cookie);
            } finally {
               setSessionSigner(other.userId, other.userCred);
               await expectPasskeyDeleted(other.credId, other.csrf, other.cookie);
               setSessionSigner(userId, userCred);
            }
         });

         it('should refuse a passkey add whose attestation is oversized', async () => {
            const optsRes = await getJson('/v1/passkeys/options', { 'x-csrf-token': csrfToken }, sessCookie);
            expect(optsRes.status).toBe(200);
            const { attestation, passkeyUserCredEnc } = await registerNewCredential(user, optsRes.data);
            const fields = { challenge: optsRes.data.challenge, passkeyUserCredEnc };

            const padded = {
               ...attestation,
               response: {
                  ...attestation.response,
                  attestationObject: withExtensionPadding(attestation.response.attestationObject, 16384),
               },
            };
            const paddedRes = await postPasskeyVerify(
               user,
               api.makeAddVerifyRequest(padded as api.RegistrationFields, fields),
               csrfToken,
               sessCookie,
            );
            expect(paddedRes.status).toBe(400);
            await expectListedPasskeys('/v1/user', [credId], csrfToken, sessCookie);

            // The rejection left the challenge unused, so the same registration without padding succeeds
            const addedRes = await postPasskeyVerify(
               user,
               api.makeAddVerifyRequest(attestation as api.RegistrationFields, fields),
               csrfToken,
               sessCookie,
            );
            expect(addedRes.status).toBe(200);
            await expectPasskeyDeleted(attestation.id, csrfToken, sessCookie);
         });

         async function prepareAdd(): Promise<{ credId: string; body: api.AddVerifyRequest }> {
            const optsRes = await getJson('/v1/passkeys/options', { 'x-csrf-token': csrfToken }, sessCookie);
            expect(optsRes.status).toBe(200);
            const { attestation, passkeyUserCredEnc } = await registerNewCredential(user, optsRes.data);
            const body = api.makeAddVerifyRequest(attestation as api.RegistrationFields, {
               challenge: optsRes.data.challenge,
               passkeyUserCredEnc,
            });
            return { credId: attestation.id, body };
         }

         // The valid request at the end shows that none of the rejected ones used up the challenge
         it('should reject a passkey add without a valid challenge proof', async () => {
            const { credId, body } = await prepareAdd();
            const post = (headers: Record<string, string>) =>
               postJson('/v1/passkeys/verify', body, { 'x-csrf-token': csrfToken, ...headers }, sessCookie);

            const otherKey = makeChallengeProofHeaders(
               '/v1/passkeys/verify',
               body,
               randomBytes(32),
               userId,
               body.challenge,
            );
            expect((await post(otherKey)).status).toBe(401);

            const otherChallenge = makeChallengeProofHeaders(
               '/v1/passkeys/verify',
               body,
               Buffer.from(userCred, 'base64url'),
               userId,
               randomBytes(api.CHALLENGE_BYTES).toString('base64url'),
            );
            expect((await post(otherChallenge)).status).toBe(401);

            const stale = makeChallengeProofHeaders(
               '/v1/passkeys/verify',
               body,
               Buffer.from(userCred, 'base64url'),
               userId,
               body.challenge,
               { timestampMs: String(Date.now() - 2 * PROOF_SKEW_MS) },
            );
            expect((await post(stale)).status).toBe(401);

            const signed = makeChallengeProofHeaders(
               '/v1/passkeys/verify',
               body,
               Buffer.from(userCred, 'base64url'),
               userId,
               body.challenge,
            );
            const changed = {
               ...body,
               response: { ...body.response, transports: [...(body.response.transports ?? []), 'hybrid'] },
            };
            const changedRes = await postJson(
               '/v1/passkeys/verify',
               changed,
               { 'x-csrf-token': csrfToken, ...signed },
               sessCookie,
            );
            expect(changedRes.status).toBe(401);

            expect((await post({})).status).toBe(401);

            const nonceProof = await makeNonceProofHeaders(
               'POST',
               '/v1/passkeys/verify',
               Buffer.from(JSON.stringify(body), 'utf8'),
               userCred,
               userId,
            );
            expect((await post(nonceProof)).status).toBe(400);

            const good = await postPasskeyVerify(user, body, csrfToken, sessCookie);
            expect(good.status).toBe(200);
            await expectPasskeyDeleted(credId, csrfToken, sessCookie);
         });

         it('should 404 fetching an unknown user', async () => {
            let res = await getJson(`/v1/user`, { 'x-csrf-token': csrfToken }, sessCookie);
            expect(res.status).toBe(200);

            res = await getJson(`/v1/users/42ebNajPIp3leX4K4a0qND`, { 'x-csrf-token': csrfToken }, sessCookie);
            expect(res.status).toBe(404);
         });

         it('should reject deleting an unknown passkey from an account with one passkey', async () => {
            let res = await getJson(`/v1/user`, { 'x-csrf-token': csrfToken }, sessCookie);
            expect(res.status).toBe(200);

            res = await deleteJson(`/v1/passkeys/nfVho8Z8p3oEpOl8yvbh40`, { 'x-csrf-token': csrfToken }, sessCookie);
            expect(res.status).toBe(400);
         });

         it('should reject deleting an unknown passkey from an account with more than one passkey', async () => {
            const other = await registerTestUser(prf);
            let secondId = '';
            try {
               secondId = await addPasskey(other, other.csrf, other.cookie);
               const res = await deleteJson(
                  `/v1/passkeys/nfVho8Z8p3oEpOl8yvbh40`,
                  { 'x-csrf-token': other.csrf },
                  other.cookie,
               );
               expect(res.status).toBe(400);
               await expectListedPasskeys('/v1/user', [other.credId, secondId], other.csrf, other.cookie);
            } finally {
               setSessionSigner(other.userId, other.userCred);
               if (secondId) {
                  await expectPasskeyDeleted(secondId, other.csrf, other.cookie);
               }
               await expectPasskeyDeleted(other.credId, other.csrf, other.cookie);
               setSessionSigner(userId, userCred);
            }
         });

         it('should list only the remaining passkeys after deleting one', async () => {
            const other = await registerTestUser(prf);
            try {
               const secondId = await addPasskey(other, other.csrf, other.cookie);
               const res = await deleteJson(`/v1/passkeys/${secondId}`, { 'x-csrf-token': other.csrf }, other.cookie);
               expect(res.status).toBe(200);
               const listed = res.data.authenticators.map((auth: api.AuthenticatorInfoResponse) => auth.credentialId);
               expect(listed).toEqual([other.credId]);
            } finally {
               setSessionSigner(other.userId, other.userCred);
               await expectPasskeyDeleted(other.credId, other.csrf, other.cookie);
               setSessionSigner(userId, userCred);
            }
         });

         it('should refuse a delete that expects the last passkey while another remains', async () => {
            const other = await registerTestUser(prf);
            const headers = { 'x-csrf-token': other.csrf };
            let secondId = '';
            try {
               secondId = await addPasskey(other, other.csrf, other.cookie);
               await expectListedPasskeys('/v1/user', [other.credId, secondId], other.csrf, other.cookie);

               let res = await deleteJson(`/v1/passkeys/${secondId}?last=1`, headers, other.cookie);
               expect(res.status).toBe(400);

               res = await deleteJson(`/v1/passkeys/${secondId}?last=true`, headers, other.cookie);
               expect(res.status).toBe(409);
               await expectListedPasskeys('/v1/user', [other.credId, secondId], other.csrf, other.cookie);

               res = await deleteJson(`/v1/passkeys/${secondId}?last=false`, headers, other.cookie);
               expect(res.status).toBe(200);
               secondId = '';
               await expectListedPasskeys('/v1/user', [other.credId], other.csrf, other.cookie);
            } finally {
               setSessionSigner(other.userId, other.userCred);
               if (secondId) {
                  await expectPasskeyDeleted(secondId, other.csrf, other.cookie);
               }
               await expectPasskeyDeleted(other.credId, other.csrf, other.cookie);
               setSessionSigner(userId, userCred);
            }
         });

         it('should refuse a delete that expects another passkey to remain when it is the last', async () => {
            const other = await registerTestUser(prf);
            const headers = { 'x-csrf-token': other.csrf };
            let accountDeleted = false;
            try {
               await expectListedPasskeys('/v1/user', [other.credId], other.csrf, other.cookie);

               let res = await deleteJson(`/v1/passkeys/${other.credId}?last=false`, headers, other.cookie);
               expect(res.status).toBe(409);
               await expectListedPasskeys('/v1/user', [other.credId], other.csrf, other.cookie);

               res = await deleteJson(`/v1/passkeys/${other.credId}?last=true`, headers, other.cookie);
               expect(res.status).toBe(200);
               expect(res.data.verified).toBe(false);
               accountDeleted = true;
            } finally {
               if (!accountDeleted) {
                  setSessionSigner(other.userId, other.userCred);
                  await expectPasskeyDeleted(other.credId, other.csrf, other.cookie);
               }
               setSessionSigner(userId, userCred);
            }
         });

         it('should reject patching an unknown passkey', async () => {
            let res = await patchJson(
               `/v1/passkeys/${credId}`,
               { description: 'valid description' },
               { 'x-csrf-token': csrfToken },
               sessCookie,
            );
            expect(res.status).toBe(200);

            res = await patchJson(
               `/v1/passkeys/nfVho8Z8p3oEpOl8yvbh40`,
               { description: 'ignored' },
               { 'x-csrf-token': csrfToken },
               sessCookie,
            );
            expect(res.status).toBe(400);
         });

         it('should 404 fetching session for an unknown user', async () => {
            let res = await getJson(`/v1/session`, { 'x-csrf-token': csrfToken }, sessCookie);
            expect(res.status).toBe(200);

            res = await getJson(`/v1/users/42ebNajPIp3leX4K4a0qND/session`, { 'x-csrf-token': csrfToken }, sessCookie);
            expect(res.status).toBe(404);
         });

         it('should 404 deleting session for an unknown user', async () => {
            let res = await getJson(`/v1/session`, { 'x-csrf-token': csrfToken }, sessCookie);
            expect(res.status).toBe(200);

            res = await deleteJson(
               `/v1/users/42ebNajPIp3leX4K4a0qND/session`,
               { 'x-csrf-token': csrfToken },
               sessCookie,
            );
            expect(res.status).toBe(404);
         });
      });

      describe('Logout & Re-Login', () => {
         it('should logout (DELETE session)', async () => {
            let res = await deleteJson(`/v1/session`, { 'x-csrf-token': csrfToken }, sessCookie);
            expect(res.status).toBe(200);
            // Every authorized operation with the now-stale cookie is rejected.

            res = await patchJson(
               `/v1/passkeys/${credId}`,
               { description: 'after logout' },
               { 'x-csrf-token': csrfToken },
               sessCookie,
            );
            expect(res.status).toBe(401);

            res = await patchJson(`/v1/user`, { userName: testUser }, { 'x-csrf-token': csrfToken }, sessCookie);
            expect(res.status).toBe(401);

            res = await deleteJson(`/v1/session`, { 'x-csrf-token': csrfToken }, sessCookie);
            expect(res.status).toBe(401);

            res = await getJson(`/v1/session`, { 'x-csrf-token': csrfToken }, sessCookie);
            expect(res.status).toBe(401);

            res = await getJson(
               `/v1/user`,
               { 'x-csrf-token': csrfToken },
               sessCookie, // Sending old cookie
            );

            sessCookie = '';
            expect(res.status).toBe(401); // Expect Unauthorized

            res = await getJson(
               `/v1/user`,
               { 'x-csrf-token': csrfToken },
               sessCookie, // no cookie
            );
            expect(res.status).toBe(401); // Expect Unauthorized

            // Sign a fresh challenge and verify
            const { res: verifyRes } = await postAuthVerify(emulator, { userId }, sessCookie);

            expect(verifyRes.status).toBe(200);
            expect(verifyRes.data.verified).toBe(true);
            expect(verifyRes.cookie).toBeTruthy();
            expect(verifyRes.data.userId).toBe(userId);

            // Restore session state
            sessCookie = verifyRes.cookie;
            csrfToken = verifyRes.data.csrf;

            // The restored session works for a subsequent authorized read.
            const restored = await expectListedPasskeys('/v1/user', [credId], csrfToken, sessCookie);
            expect(restored.data.verified).toBeTruthy();
            expect(restored.data.userName).toBe(testUser);
            expect(restored.data.userId).toBe(userId);
         });

         it('should login without userId in options', async () => {
            let res = await deleteJson(`/v1/session`, { 'x-csrf-token': csrfToken }, sessCookie);
            expect(res.status).toBe(200);
            // Cookie should be invalidated/expired now

            res = await getJson(
               `/v1/user`,
               { 'x-csrf-token': csrfToken },
               sessCookie, // Sending old cookie
            );

            expect(res.status).toBe(401); // Expect Unauthorized

            // Options carry no userId, exercising the discoverable credential flow
            const { res: verifyRes } = await postAuthVerify(emulator, {}, sessCookie);

            expect(verifyRes.status).toBe(200);
            expect(verifyRes.data.verified).toBe(true);
            expect(verifyRes.cookie).toBeTruthy();
            expect(verifyRes.data.userId).toBe(userId);

            // Restore session state
            sessCookie = verifyRes.cookie;
            csrfToken = verifyRes.data.csrf;
         });

         it('passkey creation and immediate sign in succeed', async () => {
            const optsRes = await getJson(`/v1/passkeys/options`, { 'x-csrf-token': csrfToken }, sessCookie);
            expect(optsRes.status).toBe(200);

            const addedEmulator = getIsolatedWebAuthnEmulator(prf ? 'hmac-secret-mc' : 'none');
            const { attestation, passkeyUserCredEnc } = await registerNewCredential(user, optsRes.data, addedEmulator);
            const addBody = api.makeAddVerifyRequest(attestation as api.RegistrationFields, {
               challenge: optsRes.data.challenge,
               passkeyUserCredEnc,
            });
            const addRes = await postPasskeyVerify(user, addBody, csrfToken, sessCookie);
            expect(addRes.status).toBe(200);

            try {
               const { res: verifyRes } = await postAuthVerify(addedEmulator, { userId }, '');
               expect(verifyRes.status).toBe(200);
               expect(verifyRes.data.pkId).toBe(attestation.id);
               const listed = verifyRes.data.authenticators.map(
                  (auth: api.AuthenticatorInfoResponse) => auth.credentialId,
               );
               expect(listed.sort()).toEqual([credId, attestation.id].sort());
               if (prf) {
                  expect(verifyRes.data.passkeyUserCredEnc).toBe(passkeyUserCredEnc);
               } else {
                  expect(verifyRes.data.userCred).toBe(user.userCred);
               }

               const userRes = await getJson(`/v1/user`, { 'x-csrf-token': verifyRes.data.csrf }, verifyRes.cookie);
               expect(userRes.status).toBe(200);
            } finally {
               // Deleting the passkey a session signed in with ends that session, so sign back in with the
               // original passkey before removing the added one
               const { res: restoreRes } = await postAuthVerify(emulator, { userId }, '');
               expect(restoreRes.status).toBe(200);
               sessCookie = restoreRes.cookie;
               csrfToken = restoreRes.data.csrf;
               await expectPasskeyDeleted(attestation.id, csrfToken, sessCookie);
            }
         });
      });

      describe('Negative Tests', () => {
         it('should reject update user without cookie', async () => {
            let res = await getJson(`/v1/user`, { 'x-csrf-token': csrfToken }, sessCookie);
            expect(res.status).toBe(200);

            res = await patchJson(
               `/v1/user`,
               { userName: 'hacker' },
               { 'x-csrf-token': csrfToken },
               '', // No cookies
            );
            expect(res.status).toBeGreaterThanOrEqual(401);
         });

         it('should reject update user without csrf', async () => {
            let res = await getJson(`/v1/user`, { 'x-csrf-token': csrfToken }, sessCookie);
            expect(res.status).toBe(200);

            res = await patchJson(
               `/v1/user`,
               { userName: 'hacker' },
               {}, // No csrf
               sessCookie,
            );
            expect(res.status).toBeGreaterThanOrEqual(401);
         });

         it('should reject manipulated cookie', async () => {
            let res = await getJson(`/v1/user`, { 'x-csrf-token': csrfToken }, sessCookie);
            expect(res.status).toBe(200);

            const offset = 34;
            const badCookie =
               sessCookie.substring(0, offset) +
               (sessCookie[offset] === 'a' ? 'b' : 'a') +
               sessCookie.substring(offset + 1);

            res = await deleteJson(`/v1/passkeys/${credId}`, { 'x-csrf-token': csrfToken }, badCookie);

            expect(res.status).toEqual(401);
         });

         it('should reject resigned cookie', async () => {
            let res = await getJson(`/v1/user`, { 'x-csrf-token': csrfToken }, sessCookie);
            expect(res.status).toBe(200);

            const match = /^__Host-JWT=(.+)$/.exec(sessCookie);

            expect(match).toBeDefined();
            expect(match![1]).toBeDefined();
            const oldToken = match![1];

            const jwtPayload = jwtPkg.decode(oldToken, {
               json: true,
               complete: false,
            });
            expect(jwtPayload).toBeDefined();

            const newPayload = {
               pkId: jwtPayload!.pkId,
               userId: jwtPayload!.userId,
            };
            const jwtKey = randomBytes(32);
            const expiresIn = api.SESSION_TIMEOUT_SEC;

            const newToken = jwtPkg.sign(newPayload, jwtKey, {
               algorithm: 'HS512',
               expiresIn,
               issuer: 'quickcrypt',
            });

            const badCookie = `__Host-JWT=${newToken}`;

            res = await deleteJson(`/v1/passkeys/${credId}`, { 'x-csrf-token': csrfToken }, badCookie);

            expect(res.status).toEqual(401);
         });

         it('should reject a cookie signed with a forged algorithm', async () => {
            let res = await getJson(`/v1/user`, { 'x-csrf-token': csrfToken }, sessCookie);
            expect(res.status).toBe(200);

            const forged = { userId };

            // Verification pins HS512, so neither an unsigned alg:none token nor an attacker-keyed
            // HS256 token (algorithm confusion) is accepted.
            const noneToken = jwtPkg.sign(forged, '', { algorithm: 'none', issuer: 'quickcrypt' });
            res = await deleteJson(`/v1/passkeys/${credId}`, { 'x-csrf-token': csrfToken }, `__Host-JWT=${noneToken}`);
            expect(res.status).toEqual(401);

            const hs256Token = jwtPkg.sign(forged, randomBytes(32), {
               algorithm: 'HS256',
               expiresIn: api.SESSION_TIMEOUT_SEC,
               issuer: 'quickcrypt',
            });
            res = await deleteJson(`/v1/passkeys/${credId}`, { 'x-csrf-token': csrfToken }, `__Host-JWT=${hs256Token}`);
            expect(res.status).toEqual(401);
         });

         it('should reject manipulated csrf', async () => {
            let res = await getJson(`/v1/user`, { 'x-csrf-token': csrfToken }, sessCookie);
            expect(res.status).toBe(200);

            const offset = 6;
            const badCsrf =
               csrfToken.substring(0, offset) +
               (csrfToken[offset] === 'a' ? 'b' : 'a') +
               csrfToken.substring(offset + 1);

            res = await deleteJson(`/v1/passkeys/${credId}`, { 'x-csrf-token': badCsrf }, sessCookie);

            expect(res.status).toEqual(401);
         });

         it('should reject missing or wrong csrf on reads and deletes', async () => {
            const wrongCsrf = 'uajbCCy0AeBW5WDEqbR9viY12HaQOiKlJcNSG8yaGT0';

            let res = await getJson(`/v1/user`, { 'x-csrf-token': csrfToken }, sessCookie);
            expect(res.status).toBe(200);

            res = await getJson(`/v1/user`, {}, sessCookie);
            expect(res.status).toBe(401);

            res = await deleteJson(`/v1/passkeys/${credId}`, {}, sessCookie);
            expect(res.status).toBe(401);

            res = await getJson(`/v1/user`, { 'x-csrf-token': wrongCsrf }, sessCookie);
            expect(res.status).toBe(401);

            res = await deleteJson(`/v1/passkeys/${credId}`, { 'x-csrf-token': wrongCsrf }, sessCookie);
            expect(res.status).toBe(401);
         });

         it('should reject auth/verify when challenge userId does not match credential owner', async () => {
            let attackerUserId: string | undefined;
            let attackerCredId: string | undefined;
            let attackerCookie = '';
            let attackerCsrf = '';
            let attackerUserCred: string | undefined;

            try {
               const attacker = await registerTestUser(prf);
               attackerUserId = attacker.userId;
               attackerCredId = attacker.credId;
               attackerCookie = attacker.cookie;
               attackerCsrf = attacker.csrf;
               attackerUserCred = attacker.userCred;
               const attackerEmulator = attacker.emulator;

               // Signing in right after registering requires the credential lookup to find the new passkey
               const { res: selfVerify } = await postAuthVerify(attackerEmulator, { userId: attackerUserId }, '');
               expect(selfVerify.status).toBe(200);
               expect(selfVerify.data.userId).toBe(attackerUserId);
               if (selfVerify.cookie) {
                  attackerCookie = selfVerify.cookie;
                  attackerCsrf = selfVerify.data.csrf;
               }

               // Request an auth challenge bound to the victim (beforeAll user)
               const optsRes = await postJson(`/v1/auth/options`, { userId }, {}, '');
               expect(optsRes.status).toBe(200);

               // Set allowCredentials to be sure the emulator signs with the attacker's key
               const assertion = attackerEmulator.getJSON(RP_ORIGIN, {
                  ...optsRes.data,
                  allowCredentials: [{ id: attackerCredId, type: 'public-key' }],
                  challenge: optsRes.data.challenge,
               });

               const bypass = await postJson(
                  `/v1/auth/verify`,
                  { ...assertion, challenge: optsRes.data.challenge },
                  {},
                  '',
               );

               expect(bypass.status).toBe(401);
               expect(bypass.rawText).toBe('not authorized');

               // Same attack, but also forge userHandle to the victim, which should be rejected too
               const optsRes2 = await postJson(`/v1/auth/options`, { userId }, {}, '');
               expect(optsRes2.status).toBe(200);
               const assertion2 = attackerEmulator.getJSON(RP_ORIGIN, {
                  ...optsRes2.data,
                  allowCredentials: [{ id: attackerCredId, type: 'public-key' }],
                  challenge: optsRes2.data.challenge,
               });
               const bypass2 = await postJson(
                  `/v1/auth/verify`,
                  {
                     ...assertion2,
                     response: { ...assertion2.response, userHandle: userId },
                     challenge: optsRes2.data.challenge,
                  },
                  {},
                  '',
               );
               expect(bypass2.status).toBe(401);
               expect(bypass2.rawText).toBe('not authorized');
            } finally {
               if (attackerCredId && attackerCookie) {
                  setSessionSigner(attackerUserId, attackerUserCred);
                  await expectPasskeyDeleted(attackerCredId, attackerCsrf, attackerCookie);
                  setSessionSigner(userId, userCred);
               }
            }
         });

         it('should reject a malformed userHandle', async () => {
            const cases: [string, number][] = [
               ['!!', 401],
               [randomBytes(15).toString('base64url'), 401],
               [userId, 200],
            ];
            for (const [userHandle, expectedStatus] of cases) {
               const optsRes = await postJson(`/v1/auth/options`, { userId }, {}, '');
               expect(optsRes.status).toBe(200);
               const assertion = emulator.getJSON(RP_ORIGIN, { ...optsRes.data, challenge: optsRes.data.challenge });
               const res = await postJson(
                  `/v1/auth/verify`,
                  {
                     ...assertion,
                     response: { ...assertion.response, userHandle },
                     challenge: optsRes.data.challenge,
                  },
                  {},
                  '',
               );
               expect(res.status).toBe(expectedStatus);
               if (expectedStatus === 200) {
                  sessCookie = res.cookie;
                  csrfToken = res.data.csrf;
               } else {
                  expect(res.rawText).toBe('not authorized');
               }
            }
         });

         it('should reject a replayed authentication assertion', async () => {
            // A fresh assertion authenticates once and rotates the session.
            const { res: first, body } = await postAuthVerify(emulator, { userId }, '');
            expect(first.status).toBe(200);
            sessCookie = first.cookie;
            csrfToken = first.data.csrf;

            // Its single-use challenge is now spent, so replaying the same assertion is rejected.
            const replay = await postJson(`/v1/auth/verify`, body, {}, '');
            expect(replay.status).toBe(401);
         });
      });

      afterAll(async () => {
         if (!userId || !credId) {
            return;
         }

         await expectPasskeyDeleted(credId, csrfToken, sessCookie);

         // Confirm user is gone
         // Try to fetch session or user info, should fail
         const checkRes = await getJson(`/v1/user`, {}, sessCookie);
         expect(checkRes.status).toBeGreaterThanOrEqual(400);
      });
   });
}
