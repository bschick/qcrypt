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

/* Between the tests in this file and login-relay.spec.ts (e2e) we attempt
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
| logout global                                         | no action                | no action                      | no action                           | version >=: logout local                       | version >=: logout local                                                            | (unreachable w/o dropped messages)            |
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

import { TestBed } from '@angular/core/testing';
import { AuthenticatorService, AuthEvent, PrfUnsupportedError } from './authenticator.service';
import { ConflictError } from './apifetch';
import { createHandle } from './credentialtag';
import { checkRecovery, decodeRecovery, newRecovery, RECOVERY_PHRASE1_COUNT } from './recoverywords';
import { prfEncrypt } from './prf';
import { BroadcastService } from './broadcast.service';
import { KEYSTORE_DB_NAME, KeystoreService } from './keystore.service';
import * as cc from '@qcrypt/crypto/consts';
import { base64ToBytes, bytesToBase64, cryptoReady, getRandom, hashString } from '@qcrypt/crypto';
import * as api from '@qcrypt/api';
import { entropyToMnemonic, mnemonicToEntropy } from '@scure/bip39';
import { wordlist } from '@scure/bip39/wordlists/english.js';

// Passkeys registered before tagging hold this handle
function untaggedHandle(id: string): string {
   return bytesToBase64(new TextEncoder().encode(id));
}

function handleTag(id: string, cred: Uint8Array): string {
   const text = new TextDecoder().decode(base64ToBytes(createHandle(id, cred)));
   return text.slice(id.length);
}

function wordsSecretTexts(words: string): string[] {
   const allWords = words.split(' ');
   const phrase1 = mnemonicToEntropy(allWords.slice(0, RECOVERY_PHRASE1_COUNT).join(' '), wordlist);
   const phrase2 = mnemonicToEntropy(allWords.slice(RECOVERY_PHRASE1_COUNT).join(' '), wordlist);
   const tagged = new Uint8Array([...phrase1, ...phrase2]);
   const recoveryTag = tagged.subarray(api.RECOVERY_SECRET_BYTES);
   const recoverySecret = tagged.subarray(0, api.RECOVERY_SECRET_BYTES);
   // Base64 text of a part does not appear inside the text of the whole, so each is listed
   return [bytesToBase64(recoveryTag), bytesToBase64(recoverySecret), bytesToBase64(tagged)];
}

describe('AuthenticatorService', () => {
   let service: AuthenticatorService;
   let peerResponder: BroadcastService;
   let pkId: string;
   let userId: string;
   let userCred: string;
   let peerExpiry: string;
   let sessionResponse: api.LoginUserInfoResponse;
   let originalFetch: typeof fetch;
   let fetchMock: ReturnType<typeof vi.fn>;
   const allAuthEvents = [AuthEvent.Login, AuthEvent.Logout, AuthEvent.Forget, AuthEvent.Delete];
   const loadCrypto = () => cryptoReady();

   beforeEach(async () => {
      await cryptoReady();

      pkId = bytesToBase64(getRandom(cc.PKID_MIN_BYTES));
      userId = bytesToBase64(getRandom(cc.USERID_BYTES));
      userCred = bytesToBase64(getRandom(cc.USERCRED_BYTES));
      peerExpiry = new Date(Date.now() + 60 * 60 * 1000).toISOString();

      sessionResponse = {
         verified: true,
         userId,
         userName: 'test-user',
         pkId,
         userCred,
         csrf: 'csrf-token-from-test',
         recoveryKeyId: 'recovery-key-id-from-test',
         prf: false,
         authenticators: [
            {
               credentialId: pkId,
               description: 'Test laptop authenticator',
               lightIcon: 'laptop-light.svg',
               darkIcon: 'laptop-dark.svg',
               name: 'YubiKey 5 NFC',
            },
         ],
      };

      originalFetch = window.fetch;
      fetchMock = vi.fn().mockResolvedValue({
         ok: true,
         json: async () => sessionResponse,
      });
      window.fetch = fetchMock as typeof fetch;

      // Playwright's WebKit for Linux has no navigator.credentials, so define one with placeholder methods
      if (!navigator.credentials) {
         Object.defineProperty(navigator, 'credentials', {
            configurable: true,
            value: { get: vi.fn(), create: vi.fn() },
         });
      }

      TestBed.configureTestingModule({
         providers: [{ provide: KEYSTORE_DB_NAME, useValue: 'quickcrypt-authenticator-spec' }],
      });
      service = TestBed.inject(AuthenticatorService);
      await service.ready;
      peerResponder = new BroadcastService();
      peerResponder.start();
   });

   afterEach(async () => {
      // A global logout can send its DELETE /session after the test ends. Waiting for it here keeps that
      // request on this test's fetch mock instead of the next test's mock or the real fetch.
      await service.logoutResult();
      peerResponder.close();
      TestBed.inject(BroadcastService).close();
      window.fetch = originalFetch;
      if (Object.hasOwn(navigator, 'credentials')) {
         Reflect.deleteProperty(navigator, 'credentials');
      }
      localStorage.clear();
      sessionStorage.clear();
      await TestBed.inject(KeystoreService).flush();
      vi.restoreAllMocks();
      vi.unstubAllGlobals();
   });

   function primeLocalStorage() {
      const future = new Date(Date.now() + 60000).toISOString();
      localStorage.setItem('userid', userId);
      localStorage.setItem('username', 'test-user');
      localStorage.setItem('pkid', pkId);
      localStorage.setItem('sessionexpiry', future);
      localStorage.setItem('activityexpiry', future);
   }

   // Replaces the WebAuthn signal API with spies
   function stubSignals() {
      const signals = {
         signalAllAcceptedCredentials: vi.fn().mockResolvedValue(undefined),
         signalCurrentUserDetails: vi.fn().mockResolvedValue(undefined),
         signalUnknownCredential: vi.fn().mockResolvedValue(undefined),
      };
      vi.stubGlobal('PublicKeyCredential', signals);
      return signals;
   }

   function withPasskeys(...credentialIds: string[]) {
      const authenticators = credentialIds.map((credentialId) => ({
         credentialId,
         description: 'Test authenticator',
         lightIcon: 'light.svg',
         darkIcon: 'dark.svg',
         name: 'Passkey',
      }));
      return { ...sessionResponse, authenticators };
   }

   it('should be created', () => {
      expect(service).toBeTruthy();
   });

   it('restore is a no-op when no peer responds and no local credential', async () => {
      primeLocalStorage();

      const keystoreSvc = TestBed.inject(KeystoreService);
      const createSpy = vi.spyOn(keystoreSvc, 'create');
      const getSpy = vi.spyOn(keystoreSvc, 'get');
      const events: AuthEvent[] = [];
      service.on(allAuthEvents).subscribe((ed) => events.push(ed.event));

      await service._restoreSession(loadCrypto);

      // No userCredEnc (no peer, none in sessionStorage) means getSession cannot be
      // signed, so it is never sent.
      expect(fetchMock).not.toHaveBeenCalled();
      expect(createSpy).not.toHaveBeenCalled();
      expect(getSpy).not.toHaveBeenCalled();
      expect(service.hasSession()).toBe(false);
      expect(events).toEqual([]);
   });

   it('relay login with peer response', async () => {
      primeLocalStorage();

      // A real login first, so the relayed userCredEnc is one this device can decrypt
      // @ts-expect-error — exercising private path
      await service._loginUser(sessionResponse, base64ToBytes(userCred), { userId, pkId });
      const phase1 = JSON.parse(sessionStorage.getItem('sessionstate')!);
      sessionStorage.clear();
      service.logout(false);

      peerResponder.setCredentialProvider(() => ({
         pkId,
         userCredEnc: phase1.userCredEnc,
         userCredExpiry: peerExpiry,
         version: phase1.version,
      }));

      fetchMock.mockClear();
      const keystoreSvc = TestBed.inject(KeystoreService);
      const createSpy = vi.spyOn(keystoreSvc, 'create');
      const getSpy = vi.spyOn(keystoreSvc, 'get');
      const events: AuthEvent[] = [];
      service.on(allAuthEvents).subscribe((ed) => events.push(ed.event));

      await service._restoreSession(loadCrypto);

      expect(createSpy).not.toHaveBeenCalled();
      expect(getSpy).toHaveBeenCalled();
      expect(fetchMock).toHaveBeenCalled();
      expect((fetchMock.mock.calls[0][0] as URL).pathname).toContain('/session');
      expect(service.hasSession()).toBe(true);
      expect(events).toEqual([AuthEvent.Login]);
   });

   it('simulated tab refresh succeeds', async () => {
      primeLocalStorage();

      // @ts-expect-error — exercising private path
      await service._loginUser(sessionResponse, base64ToBytes(userCred), { userId, pkId });
      const restoredState1 = JSON.parse(sessionStorage.getItem('sessionstate')!);
      const userCredEnc1: string = restoredState1.userCredEnc;
      expect(userCredEnc1).toBeTruthy();

      const signals = stubSignals();
      fetchMock.mockClear();
      const keystoreSvc = TestBed.inject(KeystoreService);
      const createSpy = vi.spyOn(keystoreSvc, 'create');
      const getSpy = vi.spyOn(keystoreSvc, 'get');
      const events: AuthEvent[] = [];
      service.on(allAuthEvents).subscribe((ed) => events.push(ed.event));

      await service._restoreSession(loadCrypto);

      expect(createSpy).not.toHaveBeenCalled();
      expect(getSpy).toHaveBeenCalled();
      expect(fetchMock).toHaveBeenCalled();
      const restoredState2 = JSON.parse(sessionStorage.getItem('sessionstate')!);
      expect(restoredState2.userCredEnc).toBe(userCredEnc1);
      expect(service.hasSession()).toBe(true);
      expect(events).toEqual([AuthEvent.Login]);
      // A restore may read a stale passkey list, so it must not signal
      expect(signals.signalAllAcceptedCredentials).not.toHaveBeenCalled();
   });

   it('tab refresh stays signed out when another tab signs out while it loads', async () => {
      primeLocalStorage();

      // @ts-expect-error — exercising private path
      await service._loginUser(sessionResponse, base64ToBytes(userCred), { userId, pkId });
      const { version } = JSON.parse(sessionStorage.getItem('sessionstate')!);
      const events: AuthEvent[] = [];
      service.on([AuthEvent.Logout]).subscribe((ed) => events.push(ed.event));

      await service._restoreSession(loadCrypto);
      expect(service.hasSession()).toBe(true);

      const signOutWhileLoading = async () => {
         peerResponder.sendLogout({ pkId, version });
         await vi.waitFor(() => expect(events).toEqual([AuthEvent.Logout]), { timeout: 5000 });
      };
      await expect(service._restoreSession(signOutWhileLoading)).rejects.toThrow(Error);
      expect(service.hasSession()).toBe(false);
   });

   it('full login then relay login, restore session succeeds', async () => {
      primeLocalStorage();

      const keystoreSvc = TestBed.inject(KeystoreService);
      const createSpy = vi.spyOn(keystoreSvc, 'create');
      const getSpy = vi.spyOn(keystoreSvc, 'get');
      const events: AuthEvent[] = [];
      service.on(allAuthEvents).subscribe((ed) => events.push(ed.event));

      // Step 1: invoke _loginUser directly to populate IndexedDB and write
      // a userCredEnc to sessionStorage.
      // @ts-expect-error — exercising private path
      await service._loginUser(sessionResponse, base64ToBytes(userCred), { userId, pkId });

      const restoredState1 = JSON.parse(sessionStorage.getItem('sessionstate')!);
      const userCredEnc1: string = restoredState1.userCredEnc;
      const version1: number = restoredState1.version;
      expect(userCredEnc1).toBeTruthy();
      expect(createSpy).toHaveBeenCalled();
      expect(getSpy).not.toHaveBeenCalled();
      expect(service.hasSession()).toBe(true);

      // Step 2: simulate a fresh tab by clearing sessionState and
      // redoing the session restore with a response from step 1.
      sessionStorage.clear();
      fetchMock.mockClear();
      createSpy.mockClear();
      getSpy.mockClear();

      peerResponder.setCredentialProvider(() => ({
         pkId,
         userCredEnc: userCredEnc1,
         userCredExpiry: peerExpiry,
         version: version1,
      }));

      service.logout(false);
      await service._restoreSession(loadCrypto);

      expect(getSpy).toHaveBeenCalled();
      expect(createSpy).not.toHaveBeenCalled();
      expect(fetchMock).toHaveBeenCalled();
      expect((fetchMock.mock.calls[0][0] as URL).pathname).toContain('/session');
      const restoredState2 = JSON.parse(sessionStorage.getItem('sessionstate')!);
      expect(restoredState2.userCredEnc).toBe(userCredEnc1);
      expect(restoredState2.version).toBe(version1);
      expect(service.hasSession()).toBe(true);
      expect(events).toEqual([AuthEvent.Login, AuthEvent.Logout, AuthEvent.Login]);
   });

   it('restore signs out without a halt when the server reports a different passkey than the session', async () => {
      primeLocalStorage();

      // @ts-expect-error — exercising private path
      await service._loginUser(sessionResponse, base64ToBytes(userCred), { userId, pkId });
      let reply: object = sessionResponse;
      fetchMock.mockImplementation(async () => ({ ok: true, json: async () => reply }));

      await service._restoreSession(loadCrypto);
      expect(service.hasSession()).toBe(true);

      // The reply carries another passkey's id, as it does after a sign-in in another tab
      reply = { ...sessionResponse, pkId: bytesToBase64(getRandom(cc.PKID_MIN_BYTES)) };
      await expect(service._restoreSession(loadCrypto)).rejects.toThrow();

      expect(service.halted).toBe(false);
      expect(service.hasSession()).toBe(false);
      // With no stored userCredEnc, the next restore uses the relay from another tab
      expect(JSON.parse(sessionStorage.getItem('sessionstate')!).userCredEnc).toBeUndefined();
      expect(localStorage.getItem('pkid')).toBe(pkId);
   });

   it('restore signs out without a halt when another tab signs in concurrently with the same passkey', async () => {
      primeLocalStorage();
      const keystoreSvc = TestBed.inject(KeystoreService);
      const createSpy = vi.spyOn(keystoreSvc, 'create');

      // @ts-expect-error — exercising private path
      await service._loginUser(sessionResponse, base64ToBytes(userCred), { userId, pkId });
      const slot = createSpy.mock.calls[0][0];
      let signInElsewhere = false;
      fetchMock.mockImplementation(async () => {
         // The other tab's sign-in replaces the stored key while this request is in flight
         if (signInElsewhere) {
            await keystoreSvc.create(slot, pkId);
         }
         return { ok: true, json: async () => sessionResponse };
      });

      await service._restoreSession(loadCrypto);
      expect(service.hasSession()).toBe(true);

      signInElsewhere = true;
      await service._restoreSession(loadCrypto);

      expect(service.halted).toBe(false);
      expect(service.hasSession()).toBe(false);
   });

   it('restore halts when the server reports a different user than the session', async () => {
      primeLocalStorage();

      // @ts-expect-error — exercising private path
      await service._loginUser(sessionResponse, base64ToBytes(userCred), { userId, pkId });
      let reply: object = sessionResponse;
      fetchMock.mockImplementation(async () => ({ ok: true, json: async () => reply }));

      await service._restoreSession(loadCrypto);
      expect(service.hasSession()).toBe(true);
      expect(service.halted).toBe(false);

      reply = { ...sessionResponse, userId: bytesToBase64(getRandom(cc.USERID_BYTES)), userName: 'other-user' };
      await expect(service._restoreSession(loadCrypto)).rejects.toThrow();

      expect(service.halted).toBe(true);
      expect(service.hasSession()).toBe(false);
      expect(localStorage.getItem('userid')).toBe(userId);
      expect(localStorage.getItem('username')).toBe('test-user');
   });

   it('restore halts when the server reports a different user and passkey than the session', async () => {
      primeLocalStorage();

      // @ts-expect-error — exercising private path
      await service._loginUser(sessionResponse, base64ToBytes(userCred), { userId, pkId });
      let reply: object = sessionResponse;
      fetchMock.mockImplementation(async () => ({ ok: true, json: async () => reply }));

      await service._restoreSession(loadCrypto);
      expect(service.hasSession()).toBe(true);
      expect(service.halted).toBe(false);

      reply = {
         ...sessionResponse,
         userId: bytesToBase64(getRandom(cc.USERID_BYTES)),
         userName: 'other-user',
         pkId: bytesToBase64(getRandom(cc.PKID_MIN_BYTES)),
      };
      await expect(service._restoreSession(loadCrypto)).rejects.toThrow();

      expect(service.halted).toBe(true);
      expect(service.hasSession()).toBe(false);
      expect(localStorage.getItem('userid')).toBe(userId);
      expect(localStorage.getItem('pkid')).toBe(pkId);
   });

   it('no restore attempt without a potential session', async () => {
      // no potential session because primeLocalStorage() not called

      const keystoreSvc = TestBed.inject(KeystoreService);
      const createSpy = vi.spyOn(keystoreSvc, 'create');
      const getSpy = vi.spyOn(keystoreSvc, 'get');
      const events: AuthEvent[] = [];
      service.on(allAuthEvents).subscribe((ed) => events.push(ed.event));

      await service._restoreSession(loadCrypto);

      expect(fetchMock).not.toHaveBeenCalled();
      expect(createSpy).not.toHaveBeenCalled();
      expect(getSpy).not.toHaveBeenCalled();
      expect(events).toEqual([]);
   });

   describe('account pin', () => {
      async function login(prf: boolean, credB64: string): Promise<void> {
         const response = { ...sessionResponse, prf, userCred: credB64 };
         // @ts-expect-error — exercising private path
         await service._loginUser(response, base64ToBytes(credB64), { userId, pkId });
      }

      function readPin(): { prf: boolean; userCredPubKey: string } {
         return JSON.parse(localStorage.getItem(`${userId}accountpin`)!);
      }

      it('records the account on first login', async () => {
         primeLocalStorage();
         await login(false, userCred);
         expect(readPin().prf).toBe(false);
         expect(readPin().userCredPubKey).toBe(api.getUserCredPubKey(base64ToBytes(userCred)));
         expect(service.halted).toBe(false);
      });

      it('halts when a PRF account is later reported as no-PRF', async () => {
         primeLocalStorage();
         await login(true, userCred);
         expect(service.hasSession()).toBe(true);
         expect(service.halted).toBe(false);

         await expect(login(false, userCred)).rejects.toThrow();
         expect(service.halted).toBe(true);
         expect(service.hasSession()).toBe(false);
      });

      it('halts when the account returns a different user credential', async () => {
         primeLocalStorage();
         await login(false, userCred);
         expect(service.halted).toBe(false);

         // Same account and mode, a well formed credential that is not this account's
         const otherCred = bytesToBase64(getRandom(cc.USERCRED_BYTES));
         await expect(login(false, otherCred)).rejects.toThrow();
         expect(service.halted).toBe(true);
      });

      it('fails without halting or overwriting when the stored account pin is malformed', async () => {
         primeLocalStorage();
         await login(false, userCred);
         expect(service.halted).toBe(false);

         for (const malformed of ['false', '0', '""', 'null', '{}', '[]', 'true', '"pin"']) {
            localStorage.setItem(`${userId}accountpin`, malformed);
            await expect(login(false, userCred)).rejects.toThrow();
            expect(service.halted).toBe(false);
            expect(localStorage.getItem(`${userId}accountpin`)).toBe(malformed);
         }
      });

      it('halts before adopting a credential offered by a downgraded response', async () => {
         primeLocalStorage();
         await login(true, userCred);
         expect(service.halted).toBe(false);

         const substitute = { ...sessionResponse, prf: false, userCred: bytesToBase64(getRandom(cc.USERCRED_BYTES)) };
         await expect(
            // @ts-expect-error — exercising private path
            service._resolveUserCred(substitute, null, untaggedHandle(userId), { userId, pkId }),
         ).rejects.toThrow();
         expect(service.halted).toBe(true);
      });

      it('halts when a user info response flips the account mode', async () => {
         primeLocalStorage();
         await login(true, userCred);
         expect(service.halted).toBe(false);

         const flipped = { ...sessionResponse, prf: false };
         // @ts-expect-error — exercising private path
         expect(() => service._updateLoggedInUser(flipped)).toThrow();
         expect(service.halted).toBe(true);
      });

      it('allows a no-PRF account to gain PRF', async () => {
         primeLocalStorage();
         await login(false, userCred);
         expect(readPin().prf).toBe(false);

         await login(true, userCred);
         expect(service.halted).toBe(false);
         expect(service.hasSession()).toBe(true);
         expect(readPin().prf).toBe(true);
      });

      it('resolves the credential when the account matches', async () => {
         primeLocalStorage();
         await login(false, userCred);

         const response = { ...sessionResponse, prf: false, userCred };
         const handle = createHandle(userId, base64ToBytes(userCred));
         // @ts-expect-error — exercising private path
         const resolved = await service._resolveUserCred(response, null, handle, { userId, pkId });
         expect(bytesToBase64(resolved)).toBe(userCred);
         expect(service.halted).toBe(false);
      });

      it('continues recovery when the account matches', async () => {
         primeLocalStorage();
         await login(false, userCred);

         const secret = api.recoverySecret(getRandom(api.RECOVERYID_BYTES), userId);
         const recoveryWords = entropyToMnemonic(secret, wordlist);
         const startResp = {
            prf: false,
            challenge: bytesToBase64(getRandom(api.CHALLENGE_BYTES)),
            userCred,
         };
         const confirmResp = {
            user: { id: userId, name: 'test-user', displayName: 'test-user' },
            challenge: bytesToBase64(getRandom(api.CHALLENGE_BYTES)),
         };
         fetchMock.mockImplementation((url: URL) => ({
            ok: true,
            json: async () => {
               if (url.pathname.endsWith('/recover3')) {
                  return startResp;
               }
               return url.pathname.endsWith('/recover/confirm') ? confirmResp : sessionResponse;
            },
         }));

         for (const words of [recoveryWords, copiedFromPdf(recoveryWords)]) {
            fetchMock.mockClear();

            // Recovery still fails, because the passkey ceremony that follows cannot run
            // here, but only after reaching the step that replaces the passkeys
            await expect(service.recover3(words)).rejects.toThrow();
            expect(service.halted).toBe(false);
            const paths = fetchMock.mock.calls.map((call) => (call[0] as URL).pathname);
            expect(paths.some((path) => path.endsWith('/recover/confirm'))).toBe(true);

            const startCall = fetchMock.mock.calls.find((call) => (call[0] as URL).pathname.endsWith('/recover3'));
            const body: api.Recover3Request = JSON.parse((startCall![1] as RequestInit).body as string);
            expect(body.userId).toBe(userId);
            const pubKey = api.getRecoveryPubKey(secret);
            expect(() =>
               api.verifyRecoveryNonceProof(pubKey, userId, body.timestamp, body.nonce, body.signature, 'recover'),
            ).not.toThrow();
         }
      });

      it('halts when account is downgraded during recovery', async () => {
         primeLocalStorage();
         await login(true, userCred);
         expect(service.halted).toBe(false);

         const recoveryWords = entropyToMnemonic(api.recoverySecret(getRandom(api.RECOVERYID_BYTES), userId), wordlist);
         const startResp = {
            prf: false,
            challenge: bytesToBase64(getRandom(api.CHALLENGE_BYTES)),
            userCred: bytesToBase64(getRandom(cc.USERCRED_BYTES)),
         };
         fetchMock.mockImplementation((url: URL) => ({
            ok: true,
            json: async () => (url.pathname.endsWith('/recover3') ? startResp : sessionResponse),
         }));

         const createSpy = vi.spyOn(navigator.credentials, 'create');
         await expect(service.recover3(recoveryWords)).rejects.toThrow();
         expect(service.halted).toBe(true);
         expect(createSpy).not.toHaveBeenCalled();
         const paths = fetchMock.mock.calls.map((call) => (call[0] as URL).pathname);
         expect(paths.some((path) => path.endsWith('/recover3'))).toBe(true);
         expect(paths.some((path) => path.endsWith('/recover/confirm'))).toBe(true);
         expect(paths.some((path) => path.endsWith('/recover/verify'))).toBe(false);
      });

      it('halts before creating a passkey when registration offers a pinned account', async () => {
         primeLocalStorage();
         await login(true, userCred);
         expect(service.halted).toBe(false);

         const regOptions = (id: string) => ({
            user: { id, name: 'second-user', displayName: 'second-user' },
            challenge: bytesToBase64(getRandom(api.CHALLENGE_BYTES)),
         });
         let offered = regOptions(bytesToBase64(getRandom(cc.USERID_BYTES)));
         fetchMock.mockImplementation((url: URL) => ({
            ok: true,
            json: async () => (url.pathname.endsWith('/reg/options') ? offered : sessionResponse),
         }));
         const ceremony = vi.spyOn(service, '_startRegistration').mockRejectedValue(new Error('no passkey ceremony'));

         await expect(service.newUser('second-user', async () => 'accept')).rejects.toThrow();
         expect(service.halted).toBe(false);
         expect(ceremony).toHaveBeenCalledTimes(1);

         offered = regOptions(userId);
         await expect(service.newUser('second-user', async () => 'accept')).rejects.toThrow();
         expect(service.halted).toBe(true);
         expect(ceremony).toHaveBeenCalledTimes(1);
         const paths = fetchMock.mock.calls.map((call) => (call[0] as URL).pathname);
         expect(paths.some((path) => path.endsWith('/reg/verify'))).toBe(false);
      });

      it('fails without halting when the account mode is absent or not a boolean', async () => {
         primeLocalStorage();
         await login(false, userCred);
         expect(service.halted).toBe(false);

         const noMode: Record<string, unknown> = { ...sessionResponse, userCred };
         delete noMode['prf'];
         const badModes = [null, 'true', 1].map((prf) => ({ ...sessionResponse, userCred, prf }));
         const pin = localStorage.getItem(`${userId}accountpin`);
         for (const reply of [noMode, ...badModes]) {
            // @ts-expect-error — exercising private path
            await expect(service._loginUser(reply, base64ToBytes(userCred), { userId, pkId })).rejects.toThrow();
            expect(service.halted).toBe(false);
            expect(localStorage.getItem(`${userId}accountpin`)).toBe(pin);
         }
      });
   });

   // Provides ways to mock failed server updates. failedPuts are lost responses, which may or may not
   // have stored the key, and the conflictPuts after them are 409s, which stored nothing. keyOverride
   // mocks a different server key response. No args means no intentional failures
   function mockRotation(
      opts: { failedPuts?: number; conflictPuts?: number; keyOverride?: string; prf?: boolean } = {},
   ) {
      let sentPubKey = '';
      let puts = 0;
      fetchMock.mockImplementation((url: URL, init: RequestInit) => {
         if (url.pathname.endsWith('/recover3/key')) {
            sentPubKey = JSON.parse(init.body as string).recoveryPubKey;
            puts += 1;
            if (puts <= (opts.failedPuts ?? 0)) {
               throw new Error('fetch error');
            }
            if (puts <= (opts.failedPuts ?? 0) + (opts.conflictPuts ?? 0)) {
               return { ok: false, status: 409, text: async () => 'conflicted' };
            }
         }
         return {
            ok: true,
            json: async () => ({
               ...sessionResponse,
               prf: !!opts.prf,
               recoveryKeyId: opts.keyOverride ?? hashString(sentPubKey),
            }),
         };
      });
   }

   // Extracts what was sent to the server
   function sentRecoveryKeyBodies(): api.Recover3KeyRequest[] {
      return fetchMock.mock.calls
         .filter((call) => (call[0] as URL).pathname.endsWith('/recover3/key'))
         .map((call) => JSON.parse((call[1] as RequestInit).body as string));
   }

   function copiedFromPdf(words: string): string {
      const separators = ['  ', '\n', ' ', '\t ', '\r\n'];
      const parts = words.split(' ').map((word, i) => (i % 4 === 0 ? word.toUpperCase() : word));
      return ` ${parts.map((word, i) => word + separators[i % separators.length]).join('')}`;
   }

   describe('recovery words state', () => {
      beforeEach(async () => {
         primeLocalStorage();
         // @ts-expect-error — exercising private path
         await service._loginUser(sessionResponse, base64ToBytes(userCred), { userId, pkId });
         vi.spyOn(service, 'reauthenticate').mockResolvedValue(service.getUserInfo());
      });

      it('stores words that check out against the key the server reports', async () => {
         mockRotation();

         await expect(service.changeRecoveryWords()).resolves.toEqual('match');
         expect(service.hasRecoveryWords()).toBe(true);

         // Re-checking the displayed words proves they derive the key the server now holds
         const words = service.consumeRecoveryWords();
         for (const entered of [words, copiedFromPdf(words)]) {
            await expect(service.verifyRecoveryWords(entered)).resolves.toEqual('match');
         }
      });

      it('reports a match when the retry succeeds', async () => {
         mockRotation({ failedPuts: 1 });

         await expect(service.changeRecoveryWords()).resolves.toEqual('match');
         expect(service.hasRecoveryWords()).toBe(true);

         const puts = fetchMock.mock.calls.filter((call) => (call[0] as URL).pathname.endsWith('/recover3/key'));
         expect(puts.length).toBe(2);
      });

      it('reports an unknown outcome the retry fails', async () => {
         mockRotation({ failedPuts: 2 });

         await expect(service.changeRecoveryWords()).resolves.toEqual('unknown');
         expect(service.hasRecoveryWords()).toBe(true);
      });

      it('rejects with ConflictError and keeps no new recovery words when every replacement attempt conflicts', async () => {
         mockRotation({ conflictPuts: 2 });

         await expect(service.changeRecoveryWords()).rejects.toBeInstanceOf(ConflictError);
         expect(service.hasRecoveryWords()).toBe(false);
         expect(service.hasSession()).toBe(true);
      });

      it('reports a match when a conflicting recovery words replacement is stored on retry', async () => {
         mockRotation({ conflictPuts: 1 });

         await expect(service.changeRecoveryWords()).resolves.toEqual('match');
         expect(service.hasRecoveryWords()).toBe(true);
      });

      it('reports an unknown outcome when a lost recovery words replacement is followed by a conflict', async () => {
         mockRotation({ failedPuts: 1, conflictPuts: 1 });

         await expect(service.changeRecoveryWords()).resolves.toEqual('unknown');
         expect(service.hasRecoveryWords()).toBe(true);
      });

      it('reports an unknown outcome when the server returns an unexpected key', async () => {
         mockRotation({ keyOverride: 'a-different-recovery-key-id' });

         await expect(service.changeRecoveryWords()).resolves.toEqual('unknown');
         expect(service.hasRecoveryWords()).toBe(true);
      });

      it('reports an unknown outcome when the retry returns an unexpected key', async () => {
         mockRotation({ failedPuts: 1, keyOverride: 'a-different-recovery-key-id' });

         await expect(service.changeRecoveryWords()).resolves.toEqual('unknown');
         expect(service.hasRecoveryWords()).toBe(true);
      });

      it('keeps no recovery words when a 401 ends the session during a replacement', async () => {
         fetchMock.mockImplementation((url: URL) =>
            url.pathname.endsWith('/recover3/key')
               ? { ok: false, status: 401, text: async () => 'unauthorized' }
               : { ok: true, json: async () => sessionResponse },
         );

         await expect(service.changeRecoveryWords()).rejects.toThrow(Error);
         expect(service.hasSession()).toBe(false);
         expect(service.hasRecoveryWords()).toBe(false);
      });

      it('sends no retry and keeps no recovery words after another user signs in', async () => {
         const otherUserId = bytesToBase64(getRandom(cc.USERID_BYTES));
         const otherPkId = bytesToBase64(getRandom(cc.PKID_MIN_BYTES));
         const otherCred = getRandom(cc.USERCRED_BYTES);
         const otherSession = {
            ...withPasskeys(otherPkId),
            userId: otherUserId,
            pkId: otherPkId,
            userCred: bytesToBase64(otherCred),
         };
         let otherSignIn: Promise<unknown> | undefined;
         fetchMock.mockImplementation((url: URL) => {
            if (url.pathname.endsWith('/recover3/key') && !otherSignIn) {
               // The first replacement is lost, and another user signs in on this tab before the retry
               service.forgetUser(false);
               // @ts-expect-error — exercising private path
               otherSignIn = service._loginUser(otherSession, otherCred, { userId: otherUserId, pkId: otherPkId });
               throw new Error('fetch error');
            }
            return { ok: true, json: async () => sessionResponse };
         });

         await expect(service.changeRecoveryWords()).rejects.toThrow(Error);
         await otherSignIn;
         expect(service.userId).toBe(otherUserId);
         expect(service.hasRecoveryWords()).toBe(false);
         expect(sentRecoveryKeyBodies()).toHaveLength(1);
      });

      it('keeps new recovery words after a passkey switch', async () => {
         const otherPkId = bytesToBase64(getRandom(cc.PKID_MIN_BYTES));
         const otherSession = { ...withPasskeys(pkId, otherPkId), pkId: otherPkId };
         mockRotation();
         const reply = fetchMock.getMockImplementation() as typeof fetch;
         fetchMock.mockImplementationOnce(async (url: URL, init: RequestInit) => {
            // @ts-expect-error — exercising private path
            await service._loginUser(otherSession, base64ToBytes(userCred), { userId, pkId: otherPkId });
            return reply(url, init);
         });

         await expect(service.changeRecoveryWords()).resolves.toEqual('match');
         expect(service.isCurrentPk(otherPkId)).toBe(true);
         expect(service.hasRecoveryWords()).toBe(true);
      });

      it('clears recovery words kept from an earlier session at sign-in', async () => {
         mockRotation();
         await expect(service.changeRecoveryWords()).resolves.toEqual('match');
         expect(service.hasRecoveryWords()).toBe(true);

         // @ts-expect-error — exercising private path
         await service._loginUser(sessionResponse, base64ToBytes(userCred), { userId, pkId });
         expect(service.hasRecoveryWords()).toBe(false);
      });

      it('detects a recovery pattern whose tag does not match the account', async () => {
         mockRotation();
         await expect(service.changeRecoveryWords()).resolves.toEqual('match');
         const words = service.consumeRecoveryWords();
         await expect(service.verifyRecoveryWords(words)).resolves.toEqual('match');

         // Modifying the word at the end of the sequence should cause the tag check to fail
         const allWords = words.split(' ');
         const phrase1 = mnemonicToEntropy(allWords.slice(0, RECOVERY_PHRASE1_COUNT).join(' '), wordlist);
         const phrase2 = mnemonicToEntropy(allWords.slice(RECOVERY_PHRASE1_COUNT).join(' '), wordlist);
         phrase2[phrase2.length - 1] ^= 1;
         const changed = `${entropyToMnemonic(phrase1, wordlist)} ${entropyToMnemonic(phrase2, wordlist)}`;
         expect(decodeRecovery(changed).recoverySecret).toEqual(decodeRecovery(words).recoverySecret);

         await expect(service.verifyRecoveryWords(changed)).resolves.toEqual('wrongwords');
      });

      it('detects invalid recovery pattern', async () => {
         await expect(service.verifyRecoveryWords('not actually a word pattern')).resolves.toEqual('invalid');
      });

      it('detects valid recovery pattern from another account', async () => {
         const otherUserId = bytesToBase64(getRandom(cc.USERID_BYTES));
         const otherWords = entropyToMnemonic(
            api.recoverySecret(getRandom(api.RECOVERYID_BYTES), otherUserId),
            wordlist,
         );

         await expect(service.verifyRecoveryWords(otherWords)).resolves.toEqual('wronguser');
      });
   });

   describe('recovery words state (PRF)', () => {
      beforeEach(async () => {
         primeLocalStorage();
         const prfSession = { ...sessionResponse, prf: true };
         // @ts-expect-error — exercising private path
         await service._loginUser(prfSession, base64ToBytes(userCred), { userId, pkId });
         vi.spyOn(service, 'reauthenticate').mockResolvedValue(service.getUserInfo());
      });

      it('re-encrypts the user credential under the new recovery secret', async () => {
         mockRotation({ prf: true });

         await expect(service.changeRecoveryWords()).resolves.toEqual('match');
         expect(sentRecoveryKeyBodies()[0].userCredEnc).toBeTruthy();
      });

      it('sends no recovery word secrets when replacing the words', async () => {
         mockRotation({ prf: true });

         await expect(service.changeRecoveryWords()).resolves.toEqual('match');

         const secretTexts = wordsSecretTexts(service.consumeRecoveryWords());
         for (const call of fetchMock.mock.calls) {
            const body = String((call[1] as RequestInit)?.body ?? '');
            for (const secretText of secretTexts) {
               expect(body).not.toContain(secretText);
            }
         }
      });

      // prfEncrypt wipes the key it is handed, so a shared secret would leave nothing to sign with
      it('signs every upload attempt after re-encrypting the user credential', async () => {
         mockRotation({ prf: true, failedPuts: 1 });

         await expect(service.changeRecoveryWords()).resolves.toEqual('match');

         const sent = sentRecoveryKeyBodies();
         expect(sent.length).toBe(2);
         expect(sent[0].signature).not.toEqual(sent[1].signature);
      });
   });

   describe('PRF read after registration', () => {
      const userPresent = 0x01;
      const userVerified = 0x04;

      function assertionWithFlags(flags: number): Credential {
         const authenticatorData = new Uint8Array(37);
         authenticatorData[32] = flags;
         return {
            id: 'Y3JlZA',
            rawId: base64ToBytes('Y3JlZA').buffer,
            type: 'public-key',
            authenticatorAttachment: 'platform',
            response: {
               authenticatorData: authenticatorData.buffer,
               clientDataJSON: new Uint8Array(1).buffer,
               signature: new Uint8Array(1).buffer,
               userHandle: null,
            },
            getClientExtensionResults: () => ({ prf: { results: { first: getRandom(cc.KEY_BYTES).buffer } } }),
         } as unknown as Credential;
      }

      it('rejects a PRF read from an assertion without user verification', async () => {
         vi.spyOn(navigator.credentials, 'get')
            .mockResolvedValueOnce(assertionWithFlags(userPresent | userVerified))
            .mockResolvedValueOnce(assertionWithFlags(userPresent));

         // @ts-expect-error — exercising private path
         await expect(service._readPrfViaAssertion('Y3JlZA')).resolves.toBeTruthy();
         // @ts-expect-error — exercising private path
         await expect(service._readPrfViaAssertion('Y3JlZA')).rejects.toThrow(/user verification/);
      });
   });

   describe('user verification requests', () => {
      function serveAuthOptions() {
         fetchMock.mockResolvedValue({
            ok: true,
            json: async () => ({
               challenge: bytesToBase64(getRandom(api.CHALLENGE_BYTES)),
               userVerification: 'preferred',
            }),
         });
      }

      it('passes the server user verification request through at sign-in', async () => {
         serveAuthOptions();
         const getSpy = vi.spyOn(navigator.credentials, 'get').mockRejectedValue(new Error('stopped'));

         await expect(service.createSession()).rejects.toThrow();
         expect(getSpy.mock.calls[0][0]?.publicKey?.userVerification).toBe('preferred');
      });

      it('requires user verification to re-authenticate', async () => {
         primeLocalStorage();
         // @ts-expect-error — exercising private path
         await service._loginUser(sessionResponse, base64ToBytes(userCred), { userId, pkId });
         serveAuthOptions();
         const getSpy = vi.spyOn(navigator.credentials, 'get').mockRejectedValue(new Error('stopped'));

         await expect(service.reauthenticate()).rejects.toThrow();
         expect(getSpy.mock.calls[0][0]?.publicKey?.userVerification).toBe('required');
      });
   });

   describe('session user binding', () => {
      it('refuses a user info response with a different account', async () => {
         primeLocalStorage();
         // @ts-expect-error — exercising private path
         await service._loginUser(sessionResponse, base64ToBytes(userCred), { userId, pkId });

         const refreshed = await service.refreshUserInfo();
         expect(refreshed.userId).toBe(userId);

         const otherUserId = bytesToBase64(getRandom(cc.USERID_BYTES));
         fetchMock.mockResolvedValue({
            ok: true,
            json: async () => ({ ...sessionResponse, userId: otherUserId }),
         });

         await expect(service.refreshUserInfo()).rejects.toThrow();
         expect(service.userId).toBe(userId);
         expect(service.halted).toBe(false);
      });
   });

   describe('server user binding', () => {
      function otherUserId(): string {
         return bytesToBase64(getRandom(cc.USERID_BYTES));
      }

      function regOptions(id: string): api.RegOptionsResponse {
         return {
            rp: { name: 'Quick Crypt', id: window.location.hostname },
            user: { id, name: 'test-user', displayName: 'test-user' },
            challenge: bytesToBase64(getRandom(api.CHALLENGE_BYTES)),
            pubKeyCredParams: [{ alg: -7, type: 'public-key' }],
         };
      }

      // A null userCred produces the untagged handle of a passkey registered before tagging
      function assertionForUser(
         opts: { userId?: string; userCred?: string | null; prfOutput?: Uint8Array } = {},
      ): Credential {
         const handleUserId = opts.userId ?? userId;
         let handle = untaggedHandle(handleUserId);
         if (opts.userCred !== null) {
            handle = createHandle(handleUserId, base64ToBytes(opts.userCred ?? userCred));
         }

         return {
            id: pkId,
            rawId: base64ToBytes(pkId).buffer,
            type: 'public-key',
            authenticatorAttachment: 'platform',
            response: {
               authenticatorData: new Uint8Array(37).buffer,
               clientDataJSON: new Uint8Array(1).buffer,
               signature: new Uint8Array(1).buffer,
               userHandle: base64ToBytes(handle).buffer,
            },
            getClientExtensionResults: () => prfResults(opts.prfOutput),
         } as unknown as Credential;
      }

      function prfResults(prfOutput?: Uint8Array) {
         return prfOutput ? { prf: { enabled: true, results: { first: prfOutput.slice().buffer } } } : {};
      }

      // A newly created passkey, without PRF output unless one is given
      function attestation(prfOutput?: Uint8Array): Credential {
         return {
            id: pkId,
            rawId: base64ToBytes(pkId).buffer,
            type: 'public-key',
            authenticatorAttachment: 'platform',
            response: {
               attestationObject: new Uint8Array(1).buffer,
               clientDataJSON: new Uint8Array(1).buffer,
               getTransports: () => ['internal'],
               getPublicKey: () => new Uint8Array(1).buffer,
               getPublicKeyAlgorithm: () => -7,
               getAuthenticatorData: () => new Uint8Array(37).buffer,
            },
            getClientExtensionResults: () => prfResults(prfOutput),
         } as unknown as Credential;
      }

      it('halts when sign-in names a different user than the passkey', async () => {
         let verifyUserId = userId;
         fetchMock.mockImplementation((url: URL) => ({
            ok: true,
            json: async () =>
               url.pathname.endsWith('/auth/options')
                  ? { challenge: bytesToBase64(getRandom(api.CHALLENGE_BYTES)) }
                  : { ...sessionResponse, userId: verifyUserId },
         }));
         vi.spyOn(navigator.credentials, 'get').mockResolvedValue(assertionForUser());

         await service.createSession();
         expect(service.hasSession()).toBe(true);

         await service.reauthenticate();
         expect(service.userId).toBe(userId);
         expect(service.halted).toBe(false);

         verifyUserId = otherUserId();
         await expect(service.reauthenticate()).rejects.toThrow();
         expect(service.halted).toBe(true);
      });

      it('halts when sign-in names a different passkey than the one used', async () => {
         let replyPkId = pkId;
         fetchMock.mockImplementation((url: URL) => ({
            ok: true,
            json: async () =>
               url.pathname.endsWith('/auth/options')
                  ? { challenge: bytesToBase64(getRandom(api.CHALLENGE_BYTES)) }
                  : { ...sessionResponse, pkId: replyPkId },
         }));
         vi.spyOn(navigator.credentials, 'get').mockResolvedValue(assertionForUser());

         await service.createSession();
         expect(service.hasSession()).toBe(true);
         expect(service.halted).toBe(false);

         service.logout(false);
         replyPkId = bytesToBase64(getRandom(cc.PKID_MIN_BYTES));
         await expect(service.createSession()).rejects.toThrow();
         expect(service.halted).toBe(true);
      });

      it('halts when sign-in reports no passkey', async () => {
         let replyPkId: string | undefined = pkId;
         fetchMock.mockImplementation((url: URL) => ({
            ok: true,
            json: async () =>
               url.pathname.endsWith('/auth/options')
                  ? { challenge: bytesToBase64(getRandom(api.CHALLENGE_BYTES)) }
                  : { ...sessionResponse, pkId: replyPkId },
         }));
         vi.spyOn(navigator.credentials, 'get').mockResolvedValue(assertionForUser());

         await service.createSession();
         expect(service.hasSession()).toBe(true);
         expect(service.halted).toBe(false);

         service.logout(false);
         replyPkId = undefined;
         await expect(service.createSession()).rejects.toThrow();
         expect(service.halted).toBe(true);
      });

      it('halts when reauthentication returns an account other than the session', async () => {
         let accountUserId = userId;
         let accountUserCred = userCred;
         vi.spyOn(navigator.credentials, 'get').mockImplementation(async () =>
            assertionForUser({ userId: accountUserId, userCred: accountUserCred }),
         );
         fetchMock.mockImplementation((url: URL) => ({
            ok: true,
            json: async () =>
               url.pathname.endsWith('/auth/options')
                  ? { challenge: bytesToBase64(getRandom(api.CHALLENGE_BYTES)) }
                  : { ...sessionResponse, userId: accountUserId, userCred: accountUserCred },
         }));

         await service.createSession();
         await service.reauthenticate();
         expect(service.halted).toBe(false);

         // The assertion's handle and the reply both carry the other account. The session's user
         // id is the only value that still differs.
         accountUserId = otherUserId();
         accountUserCred = bytesToBase64(getRandom(cc.USERCRED_BYTES));
         await expect(service.reauthenticate()).rejects.toThrow();
         expect(service.halted).toBe(true);
      });

      it('wipes the PRF key when reauthentication returns an account other than the session', async () => {
         primeLocalStorage();
         // @ts-expect-error — exercising private path
         await service._loginUser(sessionResponse, base64ToBytes(userCred), { userId, pkId });
         const accountUserId = otherUserId();
         const prfKey = getRandom(32);
         vi.spyOn(service, '_createSessionImpl').mockResolvedValue({
            serverLoginUserInfo: sessionResponse,
            prfKey,
            userHandle: createHandle(accountUserId, getRandom(cc.USERCRED_BYTES)),
            expected: { userId: accountUserId, pkId },
         });

         await expect(service.reauthenticate()).rejects.toThrow();
         expect(service.halted).toBe(true);
         expect(prfKey.every((byte) => byte === 0)).toBe(true);
      });

      it('signs out when reauthentication fails after the server accepts it', async () => {
         fetchMock.mockImplementation((url: URL) => ({
            ok: true,
            json: async () =>
               url.pathname.endsWith('/auth/options')
                  ? { challenge: bytesToBase64(getRandom(api.CHALLENGE_BYTES)) }
                  : sessionResponse,
         }));
         const getSpy = vi.spyOn(navigator.credentials, 'get').mockResolvedValue(assertionForUser());

         await service.createSession();
         await service.reauthenticate();
         expect(service.hasSession()).toBe(true);

         getSpy.mockRejectedValueOnce(new Error('cancelled'));
         await expect(service.reauthenticate()).rejects.toThrow(Error);
         expect(service.hasSession()).toBe(true);

         vi.spyOn(TestBed.inject(KeystoreService), 'create').mockRejectedValue(new Error('keystore unavailable'));
         await expect(service.reauthenticate()).rejects.toThrow(Error);
         expect(service.hasSession()).toBe(false);
      });

      it('another tab signing out stops a reauthentication before its message arrives', async () => {
         let signOut = false;
         fetchMock.mockImplementation((url: URL) => {
            if (signOut && url.pathname.endsWith('/auth/verify')) {
               // Signing out in any tab expires the session in localStorage, which all tabs share
               localStorage.setItem('sessionexpiry', new Date(Date.now() - 10000).toISOString());
            }
            return {
               ok: true,
               json: async () =>
                  url.pathname.endsWith('/auth/options')
                     ? { challenge: bytesToBase64(getRandom(api.CHALLENGE_BYTES)) }
                     : sessionResponse,
            };
         });
         vi.spyOn(navigator.credentials, 'get').mockResolvedValue(assertionForUser());

         await service.createSession();
         await service.reauthenticate();
         expect(service.hasSession()).toBe(true);
         const { version } = JSON.parse(sessionStorage.getItem('sessionstate')!);

         signOut = true;
         await expect(service.reauthenticate()).rejects.toThrow(Error);
         peerResponder.sendLogout({ pkId, version });
         await vi.waitFor(() => expect(service.hasSession()).toBe(false), { timeout: 5000 });
      });

      it('halts when registration verify names a different user', async () => {
         let optionsUserId = otherUserId();
         let verifyUserId = optionsUserId;
         fetchMock.mockImplementation((url: URL) => ({
            ok: true,
            json: async () =>
               url.pathname.endsWith('/reg/options')
                  ? regOptions(optionsUserId)
                  : { ...sessionResponse, userId: verifyUserId },
         }));
         vi.spyOn(navigator.credentials, 'create').mockResolvedValue(attestation());

         await service.newUser('test-user', async () => 'accept');
         expect(service.userId).toBe(optionsUserId);
         expect(service.halted).toBe(false);
         service.logout(false);

         // The second run registers its own account. reg/options issues each user id once.
         optionsUserId = otherUserId();
         verifyUserId = otherUserId();
         await expect(service.newUser('test-user', async () => 'accept')).rejects.toThrow();
         expect(service.halted).toBe(true);
      });

      it('halts when registration verify names a different passkey', async () => {
         let optionsUserId = otherUserId();
         let verifyPkId = pkId;
         fetchMock.mockImplementation((url: URL) => ({
            ok: true,
            json: async () =>
               url.pathname.endsWith('/reg/options')
                  ? regOptions(optionsUserId)
                  : { ...sessionResponse, userId: optionsUserId, pkId: verifyPkId },
         }));
         vi.spyOn(navigator.credentials, 'create').mockResolvedValue(attestation());

         await service.newUser('test-user', async () => 'accept');
         expect(service.halted).toBe(false);
         service.logout(false);

         // The second run registers its own account. reg/options issues each user id once.
         optionsUserId = otherUserId();
         verifyPkId = bytesToBase64(getRandom(cc.PKID_MIN_BYTES));
         await expect(service.newUser('test-user', async () => 'accept')).rejects.toThrow();
         expect(service.halted).toBe(true);
      });

      it('halts when add-passkey options name a different user', async () => {
         primeLocalStorage();
         // @ts-expect-error — exercising private path
         await service._loginUser(sessionResponse, base64ToBytes(userCred), { userId, pkId });

         let optionsUserId = userId;
         fetchMock.mockImplementation((url: URL) => ({
            ok: true,
            json: async () =>
               url.pathname.endsWith('/passkeys/options') ? regOptions(optionsUserId) : sessionResponse,
         }));
         const createSpy = vi.spyOn(navigator.credentials, 'create').mockResolvedValue(attestation());

         await service.addPasskey();
         expect(service.halted).toBe(false);

         optionsUserId = otherUserId();
         createSpy.mockClear();
         await expect(service.addPasskey()).rejects.toThrow();
         expect(createSpy).not.toHaveBeenCalled();
         expect(service.halted).toBe(true);
      });

      it('halts when the recovery options name a different user than the recovery words', async () => {
         const recoveryWords = entropyToMnemonic(api.recoverySecret(getRandom(api.RECOVERYID_BYTES), userId), wordlist);
         let confirmUserId = userId;
         fetchMock.mockImplementation((url: URL) => ({
            ok: true,
            json: async () => {
               if (url.pathname.endsWith('/recover3')) {
                  return { prf: false, challenge: bytesToBase64(getRandom(api.CHALLENGE_BYTES)), userCred };
               }
               return url.pathname.endsWith('/recover/confirm') ? regOptions(confirmUserId) : sessionResponse;
            },
         }));
         const createSpy = vi.spyOn(navigator.credentials, 'create').mockResolvedValue(attestation());

         await service.recover3(recoveryWords);
         expect(service.userId).toBe(userId);
         expect(service.halted).toBe(false);

         confirmUserId = otherUserId();
         createSpy.mockClear();
         await expect(service.recover3(recoveryWords)).rejects.toThrow();
         expect(createSpy).not.toHaveBeenCalled();
         expect(service.halted).toBe(true);
      });

      it('halts when recovery verify names a different user than the recovery words', async () => {
         const recoveryWords = entropyToMnemonic(api.recoverySecret(getRandom(api.RECOVERYID_BYTES), userId), wordlist);
         let verifyUserId = userId;
         fetchMock.mockImplementation((url: URL) => ({
            ok: true,
            json: async () => {
               if (url.pathname.endsWith('/recover3')) {
                  return { prf: false, challenge: bytesToBase64(getRandom(api.CHALLENGE_BYTES)), userCred };
               }
               return url.pathname.endsWith('/recover/confirm')
                  ? regOptions(userId)
                  : { ...sessionResponse, userId: verifyUserId };
            },
         }));
         vi.spyOn(navigator.credentials, 'create').mockResolvedValue(attestation());

         await service.recover3(recoveryWords);
         expect(service.halted).toBe(false);

         verifyUserId = otherUserId();
         await expect(service.recover3(recoveryWords)).rejects.toThrow();
         expect(service.halted).toBe(true);
      });

      it('halts when recovery verify names a different passkey than the one created', async () => {
         const recoveryWords = entropyToMnemonic(api.recoverySecret(getRandom(api.RECOVERYID_BYTES), userId), wordlist);
         let verifyPkId = pkId;
         fetchMock.mockImplementation((url: URL) => ({
            ok: true,
            json: async () => {
               if (url.pathname.endsWith('/recover3')) {
                  return { prf: false, challenge: bytesToBase64(getRandom(api.CHALLENGE_BYTES)), userCred };
               }
               return url.pathname.endsWith('/recover/confirm')
                  ? regOptions(userId)
                  : { ...sessionResponse, pkId: verifyPkId };
            },
         }));
         vi.spyOn(navigator.credentials, 'create').mockResolvedValue(attestation());

         await service.recover3(recoveryWords);
         expect(service.halted).toBe(false);

         verifyPkId = bytesToBase64(getRandom(cc.PKID_MIN_BYTES));
         await expect(service.recover3(recoveryWords)).rejects.toThrow();
         expect(service.halted).toBe(true);
      });

      it('halts before creating a passkey when a recovery link carries a different user credential', async () => {
         primeLocalStorage();
         // @ts-expect-error — exercising private path
         await service._loginUser(sessionResponse, base64ToBytes(userCred), { userId, pkId });
         fetchMock.mockImplementation((url: URL) => ({
            ok: true,
            json: async () => (url.pathname.endsWith('/recover') ? regOptions(userId) : sessionResponse),
         }));
         const createSpy = vi.spyOn(navigator.credentials, 'create').mockResolvedValue(attestation());

         await service.recover(userId, userCred);
         expect(service.halted).toBe(false);

         createSpy.mockClear();
         await expect(service.recover(userId, bytesToBase64(getRandom(cc.USERCRED_BYTES)))).rejects.toThrow();
         expect(createSpy).not.toHaveBeenCalled();
         expect(service.halted).toBe(true);
      });

      it('checks a recovery link against the pin when the link encodes the user id differently', async () => {
         primeLocalStorage();
         // @ts-expect-error — exercising private path
         await service._loginUser(sessionResponse, base64ToBytes(userCred), { userId, pkId });
         fetchMock.mockImplementation((url: URL) => ({
            ok: true,
            json: async () => (url.pathname.endsWith('/recover') ? regOptions(userId) : sessionResponse),
         }));
         const createSpy = vi.spyOn(navigator.credentials, 'create').mockResolvedValue(attestation());
         // Decodes to the same bytes as userId
         const respelledUserId = `${userId}==`;

         await service.recover(respelledUserId, userCred);
         expect(service.userId).toBe(userId);
         expect(service.halted).toBe(false);

         createSpy.mockClear();
         await expect(service.recover(respelledUserId, bytesToBase64(getRandom(cc.USERCRED_BYTES)))).rejects.toThrow();
         expect(createSpy).not.toHaveBeenCalled();
         expect(service.halted).toBe(true);
      });

      it('halts before creating a passkey when a recovery link opens on a browser with a PRF pin', async () => {
         primeLocalStorage();
         // @ts-expect-error — exercising private path
         await service._loginUser(sessionResponse, base64ToBytes(userCred), { userId, pkId });
         fetchMock.mockImplementation((url: URL) => ({
            ok: true,
            json: async () => (url.pathname.endsWith('/recover') ? regOptions(userId) : sessionResponse),
         }));
         const createSpy = vi.spyOn(navigator.credentials, 'create').mockResolvedValue(attestation());

         await service.recover(userId, userCred);
         expect(service.halted).toBe(false);

         // The account gains PRF, and a recovery link runs only in no-PRF mode
         // @ts-expect-error — exercising private path
         await service._loginUser({ ...sessionResponse, prf: true }, base64ToBytes(userCred), { userId, pkId });
         createSpy.mockClear();
         await expect(service.recover(userId, userCred)).rejects.toThrow();
         expect(createSpy).not.toHaveBeenCalled();
         expect(service.halted).toBe(true);
      });

      it('runs a recovery link in no-PRF mode when the reply reports PRF', async () => {
         fetchMock.mockImplementation((url: URL) => ({
            ok: true,
            json: async () =>
               url.pathname.endsWith('/recover') ? { ...regOptions(userId), prf: true } : sessionResponse,
         }));
         vi.spyOn(navigator.credentials, 'create').mockResolvedValue(attestation(getRandom(cc.KEY_BYTES)));

         await service.recover(userId, userCred);
         expect(service.halted).toBe(false);
         expect(service.prf).toBe(false);
      });

      it('leaves no pin when the passkey ceremony of a recovery link is cancelled', async () => {
         fetchMock.mockImplementation((url: URL) => ({
            ok: true,
            json: async () => (url.pathname.endsWith('/recover') ? regOptions(userId) : sessionResponse),
         }));
         const createSpy = vi
            .spyOn(navigator.credentials, 'create')
            .mockRejectedValueOnce(new DOMException('cancelled', 'NotAllowedError'))
            .mockResolvedValue(attestation());

         await expect(service.recover(userId, userCred)).rejects.toThrow();
         expect(service.halted).toBe(false);
         expect(localStorage.getItem(`${userId}accountpin`)).toBeNull();

         await service.recover(userId, userCred);
         expect(createSpy).toHaveBeenCalledTimes(2);
         expect(localStorage.getItem(`${userId}accountpin`)).not.toBeNull();
      });

      it('leaves no pin when the passkey ceremony of a recovery is cancelled', async () => {
         const recoveryWords = entropyToMnemonic(api.recoverySecret(getRandom(api.RECOVERYID_BYTES), userId), wordlist);
         fetchMock.mockImplementation((url: URL) => ({
            ok: true,
            json: async () => {
               if (url.pathname.endsWith('/recover3')) {
                  return { prf: false, challenge: bytesToBase64(getRandom(api.CHALLENGE_BYTES)), userCred };
               }
               return url.pathname.endsWith('/recover/confirm') ? regOptions(userId) : sessionResponse;
            },
         }));
         const createSpy = vi
            .spyOn(navigator.credentials, 'create')
            .mockRejectedValueOnce(new DOMException('cancelled', 'NotAllowedError'))
            .mockResolvedValue(attestation());

         await expect(service.recover3(recoveryWords)).rejects.toThrow();
         expect(service.halted).toBe(false);
         const paths = fetchMock.mock.calls.map((call) => (call[0] as URL).pathname);
         expect(paths.some((path) => path.endsWith('/recover/confirm'))).toBe(true);
         expect(localStorage.getItem(`${userId}accountpin`)).toBeNull();

         await service.recover3(recoveryWords);
         expect(createSpy).toHaveBeenCalledTimes(2);
         expect(localStorage.getItem(`${userId}accountpin`)).not.toBeNull();
      });

      it('halts when recovery verify reports no-PRF for a recovery that started in PRF mode', async () => {
         const { recoverySecret, recoveryWords } = newRecovery(userId, base64ToBytes(userCred));
         let verifyPrf = true;
         fetchMock.mockImplementation((url: URL) => ({
            ok: true,
            json: async () => {
               if (url.pathname.endsWith('/recover3')) {
                  return {
                     prf: true,
                     challenge: bytesToBase64(getRandom(api.CHALLENGE_BYTES)),
                     userCredEnc: await prfEncrypt(base64ToBytes(userCred), recoverySecret.slice(), userId),
                  };
               }
               return url.pathname.endsWith('/recover/confirm')
                  ? regOptions(userId)
                  : { ...sessionResponse, prf: verifyPrf };
            },
         }));
         const createSpy = vi
            .spyOn(navigator.credentials, 'create')
            .mockResolvedValue(attestation(getRandom(cc.KEY_BYTES)));

         await service.recover3(recoveryWords);
         expect(service.halted).toBe(false);

         localStorage.removeItem(`${userId}accountpin`);
         verifyPrf = false;
         createSpy.mockClear();
         await expect(service.recover3(recoveryWords)).rejects.toThrow();
         expect(createSpy).toHaveBeenCalledTimes(1);
         expect(service.halted).toBe(true);
         expect(localStorage.getItem(`${userId}accountpin`)).toBeNull();
      });

      it('halts when recovery verify reports PRF for a recovery that started in no-PRF mode', async () => {
         let verifyPrf = false;
         fetchMock.mockImplementation((url: URL) => ({
            ok: true,
            json: async () =>
               url.pathname.endsWith('/recover') ? regOptions(userId) : { ...sessionResponse, prf: verifyPrf },
         }));
         const createSpy = vi.spyOn(navigator.credentials, 'create').mockResolvedValue(attestation());

         await service.recover(userId, userCred);
         expect(service.halted).toBe(false);

         localStorage.removeItem(`${userId}accountpin`);
         verifyPrf = true;
         createSpy.mockClear();
         await expect(service.recover(userId, userCred)).rejects.toThrow();
         expect(createSpy).toHaveBeenCalledTimes(1);
         expect(service.halted).toBe(true);
         expect(localStorage.getItem(`${userId}accountpin`)).toBeNull();
      });

      function registeredHandle(options: CredentialCreationOptions): string {
         return bytesToBase64(new Uint8Array(options.publicKey!.user.id as ArrayBuffer));
      }

      // The browser creates the user credential, so the one it sent is what the handle must carry
      function sentUserCred(): Uint8Array<ArrayBuffer> {
         const call = fetchMock.mock.calls.find((call) => (call[0] as URL).pathname.endsWith('/reg/verify'))!;
         return base64ToBytes(JSON.parse((call[1] as RequestInit).body as string).userCred);
      }

      it('registers a new account passkey with a tagged handle', async () => {
         const newUserId = otherUserId();
         fetchMock.mockImplementation((url: URL) => ({
            ok: true,
            json: async () =>
               url.pathname.endsWith('/reg/options')
                  ? regOptions(newUserId)
                  : { ...sessionResponse, userId: newUserId },
         }));
         const createSpy = vi.spyOn(navigator.credentials, 'create').mockResolvedValue(attestation());

         await service.newUser('test-user', async () => 'accept');

         const created = registeredHandle(createSpy.mock.calls[0][0]!);
         expect(created).toBe(createHandle(newUserId, sentUserCred()));
      });

      it('gives a new account recovery words tagged with its user credential', async () => {
         const newUserId = otherUserId();
         fetchMock.mockImplementation((url: URL) => ({
            ok: true,
            json: async () =>
               url.pathname.endsWith('/reg/options')
                  ? regOptions(newUserId)
                  : { ...sessionResponse, userId: newUserId },
         }));
         vi.spyOn(navigator.credentials, 'create').mockResolvedValue(attestation());

         await service.newUser('test-user', async () => 'accept');

         const words = service.consumeRecoveryWords();
         expect(() => checkRecovery(words, sentUserCred())).not.toThrow();
         expect(() => checkRecovery(words, getRandom(cc.USERCRED_BYTES))).toThrow();
      });

      it('keeps no recovery words when a new account fails to sign in', async () => {
         let newUserId = otherUserId();
         fetchMock.mockImplementation((url: URL) => ({
            ok: true,
            json: async () =>
               url.pathname.endsWith('/reg/options')
                  ? regOptions(newUserId)
                  : { ...sessionResponse, userId: newUserId },
         }));
         vi.spyOn(navigator.credentials, 'create').mockResolvedValue(attestation());

         await service.newUser('test-user', async () => 'accept');
         expect(service.hasRecoveryWords()).toBe(true);

         service.forgetUser(false);
         newUserId = otherUserId();
         vi.spyOn(TestBed.inject(KeystoreService), 'create').mockRejectedValue(new Error('keystore unavailable'));

         await expect(service.newUser('test-user', async () => 'accept')).rejects.toThrow(Error);
         expect(service.hasSession()).toBe(false);
         expect(service.hasRecoveryWords()).toBe(false);
      });

      it('registers an added passkey with a tagged handle', async () => {
         primeLocalStorage();
         // @ts-expect-error — exercising private path
         await service._loginUser(sessionResponse, base64ToBytes(userCred), { userId, pkId });

         fetchMock.mockImplementation((url: URL) => ({
            ok: true,
            json: async () => (url.pathname.endsWith('/passkeys/options') ? regOptions(userId) : sessionResponse),
         }));
         const createSpy = vi.spyOn(navigator.credentials, 'create').mockResolvedValue(attestation());

         await service.addPasskey();

         const created = registeredHandle(createSpy.mock.calls[0][0]!);
         expect(created).toBe(createHandle(userId, base64ToBytes(userCred)));
      });

      it('registers a recovered passkey with a tagged handle', async () => {
         fetchMock.mockImplementation((url: URL) => ({
            ok: true,
            json: async () => {
               if (url.pathname.endsWith('/recover3')) {
                  return { prf: false, challenge: bytesToBase64(getRandom(api.CHALLENGE_BYTES)), userCred };
               }
               return url.pathname.endsWith('/recover/confirm') ? regOptions(userId) : sessionResponse;
            },
         }));
         const createSpy = vi.spyOn(navigator.credentials, 'create').mockResolvedValue(attestation());

         await service.recover3(newRecovery(userId, base64ToBytes(userCred)).recoveryWords);

         const created = registeredHandle(createSpy.mock.calls[0][0]!);
         expect(created).toBe(createHandle(userId, base64ToBytes(userCred)));
      });

      it('sends neither the handle nor the recovery word secrets to reg/verify', async () => {
         const newUserId = otherUserId();
         fetchMock.mockImplementation((url: URL) => ({
            ok: true,
            json: async () =>
               url.pathname.endsWith('/reg/options')
                  ? regOptions(newUserId)
                  : { ...sessionResponse, userId: newUserId },
         }));
         vi.spyOn(navigator.credentials, 'create').mockResolvedValue(attestation());

         await service.newUser('test-user', async () => 'accept');

         const call = fetchMock.mock.calls.find((call) => (call[0] as URL).pathname.endsWith('/reg/verify'))!;
         const body = (call[1] as RequestInit).body as string;
         expect(body).not.toContain(createHandle(newUserId, sentUserCred()));
         for (const secretText of wordsSecretTexts(service.consumeRecoveryWords())) {
            expect(body).not.toContain(secretText);
         }
      });

      it('sends neither the handle nor its tag to auth/verify', async () => {
         vi.spyOn(navigator.credentials, 'get').mockResolvedValue(assertionForUser());
         fetchMock.mockImplementation((url: URL) => ({
            ok: true,
            json: async () =>
               url.pathname.endsWith('/auth/options')
                  ? { challenge: bytesToBase64(getRandom(api.CHALLENGE_BYTES)) }
                  : sessionResponse,
         }));

         await service.createSession();

         const call = fetchMock.mock.calls.find((call) => (call[0] as URL).pathname.endsWith('/auth/verify'))!;
         const body = (call[1] as RequestInit).body as string;
         expect(body).not.toContain(handleTag(userId, base64ToBytes(userCred)));
         expect(body).not.toContain(createHandle(userId, base64ToBytes(userCred)));
         expect(body).toContain(userId);
      });

      it('sends neither the handle nor the recovery word secrets to the recovery requests', async () => {
         fetchMock.mockImplementation((url: URL) => ({
            ok: true,
            json: async () => {
               if (url.pathname.endsWith('/recover3')) {
                  return { prf: false, challenge: bytesToBase64(getRandom(api.CHALLENGE_BYTES)), userCred };
               }
               return url.pathname.endsWith('/recover/confirm') ? regOptions(userId) : sessionResponse;
            },
         }));
         vi.spyOn(navigator.credentials, 'create').mockResolvedValue(attestation());

         const recoveryWords = newRecovery(userId, base64ToBytes(userCred)).recoveryWords;
         await service.recover3(recoveryWords);

         const secretTexts = wordsSecretTexts(recoveryWords);
         for (const call of fetchMock.mock.calls) {
            const body = String((call[1] as RequestInit)?.body ?? '');
            expect(body).not.toContain(createHandle(userId, base64ToBytes(userCred)));
            for (const secretText of secretTexts) {
               expect(body).not.toContain(secretText);
            }
         }
      });

      it('signs in with an untagged handle and no pin', async () => {
         vi.spyOn(navigator.credentials, 'get').mockResolvedValue(assertionForUser({ userCred: null }));
         fetchMock.mockImplementation((url: URL) => ({
            ok: true,
            json: async () =>
               url.pathname.endsWith('/auth/options')
                  ? { challenge: bytesToBase64(getRandom(api.CHALLENGE_BYTES)) }
                  : sessionResponse,
         }));
         localStorage.removeItem(`${userId}accountpin`);

         await service.createSession();

         expect(service.hasSession()).toBe(true);
         expect(service.halted).toBe(false);
         expect(service.userId).toBe(userId);
      });

      it('halts when sign-in resolves a user credential the handle tag rejects', async () => {
         let replyUserCred = userCred;
         vi.spyOn(navigator.credentials, 'get').mockResolvedValue(assertionForUser());
         fetchMock.mockImplementation((url: URL) => ({
            ok: true,
            json: async () =>
               url.pathname.endsWith('/auth/options')
                  ? { challenge: bytesToBase64(getRandom(api.CHALLENGE_BYTES)) }
                  : { ...sessionResponse, userCred: replyUserCred },
         }));

         await service.createSession();
         expect(service.hasSession()).toBe(true);
         expect(service.halted).toBe(false);

         // Without a pin, the handle's tag is the only value that can reject the reply
         service.logout(false);
         localStorage.removeItem(`${userId}accountpin`);
         replyUserCred = bytesToBase64(getRandom(cc.USERCRED_BYTES));

         await expect(service.createSession()).rejects.toThrow();
         expect(service.halted).toBe(true);
         expect(localStorage.getItem(`${userId}accountpin`)).toBeNull();
      });

      it('halts when a first sign-in to an account resolves a user credential the handle tag rejects', async () => {
         let accountUserId = userId;
         let replyUserCred = userCred;
         vi.spyOn(navigator.credentials, 'get').mockImplementation(async () =>
            assertionForUser({ userId: accountUserId }),
         );
         fetchMock.mockImplementation((url: URL) => ({
            ok: true,
            json: async () =>
               url.pathname.endsWith('/auth/options')
                  ? { challenge: bytesToBase64(getRandom(api.CHALLENGE_BYTES)) }
                  : { ...sessionResponse, userId: accountUserId, userCred: replyUserCred },
         }));

         await service.createSession();
         expect(service.halted).toBe(false);

         // The handle and the reply hold the same user id. No pin exists for that account.
         service.logout(false);
         accountUserId = otherUserId();
         replyUserCred = bytesToBase64(getRandom(cc.USERCRED_BYTES));

         await expect(service.createSession()).rejects.toThrow();
         expect(service.halted).toBe(true);
         expect(localStorage.getItem(`${accountUserId}accountpin`)).toBeNull();
      });

      it('halts when reauthentication resolves a user credential the handle tag rejects', async () => {
         let handleUserCred = userCred;
         vi.spyOn(navigator.credentials, 'get').mockImplementation(async () =>
            assertionForUser({ userCred: handleUserCred }),
         );
         fetchMock.mockImplementation((url: URL) => ({
            ok: true,
            json: async () =>
               url.pathname.endsWith('/auth/options')
                  ? { challenge: bytesToBase64(getRandom(api.CHALLENGE_BYTES)) }
                  : sessionResponse,
         }));

         await service.createSession();
         await service.reauthenticate();
         expect(service.halted).toBe(false);

         // The reply and the pin are unchanged, so the handle's tag is the only value that differs
         handleUserCred = bytesToBase64(getRandom(cc.USERCRED_BYTES));
         await expect(service.reauthenticate()).rejects.toThrow();
         expect(service.halted).toBe(true);
      });

      it('halts when recovery words carry a tag the user credential does not match', async () => {
         const words = newRecovery(userId, base64ToBytes(userCred)).recoveryWords;
         let replyUserCred = userCred;
         fetchMock.mockImplementation((url: URL) => ({
            ok: true,
            json: async () => {
               if (url.pathname.endsWith('/recover3')) {
                  return {
                     prf: false,
                     challenge: bytesToBase64(getRandom(api.CHALLENGE_BYTES)),
                     userCred: replyUserCred,
                  };
               }
               return url.pathname.endsWith('/recover/confirm') ? regOptions(userId) : sessionResponse;
            },
         }));
         vi.spyOn(navigator.credentials, 'create').mockResolvedValue(attestation());

         await service.recover3(words);
         expect(service.halted).toBe(false);

         // Without a pin, the words' tag is the only value that can reject the reply
         localStorage.removeItem(`${userId}accountpin`);
         replyUserCred = bytesToBase64(getRandom(cc.USERCRED_BYTES));

         await expect(service.recover3(words)).rejects.toThrow();
         expect(service.halted).toBe(true);
         expect(localStorage.getItem(`${userId}accountpin`)).toBeNull();
      });

      it('halts when a first recovery of an account resolves a user credential the word tag rejects', async () => {
         let accountUserId = userId;
         let replyUserCred = userCred;
         fetchMock.mockImplementation((url: URL) => ({
            ok: true,
            json: async () => {
               if (url.pathname.endsWith('/recover3')) {
                  return {
                     prf: false,
                     challenge: bytesToBase64(getRandom(api.CHALLENGE_BYTES)),
                     userCred: replyUserCred,
                  };
               }
               return url.pathname.endsWith('/recover/confirm')
                  ? regOptions(accountUserId)
                  : { ...sessionResponse, userId: accountUserId };
            },
         }));
         vi.spyOn(navigator.credentials, 'create').mockResolvedValue(attestation());
         const accountWords = () => newRecovery(accountUserId, base64ToBytes(userCred)).recoveryWords;

         await service.recover3(accountWords());
         expect(service.halted).toBe(false);

         // The words and the reply hold the same user id. No pin exists for that account.
         accountUserId = otherUserId();
         replyUserCred = bytesToBase64(getRandom(cc.USERCRED_BYTES));

         await expect(service.recover3(accountWords())).rejects.toThrow();
         expect(service.halted).toBe(true);
         expect(localStorage.getItem(`${accountUserId}accountpin`)).toBeNull();
      });

      it('halts when a PRF sign-in resolves a user credential the handle tag rejects', async () => {
         const prfOutput = getRandom(cc.KEY_BYTES);
         let replyUserCred = base64ToBytes(userCred);
         vi.spyOn(navigator.credentials, 'get').mockResolvedValue(assertionForUser({ prfOutput }));
         fetchMock.mockImplementation((url: URL) => ({
            ok: true,
            json: async () =>
               url.pathname.endsWith('/auth/options')
                  ? { challenge: bytesToBase64(getRandom(api.CHALLENGE_BYTES)) }
                  : {
                       ...sessionResponse,
                       prf: true,
                       passkeyUserCredEnc: await prfEncrypt(replyUserCred.slice(), prfOutput.slice(), userId),
                    },
         }));

         await service.createSession();
         expect(service.hasSession()).toBe(true);
         expect(service.halted).toBe(false);

         // Without a pin, the handle's tag is the only value that can reject the reply
         service.logout(false);
         localStorage.removeItem(`${userId}accountpin`);
         replyUserCred = getRandom(cc.USERCRED_BYTES);

         await expect(service.createSession()).rejects.toThrow();
         expect(service.halted).toBe(true);
         expect(localStorage.getItem(`${userId}accountpin`)).toBeNull();
      });

      it('halts when PRF reauthentication resolves a user credential the handle tag rejects', async () => {
         const prfOutput = getRandom(cc.KEY_BYTES);
         let handleUserCred = userCred;
         vi.spyOn(navigator.credentials, 'get').mockImplementation(async () =>
            assertionForUser({ userCred: handleUserCred, prfOutput }),
         );
         fetchMock.mockImplementation((url: URL) => ({
            ok: true,
            json: async () =>
               url.pathname.endsWith('/auth/options')
                  ? { challenge: bytesToBase64(getRandom(api.CHALLENGE_BYTES)) }
                  : {
                       ...sessionResponse,
                       prf: true,
                       passkeyUserCredEnc: await prfEncrypt(base64ToBytes(userCred), prfOutput.slice(), userId),
                    },
         }));

         await service.createSession();
         await service.reauthenticate();
         expect(service.halted).toBe(false);

         // The reply and the pin are unchanged, so the handle's tag is the only value that differs
         handleUserCred = bytesToBase64(getRandom(cc.USERCRED_BYTES));
         await expect(service.reauthenticate()).rejects.toThrow();
         expect(service.halted).toBe(true);
      });

      it('halts when a PRF recovery resolves a user credential the word tag rejects', async () => {
         const prfOutput = getRandom(cc.KEY_BYTES);
         const { recoverySecret, recoveryWords } = newRecovery(userId, base64ToBytes(userCred));
         let replyUserCred = base64ToBytes(userCred);
         fetchMock.mockImplementation((url: URL) => ({
            ok: true,
            json: async () => {
               if (url.pathname.endsWith('/recover3')) {
                  return {
                     prf: true,
                     challenge: bytesToBase64(getRandom(api.CHALLENGE_BYTES)),
                     userCredEnc: await prfEncrypt(replyUserCred.slice(), recoverySecret.slice(), userId),
                  };
               }
               return url.pathname.endsWith('/recover/confirm')
                  ? regOptions(userId)
                  : { ...sessionResponse, prf: true };
            },
         }));
         vi.spyOn(navigator.credentials, 'create').mockResolvedValue(attestation(prfOutput));

         await service.recover3(recoveryWords);
         expect(service.hasSession()).toBe(true);
         expect(service.halted).toBe(false);

         // Without a pin, the words' tag is the only value that can reject the reply
         localStorage.removeItem(`${userId}accountpin`);
         replyUserCred = getRandom(cc.USERCRED_BYTES);

         await expect(service.recover3(recoveryWords)).rejects.toThrow();
         expect(service.halted).toBe(true);
         expect(localStorage.getItem(`${userId}accountpin`)).toBeNull();
      });
   });

   describe('peer message handling', () => {
      it('login with higher version and matching pkId adopts via relay', async () => {
         primeLocalStorage();
         // @ts-expect-error — exercising private path
         await service._loginUser(sessionResponse, base64ToBytes(userCred), { userId, pkId });
         const phase1 = JSON.parse(sessionStorage.getItem('sessionstate')!);

         const signals = stubSignals();
         fetchMock.mockClear();
         const keystoreSvc = TestBed.inject(KeystoreService);
         const createSpy = vi.spyOn(keystoreSvc, 'create');
         const events: AuthEvent[] = [];
         service.on(allAuthEvents).subscribe((ed) => events.push(ed.event));

         peerResponder.setCredentialProvider(() => ({
            pkId,
            userCredEnc: phase1.userCredEnc,
            userCredExpiry: peerExpiry,
            version: phase1.version + 5,
         }));
         peerResponder.sendLogin({
            pkId,
            userCredEnc: phase1.userCredEnc,
            userCredExpiry: peerExpiry,
            version: phase1.version + 5,
         });

         await vi.waitFor(() => expect(events).toEqual([AuthEvent.Login]), { timeout: 5000 });

         expect(createSpy).not.toHaveBeenCalled();
         expect(fetchMock).toHaveBeenCalled();
         const restored = JSON.parse(sessionStorage.getItem('sessionstate')!);
         expect(restored.version).toBe(phase1.version + 5);
         expect(service.hasSession()).toBe(true);
         // The peer tab signaled its own login, so adopting it must not signal again
         expect(signals.signalAllAcceptedCredentials).not.toHaveBeenCalled();
      });

      // Returns before the second adoption finishes, so callers wait for its outcome
      async function adoptPeerLogins(otherReply: object): Promise<{ events: AuthEvent[]; secondVersion: number }> {
         primeLocalStorage();
         // @ts-expect-error — exercising private path
         await service._loginUser(sessionResponse, base64ToBytes(userCred), { userId, pkId });
         const phase1 = JSON.parse(sessionStorage.getItem('sessionstate')!);
         const peerLogin = (version: number) => ({
            pkId,
            userCredEnc: phase1.userCredEnc,
            userCredExpiry: peerExpiry,
            version,
         });
         const events: AuthEvent[] = [];
         service.on(allAuthEvents).subscribe((ed) => events.push(ed.event));
         let reply: object = sessionResponse;
         fetchMock.mockImplementation(async () => ({ ok: true, json: async () => reply }));

         peerResponder.sendLogin(peerLogin(phase1.version + 1));
         await vi.waitFor(() => expect(events).toEqual([AuthEvent.Login]), { timeout: 5000 });
         expect(service.halted).toBe(false);

         reply = otherReply;
         peerResponder.sendLogin(peerLogin(phase1.version + 2));
         return { events, secondVersion: phase1.version + 2 };
      }

      it('login adoption succeeds again when the server reports the same user and passkey', async () => {
         const { events, secondVersion } = await adoptPeerLogins(sessionResponse);

         await vi.waitFor(() => expect(events).toEqual([AuthEvent.Login, AuthEvent.Login]), { timeout: 5000 });
         expect(service.halted).toBe(false);
         expect(service.hasSession()).toBe(true);
         expect(service.userId).toBe(userId);
         expect(service.pkId).toBe(pkId);
         expect(JSON.parse(sessionStorage.getItem('sessionstate')!).version).toBe(secondVersion);
      });

      it('login adoption halts when the server reports a different user', async () => {
         await adoptPeerLogins({
            ...sessionResponse,
            userId: bytesToBase64(getRandom(cc.USERID_BYTES)),
            userName: 'other-user',
         });

         await vi.waitFor(() => expect(service.halted).toBe(true), { timeout: 5000 });
         expect(service.hasSession()).toBe(false);
         expect(localStorage.getItem('userid')).toBe(userId);
         expect(localStorage.getItem('username')).toBe('test-user');
      });

      it('login adoption halts when the server reports a different user and passkey', async () => {
         await adoptPeerLogins({
            ...sessionResponse,
            userId: bytesToBase64(getRandom(cc.USERID_BYTES)),
            userName: 'other-user',
            pkId: bytesToBase64(getRandom(cc.PKID_MIN_BYTES)),
         });

         await vi.waitFor(() => expect(service.halted).toBe(true), { timeout: 5000 });
         expect(service.hasSession()).toBe(false);
         expect(localStorage.getItem('userid')).toBe(userId);
         expect(localStorage.getItem('pkid')).toBe(pkId);
      });

      it('login adoption keeps the current session when the server reports a different passkey', async () => {
         const { events } = await adoptPeerLogins({
            ...sessionResponse,
            pkId: bytesToBase64(getRandom(cc.PKID_MIN_BYTES)),
         });
         // The failed adoption is reported only to the console
         const errorSpy = vi.spyOn(console, 'error').mockImplementation(() => {});

         await vi.waitFor(() => expect(errorSpy).toHaveBeenCalled(), { timeout: 5000 });
         expect(service.halted).toBe(false);
         expect(service.hasSession()).toBe(true);
         expect(service.pkId).toBe(pkId);
         expect(events).toEqual([AuthEvent.Login]);
         expect(localStorage.getItem('pkid')).toBe(pkId);
      });

      it('login adoption does not sign a tab back in after it signs out during the adoption', async () => {
         primeLocalStorage();
         // @ts-expect-error — exercising private path
         await service._loginUser(sessionResponse, base64ToBytes(userCred), { userId, pkId });
         const phase1 = JSON.parse(sessionStorage.getItem('sessionstate')!);
         let releaseReply!: () => void;
         const replyHeld = new Promise<void>((resolve) => {
            releaseReply = resolve;
         });
         fetchMock.mockImplementation(async () => {
            await replyHeld;
            return { ok: true, json: async () => sessionResponse };
         });

         peerResponder.sendLogin({
            pkId,
            userCredEnc: phase1.userCredEnc,
            userCredExpiry: peerExpiry,
            version: phase1.version + 1,
         });
         await vi.waitFor(() => expect(fetchMock).toHaveBeenCalled(), { timeout: 5000 });
         service.logout(false);
         // The failed adoption is reported only to the console
         const errorSpy = vi.spyOn(console, 'error').mockImplementation(() => {});
         releaseReply();

         await vi.waitFor(() => expect(errorSpy).toHaveBeenCalled(), { timeout: 5000 });
         expect(service.hasSession()).toBe(false);
         expect(service.halted).toBe(false);
      });

      it('login adoption signs out without a halt when the server reports the session unverified', async () => {
         const { events } = await adoptPeerLogins({ verified: false });

         await vi.waitFor(() => expect(events).toEqual([AuthEvent.Login, AuthEvent.Logout]), { timeout: 5000 });
         expect(service.hasSession()).toBe(false);
         expect(service.halted).toBe(false);
      });

      it('login with lower-or-equal version is ignored', async () => {
         primeLocalStorage();
         // @ts-expect-error — exercising private path
         await service._loginUser(sessionResponse, base64ToBytes(userCred), { userId, pkId });
         const phase1 = JSON.parse(sessionStorage.getItem('sessionstate')!);

         fetchMock.mockClear();
         const events: AuthEvent[] = [];
         service.on(allAuthEvents).subscribe((ed) => events.push(ed.event));

         peerResponder.sendLogin({
            pkId,
            userCredEnc: 'stale',
            userCredExpiry: peerExpiry,
            version: phase1.version,
         });

         await new Promise((resolve) => setTimeout(resolve, 200));

         expect(fetchMock).not.toHaveBeenCalled();
         const after = JSON.parse(sessionStorage.getItem('sessionstate')!);
         expect(after.userCredEnc).toBe(phase1.userCredEnc);
         expect(after.version).toBe(phase1.version);
         expect(events).toEqual([]);
      });

      it('login with unknown pkId for same user emits logout', async () => {
         primeLocalStorage();
         // @ts-expect-error — exercising private path
         await service._loginUser(sessionResponse, base64ToBytes(userCred), { userId, pkId });
         const phase1 = JSON.parse(sessionStorage.getItem('sessionstate')!);
         const strangerPkId = bytesToBase64(getRandom(cc.PKID_MIN_BYTES));
         const events: AuthEvent[] = [];
         service.on([AuthEvent.Logout, AuthEvent.Forget]).subscribe((ed) => events.push(ed.event));

         peerResponder.sendLogin({
            pkId: strangerPkId,
            userCredEnc: 'fresher',
            userCredExpiry: peerExpiry,
            version: phase1.version + 1,
         });

         await vi.waitFor(() => expect(events).toEqual([AuthEvent.Logout]), { timeout: 5000 });
         expect(service.hasSession()).toBe(false);
      });

      it('login with unknown pkId for a different user emits forget', async () => {
         primeLocalStorage();
         // @ts-expect-error — exercising private path
         await service._loginUser(sessionResponse, base64ToBytes(userCred), { userId, pkId });
         const phase1 = JSON.parse(sessionStorage.getItem('sessionstate')!);
         const strangerPkId = bytesToBase64(getRandom(cc.PKID_MIN_BYTES));
         const events: AuthEvent[] = [];
         service.on([AuthEvent.Logout, AuthEvent.Forget]).subscribe((ed) => events.push(ed.event));

         // Simulate another tab signing in as a different user.
         localStorage.setItem('userid', bytesToBase64(getRandom(cc.USERID_BYTES)));

         peerResponder.sendLogin({
            pkId: strangerPkId,
            userCredEnc: 'fresher',
            userCredExpiry: peerExpiry,
            version: phase1.version + 1,
         });

         await vi.waitFor(() => expect(events).toEqual([AuthEvent.Forget]), { timeout: 5000 });
         expect(service.hasSession()).toBe(false);
      });

      it('logout with version >= local triggers logout', async () => {
         primeLocalStorage();
         // @ts-expect-error — exercising private path
         await service._loginUser(sessionResponse, base64ToBytes(userCred), { userId, pkId });
         const phase1 = JSON.parse(sessionStorage.getItem('sessionstate')!);
         const events: AuthEvent[] = [];
         service.on(allAuthEvents).subscribe((ed) => events.push(ed.event));

         peerResponder.sendLogout({ pkId, version: phase1.version });

         await vi.waitFor(() => expect(events).toEqual([AuthEvent.Logout]), { timeout: 5000 });
         expect(service.hasSession()).toBe(false);
      });

      it('logout with version < local is ignored', async () => {
         primeLocalStorage();
         // @ts-expect-error — exercising private path
         await service._loginUser(sessionResponse, base64ToBytes(userCred), { userId, pkId });
         const phase1 = JSON.parse(sessionStorage.getItem('sessionstate')!);
         const events: AuthEvent[] = [];
         service.on(allAuthEvents).subscribe((ed) => events.push(ed.event));

         fetchMock.mockClear();
         peerResponder.sendLogout({ pkId, version: phase1.version - 1 });

         await new Promise((resolve) => setTimeout(resolve, 50));
         expect(fetchMock).not.toHaveBeenCalled();
         expect(service.hasSession()).toBe(true);
         expect(events).toEqual([]);
      });

      it('forget triggers local forget', async () => {
         primeLocalStorage();
         // @ts-expect-error — exercising private path
         await service._loginUser(sessionResponse, base64ToBytes(userCred), { userId, pkId });
         expect(service.hasSession()).toBe(true);
         const events: AuthEvent[] = [];
         service.on(allAuthEvents).subscribe((ed) => events.push(ed.event));

         // Real sender of forget clears shared localStorage before broadcasting.
         localStorage.removeItem('userid');
         localStorage.removeItem('username');
         localStorage.removeItem('pkid');
         peerResponder.sendForget();

         await vi.waitFor(() => expect(events).toEqual([AuthEvent.Forget]), { timeout: 5000 });
         expect(service.hasSession()).toBe(false);
         expect(service.validKnownUser()).toBe(false);
      });

      it('userInfoChanged for matching pkId triggers refreshUserInfo', async () => {
         primeLocalStorage();
         // @ts-expect-error — exercising private path
         await service._loginUser(sessionResponse, base64ToBytes(userCred), { userId, pkId });

         const signals = stubSignals();
         fetchMock.mockClear();
         fetchMock.mockResolvedValue({
            ok: true,
            json: async () => ({ ...sessionResponse, userName: 'peer-renamed' }),
         });

         peerResponder.sendUserInfoChanged({ pkId });

         await vi.waitFor(() => expect(service.userName).toBe('peer-renamed'), { timeout: 5000 });

         const calledUrl = fetchMock.mock.calls[0][0] as URL;
         expect(calledUrl.pathname).toContain('/user');
         // A peer refresh may read a stale passkey list, so it must not signal
         expect(signals.signalAllAcceptedCredentials).not.toHaveBeenCalled();
      });

      it('forget with no session emits forget', async () => {
         const events: AuthEvent[] = [];
         service.on(allAuthEvents).subscribe((ed) => events.push(ed.event));

         peerResponder.sendForget();

         await vi.waitFor(() => expect(events).toEqual([AuthEvent.Forget]), { timeout: 5000 });
      });

      it('forget when not logged in - same user emits forget', async () => {
         primeLocalStorage();
         const events: AuthEvent[] = [];
         service.on(allAuthEvents).subscribe((ed) => events.push(ed.event));

         peerResponder.sendForget();

         await vi.waitFor(() => expect(events).toEqual([AuthEvent.Forget]), { timeout: 5000 });
      });

      it('forget when not logged in - different user emits forget', async () => {
         primeLocalStorage();
         // @ts-expect-error — exercising private path
         service._setSessionState({ userId: bytesToBase64(getRandom(cc.USERID_BYTES)) });
         const events: AuthEvent[] = [];
         service.on(allAuthEvents).subscribe((ed) => events.push(ed.event));

         peerResponder.sendForget();

         await vi.waitFor(() => expect(events).toEqual([AuthEvent.Forget]), { timeout: 5000 });
      });

      it('logout with no session is no action', async () => {
         const events: AuthEvent[] = [];
         service.on(allAuthEvents).subscribe((ed) => events.push(ed.event));

         peerResponder.sendLogout({ pkId, version: 1 });

         await new Promise((resolve) => setTimeout(resolve, 50));
         expect(events).toEqual([]);
      });

      it('logout when not logged in - same user is no action', async () => {
         primeLocalStorage();
         const events: AuthEvent[] = [];
         service.on(allAuthEvents).subscribe((ed) => events.push(ed.event));

         peerResponder.sendLogout({ pkId, version: 1 });

         await new Promise((resolve) => setTimeout(resolve, 50));
         expect(events).toEqual([]);
      });

      it('logout when not logged in - different user is no action', async () => {
         primeLocalStorage();
         // @ts-expect-error — exercising private path
         service._setSessionState({ userId: bytesToBase64(getRandom(cc.USERID_BYTES)) });
         const events: AuthEvent[] = [];
         service.on(allAuthEvents).subscribe((ed) => events.push(ed.event));

         peerResponder.sendLogout({ pkId, version: 1 });

         await new Promise((resolve) => setTimeout(resolve, 50));
         expect(events).toEqual([]);
      });

      it('login with no session emits forget', async () => {
         const events: AuthEvent[] = [];
         service.on(allAuthEvents).subscribe((ed) => events.push(ed.event));

         peerResponder.sendLogin({
            pkId,
            userCredEnc: 'enc',
            userCredExpiry: peerExpiry,
            version: 1,
         });

         await vi.waitFor(() => expect(events).toEqual([AuthEvent.Forget]), { timeout: 5000 });
      });

      it('login when not logged in - same user is no action', async () => {
         primeLocalStorage();
         const events: AuthEvent[] = [];
         service.on(allAuthEvents).subscribe((ed) => events.push(ed.event));

         peerResponder.sendLogin({
            pkId,
            userCredEnc: 'enc',
            userCredExpiry: peerExpiry,
            version: 1,
         });

         await new Promise((resolve) => setTimeout(resolve, 50));
         expect(events).toEqual([]);
      });

      it('login when not logged in - different user emits forget', async () => {
         primeLocalStorage();
         // Simulate session state preserved from a previous session as a different user.
         // @ts-expect-error — exercising private path
         service._setSessionState({ userId: bytesToBase64(getRandom(cc.USERID_BYTES)) });
         const events: AuthEvent[] = [];
         service.on(allAuthEvents).subscribe((ed) => events.push(ed.event));

         peerResponder.sendLogin({
            pkId,
            userCredEnc: 'enc',
            userCredExpiry: peerExpiry,
            version: 1,
         });

         await vi.waitFor(() => expect(events).toEqual([AuthEvent.Forget]), { timeout: 5000 });
      });
   });

   describe('webauthn signals', () => {
      let signals: ReturnType<typeof stubSignals>;
      let otherPkId: string;
      let newPkId: string;

      function expectSignaledToBothHandles(signal: ReturnType<typeof vi.fn>, fields: object) {
         const rpId = window.location.hostname;
         const taggedHandle = createHandle(userId, base64ToBytes(userCred));
         expect(signal).toHaveBeenCalledTimes(2);
         expect(signal).toHaveBeenCalledWith({ rpId, userId: taggedHandle, ...fields });
         expect(signal).toHaveBeenCalledWith({ rpId, userId: untaggedHandle(userId), ...fields });
      }

      beforeEach(async () => {
         otherPkId = bytesToBase64(getRandom(cc.PKID_MIN_BYTES));
         newPkId = bytesToBase64(getRandom(cc.PKID_MIN_BYTES));

         primeLocalStorage();
         // @ts-expect-error — exercising private path
         await service._loginUser(withPasskeys(pkId, otherPkId), base64ToBytes(userCred), { userId, pkId });

         // The passkey ceremony cannot run here, so stand in for the new passkey
         const regResponse = {
            id: newPkId,
            rawId: newPkId,
            type: 'public-key',
            response: { clientDataJSON: '', attestationObject: '' },
            clientExtensionResults: {},
         };
         // @ts-expect-error — exercising private path
         vi.spyOn(service, '_startRegistration').mockResolvedValue({ regResponse, prfKey: null });

         signals = stubSignals();
      });

      it('signing in signals passkey update', async () => {
         service.logout(false);
         vi.spyOn(service, '_createSessionImpl').mockResolvedValue({
            serverLoginUserInfo: withPasskeys(pkId, newPkId),
            prfKey: null,
            userHandle: createHandle(userId, base64ToBytes(userCred)),
            expected: { userId, pkId },
         });

         await service.createSession(userId);

         expectSignaledToBothHandles(signals.signalAllAcceptedCredentials, {
            allAcceptedCredentialIds: [pkId, newPkId],
         });
      });

      it('adding a passkey signals the verified list', async () => {
         const options = {
            user: { id: userId, name: 'test-user', displayName: 'test-user' },
            challenge: bytesToBase64(getRandom(api.CHALLENGE_BYTES)),
         };
         fetchMock
            .mockResolvedValueOnce({ ok: true, json: async () => options })
            .mockResolvedValueOnce({ ok: true, json: async () => withPasskeys(pkId, otherPkId, newPkId) });

         await service.addPasskey();

         expectSignaledToBothHandles(signals.signalAllAcceptedCredentials, {
            allAcceptedCredentialIds: [pkId, otherPkId, newPkId],
         });
      });

      it('deleting a passkey signals the remaining list', async () => {
         fetchMock.mockResolvedValue({ ok: true, json: async () => withPasskeys(pkId) });

         await expect(service.deletePasskey(otherPkId, false)).resolves.toBe(1);
         expectSignaledToBothHandles(signals.signalAllAcceptedCredentials, { allAcceptedCredentialIds: [pkId] });
      });

      it('deleting the last passkey signals an empty list', async () => {
         // The other passkey was already deleted elsewhere, so this delete ends the account
         fetchMock.mockResolvedValue({ ok: true, json: async () => ({ verified: false }) });
         vi.spyOn(service, 'reauthenticate').mockResolvedValue(service.getUserInfo());

         await expect(service.deletePasskey(otherPkId, true)).resolves.toBe(0);
         expectSignaledToBothHandles(signals.signalAllAcceptedCredentials, { allAcceptedCredentialIds: [] });
      });

      it('recovery signals the recovered passkey list', async () => {
         const recoveryWords = entropyToMnemonic(api.recoverySecret(getRandom(api.RECOVERYID_BYTES), userId), wordlist);
         const startResp = {
            prf: false,
            challenge: bytesToBase64(getRandom(api.CHALLENGE_BYTES)),
            userCred,
         };
         const recovered = {
            ...withPasskeys(newPkId),
            pkId: newPkId,
            user: { id: userId, name: 'test-user', displayName: 'test-user' },
            challenge: bytesToBase64(getRandom(api.CHALLENGE_BYTES)),
         };
         fetchMock.mockImplementation((url: URL) => ({
            ok: true,
            json: async () => (url.pathname.endsWith('/recover3') ? startResp : recovered),
         }));

         await service.recover3(recoveryWords);

         expect(service.hasSession()).toBe(true);
         expectSignaledToBothHandles(signals.signalAllAcceptedCredentials, { allAcceptedCredentialIds: [newPkId] });
      });

      it('renaming the user signals the new name', async () => {
         // The signal must carry the server's sanitized name, not the input
         fetchMock.mockResolvedValue({
            ok: true,
            json: async () => ({ ...withPasskeys(pkId, otherPkId), userName: 'renamed-user' }),
         });

         await service.setUserName('  renamed-user  ');

         expectSignaledToBothHandles(signals.signalCurrentUserDetails, { name: 'renamed-user', displayName: '' });
      });

      it('a passkey without PRF on a PRF account is signaled as unknown', async () => {
         // @ts-expect-error — exercising private path
         await service._loginUser({ ...withPasskeys(pkId, otherPkId), prf: true }, base64ToBytes(userCred), {
            userId,
            pkId,
         });

         fetchMock.mockResolvedValueOnce({
            ok: true,
            json: async () => ({
               user: { id: userId, name: 'test-user', displayName: 'test-user' },
               challenge: bytesToBase64(getRandom(api.CHALLENGE_BYTES)),
            }),
         });

         await expect(service.addPasskey()).rejects.toThrow(PrfUnsupportedError);
         expect(signals.signalUnknownCredential).toHaveBeenCalledExactlyOnceWith({
            rpId: window.location.hostname,
            credentialId: newPkId,
         });
      });

      it('a passkey abandoned during registration is signaled as unknown', async () => {
         const newUserId = bytesToBase64(getRandom(cc.USERID_BYTES));
         fetchMock.mockResolvedValue({ ok: true, json: async () => ({ user: { id: newUserId }, challenge: 'reg' }) });
         const abandoned = { regResponse: { id: bytesToBase64(getRandom(cc.PKID_MIN_BYTES)) }, prfKey: null };
         // @ts-expect-error — exercising private path
         vi.spyOn(service, '_startRegistration').mockResolvedValueOnce(abandoned);
         // Try a different passkey once, then dismiss the prompt to end registration
         const onPrfUnavailable = vi.fn().mockResolvedValueOnce('retry').mockRejectedValueOnce(new Error('dismissed'));

         await expect(service.newUser('test-user', onPrfUnavailable)).rejects.toThrow('dismissed');
         expect(signals.signalUnknownCredential).toHaveBeenCalledExactlyOnceWith({
            rpId: window.location.hostname,
            credentialId: abandoned.regResponse.id,
         });
      });
   });

   describe('account updates', () => {
      let signals: ReturnType<typeof stubSignals>;
      let otherPkId: string;
      let newPkId: string;
      const conflict = { ok: false, status: 409, text: async () => 'conflicted' };

      function addOptions() {
         return {
            ok: true,
            json: async () => ({
               user: { id: userId, name: 'test-user', displayName: 'test-user' },
               challenge: bytesToBase64(getRandom(api.CHALLENGE_BYTES)),
            }),
         };
      }

      beforeEach(async () => {
         otherPkId = bytesToBase64(getRandom(cc.PKID_MIN_BYTES));
         newPkId = bytesToBase64(getRandom(cc.PKID_MIN_BYTES));

         primeLocalStorage();
         // @ts-expect-error — exercising private path
         await service._loginUser(withPasskeys(pkId, otherPkId), base64ToBytes(userCred), { userId, pkId });
         vi.spyOn(service, 'reauthenticate').mockResolvedValue(service.getUserInfo());

         // A WebAuthn registration cannot run in a unit test, so a fixed response for the new passkey replaces it
         const regResponse = {
            id: newPkId,
            rawId: newPkId,
            type: 'public-key',
            response: { clientDataJSON: '', attestationObject: '' },
            clientExtensionResults: {},
         };
         // @ts-expect-error — exercising private path
         vi.spyOn(service, '_startRegistration').mockResolvedValue({ regResponse, prfKey: null });

         signals = stubSignals();
      });

      it('sends whether a passkey delete is expected to remove the last passkey', async () => {
         fetchMock.mockResolvedValueOnce({ ok: true, json: async () => withPasskeys(pkId) });
         await expect(service.deletePasskey(otherPkId, false)).resolves.toBe(1);
         expect((fetchMock.mock.lastCall![0] as URL).search).toBe('?last=false');
         expect(service.reauthenticate).not.toHaveBeenCalled();

         fetchMock.mockResolvedValueOnce({ ok: true, json: async () => ({ verified: false }) });
         await expect(service.deletePasskey(pkId, true)).resolves.toBe(0);
         expect((fetchMock.mock.lastCall![0] as URL).search).toBe('?last=true');
         expect(service.reauthenticate).toHaveBeenCalledOnce();
      });

      it('keeps the session and the passkey list when a passkey delete conflicts', async () => {
         fetchMock.mockResolvedValueOnce(conflict);

         await expect(service.deletePasskey(otherPkId, false)).rejects.toBeInstanceOf(ConflictError);
         expect(service.hasSession()).toBe(true);
         expect(service.getUserInfo().authenticators.map((auth) => auth.credentialId)).toEqual([pkId, otherPkId]);
      });

      it('signals the new passkey as unknown and keeps the session when adding a passkey conflicts', async () => {
         fetchMock.mockResolvedValueOnce(addOptions()).mockResolvedValueOnce(conflict);

         await expect(service.addPasskey()).rejects.toBeInstanceOf(ConflictError);
         expect(signals.signalUnknownCredential).toHaveBeenCalledExactlyOnceWith({
            rpId: window.location.hostname,
            credentialId: newPkId,
         });
         expect(service.hasSession()).toBe(true);
      });

      it('leaves the new passkey unsignaled when adding a passkey fails without a conflict', async () => {
         fetchMock
            .mockResolvedValueOnce(addOptions())
            .mockResolvedValueOnce({ ok: false, status: 500, text: async () => 'server error' });

         await expect(service.addPasskey()).rejects.not.toBeInstanceOf(ConflictError);
         expect(signals.signalUnknownCredential).not.toHaveBeenCalled();
      });

      async function switchPasskey(toPkId: string) {
         const login = { ...withPasskeys(pkId, otherPkId), pkId: toPkId };
         // @ts-expect-error — exercising private path
         await service._loginUser(login, base64ToBytes(userCred), { userId, pkId: toPkId });
      }

      it('stays signed in after a passkey switch', async () => {
         const renamed = withPasskeys(pkId, otherPkId);
         renamed.authenticators[1].description = 'renamed passkey';
         fetchMock.mockImplementationOnce(async () => {
            await switchPasskey(otherPkId);
            return { ok: true, json: async () => renamed };
         });
         await service.setPasskeyDescription(otherPkId, 'renamed passkey');
         expect(service.getUserInfo().authenticators[1].description).toBe('renamed passkey');
         expect(service.isCurrentPk(otherPkId)).toBe(true);

         fetchMock.mockImplementationOnce(async () => {
            await switchPasskey(pkId);
            return { ok: false, status: 401, text: async () => 'unauthorized' };
         });
         await expect(service.setPasskeyDescription(otherPkId, 'renamed passkey')).rejects.toThrow(Error);
         expect(service.hasSession()).toBe(true);
         expect(service.isCurrentPk(pkId)).toBe(true);
      });

      it('rejects a description change after sign-out or user switch', async () => {
         const renamed = { ok: true, json: async () => withPasskeys(pkId, otherPkId) };
         fetchMock.mockResolvedValueOnce(renamed);
         await service.setPasskeyDescription(otherPkId, 'renamed passkey');

         fetchMock.mockImplementationOnce(async () => {
            service.logout(false);
            return renamed;
         });
         await expect(service.setPasskeyDescription(otherPkId, 'renamed passkey')).rejects.toThrow(Error);
         expect(service.hasSession()).toBe(false);

         await switchPasskey(pkId);
         const otherUserId = bytesToBase64(getRandom(cc.USERID_BYTES));
         const otherLogin = { ...sessionResponse, userId: otherUserId };
         fetchMock.mockImplementationOnce(async () => {
            service.forgetUser(false);
            // @ts-expect-error — exercising private path
            await service._loginUser(otherLogin, getRandom(cc.USERCRED_BYTES), { userId: otherUserId, pkId });
            return renamed;
         });
         await expect(service.setPasskeyDescription(otherPkId, 'renamed passkey')).rejects.toThrow(Error);
         expect(service.userId).toBe(otherUserId);
         expect(service.hasSession()).toBe(true);
      });

      it('signs out after deleting the current passkey and switching', async () => {
         fetchMock.mockImplementationOnce(async () => {
            await switchPasskey(otherPkId);
            return { ok: true, json: async () => withPasskeys(otherPkId) };
         });

         await expect(service.deletePasskey(pkId, false)).resolves.toBe(1);
         expect(service.hasSession()).toBe(false);
      });

      it('keeps the session when a user name or passkey description change conflicts', async () => {
         fetchMock.mockResolvedValue(conflict);

         await expect(service.setUserName('renamed-user')).rejects.toBeInstanceOf(ConflictError);
         await expect(service.setPasskeyDescription(otherPkId, 'renamed passkey')).rejects.toBeInstanceOf(
            ConflictError,
         );
         expect(service.hasSession()).toBe(true);
      });
   });
});
