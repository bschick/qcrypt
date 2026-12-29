import {
   test,
   expect,
   Page,
   BrowserContext,
   type Cookie,
   type Locator,
   type Request,
   type Response,
   type TestInfo,
} from '@playwright/test';
import * as api from '@qcrypt/api';
import {
   bytesToBase64,
   cryptoReady,
   MasterKeyKeyProvider,
   decryptStream,
   encryptStream,
   streamFromBase64,
   streamFromBytes,
   readStreamAll,
} from '@qcrypt/crypto';
import {
   WebAuthnEmulator,
   AuthenticatorEmulator,
   BrowserInjection,
   PasskeysCredentialsMemoryRepository,
   PasskeysCredentialsFileRepository,
   type HmacSecretMode,
} from 'nid-webauthn-emulator';
import { createHash, randomBytes } from 'node:crypto';
import { existsSync } from 'node:fs';
import { readFile } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';

// Must match the fixed PRF salt in apps/web/src/app/services/prf.ts (NOT a secret).
const PRF_SALT = new Uint8Array([
   79, 207, 95, 76, 134, 119, 236, 52, 72, 250, 231, 99, 35, 243, 1, 169, 205, 253, 35, 140, 130, 201, 98, 86, 30, 119,
   75, 185, 138, 67, 243, 33,
]);
const PRF_SALT_B64URL = Buffer.from(PRF_SALT).toString('base64url');

// A virtual authenticator: one emulator over its own credential store. The emulator
// keeps at most one credential per userId (a second create for the same account
// evicts the first), so an account that needs two independently-usable passkeys uses
// two authenticators, one per passkey.
export type Authenticator = { emulator: WebAuthnEmulator; mode: HmacSecretMode };

// Authorized API calls require a signed proof of userCred. Cleanup is bodiless
// GET/DELETE, so the hashed body is empty.
async function proofHeaders(
   method: string,
   url: string,
   userCred: string,
   userId: string,
): Promise<Record<string, string>> {
   await cryptoReady();
   const timestamp = String(Date.now());
   const nonce = randomBytes(api.CHALLENGE_BYTES).toString('base64url');
   const bodyHashHex = createHash('sha256').update('').digest('hex');
   const signature = api.createUserCredNonceProof(
      Buffer.from(userCred, 'base64url'),
      userId,
      method,
      new URL(url).pathname,
      timestamp,
      nonce,
      bodyHashHex,
      new URL(url).search.slice(1),
   );
   return {
      'x-nonce-proof': `${signature},${timestamp},${nonce}`,
   };
}

// Reconstructs a PRF account's plaintext userCred, which the server never returns.
// Drives the emulator directly to read the passkey's PRF output for the fixed salt,
// then decrypts the passkeyUserCredEnc the client sent at registration.
async function recomputeUserCred(
   emulator: WebAuthnEmulator,
   origin: string,
   rpId: string,
   credentialId: string,
   passkeyUserCredEnc: string,
   userId: string,
): Promise<string> {
   await cryptoReady();
   const prfKey = readPrfKey(emulator, origin, rpId, credentialId);
   const keyProvider = new MasterKeyKeyProvider(prfKey, userId);
   const userCredBytes = await readStreamAll(await decryptStream(streamFromBase64(passkeyUserCredEnc), keyProvider));
   return Buffer.from(userCredBytes).toString('base64url');
}

export function readPrfKey(
   emulator: WebAuthnEmulator,
   origin: string,
   rpId: string,
   credentialId: string,
): Uint8Array<ArrayBuffer> {
   const assertion = emulator.getJSON(origin, {
      rpId,
      challenge: randomBytes(api.CHALLENGE_BYTES).toString('base64url'),
      allowCredentials: [{ id: credentialId, type: 'public-key' }],
      userVerification: 'preferred',
      extensions: { prf: { eval: { first: PRF_SALT_B64URL } } },
   });
   const prfFirst = (assertion.clientExtensionResults as { prf?: { results?: { first?: string } } }).prf?.results
      ?.first;
   if (!prfFirst) {
      throw new Error('readPrfKey: emulator returned no PRF output');
   }
   return new Uint8Array(Buffer.from(prfFirst, 'base64url'));
}

// Encrypts arbitrary bytes the way the client encrypts userCred for a passkey, so a test
// can hand a PRF account a credential that decrypts correctly but is not its own.
export async function prfEncryptForPasskey(
   emulator: WebAuthnEmulator,
   origin: string,
   rpId: string,
   credentialId: string,
   userId: string,
   plainText: Uint8Array<ArrayBuffer>,
): Promise<string> {
   await cryptoReady();
   const keyProvider = new MasterKeyKeyProvider(readPrfKey(emulator, origin, rpId, credentialId), userId);
   const cipherData = await readStreamAll(
      await encryptStream(streamFromBytes(plainText), keyProvider, { algs: ['X20-PLY'] }),
   );
   return Buffer.from(cipherData).toString('base64url');
}

export type hosts = 't1.quickcrypt.org' | 'quickcrypt.org';

// Keeper passkeys live in a gitignored directory (one emulator credential file per
// keeper per host) so the public repo can't be used to sign in to, recover, or wipe
// these persistent test accounts.
const keeperCredsDir = join(dirname(fileURLToPath(import.meta.url)), 'keeper-creds');
export const haveKeeperCreds = existsSync(keeperCredsDir);

// The credential-repository directory holding a keeper account's passkey.
export function keeperDir(host: hosts, keeper: string): string {
   return join(keeperCredsDir, host, keeper);
}

// Intended account mode and handle format per keeper. Keepers provisioned before tagging hold an
// untagged handle, which no current client can create, so they are the only coverage of that path.
export const keepers: Record<string, { prf: boolean; tagged: boolean }> = {
   keeper1: { prf: false, tagged: false },
   keeper2: { prf: true, tagged: false },
   keeper3: { prf: true, tagged: true },
   keeper4: { prf: false, tagged: true },
};

// Returns the handle a keeper's passkey holds, in the encoding checkHandle accepts. This is the
// credential source field an assertion returns, so it is the value a sign-in checks its tag against.
export function keeperHandle(host: hosts, keeper: string): string {
   const stored = new PasskeysCredentialsFileRepository(keeperDir(host, keeper)).loadCredentials();
   const userHandle = stored[0]?.publicKeyCredentialSource.userHandle;
   if (!userHandle) {
      throw new Error(`keeperHandle: no credential with a user handle in ${keeperDir(host, keeper)}`);
   }
   return bytesToBase64(userHandle);
}

export type CreatedTestUser = {
   userId: string;
   userName: string;
   userCred: string;
   recoveryWords: string;
   prf: boolean;
   // The registration passkey
   credentialId: string;
};

// Info passed to trackUser by tests that create users outside createTestUser
// (inline UI registration, direct API). Cookies+csrf are optional; if provided
// they enable the fast cleanup path.
export type TrackUserInfo = {
   userId: string;
   userName: string;
   userCred: string;
   // The registration passkey, and the authenticator holding it, so cleanup can
   // delete it and sign back in via the fallback path.
   credentialId: string;
   authenticator: Authenticator;
   fastSession?: { cookies: Cookie[]; csrf: string };
};

export type AuthFixture = {
   page: Page;
   // In-memory authenticator ('hmac-secret-mc' → PRF, 'none' → no PRF, 'hmac-secret'
   // → PRF at assertion only).
   memAuthenticator: (mode?: HmacSecretMode) => Authenticator;
   // Authenticator whose newly created passkey persists to the credential directory.
   provisionAuthenticator: (dir: string, mode: HmacSecretMode) => Authenticator;
   // Authenticator loaded read-only from a credential directory, inferring PRF from the
   // stored credential.
   loadAuthenticator: (dir: string) => Authenticator;
   // Creates a fresh PWTesty_e2e_<timestamp> user on the authenticator via the UI
   // registration flow. A 'none' authenticator reaches the fallback dialog.
   // Without differentAuth, the new passkey is kept and the account is no-PRF.
   // With differentAuth, the new passkey is discarded and a fresh one is registered
   // on differentAuth. Returns signed-in on '/' (Encryption Mode visible).
   createTestUser: (authenticator: Authenticator, differentAuth?: Authenticator) => Promise<CreatedTestUser>;
   // Number of navigator.credentials.create calls the emulators have handled so far.
   credentialCreateCount: () => number;
   // Register a user created outside createTestUser. Tests doing inline
   // UI registration or direct-API user creation MUST call this so cleanup
   // can find the user.
   trackUser: (info: TrackUserInfo) => void;
   // Register an already-created passkey on an already-tracked user.
   trackPasskey: (userId: string, credentialId: string) => void;
   // Removes a tracked user so cleanup won't retry an account the test deleted itself.
   untrackUser: (userId: string) => void;
   // Runs a UI trigger that creates a passkey on the authenticator for an
   // already-tracked user ("New Passkey", recovery, etc.) — the app calls
   // navigator.credentials.create, which the authenticator fulfills — then waits for
   // the verify response and registers the new credentialId taken from the verify request.
   addPasskey: (userId: string, authenticator: Authenticator, trigger: () => Promise<void>) => Promise<string>;
   // Directs the next create at the authenticator and runs a UI trigger the client
   // is expected to refuse (e.g. a no-PRF passkey on a PRF account), which never
   // reaches the server. Nothing is created or tracked; the caller asserts the error.
   expectPasskeyRejected: (authenticator: Authenticator, trigger: () => Promise<void>) => Promise<void>;
   // Runs a UI trigger that signs in using the authenticator and waits for the
   // server to verify the assertion. Pass opts.page for a sign-in driven from a tab
   // other than the fixture page; opts.awaitVerify=false for error-path triggers that
   // never reach /auth/verify.
   passkeyAuth: (
      authenticator: Authenticator,
      trigger: () => Promise<void>,
      opts?: { page?: Page; awaitVerify?: boolean },
   ) => Promise<void>;
};

type TrackedUser = {
   userId: string;
   userName: string;
   userCred: string;
   // The emulator holding the registration passkey, used by the cleanup fallback
   // to sign back in.
   emulator: WebAuthnEmulator;
   // Passkey credentialIds known to belong to this user. Mutated as cleanup
   // deletes them. The first entry is the registration PK.
   credentialIds: string[];
   // Registration-time session, used by the fast cleanup path. Absent for
   // users tracked late (e.g., via trackUser without cookies).
   fastSession?: { cookies: Cookie[]; csrf: string };
};

const NAME_PREFIX = 'PWTesty_';
const NAME_MAX_LEN = 31;

const SKIP_WORDS = ['and', 'the', 'but', 'for', 'nor', 'yet', 'that', 'this', 'when', 'then', 'its'];

// Hyphens are removed rather than split on so "no-PRF" stays one word and cannot be mistaken
// for "PRF". Short and joining words are dropped because they crowd out the words that
// identify the test.
function condense(text: string, words: number, chars: number): string {
   return text
      .toLowerCase()
      .replace(/-/g, '')
      .split(/[^a-z0-9]+/)
      .filter((word) => word.length > 2 && !SKIP_WORDS.includes(word))
      .slice(0, words)
      .map((word) => word.slice(0, chars))
      .join('');
}

// Names an account after the test that created it so a leaked user names its own source.
// Playwright offers nothing short and readable of its own -- testId is an opaque hash and
// titlePath is far too long for the 31 character limit -- so labels are condensed here.
// An `@u:<label>` tag on the test or its describe replaces the derived label. Start that label
// with `lky` when the test is known to abandon a registration, so an unverified account under
// that name is expected rather than a test that failed to clean up after itself.
export function testUserName(testInfo: TestInfo, count: number): string {
   const tagged = testInfo.tags
      .filter((tag) => tag.startsWith('@u:'))
      .map((tag) => tag.slice(3))
      .join('_');

   let label = tagged;
   if (!label) {
      // Only the test's own title, since a describe title repeats across every test under it
      const fileName = (testInfo.titlePath[0] ?? '').split('/').pop() ?? '';
      label = [condense(fileName.replace(/\.(spec|suite)\.ts$/, ''), 1, 6), condense(testInfo.title, 3, 4)]
         .filter((part) => part)
         .join('_');
   }

   const suffix = `_${count}`;
   return `${NAME_PREFIX}${label.slice(0, NAME_MAX_LEN - NAME_PREFIX.length - suffix.length)}${suffix}`;
}

// Gives an accurate cause when an API call triggered by a UI action fails at the network level.
// waitForResponse settles only on a response, so a dropped connection leaves it pending until the
// test timeout and blames the wait rather than naming the request that died.
export function waitForApiResponse(page: Page, matcher: (response: Response) => boolean): Promise<Response> {
   let failPending: (error: Error) => void = () => {};
   const requestFailed = new Promise<never>((_resolve, reject) => {
      failPending = reject;
   });
   const onRequestFailed = (request: Request) => {
      if (request.url().includes('/v1/')) {
         failPending(new Error(`${request.url()} failed: ${request.failure()?.errorText ?? 'unknown'}`));
      }
   };
   page.on('requestfailed', onRequestFailed);
   return Promise.race([page.waitForResponse(matcher), requestFailed]).finally(() => {
      page.off('requestfailed', onRequestFailed);
   });
}

export const testWithAuth = test.extend<{ authFixture: AuthFixture }>({
   authFixture: async ({ page }, use, testInfo) => {
      const baseURL = (testInfo.project.use as { baseURL: string }).baseURL;
      const apiUrl = (testInfo.project.use as { apiURL: string }).apiURL;
      const origin = new URL(baseURL).origin;
      const rpId = new URL(baseURL).hostname;

      // Buffer browser console.error + uncaught page errors (across every tab,
      // including ones a test opens later) and dump them only if the test fails, so
      // a failure shows the client-side cause without spamming passing runs.
      // QC_E2E_BROWSER_ERRORS=all also buffers console.warn and dumps for passing tests, so two runs
      // can be compared.
      const logAllBrowserMessages = process.env['QC_E2E_BROWSER_ERRORS'] === 'all';
      const browserErrors: string[] = [];
      const watchConsole = (watched: Page) => {
         watched.on('console', (msg) => {
            if (msg.type() === 'error' && !msg.text().includes('WebSocket connection to')) {
               browserErrors.push(`[console.error] ${msg.text()}`);
            } else if (logAllBrowserMessages && msg.type() === 'warning') {
               browserErrors.push(`[console.warn] ${msg.text()}`);
            }
         });
         watched.on('pageerror', (err) => {
            browserErrors.push(`[pageerror] ${err.message}`);
         });
         // One legible line for a network-level failure, which otherwise reaches the console only
         // as a bare "Failed to fetch" under a framework stack.
         watched.on('requestfailed', (request) => {
            if (request.url().includes('/v1/')) {
               browserErrors.push(`[requestfailed] ${request.url()}: ${request.failure()?.errorText ?? 'unknown'}`);
            }
         });
      };
      page.context().pages().forEach(watchConsole);
      page.context().on('page', watchConsole);

      // Route navigator.credentials to whichever emulator the current operation
      // selected. Each operation sets `active` before triggering its ceremony.
      let active: WebAuthnEmulator | undefined;
      let createCount = 0;
      const makeAuthenticator = (
         mode: HmacSecretMode,
         repo: PasskeysCredentialsMemoryRepository | PasskeysCredentialsFileRepository,
      ): Authenticator => {
         const emulator = new WebAuthnEmulator(
            new AuthenticatorEmulator({ hmacSecret: mode, credentialsRepository: repo }),
         );
         active ??= emulator;
         return { emulator, mode };
      };
      const memAuthenticator = (mode: HmacSecretMode = 'hmac-secret-mc'): Authenticator =>
         makeAuthenticator(mode, new PasskeysCredentialsMemoryRepository());
      const provisionAuthenticator = (dir: string, mode: HmacSecretMode): Authenticator =>
         makeAuthenticator(mode, new PasskeysCredentialsFileRepository(dir));
      // Runs against an in-memory copy of the stored credential so a sign-in cannot write back
      // to the persisted keeper file, which is provisioned once and reused across every run.
      const loadAuthenticator = (dir: string): Authenticator => {
         const stored = new PasskeysCredentialsFileRepository(dir).loadCredentials();
         if (stored.length === 0) {
            throw new Error(`loadAuthenticator: no credential in ${dir}`);
         }
         const repo = new PasskeysCredentialsMemoryRepository();
         for (const cred of stored) {
            repo.saveCredential(cred);
         }
         const mode: HmacSecretMode = stored.some((cred) => cred.publicKeyCredentialSource.credRandom !== undefined)
            ? 'hmac-secret-mc'
            : 'none';
         return makeAuthenticator(mode, repo);
      };

      const context: BrowserContext = page.context();
      await context.exposeFunction(
         BrowserInjection.WebAuthnEmulatorCreate,
         (optionsJSON: Parameters<WebAuthnEmulator['createJSON']>[1]) => {
            if (!active) {
               throw new Error('no authenticator selected');
            }
            createCount++;
            return active.createJSON(origin, optionsJSON);
         },
      );
      await context.exposeFunction(
         BrowserInjection.WebAuthnEmulatorGet,
         (optionsJSON: Parameters<WebAuthnEmulator['getJSON']>[1]) => {
            if (!active) {
               throw new Error('no authenticator selected');
            }
            return active.getJSON(origin, optionsJSON);
         },
      );
      // Guarded because addInitScript also runs on about:blank, where
      // navigator.credentials is undefined and the hook would throw.
      await context.addInitScript(`if (window.navigator?.credentials) { ${BrowserInjection.HookWebAuthnApis} }`);

      const trackedUsers: TrackedUser[] = [];
      let userCount = 0;

      const createTestUser = async (
         authenticator: Authenticator,
         differentAuth?: Authenticator,
      ): Promise<CreatedTestUser> => {
         active = authenticator.emulator;
         const userName = testUserName(testInfo, ++userCount);
         await page.goto('/');

         const verifyPromise = waitForApiResponse(
            page,
            (r) => r.url().includes('/v1/reg/verify') && r.request().method() === 'POST',
         );
         await page.getByRole('button', { name: 'I am new to Quick Crypt' }).click();
         await expect(page.getByRole('heading', { name: 'Create A New user' })).toBeVisible({ timeout: 10000 });
         await page.locator('input#userName').fill(userName);
         await page.getByRole('button', { name: /Create new/ }).click();
         if (authenticator.mode === 'none') {
            // No PRF from the authenticator → the client offers the fallback dialog.
            await expect(page.getByRole('heading', { name: /doesn't support local key creation/ })).toBeVisible({
               timeout: 10000,
            });
            if (differentAuth) {
               active = differentAuth.emulator;
               await page.getByRole('button', { name: 'Try a different passkey' }).click();
            } else {
               await page.getByRole('button', { name: 'Continue with standard protection' }).click();
            }
         }
         const finalEmulator = active;

         const verifyResp = await verifyPromise;
         const reqBody = JSON.parse((await verifyResp.request().postData()) ?? '{}');
         const body = await verifyResp.json();
         if (!body.userId || !body.csrf || !body.pkId) {
            throw new Error('createTestUser: missing userId/csrf/pkId in /reg/verify response');
         }

         const userCred = body.prf
            ? await recomputeUserCred(finalEmulator, origin, rpId, body.pkId, reqBody.passkeyUserCredEnc, body.userId)
            : body.userCred;
         if (!userCred) {
            throw new Error('createTestUser: could not determine userCred');
         }

         // Track the user the moment it exists server-side, before the
         // post-creation UI assertions — a slow-network failure in those would
         // otherwise leak it past cleanup.
         trackedUsers.push({
            userId: body.userId,
            userName,
            userCred,
            emulator: finalEmulator,
            credentialIds: [body.pkId],
            fastSession: {
               cookies: await context.cookies(),
               csrf: body.csrf,
            },
         });

         await expect(page).toHaveURL(/\/showrecovery$/, { timeout: 10000 });
         await expect(page.getByRole('heading', { name: 'Account Backup and Recovery' })).toBeVisible({
            timeout: 10000,
         });
         const recoveryWords = await page.locator('textarea#wordsArea').inputValue();
         await page.getByRole('button', { name: /I saved my/ }).click();
         await expect(page).toHaveURL(/\/$/);
         await expect(page.getByRole('button', { name: 'Encryption Mode' })).toBeVisible({ timeout: 10000 });
         return {
            userId: body.userId,
            userName,
            userCred,
            recoveryWords,
            prf: !!body.prf,
            credentialId: body.pkId,
         };
      };

      const trackUser = (info: TrackUserInfo): void => {
         if (trackedUsers.some((user) => user.userId === info.userId)) {
            throw new Error(`trackUser: userId ${info.userId} already tracked`);
         }
         trackedUsers.push({
            userId: info.userId,
            userName: info.userName,
            userCred: info.userCred,
            emulator: info.authenticator.emulator,
            credentialIds: [info.credentialId],
            fastSession: info.fastSession,
         });
      };

      const trackPasskey = (userId: string, credentialId: string): void => {
         const user = trackedUsers.find((tracked) => tracked.userId === userId);
         if (!user) {
            throw new Error(`trackPasskey: userId ${userId} not tracked`);
         }
         user.credentialIds.push(credentialId);
      };

      const untrackUser = (userId: string): void => {
         const index = trackedUsers.findIndex((tracked) => tracked.userId === userId);
         if (index === -1) {
            throw new Error(`untrackUser: userId ${userId} not tracked`);
         }
         trackedUsers.splice(index, 1);
      };

      const addPasskey = async (
         userId: string,
         authenticator: Authenticator,
         trigger: () => Promise<void>,
      ): Promise<string> => {
         active = authenticator.emulator;
         const verifyPromise = waitForApiResponse(
            page,
            (r) =>
               (r.url().includes('/v1/passkeys/verify') ||
                  r.url().includes('/v1/reg/verify') ||
                  r.url().includes('/v1/recover/verify')) &&
               r.request().method() === 'POST',
         );
         await trigger();
         const verifyResponse = await verifyPromise;
         if (!verifyResponse.ok()) {
            throw new Error(`addPasskey: verify failed with ${verifyResponse.status()} for ${userId}`);
         }
         // The response's pkId is the session's passkey, which is not the new one when a signed-in account
         // adds a passkey. The request always carries the new credential.
         const request = verifyResponse.request().postDataJSON() as api.PasskeyVerifyRequest | null;
         if (!request?.id) {
            throw new Error(`addPasskey: missing credential id in verify request for ${userId}`);
         }
         trackPasskey(userId, request.id);
         return request.id;
      };

      const expectPasskeyRejected = async (
         authenticator: Authenticator,
         trigger: () => Promise<void>,
      ): Promise<void> => {
         active = authenticator.emulator;
         await trigger();
      };

      const passkeyAuth = async (
         authenticator: Authenticator,
         trigger: () => Promise<void>,
         opts: { page?: Page; awaitVerify?: boolean } = {},
      ): Promise<void> => {
         const targetPage = opts.page ?? page;
         const awaitVerify = opts.awaitVerify ?? true;
         active = authenticator.emulator;
         const verifyPromise: Promise<unknown> = awaitVerify
            ? waitForApiResponse(
                 targetPage,
                 (r) => r.url().includes('/v1/auth/verify') && r.request().method() === 'POST',
              )
            : Promise.resolve();
         await trigger();
         await verifyPromise;
      };

      await use({
         page,
         memAuthenticator,
         provisionAuthenticator,
         loadAuthenticator,
         credentialCreateCount: () => createCount,
         createTestUser,
         trackUser,
         trackPasskey,
         untrackUser,
         addPasskey,
         expectPasskeyRejected,
         passkeyAuth,
      });

      if ((logAllBrowserMessages || testInfo.status !== testInfo.expectedStatus) && browserErrors.length) {
         console.log(`[browser errors] ${testInfo.title}\n${browserErrors.join('\n')}`);
      }

      // Cleanup. Fast path: restore the registration-time cookies+csrf, GET /user,
      // DELETE each passkey (active PK sorted last so the session survives until the
      // last DELETE). Fallback: sign back in through the UI on the user's authenticator
      // and delete with the fresh session.
      const originalCookies = await context.cookies();

      // Deletes every passkey the server lists for the user; the account is removed
      // with its last passkey. Returns true only if it was fully removed.
      const deleteAllPasskeys = async (
         csrf: string,
         currentPkId: string | undefined,
         userCred: string,
         userId: string,
      ): Promise<boolean> => {
         try {
            const userUrl = `${apiUrl}/user`;
            const userResp = await page.request.get(userUrl, {
               headers: {
                  'x-csrf-token': csrf,
                  Origin: origin,
                  ...(await proofHeaders('GET', userUrl, userCred, userId)),
               },
            });
            if (!userResp.ok()) {
               return false;
            }
            const user = await userResp.json();
            const auths: { credentialId: string }[] = user.authenticators ?? [];
            // Delete the current passkey last — deleting it invalidates the session.
            auths.sort(
               (left, right) => Number(left.credentialId === currentPkId) - Number(right.credentialId === currentPkId),
            );
            for (const [index, auth] of auths.entries()) {
               const delUrl = `${apiUrl}/passkeys/${auth.credentialId}?last=${index === auths.length - 1}`;
               const delResp = await page.request.delete(delUrl, {
                  headers: {
                     'x-csrf-token': csrf,
                     Origin: origin,
                     ...(await proofHeaders('DELETE', delUrl, userCred, userId)),
                  },
               });
               if (!delResp.ok()) {
                  return false;
               }
            }
            return auths.length > 0;
         } catch {
            return false;
         }
      };

      const fastDelete = async (user: TrackedUser): Promise<boolean> => {
         if (!user.fastSession) {
            return false;
         }
         try {
            await context.clearCookies();
            await context.addCookies(user.fastSession.cookies);
            return await deleteAllPasskeys(user.fastSession.csrf, user.credentialIds[0], user.userCred, user.userId);
         } catch {
            return false;
         }
      };

      const fallbackDelete = async (user: TrackedUser): Promise<boolean> => {
         try {
            active = user.emulator;
            await context.clearCookies();
            await page.goto('/');
            await page.evaluate(() => localStorage.clear());
            await page.reload();
            const verifyPromise = waitForApiResponse(
               page,
               (r) => r.url().includes('/v1/auth/verify') && r.request().method() === 'POST',
            );
            await page.getByRole('button', { name: /I have used Quick Crypt/ }).click();
            const verifyResp = await verifyPromise;
            if (!verifyResp.ok()) {
               return false;
            }
            const verifyBody = await verifyResp.json();
            if (!verifyBody.csrf) {
               return false;
            }
            return await deleteAllPasskeys(verifyBody.csrf, verifyBody.pkId, user.userCred, user.userId);
         } catch {
            return false;
         }
      };

      // A user still tracked here wasn't deleted by its test (that would have untracked
      // it), so surviving both the fast and fallback delete is a real leak.
      for (const user of trackedUsers) {
         const cleaned = (await fastDelete(user)) || (await fallbackDelete(user));
         if (!cleaned) {
            console.error(
               `cleanup: leaked tracked user ${user.userId} (${user.userName}) — fast and fallback both failed`,
            );
         }
      }

      await context.clearCookies();
      if (originalCookies.length > 0) {
         await context.addCookies(originalCookies);
      }
   },
});

export async function toggleCredentials(page: Page): Promise<void> {
   await page.getByRole('button', { name: 'Passkey information' }).click();
   await expect(page.locator('table.credtable tbody tr').first()).toBeVisible();
   // The sidenav finishes opening by focusing Refresh, which would interrupt typing started before then
   await expect(page.locator('mat-sidenav').getByRole('button', { name: 'Refresh' })).toBeFocused();
}

// Opens the credentials sidenav unless it is already open, where a toggle would close it.
export async function openCredentials(page: Page): Promise<void> {
   if (!(await page.locator('table.credtable tbody tr').first().isVisible())) {
      await toggleCredentials(page);
   }
}

// YUCK. This works around a race caused by Angular Zoneless + Material 3 controls +
// Playwright. Use this rather than check() or uncheck(), which read the state once
// right after the click and fail because zoneless renders aria-checked a moment later.
export async function setSwitch(toggle: Locator, checked: boolean): Promise<void> {
   if ((await toggle.isChecked()) !== checked) {
      await toggle.click();
   }
   await expect(toggle).toBeChecked({ checked });
}

// Asserts the credentials sidenav PRF badge matches the account mode. Requires the
// sidenav to be open.
export async function expectPrfBadge(page: Page, prf: boolean): Promise<void> {
   const badge = page.locator('.prf-badge');
   if (prf) {
      await expect(badge).toBeVisible();
   } else {
      await expect(badge).toHaveCount(0);
   }
}

// Verifies the page's tab can complete an authenticated server call.
// Triggers the credentials sidenav Refresh and asserts the resulting
// /user request returned 200.
export async function expectActiveServerSession(page: Page, expectedUserName?: string): Promise<void> {
   await openCredentials(page);
   const userResponse = waitForApiResponse(
      page,
      (response) => response.url().includes('/v1/user') && response.request().method() === 'GET',
   );
   await page.getByRole('button', { name: 'Refresh' }).click();
   const resp = await userResponse;
   expect(resp.status()).toBe(200);
   if (expectedUserName !== undefined) {
      await expect(page.locator('mat-sidenav input').first()).toHaveValue(expectedUserName);
   }
}

export type PasskeyReauth = (trigger: () => Promise<void>) => Promise<void>;

// The client re-authenticates before deleting an account's final passkey, so that delete only
// reaches the server when reauth runs the confirmation inside a ceremony the emulator answers.
async function confirmPasskeyDelete(
   page: Page,
   isLast: boolean,
   userName?: string,
   reauth?: PasskeyReauth,
): Promise<void> {
   if (isLast && userName) {
      await page.locator('input#confirmInput').fill(userName);
   }

   const deleted = waitForApiResponse(
      page,
      (response) => response.url().includes('/passkeys') && response.request().method() === 'DELETE',
   );
   const confirm = async () => {
      await page.getByRole('button', { name: 'Yes' }).click();
   };

   if (reauth) {
      await reauth(confirm);
   } else {
      await confirm();
   }

   const deleteResponse = await deleted;
   expect(deleteResponse.status()).toBe(200);
}

export async function deleteFirstPasskey(page: Page, userName?: string, reauth?: PasskeyReauth): Promise<void> {
   const tableBody = page.locator('table.credtable tbody');
   const count = await tableBody.locator('tr').count();

   await page.getByRole('button', { name: 'Delete' }).first().click();
   await confirmPasskeyDelete(page, count === 1, userName, reauth);
}

// Does not handle removal of last Passkey
export async function deleteLastPasskey(page: Page, userName?: string, reauth?: PasskeyReauth): Promise<void> {
   const tableBody = page.locator('table.credtable tbody');
   const count = await tableBody.locator('tr').count();

   await page.getByRole('button', { name: 'Delete' }).last().click();
   await confirmPasskeyDelete(page, count === 1, userName, reauth);
}

export async function fillPwdAndAccept(
   page: Page,
   heading: RegExp,
   pwd: string,
   hint: string | undefined,
   encDec: 'enc' | 'dec',
   ready: () => Promise<void>,
) {
   await ready();
   await expect(page.getByRole('heading', { name: heading })).toBeVisible();

   await page.locator('input#password').fill(pwd);
   if (encDec === 'enc') {
      await expect(page.getByText('Password is allowed')).toBeVisible();
   }

   if (hint) {
      if (encDec === 'enc') {
         await page.locator('input#hint').fill(hint);
      } else {
         await expect(page.locator('input#hint')).toHaveValue(hint);
      }
   }

   await page.getByRole('button', { name: 'Accept' }).click();
}

export type FileAccess = {
   // select must click the control that opens a file selection. The selected file is called name and holds data.
   open(select: () => Promise<void>, name: string, data: Uint8Array): Promise<void>;
   // Resolves once the app finishes writing the one file it saves during action, which can be after action returns
   save(action: () => Promise<void>): Promise<Uint8Array<ArrayBuffer>>;
   // action must return once the app is done with the file. Fails if the app saved any data during action.
   expectNoSave(action: () => Promise<void>): Promise<void>;
};

// Playwright cannot drive the File System Access pickers. Without them the app reads files through a file input and
// saves them as downloads, which Playwright handles as file chooser and download events. Call before the page loads.
export async function downloadFileAccess(page: Page): Promise<FileAccess> {
   await page.addInitScript(() => {
      for (const name of ['showOpenFilePicker', 'showSaveFilePicker']) {
         Object.defineProperty(window, name, { value: undefined, configurable: true });
      }
   });
   return {
      async open(select, name, data) {
         const chooser = page.waitForEvent('filechooser');
         await select();
         // Browsers set a file's MIME type from its extension, and the app reads a JSON cipher file as cipher armor
         const mimeType = name.endsWith('.json') ? 'application/json' : 'application/octet-stream';
         await (await chooser).setFiles({ name, mimeType, buffer: Buffer.from(data) });
      },
      async save(action) {
         const downloadEvent = page.waitForEvent('download', { timeout: 60000 });
         await action();
         const download = await downloadEvent;
         const data = new Uint8Array(await readFile(await download.path()));
         // A blob keeps the file's bytes in browser memory until its URL is revoked
         const blobResolves = () =>
            page.evaluate(async (url) => {
               try {
                  await fetch(url);
                  return true;
               } catch {
                  return false;
               }
            }, download.url());
         await expect.poll(blobResolves, { message: `${download.suggestedFilename()}: blob URL revoked` }).toBe(false);
         return data;
      },
      async expectNoSave(action) {
         let downloads = 0;
         const countDownload = () => {
            downloads += 1;
         };
         page.on('download', countDownload);
         await action();
         // Playwright reports a download some time after the app starts it, so wait before counting
         await page.waitForTimeout(1000);
         page.off('download', countDownload);
         expect(downloads).toBe(0);
      },
   };
}

type FakePickerWindow = Window & { pickName: string; savedNames: string[] };

// Replaces the File System Access pickers with ones that open and save files in the origin private file system, so
// the app's picker code runs against real file handles. Saved files go in their own folder, so saving a decrypted
// file never overwrites the picked file of the same name. Call before the page loads.
export async function pickerFileAccess(page: Page): Promise<FileAccess> {
   await page.addInitScript(() => {
      const fakeWindow = window as unknown as FakePickerWindow;
      const folder = async (name: string) =>
         (await navigator.storage.getDirectory()).getDirectoryHandle(name, { create: true });
      fakeWindow.pickName = '';
      fakeWindow.savedNames = [];
      Object.defineProperty(window, 'showOpenFilePicker', {
         value: async () => [await (await folder('picks')).getFileHandle(fakeWindow.pickName)],
         configurable: true,
      });
      Object.defineProperty(window, 'showSaveFilePicker', {
         value: async (options: { suggestedName: string }) => {
            fakeWindow.savedNames.push(options.suggestedName);
            const saved = await folder('saved');
            // A replaced file keeps its old bytes until the new writable closes, so start every save from no file
            await saved.removeEntry(options.suggestedName).catch(() => {});
            return saved.getFileHandle(options.suggestedName, { create: true });
         },
         configurable: true,
      });
   });
   return {
      async open(select, name, data) {
         await page.evaluate(
            async ([fileName, base64]) => {
               const root = await navigator.storage.getDirectory();
               const picks = await root.getDirectoryHandle('picks', { create: true });
               const writable = await (await picks.getFileHandle(fileName, { create: true })).createWritable();
               await writable.write(Uint8Array.from(atob(base64), (ch) => ch.charCodeAt(0)));
               await writable.close();
               (window as unknown as FakePickerWindow).pickName = fileName;
            },
            [name, Buffer.from(data).toString('base64')],
         );
         await select();
      },
      async save(action) {
         const savedCount = await page.evaluate(() => (window as unknown as FakePickerWindow).savedNames.length);
         await action();
         // A writable's data replaces the file only when it closes, so the first non-empty read is the whole file
         const readSaved = () =>
            page.evaluate(async (index) => {
               let base64 = '';
               const name = (window as unknown as FakePickerWindow).savedNames[index];
               if (name) {
                  const saved = await (await navigator.storage.getDirectory()).getDirectoryHandle('saved');
                  const file = await (await saved.getFileHandle(name)).getFile();
                  const bytes = new Uint8Array(await file.arrayBuffer());
                  let binary = '';
                  for (let pos = 0; pos < bytes.length; pos += 0x8000) {
                     binary += String.fromCharCode(...bytes.subarray(pos, pos + 0x8000));
                  }
                  base64 = btoa(binary);
               }
               return base64;
            }, savedCount);
         let base64 = '';
         const savedLength = async () => {
            base64 = await readSaved();
            return base64.length;
         };
         await expect.poll(savedLength, { message: 'saved file', timeout: 60000 }).toBeGreaterThan(0);
         return new Uint8Array(Buffer.from(base64, 'base64'));
      },
      async expectNoSave(action) {
         const savedCount = await page.evaluate(() => (window as unknown as FakePickerWindow).savedNames.length);
         await action();
         // Picking a file creates it empty. Every file picked during action must still be empty.
         const sizes = await page.evaluate(async (index) => {
            const saved = await (await navigator.storage.getDirectory()).getDirectoryHandle('saved', { create: true });
            const fileSizes: number[] = [];
            for (const name of (window as unknown as FakePickerWindow).savedNames.slice(index)) {
               fileSizes.push((await (await saved.getFileHandle(name)).getFile()).size);
            }
            return fileSizes;
         }, savedCount);
         expect(sizes.filter((size) => size > 0)).toEqual([]);
      },
   };
}

const FILE_MENU_TOOLTIPS = { clear: 'File actions', cipher: 'File Actions' };

export async function clickFileMenuItem(page: Page, side: 'clear' | 'cipher', item: string): Promise<void> {
   await page.locator(`button[mattooltip="${FILE_MENU_TOOLTIPS[side]}"]`).click();
   await page.getByRole('menuitem', { name: item }).click();
}

export async function selectClearFile(page: Page, files: FileAccess, name: string, data: Uint8Array): Promise<void> {
   await files.open(() => clickFileMenuItem(page, 'clear', 'Select Clear File'), name, data);
}

export async function selectCipherFile(page: Page, files: FileAccess, name: string, data: Uint8Array): Promise<void> {
   await files.open(() => clickFileMenuItem(page, 'cipher', 'Select Cipher File'), name, data);
}

// Encrypts the selected clear file, or the clear text when no file is selected
export async function encryptToFile(
   page: Page,
   files: FileAccess,
   heading: RegExp,
   pwd: string,
): Promise<Uint8Array<ArrayBuffer>> {
   return files.save(async () => {
      await clickFileMenuItem(page, 'clear', 'Encrypt to File');
      await fillPwdAndAccept(page, heading, pwd, undefined, 'enc', async () => {});
   });
}

// Decrypts the selected cipher file, or the cipher armor when no file is selected
export async function decryptToFile(
   page: Page,
   files: FileAccess,
   heading: RegExp,
   pwd: string,
): Promise<Uint8Array<ArrayBuffer>> {
   return files.save(async () => {
      await clickFileMenuItem(page, 'cipher', 'Decrypt to File');
      await fillPwdAndAccept(page, heading, pwd, undefined, 'dec', async () => {});
   });
}
