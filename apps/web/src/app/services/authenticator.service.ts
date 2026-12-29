/* MIT License

Copyright (c) 2025 Brad Schick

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

import { afterNextRender, computed, signal, inject, Service } from '@angular/core';
import {
   type PublicKeyCredentialRequestOptionsJSON,
   type AuthenticationResponseJSON,
   type RegistrationResponseJSON,
   startRegistration,
   startAuthentication,
   sendSignal,
} from '@simplewebauthn/browser';
import { Observable, Subject, filter } from 'rxjs';
import {
   base64ToBytes,
   bytesToBase64,
   expired,
   cryptoReady,
   zxcvbnReady,
   streamFromBase64,
   streamFromBytes,
   MasterKeyKeyProvider,
   readStreamAll,
   getRandom,
} from '@qcrypt/crypto';
import * as cc from '@qcrypt/crypto/consts';

import * as api from '@qcrypt/api';
import { KeystoreService } from './keystore.service';
import { CipherService } from './cipher.service';
import { injectPrfExtension, prfEnabled, prfReadKey, prfEncrypt, prfDecrypt } from './prf';
import { plainFetch, nonceFetch, challengeFetch, ConflictError } from './apifetch';
import { checkHandle, createHandle, signalHandles, userIdFromHandle } from './credentialtag';
import { checkRecovery, decodeRecovery, newRecovery } from './recoverywords';
import {
   BroadcastService,
   type CredentialPayload,
   type LoginPayload,
   type LogoutPayload,
   MessageKind,
   type PasskeyIdPayload,
   type PeerMessage,
} from './broadcast.service';

export const ACTIVITY_TIMEOUT_SEC = 60 * 60 * 1.5;
const EXPIRY_CHECK_INTERVAL_MS = 1000 * 60 * 2;
const RECOVERY_RETRY_DELAY_MS = 1000;
const KEYSTORE_SLOT = 'user-cred-key';
const ACCOUNTPIN_KEY = 'accountpin';

export type RecoveryWordsState = 'match' | 'wrongwords' | 'wronguser' | 'invalid' | 'unknown';

export type VerifiedUserInfo = {
   userId: string;
   userName: string;
   pkId: string;
   recoveryKeyId?: string;
   prf: boolean;
   authenticators: api.AuthenticatorInfoResponse[];
};

type SessionState = Partial<CredentialPayload> & { userId: string };

// 'none' when no sign out has been attempted since the last authentication
export type LogoutResult = 'none' | 'success' | 'error';

// Account values recorded at registration or first login, which no endpoint later changes
type AccountPin = {
   prf: boolean;
   userCredPubKey: string;
};

export type SenderLinkInfo = {
   linkId: string;
   url: string;
   description: string;
   otherId: string;
   otherName: string;
   send: boolean;
   receive: boolean;
};

export enum AuthEvent {
   Login,
   Logout,
   Forget,
   Delete,
}

export type AuthEventData = {
   readonly event: AuthEvent;
   readonly userId: string | null;
   readonly userName: string | null;
};

// Signals a passkey ceremony produced no PRF output where the flow required one.
export class PrfUnsupportedError extends Error {
   constructor(message = 'passkey does not support PRF') {
      super(message);
      this.name = 'PrfUnsupportedError';
   }
}

@Service()
export class AuthenticatorService {
   private readonly _keystoreSvc = inject(KeystoreService);
   private readonly _cipherSvc = inject(CipherService);
   private readonly _broadcastSvc = inject(BroadcastService);

   private readonly _userInfo = signal<VerifiedUserInfo | undefined>(undefined);
   public ready: Promise<unknown>;

   private _subject = new Subject<AuthEventData>();
   private _intervalId: number = 0;
   // sessionState in this tab is only written within this service, so this signal always reflects its current value
   private readonly _sessionState = signal<SessionState | null>(this._loadSessionState());
   private _sessionGen: number = 0;
   private readonly _csrf = signal<string | undefined>(undefined);
   private _cachedRecoveryWords?: string;
   private _pendingLogout: Promise<LogoutResult> = Promise.resolve('none');
   private readonly _halted = signal(false);
   private readonly _errorLogout = (global: boolean) => this.logout(global);

   constructor() {
      this._broadcastSvc.setCredentialProvider(() => this._getCredentialPayload());
      this._broadcastSvc.setMessageHandler((msg) => this._handlePeerMessage(msg));
      this._broadcastSvc.start();

      let resolveCrypto!: () => void;
      const cryptoLoaded = new Promise<void>((resolve) => {
         resolveCrypto = resolve;
      });

      const loadCrypto = async () => {
         try {
            await cryptoReady();
         } finally {
            resolveCrypto();
         }
      };

      const restore = this._restoreSession(loadCrypto).catch((err) => console.error(err));

      // this allows either _restoreSession or the afterRender below to loadCrypto
      this.ready = Promise.all([cryptoLoaded, restore]);

      // Load crypto and zxcvbn after first render so their chunks don't
      // compete with LCP. zxcvbn's is big, so wait 4s after first idle to load
      afterNextRender(() => {
         const kickoff = () => {
            loadCrypto().catch((err) => console.error(err));
            setTimeout(() => {
               zxcvbnReady().catch((err) => console.error(err));
            }, 4000);
         };
         if (typeof window.requestIdleCallback === 'function') {
            window.requestIdleCallback(kickoff, { timeout: 2000 });
         } else {
            kickoff();
         }
      });
   }

   // it is possible for "hasSession" to be true and "potentialSession"
   // to be false. this happens when another tab logs out, or out then in,
   // using a different Pk until this tab detects it
   public readonly hasSession = computed<boolean>(() => {
      const session = this._sessionState();
      return (
         !!session &&
         !!session.pkId &&
         !!session.userCredEnc &&
         !!session.version &&
         !!this._csrf() &&
         !!this._userInfo()
      );
   });

   public potentialSession(): boolean {
      // Expiry or changed user (from another tab) means invalid session.
      // Cookie may still be valid, but we won't use it.
      const globalPKId = localStorage.getItem('pkid');
      const myUserId = this._sessionState()?.userId;
      const sessionExpired = expired(localStorage, 'sessionexpiry');
      const activityExpired = expired(localStorage, 'activityexpiry');
      const [userId, userName] = this.loadKnownUser();

      const valid = !(
         !globalPKId ||
         (myUserId && userId !== myUserId) ||
         sessionExpired ||
         activityExpired ||
         !userId ||
         !userName
      );
      return valid;
   }

   public validKnownUser(): boolean {
      const [userId, userName] = this.loadKnownUser();
      if (userId && userName && localStorage.getItem('pkid')) {
         const myUserId = this._sessionState()?.userId;
         if (!myUserId || myUserId === userId) {
            return true;
         }
      }
      return false;
   }

   public loadKnownUser(): [string | null, string | null] {
      return [localStorage.getItem('userid'), localStorage.getItem('username')];
   }

   private _loadSessionState(): SessionState | null {
      const raw = sessionStorage.getItem('sessionstate');
      return raw ? JSON.parse(raw) : null;
   }

   // The only code that may change the 'sessionstate' key in sessionStorage (or signal becomes stale)
   private _setSessionState(state: SessionState | null): void {
      if (state) {
         sessionStorage.setItem('sessionstate', JSON.stringify(state));
      } else {
         sessionStorage.removeItem('sessionstate');
      }
      this._sessionState.set(state);
      this._sessionGen += 1;
   }

   private _sameSession(firstSession: boolean = false): (response?: Response) => boolean {
      const sessionGen = this._sessionGen;
      return (_response?: Response) => sessionGen === this._sessionGen && (firstSession || this.potentialSession());
   }

   private _sameUser(): (response?: Response) => boolean {
      const sameSession = this._sameSession();
      const userId = this.userId;
      return (response?: Response) => {
         // A 401 applies to the session regardless of userId status
         if (response?.status === 401) {
            return sameSession();
         }
         return this.hasSession() && this.potentialSession() && this.userId === userId;
      };
   }

   public get halted(): boolean {
      return this._halted();
   }

   private _halt(reason: string): never {
      console.error(`halted: ${reason}`);
      this._halted.set(true);
      this.logout(true);
      throw new Error('halted');
   }

   private _checkAccountPinPrf(userId: string, prf: boolean): AccountPin | null {
      if (typeof prf !== 'boolean') {
         throw new Error('missing account mode');
      }

      let pin: AccountPin | null = null;
      const raw = localStorage.getItem(`${userId}${ACCOUNTPIN_KEY}`);
      if (raw) {
         pin = JSON.parse(raw) as AccountPin;
         if (!pin || typeof pin.prf !== 'boolean' || typeof pin.userCredPubKey !== 'string') {
            throw new Error(`invalid account pin for ${userId}`);
         }
         if (pin.prf && !prf) {
            this._halt(`prf downgrade for ${userId}`);
         }
      }
      return pin;
   }

   private _checkAccountPin(userId: string, prf: boolean, userCredPubKey: string): AccountPin | null {
      const pin = this._checkAccountPinPrf(userId, prf);
      if (pin && pin.userCredPubKey !== userCredPubKey) {
         this._halt(`userCred mismatch for ${userId}`);
      }
      return pin;
   }

   // Confirms there is no pin or an existing pin matches or is being upgraded to prf before writing
   private _pinAccount(userId: string, prf: boolean, userCred: Uint8Array): void {
      const userCredPubKey = api.getUserCredPubKey(userCred);
      const pin = this._checkAccountPin(userId, prf, userCredPubKey);
      if (!pin || pin.prf !== prf) {
         localStorage.setItem(`${userId}${ACCOUNTPIN_KEY}`, JSON.stringify({ prf, userCredPubKey }));
      }
   }

   public isCurrentPk(testPK: string): boolean {
      return testPK === this.pkId;
   }

   public get prf(): boolean {
      return this.getUserInfo().prf;
   }

   public get userName(): string {
      return this.getUserInfo().userName;
   }

   public get userId(): string {
      return this.getUserInfo().userId;
   }

   public recoveryKeyId(): string | undefined {
      return this.getUserInfo().recoveryKeyId;
   }

   public hasRecoveryId(): boolean {
      return !!this.recoveryKeyId();
   }

   public get pkId(): string {
      return this.getUserInfo().pkId;
   }

   public get authenticators(): api.AuthenticatorInfoResponse[] {
      return this.getUserInfo().authenticators;
   }

   // Callers MUST overwrite returned value ASAP
   public async getUserCred(): Promise<Uint8Array<ArrayBuffer>> {
      const session = this._sessionState();
      if (!session?.userCredEnc || !session.pkId) {
         throw new Error('no active user');
      }
      return await this._decryptUserCredEnc(session.userCredEnc, session.pkId, session.userId);
   }

   // The caller must overwrite the returned userCred ASAP.
   private async _decryptUserCredEnc(
      userCredEnc: string,
      pkId: string,
      userId: string,
   ): Promise<Uint8Array<ArrayBuffer>> {
      const { derivedKey } = await this._keystoreSvc.get(KEYSTORE_SLOT, pkId);
      if (!derivedKey) {
         throw new Error('no active user');
      }

      // Keyprovider takes ownership of derivedKey and decryptStream takes ownership of keyProvider.
      const keyProvider = new MasterKeyKeyProvider(derivedKey, userId);
      try {
         // This will fail if another tab has logged in with a different pkID, and this tab has not updated
         const clearStream = await this._cipherSvc.decryptStream(streamFromBase64(userCredEnc), keyProvider);
         const userCred = await readStreamAll(clearStream);
         if (userCred.byteLength !== cc.USERCRED_BYTES) {
            userCred.fill(0);
            throw new Error(`invalid user credential length: ${userCred.byteLength}`);
         }
         return userCred;
      } catch (err) {
         console.error('userCredEnc decrypt failed', err);
         this.logout(false);
         throw new Error('credentials are stale');
      }
   }

   public getUserInfo(): VerifiedUserInfo {
      if (!this.hasSession()) {
         throw new Error('no active user');
      }
      return this._userInfo()!;
   }

   // public to simplify testing, normal clients shouldn't call
   public async _restoreSession(loadCrypto: () => Promise<void>): Promise<void> {
      if (!this.potentialSession()) {
         return;
      }

      const sameSession = this._sameSession();
      let session = this._sessionState();

      if (!session?.userCredEnc) {
         const targetPkId = localStorage.getItem('pkid');
         if (!targetPkId) {
            return;
         }
         const relay = await this._broadcastSvc.requestCredential(targetPkId, true);
         if (!relay) {
            return;
         }
         const [userId] = this.loadKnownUser();
         session = {
            userId: userId!,
            userCredEnc: relay.userCredEnc,
            userCredExpiry: relay.userCredExpiry,
            version: relay.version,
            pkId: relay.pkId,
         };
      }

      if (!session.userCredEnc || !session.userCredExpiry || (session.version ?? 0) < 1) {
         return;
      }

      // Load crypto after the relay, not before: the base64-WASM decode + init blocks
      // the main thread, which would otherwise stall this tab's relay message handling.
      await loadCrypto();

      // session may come from the relay and is not yet in sessionStorage, so decrypt its
      // userCredEnc directly rather than through getUserCred
      const serverLoginUserInfo = await nonceFetch<api.LoginUserInfoResponse>(
         { method: 'GET', resource: 'session', errorLogout: this._errorLogout, acceptResponse: sameSession },
         {
            userId: session.userId,
            userCred: await this._decryptUserCredEnc(session.userCredEnc, session.pkId!, session.userId),
         },
         undefined,
      );

      if (!serverLoginUserInfo?.verified) {
         console.error('restore aborted: getSession returned unverified');
         return;
      }

      // The GET session call above may return a different pkId if another login occurred.
      // Accordingly, we end the session rather call _loginRestore which would report a problem via halt
      if (serverLoginUserInfo.userId === session.userId && serverLoginUserInfo.pkId !== session.pkId) {
         this.logout(false);
         throw new Error(`passkey id mismatch for ${session.pkId}`);
      }

      this._loginRestore(serverLoginUserInfo, session.userCredEnc, session.userCredExpiry, session.version!, {
         userId: session.userId,
         pkId: session.pkId!,
      });

      // test decrypt to fail fast if userCredEnc is invalid
      try {
         const userCred = await this.getUserCred();
         userCred.fill(0);
      } catch {
         // we could try a requestCredential here in case our version is just stale
         // and we missed a broadcase message, but that seems rare and not worth the
         // added code. Add if its more common than expected.
         this.logout(false);
         return;
      }
   }

   public hasRecoveryWords(): boolean {
      return !!this._cachedRecoveryWords;
   }

   // Recovery words can only be shown once, right after they are generated. The
   // server cannot reproduce them, so a later request must regenerate instead.
   public consumeRecoveryWords(): string {
      if (!this.hasSession()) {
         throw new Error('no active user');
      }
      if (!this._cachedRecoveryWords) {
         throw new Error('recovery words not available');
      }

      const words = this._cachedRecoveryWords;
      this._cachedRecoveryWords = undefined;
      return words;
   }

   // PUTs recoveryPubKey as the account's recovery key. Safe to repeat for the same secret
   private async _putRecoveryKey(
      secret: Uint8Array<ArrayBuffer>,
      recoveryPubKey: string,
      userCredEnc?: string,
   ): Promise<RecoveryWordsState> {
      if (this.getUserInfo().prf && !userCredEnc) {
         throw new Error('prf account missing encrypted credential');
      }

      const timestamp = String(Date.now());
      const nonce = bytesToBase64(getRandom(api.CHALLENGE_BYTES));

      const body: api.Recover3KeyRequest = {
         recoveryPubKey,
         timestamp,
         nonce,
         signature: api.createRecoveryNonceProof(secret, this.userId, timestamp, nonce, 'replace'),
         userCredEnc,
      };

      const serverUserInfo = await nonceFetch<api.UserInfoResponse>(
         {
            method: 'PUT',
            resource: 'recover3/key',
            bodyJSON: JSON.stringify(body),
            errorLogout: this._errorLogout,
            acceptResponse: this._sameUser(),
         },
         { userId: this.userId, userCred: await this.getUserCred() },
         this._csrf(),
      );
      this._updateLoggedInUser(serverUserInfo);

      // No exception means it committed. This should always 'match' unless we've hit an
      // unexpected condition
      return this.recoveryKeyId() === api.getRecoveryKeyId(recoveryPubKey) ? 'match' : 'unknown';
   }

   // Generates fresh recovery words and replaces the server-stored public key. The
   // words are cached for the one-time display that follows.
   public async changeRecoveryWords(): Promise<RecoveryWordsState> {
      if (!this.hasSession()) {
         throw new Error('no active user');
      }

      // Force another authentication
      await this.reauthenticate();
      const sameUser = this._sameUser();

      const userCred = await this.getUserCred();
      try {
         const { recoverySecret, recoveryPubKey, recoveryWords } = newRecovery(this.userId, userCred);
         try {
            // A PRF account keeps userCred encrypted under the recovery secret
            let userCredEnc: string | undefined;
            if (this.prf) {
               // prfEncrypt wipes the key it is handed
               userCredEnc = await prfEncrypt(userCred, recoverySecret.slice(0), this.userId);
            }
            // Not needed by the PUTs and retry below
            userCred.fill(0);

            let state: RecoveryWordsState;
            try {
               state = await this._putRecoveryKey(recoverySecret, recoveryPubKey, userCredEnc);
            } catch (err) {
               // A lost response does not say whether the server committed
               console.error(err);
               state = 'unknown';

               // The first attempt may still be running on the server, so pause before repeating it
               await new Promise((resolve) => setTimeout(resolve, RECOVERY_RETRY_DELAY_MS));
               if (!sameUser()) {
                  throw err;
               }
               try {
                  state = await this._putRecoveryKey(recoverySecret, recoveryPubKey, userCredEnc);
               } catch (retryErr) {
                  console.error(retryErr);
                  // Both attempts had a conflict error, meaning the update did not succeed
                  if (err instanceof ConflictError && retryErr instanceof ConflictError) {
                     throw retryErr;
                  }
               }
            }

            if (!sameUser()) {
               throw new Error('session changed');
            }

            // Stored to present to the user
            if (state === 'match' || state === 'unknown') {
               this._cachedRecoveryWords = recoveryWords;
            }
            return state;
         } finally {
            recoverySecret.fill(0);
         }
      } finally {
         userCred.fill(0);
      }
   }

   public async verifyRecoveryWords(recoveryWords: string): Promise<RecoveryWordsState> {
      let recoveryKeyId: string;
      try {
         const { recoverySecret, userId } = decodeRecovery(recoveryWords);
         try {
            if (userId !== this.userId) {
               return 'wronguser';
            }
            recoveryKeyId = api.getRecoveryKeyId(api.getRecoveryPubKey(recoverySecret));
         } finally {
            recoverySecret.fill(0);
         }
      } catch {
         return 'invalid';
      }

      // TODO: Recovery words need a refactor to consolidate more of the code into recoverywords.ts.
      // The following check is needed to confirm the recovery words match the userCred, and for now,
      // we do this after the userId check above for better error reporting.
      let userCred: Uint8Array<ArrayBuffer>;
      try {
         userCred = await this.getUserCred();
      } catch {
         return 'unknown';
      }
      try {
         checkRecovery(recoveryWords, userCred);
      } catch {
         return 'wrongwords';
      } finally {
         userCred.fill(0);
      }

      try {
         return (await this.refreshUserInfo()).recoveryKeyId === recoveryKeyId ? 'match' : 'wrongwords';
      } catch {
         return 'unknown';
      }
   }

   // Forces a passkey assertion for the active user, refreshing the cached userCred.
   public async reauthenticate(): Promise<VerifiedUserInfo> {
      if (!this.hasSession()) {
         throw new Error('no active user');
      }

      const sessionUserId = this.userId;
      const { serverLoginUserInfo, prfKey, userHandle, expected } = await this._createSessionImpl(sessionUserId, true);

      try {
         if (expected.userId !== sessionUserId) {
            if (prfKey) {
               prfKey.fill(0);
            }
            this._halt(`user id mismatch for session ${sessionUserId}`);
         }

         const userCred = await this._resolveUserCred(serverLoginUserInfo, prfKey, userHandle, expected);
         return await this._loginUser(serverLoginUserInfo, userCred, expected);
      } catch (err) {
         // Server created a new session but local setup failed. Log out since we have no session
         this.logout(false);
         throw err;
      }
   }

   on(events: AuthEvent[]): Observable<AuthEventData> {
      return this._subject.pipe(filter((ed: AuthEventData) => events.includes(ed.event)));
   }

   private _captureEventData(event: AuthEvent): AuthEventData {
      return {
         event,
         userId: this.hasSession() ? this.userId : null,
         userName: this.hasSession() ? this.userName : null,
      };
   }

   private _emit(eventData: AuthEventData) {
      this._subject.next(eventData);
   }

   // Takes ownership of and wipes prfKey. The caller must overwrite the returned value promptly.
   private async _resolveUserCred(
      serverLogin: api.LoginUserInfoResponse,
      prfKey: Uint8Array<ArrayBuffer> | null,
      userHandle: string,
      expected: Pick<VerifiedUserInfo, 'userId' | 'pkId'>,
   ): Promise<Uint8Array<ArrayBuffer>> {
      try {
         this._requireVerified(serverLogin, expected);
         this._checkAccountPinPrf(serverLogin.userId, serverLogin.prf);

         let userCred: Uint8Array<ArrayBuffer>;
         if (serverLogin.prf) {
            if (!prfKey || !serverLogin.passkeyUserCredEnc) {
               throw new Error('missing PRF user credential');
            }
            userCred = await prfDecrypt(serverLogin.passkeyUserCredEnc, prfKey, serverLogin.userId);
         } else {
            if (!serverLogin.userCred) {
               throw new Error('missing non-PRF user credential');
            }
            userCred = base64ToBytes(serverLogin.userCred, cc.USERCRED_BYTES, 'user credential');
         }

         // The tag is locally derived and binds the account to one userCred. If they don't match, the server is suspect
         try {
            checkHandle(userHandle, userCred);
         } catch {
            userCred.fill(0);
            this._halt(`user credential does not match the passkey for ${serverLogin.userId}`);
         }

         return userCred;
      } finally {
         if (prfKey) {
            prfKey.fill(0);
         }
      }
   }

   // Takes ownership of and wipes userCred
   private async _loginUser(
      serverLogin: api.LoginUserInfoResponse,
      userCred: Uint8Array<ArrayBuffer>,
      expected: Pick<VerifiedUserInfo, 'userId' | 'pkId'>,
   ): Promise<VerifiedUserInfo> {
      this._cachedRecoveryWords = undefined;
      try {
         this._requireVerified(serverLogin, expected);
         if (userCred?.byteLength !== cc.USERCRED_BYTES) {
            throw new Error('invalid user credential');
         }
         this._pinAccount(serverLogin.userId, serverLogin.prf, userCred);

         const { derivedKey, version } = await this._keystoreSvc.create(KEYSTORE_SLOT, serverLogin.pkId);
         if (!derivedKey) {
            throw new Error('no active user');
         }

         // Keyprovider takes ownership of derivedKey and encryptStream takes ownership of keyprovider
         const keyProvider = new MasterKeyKeyProvider(derivedKey, serverLogin.userId);
         const cipherData = await readStreamAll(
            await this._cipherSvc.encryptStream(streamFromBytes(userCred), keyProvider, { algs: ['X20-PLY'] }),
         );

         const userCredEnc = bytesToBase64(cipherData);
         const userCredExpiry = new Date(Date.now() + api.SESSION_TIMEOUT_SEC * 1000).toISOString();
         const userInfo = this._loginRestore(serverLogin, userCredEnc, userCredExpiry, version, expected);
         await this._signalAcceptedCredentials(userInfo.authenticators, userCred);

         this._broadcastSvc.sendLogin({
            pkId: serverLogin.pkId,
            userCredEnc,
            userCredExpiry,
            version,
         });

         // Authenticating revokes earlier sessions, including one an unconfirmed logout left behind
         this._pendingLogout = Promise.resolve('none');

         return userInfo;
      } finally {
         userCred.fill(0);
      }
   }

   private _loginRestore(
      serverLogin: api.LoginUserInfoResponse,
      userCredEnc: string,
      userCredExpiry: string,
      version: number,
      expected: Pick<VerifiedUserInfo, 'userId' | 'pkId'>,
   ): VerifiedUserInfo {
      this._requireVerified(serverLogin, expected);
      if (!userCredEnc) {
         throw new Error('missing encrypted credential');
      }
      if (!userCredExpiry) {
         throw new Error('missing credential expiry');
      }
      if (version < 1) {
         throw new Error('invalid version number');
      }

      const sessionState: SessionState = {
         pkId: serverLogin.pkId,
         userId: serverLogin.userId,
         userCredEnc,
         userCredExpiry,
         version,
      };
      this._setSessionState(sessionState);

      if (!serverLogin.csrf || serverLogin.csrf.length === 0) {
         throw new Error('invalid csrf token');
      }

      this._csrf.set(serverLogin.csrf);
      localStorage.setItem('sessionexpiry', userCredExpiry);
      localStorage.setItem('userid', serverLogin.userId);
      localStorage.setItem('pkid', serverLogin.pkId);

      const userInfo = this._updateLoggedInUser(serverLogin);
      this._emit(this._captureEventData(AuthEvent.Login));
      return userInfo;
   }

   private _getCredentialPayload(): CredentialPayload | undefined {
      const sessionState = this._sessionState();
      if (sessionState && this.hasSession() && !expired(localStorage, 'sessionexpiry')) {
         return {
            pkId: sessionState.pkId!,
            version: sessionState.version!,
            userCredEnc: sessionState.userCredEnc!,
            userCredExpiry: sessionState.userCredExpiry!,
         };
      }
      return undefined;
   }

   private _handlePeerMessage(msg: PeerMessage): void {
      switch (msg.kind) {
         case MessageKind.Forget:
            this._handlePeerForget();
            return;
         case MessageKind.Logout:
            this._handlePeerLogout(msg);
            return;
         case MessageKind.Login:
            this._handlePeerLogin(msg);
            return;
         case MessageKind.UserInfoChanged:
            this._handlePeerUserInfoChanged(msg);
            return;
      }
   }

   private _handlePeerForget(): void {
      this.forgetUser(false);
   }

   private _handlePeerLogout(msg: LogoutPayload): void {
      const sessionState = this._sessionState();
      if (!sessionState?.version) {
         // No active session, but if a sign-in or restore is in progress this stops it
         this.clearSession(false);
      } else if (msg.version >= sessionState.version) {
         this.logout(false);
      }
   }

   private _handlePeerLogin(msg: LoginPayload): void {
      if (this.hasSession()) {
         const sessionState = this._sessionState()!;
         if (msg.version > sessionState.version!) {
            if (
               this._userInfo()!.authenticators.some(
                  (auth: api.AuthenticatorInfoResponse) => auth.credentialId === msg.pkId,
               )
            ) {
               // We know the passkey, switch to it
               this._adoptPeerLogin(msg).catch((err) => console.error(err));
            } else if (this.validKnownUser()) {
               // Same user, unknown passkey (rare), logout
               this.logout(false);
            } else {
               // Different user signed in
               this.forgetUser(false);
            }
         }
      } else if (!this.validKnownUser()) {
         // No session and a different user signed in
         this.forgetUser(false);
      }
   }

   private _handlePeerUserInfoChanged(msg: PasskeyIdPayload): void {
      const userInfo = this._userInfo();
      if (
         this.hasSession() &&
         userInfo!.authenticators.some((auth: api.AuthenticatorInfoResponse) => auth.credentialId === msg.pkId)
      ) {
         this.refreshUserInfo().catch((err) => console.error(err));
      }
   }

   private async _adoptPeerLogin(msg: LoginPayload): Promise<void> {
      const userId = this.userId;
      // must use new peer session state to access userCred and GET the session csrf
      // from the server
      const serverLoginUserInfo = await nonceFetch<api.LoginUserInfoResponse>(
         { method: 'GET', resource: 'session', errorLogout: this._errorLogout, acceptResponse: this._sameSession() },
         {
            userId,
            userCred: await this._decryptUserCredEnc(msg.userCredEnc, msg.pkId, userId),
         },
         undefined,
      );
      if (!serverLoginUserInfo?.verified) {
         this.logout(false);
      } else if (serverLoginUserInfo.userId === userId && serverLoginUserInfo.pkId !== msg.pkId) {
         // The GET session call above may return a different pkId if another login occurred.
         // Throw to report the mismatch and abort the peer adoption
         throw new Error(`passkey id mismatch for ${msg.pkId}`);
      } else {
         this._loginRestore(serverLoginUserInfo, msg.userCredEnc, msg.userCredExpiry, msg.version, {
            userId,
            pkId: msg.pkId,
         });
      }
   }

   private _updateLoggedInUser(serverUser: api.UserInfoResponse): VerifiedUserInfo {
      if (!serverUser.verified) {
         throw new Error('unverified user');
      }
      if (!serverUser.userId || !serverUser.userName) {
         throw new Error('missing userId or userName');
      }
      if (!serverUser.authenticators || serverUser.authenticators.length === 0) {
         throw new Error('missing authenticators');
      }
      const session = this._sessionState();
      if (!session) {
         throw new Error('no active user');
      }
      // an account userId is invariant and must match active session
      if (serverUser.userId !== session.userId) {
         throw new Error('user id mismatch');
      }
      this._checkAccountPinPrf(session.userId, serverUser.prf);

      localStorage.setItem('username', serverUser.userName);

      const userInfo: VerifiedUserInfo = {
         userId: serverUser.userId,
         userName: serverUser.userName,
         pkId: session.pkId!,
         recoveryKeyId: serverUser.recoveryKeyId,
         prf: serverUser.prf,
         authenticators: serverUser.authenticators,
      };

      this._userInfo.set(userInfo);
      this.activity();
      return userInfo;
   }

   // Only call with a passkey list the server read consistently for an action in this tab.
   // Accepted risk: a passkey another tab adds between that read and this signal stays hidden until the next signal
   private async _signalAcceptedCredentials(
      authenticators: api.AuthenticatorInfoResponse[],
      userCred?: Uint8Array,
   ): Promise<void> {
      let sessionUserCred: Uint8Array<ArrayBuffer> | null = null;
      try {
         if (!userCred) {
            sessionUserCred = await this.getUserCred();
         }
         // WebAuthn signals are "fire and forget"... there is no guarantee that sending
         // a signal makes its way to a user's credential manager
         const allAcceptedCredentialIDs = authenticators.map((authenticator) => authenticator.credentialId);
         for (const userHandle of signalHandles(this.userId, userCred ?? sessionUserCred!)) {
            sendSignal({
               signalName: 'allAcceptedCredentials',
               rpID: window.location.hostname,
               userID: userHandle,
               allAcceptedCredentialIDs,
            }).catch(() => undefined);
         }
      } catch {
         // Signaling is best effort
      } finally {
         // Callers overwrite their own userCred
         sessionUserCred?.fill(0);
      }
   }

   activity() {
      if (this._intervalId) {
         clearInterval(this._intervalId);
         this._intervalId = 0;
      }

      // 1.5 hours inactivity expritation
      const activityExpiry = new Date(Date.now() + ACTIVITY_TIMEOUT_SEC * 1000).toISOString();
      localStorage.setItem('activityexpiry', activityExpiry);

      // Check every 2 minutes
      this._intervalId = window.setInterval(() => this._timerTick(), EXPIRY_CHECK_INTERVAL_MS);
   }

   private _timerTick(): void {
      if (!this.validKnownUser()) {
         // this happens when another tab or window forgets the user or switches to a different user.
         // don't do a global forgetuser since other tab could have a valid session
         this.forgetUser(false);
      } else if (!this.potentialSession()) {
         // potentialSession becomes false if either inactivity timer expires in this tab
         // or another. since we are tracking other tabs, this may be a bit annoying
         // but is more conservative, and having multiple tabs open is less common
         this.logout(true);
      }
   }

   private _deletedUser() {
      const eventData = this._captureEventData(AuthEvent.Delete);
      // kill other tab sessions
      this.forgetUser(true);
      this._emit(eventData);
   }

   forgetUser(global: boolean) {
      const eventData = this._captureEventData(AuthEvent.Forget);
      this.logout(global, false);
      // Don't clear sessionStorage for non-global logout because we want to
      // prevent a page from surprisingly refreshing to another user or passkey
      if (global) {
         localStorage.removeItem('username');
         localStorage.removeItem('userid');
         localStorage.removeItem('pkid');
         sessionStorage.clear();
         this._keystoreSvc.delete(KEYSTORE_SLOT);
         this._broadcastSvc.sendForget();
      }
      this._emit(eventData);
   }

   // Sync so the local session is cleared before this returns. The server DELETE completes later,
   // and logoutResult reports how it ended.
   logout(global: boolean, emit: boolean = true) {
      const eventData = this._captureEventData(AuthEvent.Logout);

      if (global && this.hasSession()) {
         const csrf = this._csrf();
         const userId = this.userId;
         this._pendingLogout = this.getUserCred()
            .then((userCred) =>
               nonceFetch<string>({ method: 'DELETE', resource: 'session' }, { userId, userCred }, csrf),
            )
            .then<LogoutResult>(() => 'success')
            .catch<LogoutResult>(() => 'error');
      }

      this.clearSession(global);

      if (emit) {
         this._emit(eventData);
      }
   }

   // 'error' when the last session delete failed, which includes a lost response, and
   // the server session may or may not be active.
   async logoutResult(): Promise<LogoutResult> {
      return this._pendingLogout;
   }

   // Clears the session on the local system, optionally across tabs, but not on the server.
   clearSession(global: boolean): void {
      const session = this._sessionState();

      if (global && this.hasSession()) {
         // rather than clear values, which can trigger error in other tabs,
         // set expirations to the past to trigger clear self-logout
         const expired = new Date(Date.now() - 10000).toISOString();
         localStorage.setItem('activityexpiry', expired);
         localStorage.setItem('sessionexpiry', expired);

         this._broadcastSvc.sendLogout({ pkId: session!.pkId!, version: session!.version! });
      }

      if (this._intervalId) {
         clearInterval(this._intervalId);
         this._intervalId = 0;
      }

      this._userInfo.set(undefined);
      if (session?.userId) {
         // Preserve userId so this tab refuses to auto-resume a different user's session
         const partial: SessionState = { userId: session.userId };
         this._setSessionState(partial);
      } else {
         this._setSessionState(null);
      }

      // clear sensitive in-memory values
      this._csrf.set(undefined);
      this._cachedRecoveryWords = undefined;
   }

   async setPasskeyDescription(credentialId: string, description: string): Promise<VerifiedUserInfo> {
      if (!description) {
         throw new Error('missing description');
      }
      if (description.length < 6 || description.length > 42) {
         throw new Error('description must be 6 to 42 characters');
      }
      if (!credentialId) {
         throw new Error('invalid credentialId');
      }
      if (!this.hasSession()) {
         throw new Error('no active user');
      }

      const patchPasskeyRequest: api.PatchPasskeyRequest = { description };
      const serverUserInfo = await nonceFetch<api.UserInfoResponse>(
         {
            method: 'PATCH',
            resource: 'passkeys',
            resourceId: credentialId,
            bodyJSON: JSON.stringify(patchPasskeyRequest),
            errorLogout: this._errorLogout,
            acceptResponse: this._sameUser(),
         },
         { userId: this.userId, userCred: await this.getUserCred() },
         this._csrf(),
      );

      if (!serverUserInfo) {
         throw new Error('authentication failed');
      }

      const userInfo = this._updateLoggedInUser(serverUserInfo);
      this._broadcastSvc.sendUserInfoChanged({ pkId: userInfo.pkId });
      return userInfo;
   }

   async setUserName(userName: string): Promise<VerifiedUserInfo> {
      if (!userName) {
         throw new Error('missing description');
      }
      if (userName.length < 6 || userName.length > 31) {
         throw new Error('user name must be 6 to 31 characters');
      }
      if (!this.hasSession()) {
         throw new Error('no active user');
      }

      const patchUserRequest: api.PatchUserRequest = { userName };
      const serverUserInfo = await nonceFetch<api.UserInfoResponse>(
         {
            method: 'PATCH',
            resource: 'user',
            bodyJSON: JSON.stringify(patchUserRequest),
            errorLogout: this._errorLogout,
            acceptResponse: this._sameUser(),
         },
         { userId: this.userId, userCred: await this.getUserCred() },
         this._csrf(),
      );

      if (!serverUserInfo) {
         throw new Error('authentication failed');
      }

      const userInfo = this._updateLoggedInUser(serverUserInfo);
      await this._signalUserName();
      this._broadcastSvc.sendUserInfoChanged({ pkId: userInfo.pkId });
      return userInfo;
   }

   private async _signalUserName(): Promise<void> {
      let userCred: Uint8Array<ArrayBuffer> | null = null;
      try {
         userCred = await this.getUserCred();
         // WebAuthn signals are considered "fire and forget". There is no guarantee that sending
         // a signal make its way to a user's credential manager via the browser and/or platform.
         for (const userHandle of signalHandles(this.userId, userCred)) {
            sendSignal({
               signalName: 'currentUserDetails',
               rpID: window.location.hostname,
               userID: userHandle,
               userName: this.userName,
            }).catch(() => undefined);
         }
      } catch {
         // Signaling is best effort
      } finally {
         userCred?.fill(0);
      }
   }

   // Only for passkeys the server did not store. If the passkey manager does not support
   // the unknown credential signal, the user must clean them up
   private _signalUnknownCredential(credentialId: string): void {
      sendSignal({
         signalName: 'unknownCredential',
         rpID: window.location.hostname,
         credentialID: credentialId,
      }).catch(() => undefined);
   }

   async deletePasskey(credentialId: string, expectLast: boolean): Promise<number> {
      if (!credentialId) {
         throw new Error('invalid credentialId');
      }
      if (!this.hasSession()) {
         throw new Error('no active user');
      }
      if (expectLast) {
         await this.reauthenticate();
      }

      const wasCurrentPk = this.isCurrentPk(credentialId);

      const serverUserInfo = await nonceFetch<api.UserInfoResponse>(
         {
            method: 'DELETE',
            resource: 'passkeys',
            resourceId: credentialId,
            params: `last=${expectLast}`,
            errorLogout: this._errorLogout,
            acceptResponse: this._sameUser(),
         },
         { userId: this.userId, userCred: await this.getUserCred() },
         this._csrf(),
      );

      if (!serverUserInfo) {
         throw new Error('authentication failed');
      }

      await this._signalAcceptedCredentials(serverUserInfo.verified ? serverUserInfo.authenticators : []);

      // Unverified response means that was the last PK and the user was deleted.
      // If the user is still valid but we deleted our own current PK, the server
      // invalidated our session so sign out locally.
      if (!serverUserInfo.verified) {
         this._deletedUser();
         return 0;
      } else if (wasCurrentPk) {
         // The server already ended the session, so sign out every tab without a DELETE /session
         this._pendingLogout = Promise.resolve('success');
         this.clearSession(true);
         this.logout(false);
      } else {
         const userInfo = this._updateLoggedInUser(serverUserInfo);
         this._broadcastSvc.sendUserInfoChanged({ pkId: userInfo.pkId });
      }

      return serverUserInfo.authenticators.length;
   }

   async refreshUserInfo(): Promise<VerifiedUserInfo> {
      if (!this.hasSession()) {
         throw new Error('no active user');
      }

      const serverUserInfo = await nonceFetch<api.UserInfoResponse>(
         { method: 'GET', resource: 'user', errorLogout: this._errorLogout, acceptResponse: this._sameUser() },
         { userId: this.userId, userCred: await this.getUserCred() },
         this._csrf(),
      );

      if (!serverUserInfo) {
         throw new Error('authentication failed');
      }

      return this._updateLoggedInUser(serverUserInfo);
   }

   async getInvitableInfo(invitableId: string): Promise<api.InvitableInfoResponse> {
      if (!this.hasSession()) {
         throw new Error('no active user');
      }

      const invitableInfo = await nonceFetch<api.InvitableInfoResponse>(
         {
            method: 'GET',
            resource: 'invitables',
            resourceId: invitableId,
            errorLogout: this._errorLogout,
            acceptResponse: this._sameUser(),
         },
         { userId: this.userId, userCred: await this.getUserCred() },
         this._csrf(),
      );

      if (!invitableInfo) {
         throw new Error('missing invitable');
      }

      return invitableInfo;
   }

   // Uses the current stored userId
   async createDefaultSession(): Promise<VerifiedUserInfo> {
      const [userId] = this.loadKnownUser();
      if (!userId) {
         throw new Error('missing local userId, sign in as different user');
      }

      return await this.createSession(userId);
   }

   async createSession(userId: string | null = null): Promise<VerifiedUserInfo> {
      if (this.hasSession()) {
         throw new Error('must be logged out to log in');
      }

      await this._pendingLogout;
      const { serverLoginUserInfo, prfKey, userHandle, expected } = await this._createSessionImpl(userId);
      const userCred = await this._resolveUserCred(serverLoginUserInfo, prfKey, userHandle, expected);
      return await this._loginUser(serverLoginUserInfo, userCred, expected);
   }

   // If no userId is provided, will present all Passkeys for this domain
   private async _createSessionImpl(
      userId: string | null = null,
      requireVerification: boolean = false,
   ): Promise<{
      serverLoginUserInfo: api.LoginUserInfoResponse;
      prfKey: Uint8Array<ArrayBuffer> | null;
      userHandle: string;
      expected: Pick<VerifiedUserInfo, 'userId' | 'pkId'>;
   }> {
      const sameSession = this._sameSession(!this.hasSession());
      const { verifyBody, prfKey, userHandle } = await this._startAuthentication(userId, requireVerification);
      try {
         const serverLoginUserInfo = await plainFetch<api.LoginUserInfoResponse>({
            method: 'POST',
            resource: 'auth/verify',
            bodyJSON: JSON.stringify(verifyBody),
            acceptResponse: sameSession,
         });

         if (!serverLoginUserInfo) {
            throw new Error('authentication failed');
         }

         // The reply must match the user handle and passkey sent to auth/verify
         const expected = { userId: userIdFromHandle(userHandle), pkId: verifyBody.id };
         return { serverLoginUserInfo, prfKey, userHandle, expected };
      } catch (err) {
         if (prfKey) {
            prfKey.fill(0);
         }
         throw err;
      }
   }

   private async _startAuthentication(
      userId: string | null,
      requireVerification: boolean,
   ): Promise<{
      verifyBody: api.AuthVerifyRequest;
      prfKey: Uint8Array<ArrayBuffer> | null;
      userHandle: string;
   }> {
      // Start the process without userId prevents limiting authenticator creds
      // so the user can look for an existing credential
      const authOptionsRequest: api.AuthOptionsRequest = { userId };
      const authOptions = await plainFetch<api.AuthOptionsResponse>({
         method: 'POST',
         resource: 'auth/options',
         bodyJSON: JSON.stringify(authOptionsRequest),
      });

      // The account mode is unknown until auth/verify returns, so request PRF output from
      // every get authentication
      injectPrfExtension(authOptions);

      // Some authenticators treat an unlocked vault as verified unless verification is required
      if (requireVerification) {
         authOptions.userVerification = 'required';
      }

      let startAuth: AuthenticationResponseJSON;
      try {
         startAuth = await startAuthentication({
            optionsJSON: authOptions,
            useBrowserAutofill: false,
         });
      } catch (err) {
         console.error('startAuthentication', err);
         throw err;
      }

      if (!startAuth.response.userHandle) {
         throw new Error('authenticator missing user handle');
      }
      const userHandle = startAuth.response.userHandle;
      startAuth.response.userHandle = userIdFromHandle(userHandle);

      const prfKey = prfReadKey(startAuth.clientExtensionResults);

      // Need to return challenge for server lookup w/o userId
      return {
         verifyBody: api.makeAuthVerifyRequest(startAuth, { challenge: authOptions.challenge }),
         prfKey,
         userHandle,
      };
   }

   async recover3(recoveryWords: string): Promise<VerifiedUserInfo> {
      const { recoverySecret: secret, userId } = decodeRecovery(recoveryWords);
      let userCred: Uint8Array<ArrayBuffer> | undefined;
      await this._pendingLogout;

      try {
         const timestamp1 = String(Date.now());
         const nonce = bytesToBase64(getRandom(api.CHALLENGE_BYTES));
         const startBody: api.Recover3Request = {
            userId,
            timestamp: timestamp1,
            nonce,
            signature: api.createRecoveryNonceProof(secret, userId, timestamp1, nonce, 'recover'),
         };

         const startResp = await plainFetch<api.RecoverStartResponse>({
            method: 'POST',
            resource: 'recover3',
            bodyJSON: JSON.stringify(startBody),
         });

         // server ends the session, so drop local session state to match
         this.clearSession(true);

         if (startResp.prf) {
            if (!startResp.userCredEnc) {
               throw new Error('missing recovery user credential');
            }
            userCred = await prfDecrypt(startResp.userCredEnc, secret, userId);
         } else {
            if (!startResp.userCred) {
               throw new Error('missing user credential');
            }
            userCred = base64ToBytes(startResp.userCred, cc.USERCRED_BYTES, 'user credential');
         }

         // The tag is locally derived and binds the account to one userCred. If they don't match, the server is suspect
         try {
            checkRecovery(recoveryWords, userCred);
         } catch {
            this._halt(`user credential does not match the recovery words for ${userId}`);
         }

         const confirmBody: api.RecoverConfirmRequest = { userId, challenge: startResp.challenge };
         const confirmResp = await challengeFetch<api.RegOptionsResponse>(
            { method: 'POST', resource: 'recover/confirm', bodyJSON: JSON.stringify(confirmBody) },
            { userId, userCred: userCred.slice(), challenge: startResp.challenge },
            undefined,
         );

         return await this._finishRecovery(confirmResp, userId, startResp.prf, userCred);
      } finally {
         secret.fill(0);
         if (userCred) {
            userCred.fill(0);
         }
      }
   }

   async recover(linkUserId: string, userCred: string): Promise<VerifiedUserInfo> {
      if (!linkUserId || !userCred) {
         throw new Error('missing userid or usercred');
      }
      // Several base64 encodings decode to the same user id. The pin is keyed by the canonical one.
      const userId = bytesToBase64(base64ToBytes(linkUserId, cc.USERID_BYTES, 'user id'));
      const userCredBytes = base64ToBytes(userCred, cc.USERCRED_BYTES, 'user credential');

      try {
         await this._pendingLogout;
         const recoverRequest: api.RecoverRequest = { userId, userCred };
         const regOptions = await plainFetch<api.RegOptionsResponse>({
            method: 'POST',
            resource: 'recover',
            bodyJSON: JSON.stringify(recoverRequest),
         });

         // server ends the session, so drop local session state to match
         this.clearSession(true);

         // Only no-PRF accounts can recover with a link
         return await this._finishRecovery(regOptions, userId, false, userCredBytes);
      } finally {
         userCredBytes.fill(0);
      }
   }

   // Re-provisions the recovered account's "first" passkey
   // Takes ownership of userCred, which must not be read after this returns
   private async _finishRecovery(
      regOptions: api.RegOptionsResponse,
      userId: string,
      prf: boolean,
      userCred: Uint8Array<ArrayBuffer>,
   ): Promise<VerifiedUserInfo> {
      if (userCred.byteLength !== cc.USERCRED_BYTES) {
         userCred.fill(0);
         throw new Error('invalid user credential');
      }

      try {
         this._checkAccountPin(userId, prf, api.getUserCredPubKey(userCred));
      } catch (err) {
         userCred.fill(0);
         throw err;
      }

      const userHandle = createHandle(userId, userCred);
      const { regResponse, prfKey } = await this._startRegistration(regOptions, prf, userHandle);

      try {
         let passkeyUserCredEnc: string | undefined;
         if (prf) {
            if (!prfKey) {
               this._signalUnknownCredential(regResponse.id);
               throw new PrfUnsupportedError();
            }
            passkeyUserCredEnc = await prfEncrypt(userCred, prfKey, userId);
         }

         const body = api.makeRecoverVerifyRequest(regResponse, {
            userId,
            challenge: regOptions.challenge,
            passkeyUserCredEnc,
         });

         const serverLoginUserInfo = await challengeFetch<api.LoginUserInfoResponse>(
            { method: 'POST', resource: 'recover/verify', bodyJSON: JSON.stringify(body) },
            { userId, userCred: userCred.slice(), challenge: regOptions.challenge },
            undefined,
         );
         const expected = { userId, pkId: regResponse.id };
         this._requireVerified(serverLoginUserInfo, expected);
         if (serverLoginUserInfo.prf !== prf) {
            this._halt(`prf mode changed during recovery for ${userId}`);
         }

         return await this._loginUser(serverLoginUserInfo, userCred, expected);
      } finally {
         userCred.fill(0);
         if (prfKey) {
            prfKey.fill(0);
         }
      }
   }

   // Creates new user and first passkey
   // The passkey is always created with PRF requested. If the authenticator has no PRF, onPrfUnavailable
   // chooses to either accept the non-prf passkey or leak it and try another passkey.
   async newUser(userName: string, onPrfUnavailable: () => Promise<'accept' | 'retry'>): Promise<VerifiedUserInfo> {
      if (!userName) {
         throw new Error('missing require userName');
      }

      await this._pendingLogout;

      while (true) {
         const userCred = getRandom(cc.USERCRED_BYTES);
         let secret: Uint8Array<ArrayBuffer> | undefined;

         try {
            const userCredPubKey = api.getUserCredPubKey(userCred);
            const regOptionsRequest: api.RegOptionsRequest = { userName, userCredPubKey };
            const regOptions = await plainFetch<api.RegOptionsResponse>({
               method: 'POST',
               resource: 'reg/options',
               bodyJSON: JSON.stringify(regOptionsRequest),
            });

            const userId = this._getRegOptionsUserId(regOptions);

            // A browser should never have a pin for a new account
            if (localStorage.getItem(`${userId}${ACCOUNTPIN_KEY}`)) {
               this._halt(`account creation returned pinned account ${userId}`);
            }
            const recoveryInfo = newRecovery(userId, userCred);
            secret = recoveryInfo.recoverySecret;

            const userHandle = createHandle(userId, userCred);
            const { regResponse, prfKey } = await this._startRegistration(regOptions, true, userHandle);

            if (!prfKey && (await onPrfUnavailable()) === 'retry') {
               // discard the created passkey and register a fresh one
               this._signalUnknownCredential(regResponse.id);
               continue;
            }

            // prfEncrypt wipes prfKey
            const passkeyUserCredEnc = prfKey ? await prfEncrypt(userCred, prfKey, userId) : undefined;
            const recoveryTimestamp = String(Date.now());
            const riders: api.RegVerifyRiders = {
               userId,
               challenge: regOptions.challenge,
               recoveryPubKey: recoveryInfo.recoveryPubKey,
               recoveryTimestamp,
               recoverySignature: api.createRecoveryChallengeProof(
                  secret,
                  userId,
                  recoveryTimestamp,
                  regOptions.challenge,
                  userCredPubKey,
               ),
            };
            if (passkeyUserCredEnc) {
               riders.passkeyUserCredEnc = passkeyUserCredEnc;
               riders.recoveryUserCredEnc = await prfEncrypt(userCred, secret, userId);
            } else {
               riders.userCred = bytesToBase64(userCred);
            }

            const body = api.makeRegVerifyRequest(regResponse, riders);
            const serverLoginUserInfo = await challengeFetch<api.LoginUserInfoResponse>(
               { method: 'POST', resource: 'reg/verify', bodyJSON: JSON.stringify(body) },
               { userId, userCred: userCred.slice(), challenge: regOptions.challenge },
               undefined,
            );
            // The reply must carry the user id from reg/options and the passkey just created
            const expected = { userId, pkId: regResponse.id };
            this._requireVerified(serverLoginUserInfo, expected);

            if (prfKey) {
               if (!serverLoginUserInfo.prf) {
                  this._halt(`server rejected PRF for ${userId}`);
               }
            } else {
               if (serverLoginUserInfo.prf || !serverLoginUserInfo.userCred) {
                  throw new Error('invalid credential state');
               }
            }

            const userInfo = await this._loginUser(serverLoginUserInfo, userCred, expected);
            this._cachedRecoveryWords = recoveryInfo.recoveryWords;
            return userInfo;
         } finally {
            userCred.fill(0);
            if (secret) {
               secret.fill(0);
            }
         }
      }
   }

   async addPasskey(): Promise<VerifiedUserInfo> {
      if (!this.hasSession()) {
         throw new Error('no active user');
      }

      const sameUser = this._sameUser();
      const regOptions = await nonceFetch<api.RegOptionsResponse>(
         { method: 'GET', resource: 'passkeys/options', errorLogout: this._errorLogout, acceptResponse: sameUser },
         { userId: this.userId, userCred: await this.getUserCred() },
         this._csrf(),
      );

      const sessionUserId = this.userId;
      const accountPrf = this.prf;
      const sessionUserCred = await this.getUserCred();
      let userHandle: string;
      try {
         userHandle = createHandle(sessionUserId, sessionUserCred);
      } finally {
         sessionUserCred.fill(0);
      }

      const { regResponse, prfKey } = await this._startRegistration(regOptions, accountPrf, userHandle);

      let passkeyUserCredEnc: string | undefined;
      if (accountPrf) {
         // A PRF account requires all passkey to support PRF (no downgrade)
         if (!prfKey) {
            this._signalUnknownCredential(regResponse.id);
            throw new PrfUnsupportedError();
         }

         try {
            const userCred = await this.getUserCred();
            try {
               passkeyUserCredEnc = await prfEncrypt(userCred, prfKey, this.userId);
            } finally {
               userCred.fill(0);
            }
         } finally {
            prfKey.fill(0);
         }
      }

      if (!sameUser()) {
         this._signalUnknownCredential(regResponse.id);
         throw new Error('session changed');
      }

      const body = api.makeAddVerifyRequest(regResponse, { challenge: regOptions.challenge, passkeyUserCredEnc });
      let serverLoginUserInfo: api.LoginUserInfoResponse;
      try {
         serverLoginUserInfo = await challengeFetch<api.LoginUserInfoResponse>(
            {
               method: 'POST',
               resource: 'passkeys/verify',
               bodyJSON: JSON.stringify(body),
               errorLogout: this._errorLogout,
               acceptResponse: sameUser,
            },
            { userId: this.userId, userCred: await this.getUserCred(), challenge: body.challenge },
            this._csrf(),
         );
      } catch (err) {
         if (err instanceof ConflictError) {
            this._signalUnknownCredential(regResponse.id);
         }
         throw err;
      }
      if (!serverLoginUserInfo) {
         throw new Error('add passkey failed');
      }
      const userInfo = this._updateLoggedInUser(serverLoginUserInfo);
      await this._signalAcceptedCredentials(userInfo.authenticators);
      this._broadcastSvc.sendUserInfoChanged({ pkId: userInfo.pkId });
      return userInfo;
   }

   // Starts the registration ceremony, reading the passkey's PRF output only when tryPrf is set
   private async _startRegistration(
      regOptions: api.RegOptionsResponse,
      tryPrf: boolean,
      userHandle: string,
   ): Promise<{ regResponse: RegistrationResponseJSON; prfKey: Uint8Array<ArrayBuffer> | null }> {
      const userId = userIdFromHandle(userHandle);
      if (this._getRegOptionsUserId(regOptions) !== userId) {
         this._halt(`user id mismatch for registration options ${userId}`);
      }
      const options = { ...regOptions, user: { ...regOptions.user, id: userHandle } };

      if (tryPrf) {
         injectPrfExtension(options);
      }

      let regResponse: RegistrationResponseJSON;
      try {
         regResponse = await startRegistration({ optionsJSON: options });
      } catch (err) {
         console.error('startRegistration', err);
         throw err;
      }

      let prfKey: Uint8Array<ArrayBuffer> | null = null;
      if (tryPrf) {
         // If the authenticator supports "hmac-secret", but not "hmac-secret-mc" we must run
         // an extra user interactions to get the PRF output
         prfKey = prfReadKey(regResponse.clientExtensionResults);
         if (!prfKey && prfEnabled(regResponse.clientExtensionResults)) {
            try {
               prfKey = await this._readPrfViaAssertion(regResponse.id, options.rp.id);
            } catch (err) {
               this._signalUnknownCredential(regResponse.id);
               throw err;
            }
         }
      }

      return { regResponse, prfKey };
   }

   // Extra authenticator assertion is needed get PRF key when the authenticator supports
   // "hmac-secret" but not "hmac-secret-mc". Hopefully most systems will add "-mc" support
   // to avoid the additional user interaction (this assertion is local and should not be
   // sent to the server)
   private async _readPrfViaAssertion(credentialId: string, rpId?: string): Promise<Uint8Array<ArrayBuffer> | null> {
      const optionsJson: PublicKeyCredentialRequestOptionsJSON = {
         challenge: bytesToBase64(getRandom(api.CHALLENGE_BYTES)),
         allowCredentials: [{ id: credentialId, type: 'public-key' }],
         userVerification: 'required',
         ...(rpId ? { rpId } : {}),
      };
      injectPrfExtension(optionsJson);

      let startAuth: AuthenticationResponseJSON;
      try {
         startAuth = await startAuthentication({ optionsJSON: optionsJson, useBrowserAutofill: false });
      } catch (err) {
         console.error('startAuthentication', err);
         throw err;
      }

      // PRF output differs with and w/o user verification, so enforce with
      const flags = base64ToBytes(startAuth.response.authenticatorData)[32];
      if ((flags & cc.AUTHDATA_UV_FLAG) === 0) {
         throw new Error('PRF read without user verification');
      }
      return prfReadKey(startAuth.clientExtensionResults);
   }

   private _getRegOptionsUserId(regOptions: api.RegOptionsResponse): string {
      if (!regOptions.user?.id || !regOptions.challenge) {
         throw new Error('invalid registration options');
      }

      // Guarantees a canonical browser-side encoding
      const userIdBytes = base64ToBytes(regOptions.user.id, cc.USERID_BYTES, 'userId');
      return bytesToBase64(userIdBytes);
   }

   private _requireVerified(
      serverLoginUserInfo: api.LoginUserInfoResponse,
      expected: Pick<VerifiedUserInfo, 'userId' | 'pkId'>,
   ): asserts serverLoginUserInfo is Extract<api.LoginUserInfoResponse, { verified: true }> & { pkId: string } {
      if (!serverLoginUserInfo) {
         throw new Error('registration failed');
      }
      if (!serverLoginUserInfo.verified) {
         throw new Error('unverified user');
      }
      if (serverLoginUserInfo.userId !== expected.userId) {
         this._halt(`user id mismatch for ${expected.userId}`);
      }
      if (serverLoginUserInfo.pkId !== expected.pkId) {
         this._halt(`passkey id mismatch for ${expected.pkId}`);
      }
   }
}
