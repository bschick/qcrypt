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

import {
   getProofKeyPair,
   createProof,
   verifyProof,
   base64ToBytes,
   bytesToBase64,
   concatArrays,
   hashString,
   ParamError,
} from '@qcrypt/crypto';
import * as cc from '@qcrypt/crypto/consts';

// Every public key a client sends for the server to store must come with a signature from
// the matching private key, and each operation type must have its own context
// following 'qcrypt/<signing key>/<operation>/v<n>'. USERCRED_CHALLENGE_SIG_CONTEXT is the
// exception and covers every challenge-form route, since the signed message includes the path.

export const USERCRED_KEY_CONTEXT = 'UCredKey';
const USERCRED_NONCE_SIG_CONTEXT = 'qcrypt/usercred/proof/v1';
const USERCRED_CHALLENGE_SIG_CONTEXT = 'qcrypt/usercred/register/v1';

export const RECOVERY_KEY_CONTEXT = 'RecovKey';
export const RECOVERY_REGISTER_SIG_CONTEXT = 'qcrypt/recovery/register/v1';
export const RECOVERY_PRFUPGRADE_SIG_CONTEXT = 'qcrypt/recovery/prfupgrade/v1';

export type RecoveryOp = 'replace' | 'recover';

export const RECOVERY_SIG_CONTEXTS: Readonly<Record<RecoveryOp, string>> = {
   replace: 'qcrypt/recovery/replace/v1',
   recover: 'qcrypt/recovery/recover/v1',
};

export const RECOVERYID_BYTES = 16;
export const RECOVERY_SECRET_BYTES = RECOVERYID_BYTES + cc.USERID_BYTES;
export const CHALLENGE_BYTES = 32;
export const PROOF_SKEW_MS = 120 * 1000;

// ML-DSA-65 public key and signature length in bytes.
export const PROOF_PUBKEY_BYTES = 1952;
export const PROOF_SIG_BYTES = 3309;

function checkProofValues(pubKey: string, signature: string, timestampMs: string): void {
   base64ToBytes(pubKey, PROOF_PUBKEY_BYTES, 'public key');
   base64ToBytes(signature, PROOF_SIG_BYTES, 'signature');
   const timeMs = Number(timestampMs);
   if (!timestampMs || !Number.isFinite(timeMs) || Math.abs(Date.now() - timeMs) > PROOF_SKEW_MS) {
      throw new ParamError('proof timestamp outside skew window');
   }
}

function buildUserCredMessage(
   userId: string,
   method: string,
   path: string,
   timestampMs: string,
   nonce: string,
   bodyHashHex: string,
   queryString: string,
): Uint8Array<ArrayBuffer> {
   base64ToBytes(userId, cc.USERID_BYTES, 'userId');
   base64ToBytes(nonce, CHALLENGE_BYTES, 'nonce');
   const fields = [userId, method.toUpperCase(), path, timestampMs, nonce, bodyHashHex.toLowerCase()];
   if (queryString) {
      fields.push(queryString);
   }
   const message = fields.join('\n');
   return new TextEncoder().encode(message);
}

export function getUserCredPubKey(userCred: Uint8Array): string {
   const { pubKey, secKey } = getProofKeyPair(userCred, USERCRED_KEY_CONTEXT);
   secKey.fill(0);
   return bytesToBase64(pubKey);
}

function signUserCredMessage(userCred: Uint8Array, message: Uint8Array, context: string): string {
   const { secKey } = getProofKeyPair(userCred, USERCRED_KEY_CONTEXT);
   try {
      return bytesToBase64(createProof(secKey, message, context));
   } finally {
      secKey.fill(0);
   }
}

export function createUserCredNonceProof(
   userCred: Uint8Array,
   userId: string,
   method: string,
   path: string,
   timestampMs: string,
   nonce: string,
   bodyHashHex: string,
   queryString: string = '',
): string {
   return signUserCredMessage(
      userCred,
      buildUserCredMessage(userId, method, path, timestampMs, nonce, bodyHashHex, queryString),
      USERCRED_NONCE_SIG_CONTEXT,
   );
}

export function createUserCredChallengeProof(
   userCred: Uint8Array,
   userId: string,
   method: string,
   path: string,
   timestampMs: string,
   challenge: string,
   bodyHashHex: string,
   queryString: string = '',
): string {
   return signUserCredMessage(
      userCred,
      buildUserCredMessage(userId, method, path, timestampMs, challenge, bodyHashHex, queryString),
      USERCRED_CHALLENGE_SIG_CONTEXT,
   );
}

export function verifyUserCredNonceProof(
   pubKey: string,
   userId: string,
   method: string,
   path: string,
   timestampMs: string,
   nonce: string,
   bodyHashHex: string,
   signature: string,
   queryString: string = '',
): void {
   checkProofValues(pubKey, signature, timestampMs);
   verifyProof(
      base64ToBytes(pubKey),
      buildUserCredMessage(userId, method, path, timestampMs, nonce, bodyHashHex, queryString),
      base64ToBytes(signature),
      USERCRED_NONCE_SIG_CONTEXT,
   );
}

export function verifyUserCredChallengeProof(
   pubKey: string,
   userId: string,
   method: string,
   path: string,
   timestampMs: string,
   challenge: string,
   bodyHashHex: string,
   signature: string,
   queryString: string = '',
): void {
   checkProofValues(pubKey, signature, timestampMs);
   verifyProof(
      base64ToBytes(pubKey),
      buildUserCredMessage(userId, method, path, timestampMs, challenge, bodyHashHex, queryString),
      base64ToBytes(signature),
      USERCRED_CHALLENGE_SIG_CONTEXT,
   );
}

export function recoverySecret(recoveryId: Uint8Array, userId: string): Uint8Array<ArrayBuffer> {
   if (recoveryId.every((b) => b === 0)) {
      throw new Error('Invalid recoveryId: all zero bytes');
   }
   const userIdBytes = base64ToBytes(userId, cc.USERID_BYTES, 'userId');
   return concatArrays([recoveryId, userIdBytes]);
}

export function recoverySecretUserId(recoverySecret: Uint8Array): string {
   if (recoverySecret.byteLength !== RECOVERY_SECRET_BYTES) {
      throw new ParamError('invalid recoverySecret length');
   }
   return bytesToBase64(recoverySecret.subarray(RECOVERYID_BYTES));
}

export function getRecoveryPubKey(recoverySecret: Uint8Array): string {
   const { pubKey, secKey } = getProofKeyPair(recoverySecret, RECOVERY_KEY_CONTEXT);
   secKey.fill(0);
   return bytesToBase64(pubKey);
}

export function getRecoveryKeyId(recoveryPubKey: string): string {
   return hashString(recoveryPubKey);
}

function buildRecoveryNonceMessage(userId: string, timestampMs: string, nonce: string): Uint8Array<ArrayBuffer> {
   base64ToBytes(userId, cc.USERID_BYTES, 'userId');
   base64ToBytes(nonce, CHALLENGE_BYTES, 'nonce');
   const message = [userId, timestampMs, nonce].join('\n');
   return new TextEncoder().encode(message);
}

export function createRecoveryNonceProof(
   recoverySecret: Uint8Array,
   userId: string,
   timestampMs: string,
   nonce: string,
   op: RecoveryOp,
): string {
   const { secKey } = getProofKeyPair(recoverySecret, RECOVERY_KEY_CONTEXT);
   try {
      const message = buildRecoveryNonceMessage(userId, timestampMs, nonce);
      return bytesToBase64(createProof(secKey, message, RECOVERY_SIG_CONTEXTS[op]));
   } finally {
      secKey.fill(0);
   }
}

export function verifyRecoveryNonceProof(
   pubKey: string,
   userId: string,
   timestampMs: string,
   nonce: string,
   signature: string,
   op: RecoveryOp,
): void {
   checkProofValues(pubKey, signature, timestampMs);
   const keyBytes = base64ToBytes(pubKey);
   const message = buildRecoveryNonceMessage(userId, timestampMs, nonce);
   const signatureBytes = base64ToBytes(signature);

   verifyProof(keyBytes, message, signatureBytes, RECOVERY_SIG_CONTEXTS[op]);
}

// Signed message includes userCredPubKey so each of the two keys a registration stores is covered
// by a proof from the other. It signs a single-use challenge, from registration or the PRF upgrade.
function buildRecoveryChallengeMessage(
   userId: string,
   timestampMs: string,
   challenge: string,
   userCredPubKey: string,
): Uint8Array<ArrayBuffer> {
   base64ToBytes(userId, cc.USERID_BYTES, 'userId');
   base64ToBytes(challenge, CHALLENGE_BYTES, 'challenge');
   base64ToBytes(userCredPubKey, PROOF_PUBKEY_BYTES, 'userCredPubKey');
   const message = [userId, timestampMs, challenge, userCredPubKey].join('\n');
   return new TextEncoder().encode(message);
}

export function createRecoveryChallengeProof(
   recoverySecret: Uint8Array,
   userId: string,
   timestampMs: string,
   challenge: string,
   userCredPubKey: string,
): string {
   const { secKey } = getProofKeyPair(recoverySecret, RECOVERY_KEY_CONTEXT);
   try {
      const message = buildRecoveryChallengeMessage(userId, timestampMs, challenge, userCredPubKey);
      return bytesToBase64(createProof(secKey, message, RECOVERY_REGISTER_SIG_CONTEXT));
   } finally {
      secKey.fill(0);
   }
}

export function verifyRecoveryChallengeProof(
   pubKey: string,
   userId: string,
   timestampMs: string,
   challenge: string,
   userCredPubKey: string,
   signature: string,
): void {
   checkProofValues(pubKey, signature, timestampMs);
   verifyProof(
      base64ToBytes(pubKey),
      buildRecoveryChallengeMessage(userId, timestampMs, challenge, userCredPubKey),
      base64ToBytes(signature),
      RECOVERY_REGISTER_SIG_CONTEXT,
   );
}

export function createPrfUpgradeRecoveryProof(
   recoverySecret: Uint8Array,
   userId: string,
   timestampMs: string,
   challenge: string,
   userCredPubKey: string,
): string {
   const { secKey } = getProofKeyPair(recoverySecret, RECOVERY_KEY_CONTEXT);
   try {
      const message = buildRecoveryChallengeMessage(userId, timestampMs, challenge, userCredPubKey);
      return bytesToBase64(createProof(secKey, message, RECOVERY_PRFUPGRADE_SIG_CONTEXT));
   } finally {
      secKey.fill(0);
   }
}

export function verifyPrfUpgradeRecoveryProof(
   pubKey: string,
   userId: string,
   timestampMs: string,
   challenge: string,
   userCredPubKey: string,
   signature: string,
): void {
   checkProofValues(pubKey, signature, timestampMs);
   verifyProof(
      base64ToBytes(pubKey),
      buildRecoveryChallengeMessage(userId, timestampMs, challenge, userCredPubKey),
      base64ToBytes(signature),
      RECOVERY_PRFUPGRADE_SIG_CONTEXT,
   );
}
