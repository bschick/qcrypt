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

export {
   getUserCredPubKey,
   createUserCredNonceProof,
   verifyUserCredNonceProof,
   createUserCredChallengeProof,
   verifyUserCredChallengeProof,
   getRecoveryPubKey,
   getRecoveryKeyId,
   createRecoveryNonceProof,
   verifyRecoveryNonceProof,
   createRecoveryChallengeProof,
   verifyRecoveryChallengeProof,
   createPrfUpgradeRecoveryProof,
   verifyPrfUpgradeRecoveryProof,
   recoverySecret,
   recoverySecretUserId,
   RECOVERYID_BYTES,
   RECOVERY_SECRET_BYTES,
   CHALLENGE_BYTES,
   PROOF_SKEW_MS,
   PROOF_PUBKEY_BYTES,
   PROOF_SIG_BYTES,
   USERCRED_KEY_CONTEXT,
   RECOVERY_KEY_CONTEXT,
} from './lib/proof';

export type { RecoveryOp } from './lib/proof';

export * from './lib/webauthn';
export * from './lib/user';
export * from './lib/recovery';
