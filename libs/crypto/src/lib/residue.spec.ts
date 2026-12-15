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
import { describe, it, expect, beforeEach, vi } from 'vitest';
import { cryptoReady, getSodium } from './crypto';
import { decryptStream, encryptStream, getCipherStreamInfo } from './cipher-streams';
import { CipherState, getLatestEncipher } from './ciphers';
import { keyedHash, MasterKeyKeyProvider } from './keys';
import { deriveTag } from '../index';
import { getProofKeyPair, PROOF_SEED_BYTES } from './proof';
import { BYOBStreamReader, concatArrays, getRandom, readStreamAll, streamFromBytes } from './utils';
import * as cc from './cipher.consts';

// libsodium-wrappers exposes its wasm module as `libsodium` without declaring it in its types
type WrapperModule = { libsodium: { HEAPU8: Uint8Array } };
const libsodiumMemory = () => (getSodium() as unknown as WrapperModule).libsodium.HEAPU8;

function indexOf(haystack: Uint8Array, needle: Uint8Array): number {
   for (let pos = haystack.indexOf(needle[0]); pos !== -1; pos = haystack.indexOf(needle[0], pos + 1)) {
      if (needle.every((byte, offset) => haystack[pos + offset] === byte)) {
         return pos;
      }
   }
   return -1;
}

async function encrypt(alg: cc.CipherAlgs, masterKey: Uint8Array<ArrayBuffer>, clear: Uint8Array<ArrayBuffer>) {
   const keyProvider = new MasterKeyKeyProvider(masterKey.slice(), 'userId');
   return readStreamAll(await encryptStream(streamFromBytes(clear.slice()), keyProvider, { algs: [alg] }));
}

// Each library call below ends with libsodium's stack zeroed, so nothing the call handled stays in wasm memory
describe('libsodium memory after library calls', () => {
   beforeEach(async () => {
      await cryptoReady();
   });

   it('X20-PLY decryption leaves no clear text', async () => {
      const masterKey = getRandom(32);
      // Shorter than one ChaCha20 block, which libsodium handles in a stack buffer
      const clear = getRandom(41);
      const cipherData = await encrypt('X20-PLY', masterKey, clear);
      const keyProvider = new MasterKeyKeyProvider(masterKey.slice(), 'userId');
      const decrypted = await readStreamAll(await decryptStream(streamFromBytes(cipherData), keyProvider));
      expect(decrypted).toEqual(clear);
      expect(indexOf(libsodiumMemory(), clear)).toBe(-1);
   });

   it('getProofKeyPair leaves no seed', () => {
      const secret = getRandom(cc.USERCRED_BYTES);
      const seed = getSodium().crypto_kdf_derive_from_key(PROOF_SEED_BYTES, 1, 'UCredKey', secret);
      getProofKeyPair(secret, 'UCredKey');
      expect(indexOf(libsodiumMemory(), seed)).toBe(-1);
   });

   it('keyedHash leaves no key after an invalid value', () => {
      const key = getRandom(32);
      const value = getRandom(16);
      expect(keyedHash(key, [value]).byteLength).toBe(cc.KEY_BYTES);
      expect(() => keyedHash(key, [value, undefined as unknown as Uint8Array])).toThrow(TypeError);
      expect(indexOf(libsodiumMemory(), key)).toBe(-1);
   });

   it('public deriveTag leaves no derived key', () => {
      const master = getRandom(32);
      const salt = getRandom(32);
      const kdfKey = keyedHash(master, [salt]);
      const derived = getSodium().crypto_kdf_derive_from_key(getSodium().crypto_kdf_BYTES_MIN, 1, 'Residue1', kdfKey);
      deriveTag(master, 'Residue1', 1, 4, [salt]);
      expect(indexOf(libsodiumMemory(), kdfKey)).toBe(-1);
      expect(indexOf(libsodiumMemory(), derived)).toBe(-1);
   });

   it('X20-PLY decryption leaves no clear text when releasing its reader fails', async () => {
      const masterKey = getRandom(32);
      const clear = getRandom(41);
      const cipherData = await encrypt('X20-PLY', masterKey, clear);
      const cleanup = vi.spyOn(BYOBStreamReader.prototype, 'cleanup').mockImplementation(() => {
         throw new TypeError('reader has pending reads');
      });
      try {
         const keyProvider = new MasterKeyKeyProvider(masterKey.slice(), 'userId');
         const clearStream = await decryptStream(streamFromBytes(cipherData), keyProvider);
         await expect(readStreamAll(clearStream)).rejects.toThrow(TypeError);
         expect(cleanup).toHaveBeenCalled();
      } finally {
         cleanup.mockRestore();
      }
      expect(indexOf(libsodiumMemory(), clear)).toBe(-1);
   });

   it('decryption leaves no clear text when an inner layer is invalid', async () => {
      const masterKey = getRandom(32);
      // An inner layer with version 0, which no decipher accepts
      const innerData = getRandom(41);
      innerData.fill(0, cc.MAC_BYTES, cc.MAC_BYTES + cc.VER_BYTES);

      const outerKeyProvider = new MasterKeyKeyProvider(masterKey.slice(), 'userId');
      const encipher = getLatestEncipher(streamFromBytes(innerData.slice()), outerKeyProvider, 'X20-PLY', 2, 2);
      const parts: Uint8Array[] = [];
      let state: CipherState;
      do {
         const block = await encipher.encryptBlock();
         parts.push(...block.parts);
         state = block.state;
      } while (state !== CipherState.Finished);
      const cipherData = concatArrays(parts);

      const info = await getCipherStreamInfo(
         streamFromBytes(cipherData),
         new MasterKeyKeyProvider(masterKey.slice(), 'userId'),
      );
      expect(info.lp).toBe(2);

      const keyProvider = new MasterKeyKeyProvider(masterKey.slice(), 'userId');
      await expect(decryptStream(streamFromBytes(cipherData), keyProvider)).rejects.toThrow(Error);
      expect(indexOf(libsodiumMemory(), innerData)).toBe(-1);
   });
});
