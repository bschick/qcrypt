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
import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import type { MockInstance } from 'vitest';
import { cryptoReady } from './crypto';
import { decryptStream, encryptStream } from './cipher-streams';
import type { CipherDataInfo, EContext } from './cipher-streams';
import { WrongPasswordError } from './errors';
import { PWDKeyProvider } from './keys';
import { getRandom, ProcessCancelled, readStreamAll } from './utils';
import * as cc from './cipher.consts';

const CHUNK_BYTES = 256;

// Gives each loop several blocks, so the inner loop is still running when the outer loop fails
const ECONTEXT: EContext = {
   algs: ['AES-GCM', 'X20-PLY'],
   ic: cc.ICOUNT_MIN,
   readOpts: { startSize: 512, maxSize: 1024 },
};

const loopPassword = async (cdInfo: CipherDataInfo): Promise<[string]> => [`loop ${cdInfo.lp} password`];

// Returns one chunk per pull, so the source is still open when a failed cipher cancels it
function chunkedInput(data: Uint8Array<ArrayBuffer>): { stream: ReadableStream<Uint8Array>; cancelled: () => boolean } {
   let offset = 0;
   let cancelled = false;
   const stream = new ReadableStream<Uint8Array>({
      pull(controller) {
         controller.enqueue(data.slice(offset, offset + CHUNK_BYTES));
         offset += CHUNK_BYTES;
         if (offset >= data.byteLength) {
            controller.close();
         }
      },
      cancel() {
         cancelled = true;
      },
   });
   return { stream, cancelled: () => cancelled };
}

describe('Multi-loop stream key purging', () => {
   let userCred: Uint8Array<ArrayBuffer>;
   let clearData: Uint8Array<ArrayBuffer>;
   let cipherData: Uint8Array<ArrayBuffer>;
   let clone: MockInstance<PWDKeyProvider['clone']>;
   let purge: MockInstance<PWDKeyProvider['purge']>;
   let getCipherKey: MockInstance<PWDKeyProvider['getCipherKey']>;

   beforeAll(async () => {
      await cryptoReady();
      userCred = getRandom(cc.USERCRED_BYTES);
      clearData = getRandom(2048);
      const keyProvider = new PWDKeyProvider(userCred.slice(), loopPassword);
      cipherData = await readStreamAll(await encryptStream(chunkedInput(clearData).stream, keyProvider, ECONTEXT));
   });

   beforeEach(() => {
      clone = vi.spyOn(PWDKeyProvider.prototype, 'clone');
      purge = vi.spyOn(PWDKeyProvider.prototype, 'purge');
      getCipherKey = vi.spyOn(PWDKeyProvider.prototype, 'getCipherKey');
   });

   afterEach(() => {
      vi.restoreAllMocks();
   });

   function expectClonesPurged(count: number): void {
      const clones = clone.mock.results.map((result) => result.value);
      expect(clones).toHaveLength(count);
      for (const keyProvider of clones) {
         expect(purge.mock.contexts).toContain(keyProvider);
      }
   }

   async function expectCipherKeysZeroed(count: number): Promise<void> {
      const settled = await Promise.allSettled(getCipherKey.mock.results.map((result) => result.value));
      const cipherKeys: Uint8Array[] = settled.flatMap((result) =>
         result.status === 'fulfilled' ? [result.value] : [],
      );
      expect(cipherKeys).toHaveLength(count);
      for (const cipherKey of cipherKeys) {
         expect(cipherKey.every((byte) => byte === 0)).toBe(true);
      }
   }

   it('a completed two-loop decryption purges every loop', async () => {
      const input = chunkedInput(cipherData);
      const clearStream = await decryptStream(input.stream, new PWDKeyProvider(userCred.slice(), loopPassword));
      expect(await readStreamAll(clearStream)).toEqual(clearData);
      expectClonesPurged(2);
      await expectCipherKeysZeroed(2);
      expect(input.stream.locked).toBe(false);
      expect(input.cancelled()).toBe(false);
   });

   it('a wrong inner-loop password purges every loop and cancels the input', async () => {
      const input = chunkedInput(cipherData);
      const keyProvider = new PWDKeyProvider(
         userCred.slice(),
         async (cdInfo: CipherDataInfo): Promise<[string]> =>
            cdInfo.lp === 1 ? ['wrong password'] : loopPassword(cdInfo),
      );
      const clearStream = await decryptStream(input.stream, keyProvider);
      await expect(readStreamAll(clearStream)).rejects.toBeInstanceOf(WrongPasswordError);
      expectClonesPurged(2);
      await expectCipherKeysZeroed(2);
      expect(input.stream.locked).toBe(false);
      expect(input.cancelled()).toBe(true);
   });

   it('a completed two-loop encryption purges every loop', async () => {
      const input = chunkedInput(clearData);
      const keyProvider = new PWDKeyProvider(userCred.slice(), loopPassword);
      const encrypted = await readStreamAll(await encryptStream(input.stream, keyProvider, ECONTEXT));
      expect(encrypted.byteLength).toBeGreaterThan(clearData.byteLength);
      expectClonesPurged(2);
      await expectCipherKeysZeroed(2);
      expect(input.stream.locked).toBe(false);
      expect(input.cancelled()).toBe(false);
   });

   it('a cancelled outer-loop password purges every loop and cancels the input', async () => {
      const input = chunkedInput(clearData);
      const keyProvider = new PWDKeyProvider(userCred.slice(), async (cdInfo: CipherDataInfo): Promise<[string]> => {
         if (cdInfo.lp === 1) {
            return loopPassword(cdInfo);
         } else {
            throw new ProcessCancelled();
         }
      });
      const cipherStream = await encryptStream(input.stream, keyProvider, ECONTEXT);
      await expect(readStreamAll(cipherStream)).rejects.toBeInstanceOf(ProcessCancelled);
      expectClonesPurged(2);
      await expectCipherKeysZeroed(1);
      expect(input.stream.locked).toBe(false);
      expect(input.cancelled()).toBe(true);
   });

   it('an unsupported outer-loop algorithm releases and cancels the input', async () => {
      const input = chunkedInput(clearData);
      const econtext: EContext = { algs: ['X20-PLY', 'NOT-AN-ALG' as cc.CipherAlgs] };
      const keyProvider = new PWDKeyProvider(userCred.slice(), loopPassword);
      await expect(encryptStream(input.stream, keyProvider, econtext)).rejects.toThrow(Error);
      expectClonesPurged(1);
      expect(input.stream.locked).toBe(false);
      expect(input.cancelled()).toBe(true);
   });
});
