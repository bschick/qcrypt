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

// Node only: Vitest browser mode cannot load a mocked module again after its factory throws
describe('zxcvbn lazy loader', () => {
   it('retries the download after a failed load', async () => {
      vi.resetModules();
      let attempts = 0;
      vi.doMock('@zxcvbn-ts/core', async (importOriginal) => {
         attempts += 1;
         if (attempts === 1) {
            throw new Error('chunk load failed');
         }
         return await importOriginal<typeof import('@zxcvbn-ts/core')>();
      });

      try {
         const retried = await import('./zxcvbn');
         await expect(retried.zxcvbnReady()).rejects.toThrow();
         await expect(retried.zxcvbnReady()).resolves.toBeDefined();
         expect(attempts).toBe(2);
      } finally {
         vi.doUnmock('@zxcvbn-ts/core');
         vi.resetModules();
      }
   });
});
