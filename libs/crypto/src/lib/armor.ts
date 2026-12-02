/* MIT License

Copyright (c) 2024 Brad Schick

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
import { base64ToBytes, bytesToBase64, ParamError } from './utils';

export function makeCipherArmor(
   cipherData: Uint8Array,
   format: string,
   reminder: boolean = false,
   host?: string,
): string {
   // Rebuild object to control ordering (better way to do this?)
   const result: { [key: string]: string | number } = {};
   result['ct'] = bytesToBase64(cipherData);

   if (format === 'link') {
      if (!host) {
         throw new Error('host is required for link format');
      }
      const ctParam = encodeURIComponent(JSON.stringify(result));
      return `${host}?cipherarmor=${ctParam}`;
   } else {
      if (reminder) {
         result['reminder'] = 'decrypt with quick crypt';
      }
      return JSON.stringify(result, null, format === 'indent' ? 3 : 0);
   }
}

export function parseCipherArmor(cipherArmor: string): Uint8Array<ArrayBuffer> {
   // cipherArmor is untrusted and parsed unbounded; a bad value can exhaust local resources
   // (browser tab or CLI process), so callers should enforce size limits at input boundaries.
   // biome-ignore lint/suspicious/noExplicitAny: untrusted JSON.parse result, shape validated below
   let jsonParts: any;
   try {
      let trimmed = cipherArmor.trim();
      if (trimmed.startsWith('https://')) {
         const ct = new URL(trimmed).searchParams.get('cipherarmor');
         if (ct == null) {
            const err = Error();
            err.name = 'Url missing cipherarmor';
            throw err;
         }
         trimmed = ct;
      } else if (trimmed.startsWith('cipherarmor=')) {
         trimmed = trimmed.slice('cipherarmor='.length);
      }

      // %7B is urlencoded '{' character, so decode
      if (trimmed.startsWith('%7B')) {
         trimmed = decodeURIComponent(trimmed);
      }

      // turn baseUrl encoded CT w/o json into json
      if (!trimmed.startsWith('{')) {
         trimmed = `{"ct":"${trimmed.replace(/[''"'"‚„\n\r\t\\ ]/g, '')}"}`;
      }
      jsonParts = JSON.parse(trimmed);
   } catch (err) {
      // Only the name, since a parse error quotes the input and this text reaches a terminal
      const name = err instanceof Error ? err.name : 'Invalid input';
      throw new Error(`Cipher armor text not formatted correctly. ${name}`);
   }
   if (!('ct' in jsonParts)) {
      throw new Error('Missing ct in cipher armor text');
   }
   const ct = jsonParts.ct;
   if (typeof ct !== 'string') {
      throw new ParamError('Invalid ct in cipher armor text');
   }

   // note that we ignore lps in the original V1 cipher armor since it was
   // never used in the wild
   return base64ToBytes(ct);
}
