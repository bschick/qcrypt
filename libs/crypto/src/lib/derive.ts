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
import { getSodium } from './crypto';
import * as keys from './keys';

// Library interface version of the keys.ts deriveTag. It wipes libsodium's stack
// before it returns. deriveKey and keyedHash should follow the same pattern if they
// are required externally.

// SECURITY WARNING: a short tag is a truncation of the longer derivation.
//   To prevent overlap, give each tag its own purpose or instance.
export function deriveTag(
   master: Uint8Array,
   purpose: string,
   instance: number,
   idLength: number,
   salt?: Uint8Array[],
): Uint8Array<ArrayBuffer> {
   try {
      return keys.deriveTag(master, purpose, instance, idLength, salt);
   } finally {
      getSodium().stackzero();
   }
}
