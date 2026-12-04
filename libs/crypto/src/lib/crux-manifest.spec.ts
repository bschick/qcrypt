import { describe, it, expect } from 'vitest';
import { createHash } from 'node:crypto';
import { readdirSync, readFileSync } from 'node:fs';
import { join, relative, sep } from 'node:path';
import { fileURLToPath } from 'node:url';

describe('crux manifest', () => {
   const repoRoot = fileURLToPath(new URL('../../../../', import.meta.url));
   const readRepo = (file: string) => readFileSync(`${repoRoot}${file}`, 'utf8');
   const manifest = JSON.parse(readRepo('libs/crypto/crux/manifest.json'));
   const recorded: [string, string][] = Object.entries({ ...manifest.inputs, ...manifest.outputs });

   it('lists every crux input and artifact', () => {
      // Every crate file the build can read, except build outputs and macOS .DS_Store files
      const crateDir = `${repoRoot}libs/crypto/crux`;
      const inputs = readdirSync(crateDir, { recursive: true, withFileTypes: true })
         .filter((entry) => entry.isFile() && entry.name !== '.DS_Store')
         .map((entry) => relative(crateDir, join(entry.parentPath, entry.name)))
         .filter((file) => !['manifest.json', 'pkg', 'target'].includes(file.split(sep)[0]))
         .map((file) => `libs/crypto/crux/${file}`);
      expect(Object.keys(manifest.inputs).sort()).toEqual(inputs.sort());
      expect(Object.keys(manifest.outputs).sort()).toEqual(
         ['qc_crux.d.ts', 'qc_crux.js', 'wasm.ts'].map((file) => `libs/crypto/src/lib/crux/${file}`),
      );
   });

   it('records the pinned tool versions', () => {
      const containerfile = readRepo('libs/crypto/crux/Containerfile');
      const containerPin = (name: string) => containerfile.match(new RegExp(`^ARG ${name}=(\\S+)$`, 'm'))?.[1];
      expect(manifest.toolchain).toEqual({
         rustc: readRepo('libs/crypto/crux/rust-toolchain.toml').match(/channel = "([^"]+)"/)?.[1],
         'wasm-pack': containerPin('WASM_PACK_VERSION'),
         'wasm-opt': containerPin('WASM_OPT_VERSION'),
         'wasm-bindgen': readRepo('libs/crypto/crux/Cargo.lock').match(
            /name = "wasm-bindgen"\nversion = "([^"]+)"/,
         )?.[1],
      });
      expect(containerPin('WASM_BINDGEN_VERSION')).toBe(manifest.toolchain['wasm-bindgen']);
   });

   // A mismatch means crux source or artifacts changed without running pnpm build:libs:crux
   it.each(recorded)('%s matches manifest.json', (file, hash) => {
      const actual = createHash('sha256')
         .update(readFileSync(`${repoRoot}${file}`))
         .digest('hex');
      expect(actual).toBe(hash);
   });
});
