# ProVerif models of the Quick Crypt protocol

These are symbolic (Dolev-Yao) models of the protocol in `apps/web/src/assets-src/main.tex`,
checked with [ProVerif](https://bblanche.gitlabpages.inria.fr/proverif/) 2.05. The models follow
the **code** wherever it differs from the tex. `../README.md` says what these models and the TLA+
models each check, and lists the facts these take from the TLA+ models.

## Running

```bash
# One time. The opam package needs GTK2 for ProVerif's interactive simulator.
sudo apt install opam m4 graphviz libgtk2.0-dev pkg-config
opam init -y --no-setup && opam install -y proverif

pnpm verify:proverif               # every variant; non-zero exit on any mismatch
node formal/proverif/run.mjs loops # only variants whose name contains "loops"
node formal/proverif/run.mjs --print commit   # show actual results as EXPECTPV blocks
```

The runner uses `$PROVERIF` if set, then `proverif` on `PATH`, then
`~/.opam/default/bin/proverif`. `QC_PROVERIF_TIMEOUT` sets the timeout for each variant in
seconds; the default is 900. `QC_PROVERIF_JOBS` sets how many variants run at once; the default
is half the CPU count, capped so each run has 4 GB of RAM.
A runaway saturation can use all available memory, so when experimenting with a model, run it
under `ulimit -v` (for example `ulimit -v 2000000` for 2 GB). The runner reports a process that
was killed, rather than a result. Generated `.pv` files and the full ProVerif output, including
attack traces and derivations, go to `dist/proverif/`.

`verify:proverif` is not part of any aggregate build or test script, because it needs opam.
Run it after any change to the protocol code, the tex, or a model.

## Layout

| File | Contents |
|---|---|
| `lib/qcrypt.pvl` | Primitives shared by every model |
| `cipher.pv.m4` | The V8 message format: block 0, block N, loops, hint, the V7 decode path, and u_c at rest |
| `account.pv.m4` | Registration, sign-in, authorized requests, session restore, passkeys, recovery words, recovery, recovery links and the no-PRF → PRF upgrade; honest and malicious server |
| `run.mjs` | Builds each variant with `m4 -P` and checks its results |
| `traces.mjs` | Lists every trace in the saved output, query by query, for review |
| `RESULTS.md` | Each variant's results, and what each attack and reachability trace shows |

Each template lists its variants in a `VARIANTS` block, one per line: a name followed by m4
flags. The main flag groups are:
- `SCN_*` selects the scenario.
- `LEAK_*` gives the attacker a secret.
- `MUT_*` deliberately breaks one protocol mechanism.
- The rest set options, described where they are used, here or in `RESULTS.md`: `NOPRF`,
  `DUALMODE`, `STRIPLOGIN`, `STORE`, `RCV`, `UNIQUSER`, `NOBT`, `PRECISE`, `KEY_UI`, `REACH_ONLY`,
  `MAL_RECOVERY`, `USE_V7`, `GENERIC_API`, `LOG_NOREGVER`, `EXISTING`, `FIRSTUSE`, `TWOACCOUNTS`,
  `REAUTH`, `STOLENWORDS`, `NOADDPASSKEY`, `LINK` and `PRFUPGRADE`.

The expected results for each variant sit at the end of the template in ProVerif's own
`EXPECTPV … END` comment format, so each generated `.pv` file is self-checking.

**To add or change a query:**
1. Edit the template.
2. Run with `--print`.
3. Read every trace in each variant the change affects, not only the results that changed.
   `node formal/proverif/traces.mjs --compact <variant>` lists each trace's events, the messages
   received, and the writes to the `users`, `recov`, `creds` and `pins` tables. The filter
   matches output file names such as `account-login-tls`.
   Confirm three things:
   - **Attack traces:** each one is the attack the variant names, and uses only steps the real
     system allows.
   - **Reachability traces:** each one is the honest run the related proof is about, for example
     Alice's own sign-in rather than one on the attacker's account. A proof without such a trace
     may hold only because the path it covers never runs.
   - **"cannot be proved" results:** each one has a written reason, and another variant shows the
     trace.
4. Paste the new block.
5. Record what each trace shows in `RESULTS.md`.

A result that matches its `EXPECTPV` line is not evidence on its own. The expected line can encode
a mistake, so never paste a result whose trace you have not read and explained.

## Names

The name each model uses for a `main.tex` symbol.

**Message format** (`cipher.pv.m4`, `lib/qcrypt.pvl`):

| Tex | Model | Notes |
|---|---|---|
| u_c, p, h | `uc`, `p`, `HINT` | |
| m_0, m_N | `MSG0`, `MSG1`, `MSG2` | fixed secret messages |
| a | `GCM`, `XCC`, `AEGIS` | type `alg` |
| v | `V8`, `V7` | |
| f | `F0`, `F1` | |
| \|e\| | `EL0`, `EL16` | messages, data at rest |
| i | `IC`, `IC0` | a valid count, and 0 |
| lp, le | `lp`, `le` (`LP1`, `LP2`) | |
| n_S, n_IV | `nS`, `nIV` | |
| t_L at the start of a loop | `TL0` | |
| kp_S, kp_H, kp_B, kp_C, kp_M, kp_U, kp_R | `kpS`, `kpH`, `kpB`, `kpC`, `kpM`, `kpU`, `kpR` | |
| D_H(n, kp, k) | `kdf(n, kp, k)` | subkey numbers `ID0`-`ID2`, blocks `B1`, `B2` |
| H_k(n_S, a, v, lp, \|e\|[, e]) | `hmix(k, xctx8(...))` | `mkX8`, `xAR` build the second argument |
| D_P and its material | `pbkdf`, `pwmat8` (`pwmat7`) | |
| E_a, E_a⁻¹ | `aead_enc`, `aead_dec` | |
| H_{k_S}(v‖l‖ad_F‖m_E‖t_L) | `mac(kS, macin(...))` | |
| n_IVH, k_H, k_S, k_M0, k_C, k_MN | `mkNIVH`, `mkKH`, `mkKS`, `mkKM0`, `mkKC`, `mkKMN` | `NOKC` for no k_C |
| ad_F for block 0 and block N | `ad0`, `adN` | |
| cd_0, cd_N | `blk(t, v, ad_F, m_E)` | built by `mkBlock0L`, `mkBlockN` |

**u_c at rest:**

| Tex | Model | Notes |
|---|---|---|
| cd_x | `mkAR`, `openAR` (cipher); `mkAtRest`, `openAtRest` over `ar_enc` (account) | |
| e | `UI` (cipher), the user id (account) | |
| k_KS, s | `kKS`, `SLOT` | |
| k_L | `dsl(kKS, (SLOT, pkId))` | |

**Account** (`account.pv.m4`):

| Tex | Model | Notes |
|---|---|---|
| u_i | `ui` | |
| u_i^* in a reply | `sui` | |
| ro.u_i | `oui`; `ui` at registration | |
| u_i in the new passkey's user handle | `hui` | at add passkey and recovery, the session's or words' `ui`, checked against `oui`; `MUT_SERVERHANDLE` takes `oui` |
| ar.u_h, which the browser sets to u_i | `uh` | the user id the server's auth/verify handler receives |
| u_r, u_r‖u_i | `ur`, `rsec(ur, ui)` | |
| sk_U, pk_U | `userCredKey(uc)`, `pkU` = `sig_pk(userCredKey(uc))` | |
| sk_R, pk_R | `recoveryKey(ur, ui)`, `pkR` | |
| p_S, p_R | `PS`, `wa_prf(credKey, PS)` | |
| cd_p, cd_r, cd_u | `cdp`, `cdr`, `cdu` | |
| u_t, the user credential tag in a user handle | `uctag(uc, ui)`; `NOTAG` for an untagged handle | a one-way function of u_c, output on c when each passkey is created |
| u_w, the recovery tag in a 27-word set | `rctag(uc, rsec(ur, ui))`; `NOTAG` for a 24-word set | can be matched by whoever holds the set's u_r, which `LEAK_WORDS` and `STOLENWORDS` give the attacker |
| prf, prf^* | `PRF0`, `PRF1`; `sprf`, `sprf2` in replies | a reply's prf^* is `sprf`, except in a recovery, where `sprf` is recover3's and `sprf2` is recover/verify's |
| pkId, pk_M | `credId`, `credPk` = `wa_pk(credKey)` | `spkId` in a sign-in reply, which the session uses without the tex's comparison with ar.pkId. Registration and recovery replies carry no pkId, and the session uses `credId` |
| M's passkey secret | `credKey` | |
| ro, rr | `(ch, oui)`, `regr(credId, credPk, adata(RPID, UV1), cdj(WA_CREATE, ch, ORIGIN))` | |
| ar | `(credId, uh, ad, cd, wa_sign(credKey, (ad, cd)))` | `cdj(WA_GET, ch, ORIGIN)` |
| o | `ORIGIN` | |
| ch | `ch`, `chC` | `chC` is the confirm challenge |
| n_P, n_R | `nP`, `nR` | |
| m_U, m_R, m_G | `mU(ui, mth, pth, nP, sha256(bd))`, `mR(ui, nR)`, `mG(ui, ch, pkU)` | no timestamps or qs; the challenge form of m_U has ch in nP's place |
| σ_U, σ_R, σ_G | `sig_sign(userCredKey(uc), ...)`, `sig_sign(recoveryKey(ur, ui), ...)` | |
| sc_U, sc_P, sc_R, sc_W, sc_G | `SCU`, `SCP`, `SCR`, `SCW`, `SCG` | sc_P for the challenge form of σ_U, sc_G for σ_G |
| ck, cs | `cookie(ui, sid)`, `csmac(skJWT, ui, sid)` | |
| H_2 | `sha256` | |
| b | the binding slot of `chal`: `pkU` for "reg" and "add", `(pkR, cnt)` for "confirm", `(pkR, cnt, pkU)` for "recover", `NOBIND` for "auth" | pk_U and `cnt` are compared, pk_R is not; the code also binds "confirm" to pk_U |
| c_A | `cnt`, a fresh name for each value an increment produces | only the values a challenge is bound to |
| "reg", "add", "auth", "recover", "confirm" | `PREG`, `PADD`, `PAUTH`, `PRECOVER`, `PCONFIRM` | |
| "api", "words" | `NAPI`, `NWORDS` | |

**Persisted state:**

| Tex | Model | Notes |
|---|---|---|
| S.chal | `chal(purpose, ch, ui, binding)` | |
| S.nonce | `NonceStored(purpose, nP, st)` events, made unique by the `STORE` restriction | |
| S.user's c_A | `Incremented(cnt, st)` events, made unique by the `STORE` restriction | an increment by recover/confirm or recover/verify of the value its challenge is bound to |
| S.user | `unverified(ui, pkU)`, `users(ui, pkU)`, `recov(ui, pkR, cdr)`; no-PRF `ucenc(ui, enc, encOld)` | |
| S.pk | `creds(ui, credId, credPk, cdp)` | |
| B.pin | `pins(bid, ui, prf, pkU)` | |
| B.sess | `sessions(aid, bid, ui, uc, pkId, ck, cs)` | holds u_c rather than cd_u |
| B.key | not a table; `kKS` per session | |
| M's passkeys, Alice's words | `passkeys(aid, ui, tag, credId, credKey)`, `words(aid, ui, ur, tag)` | a passkey's `ui` and `tag` are its handle's |

## Shared assumptions

**Primitives.** These are ideal, with two deliberate exceptions where the attacker is made
stronger:
- **AES-GCM and XChaCha20-Poly1305 are not key-committing.** An attacker who knows two keys can
  build one ciphertext that decrypts under both, even with different associated data
  (`nc_forge`). AEGIS-256 is modeled as committing.
- **Signatures are not assumed to hide their message.**

**Encodings.** Every byte concatenation is modeled as an unambiguous tuple. That is sound only if
each real encoding can be parsed back into its fields in exactly one way. The argument for each
encoding:
- **E1. H_k(n_S‖a‖v‖lp‖|e|‖e).** Fields are 16, 2, 2 and 1 bytes, then the |e| byte, then e.
  |e| gives the length of e. For messages |e| = 0, so e is empty. For data at rest, |e| = |u_i|.
  The `u_i` length is capped at 255 but not fixed at 16; that is still injective because |e|
  records it. Source: `keys.ts:MasterKeyKeyProvider._extraContext`,
  `keys.ts:PWDKeyProviderV8._extraContext`.
- **E2. PBKDF2 material (V8).** |p| (4 bytes, LE) ‖ p ‖ u_c (32) ‖ a ‖ v ‖ lp ‖ |e| ‖ e. |p|
  delimits p, the next fields have fixed widths, and |e| delimits e. Source:
  `keys.ts:PWDKeyProviderV8._cipherKeyMaterial`. V7 had no |p|, but the web app always passes an
  empty e, so V7 parses uniquely from the end.
- **E3. k_C input.** H_{k_M0}(n_S): a single fixed-width field.
- **E4. MAC input.** v (2) ‖ l (3) ‖ ad_F ‖ m_E ‖ t_L.
  - l fixes |ad_F‖m_E|.
  - Inside block 0's ad_F, a fixes the n_IV width, and |h_E| and |k_C| delimit h_E and k_C. m_E is
    whatever remains of l.
  - t_L is the rest of the input: 1 byte for block 0 and 32 bytes for every later block. So the
    two kinds of block can never be confused. This justifies using separate constructors for
    block-0 and block-N associated data in the model.
- **E5. m_U.** Fields are joined with `\n`, and no field can contain a `\n`:
  - u_i and n_P, or the challenge in n_P's place, are base64url;
  - the method is uppercase letters;
  - the path and query string are percent-encoded;
  - ts is decimal;
  - the body hash is lowercase hex.

  The optional query string turns 6 fields into 7, which is also unambiguous. The nonce form,
  for authorized requests, is signed under sc_U, and the challenge form under sc_P, so neither
  passes as the other. Challenge-form proofs at different endpoints share sc_P and are told apart
  by the path. Source: `proof.ts:buildUserCredMessage` in `libs/api`.
- **E6. m_R.** u_i, ts and n_R joined with `\n`, by the same reasoning as E5. It uses a different
  key derivation (kp_R) and a different context from m_U. m_G, the registration proof made with
  sk_R, joins u_i, ts, the challenge and pk_U the same way, all base64 text except ts, under its own
  context sc_G. Source: `proof.ts:buildRecoveryNonceMessage` and
  `proof.ts:buildRecoveryChallengeMessage` in `libs/api`.
- **E7. D_H.** `crypto_kdf_derive_from_key` puts the 8-byte purpose in the BLAKE2b
  personalization and the subkey id in the salt. These are separate fields, so (id, purpose,
  key) is injective. In particular, `Cmit_Key` can never collide with any `Blck_Key` block
  number.
- **E8. k_L input.** s (the fixed 13-byte string `user-cred-key`) ‖ pkId. Source:
  `keystore.service.ts:_deriveKey`.
- **E9. Recovery secret.** u_r (16) ‖ u_i (16). A tagged word set appends the 4-byte recovery tag
  and encodes the 36 bytes as two BIP39 mnemonics, 15 words then 12, each with its own checksum; an
  untagged set is one 24-word mnemonic. Both forms carry a 32-byte recovery secret in the same
  layout, so recover and replace treat them the same way. Source: `recoverywords.ts`.
- **E9a. User credential tag and user handle.** u_t = D_H(1, kp_T, H_{u_c}(u_i)), 128 bits, where
  H is keyed with u_c over the 16 decoded bytes of u_i. The handle is the UTF-8 text of
  base64url(u_i) followed by base64url(u_t), 44 bytes; an untagged handle is the 22-byte text of
  u_i alone. Both parts have fixed lengths, so a handle splits one way. No other derivation uses
  kp_T. Source: `credentialtag.ts`.
- **E9b. Recovery tag.** u_w = D_H(1, kp_W, H_{u_c}(u_r ‖ u_i)), derived at the KDF's 128-bit
  minimum and truncated to 32 bits. H is keyed with u_c over the set's 32-byte recovery secret, so
  each set has its own tag. No other derivation uses kp_W, so the 32 bits are the prefix of
  nothing else. Source: `recoverywords.ts:getRecoveryTag`.
- **E10. Challenge binding.** H(pk_U) for registration and add-passkey challenges. For confirm and
  recover challenges, H(pk_R ‖ ":" ‖ authCount ‖ ":" ‖ pk_U), where pk_R and pk_U are base64 text
  and so contain no ":", authCount is decimal, and pk_R may be empty. Source:
  `server.ts:buildChallenge`.

**Not covered:**
- computational strength, including PBKDF2 cost, nonce-collision bounds and length leaks;
- side channels;
- the browser running anything other than the published code;
- the origin and rpId the server builds from headers CloudFront sets, which the models fix as
  constants;
- WebAuthn sign counters, which the server ignores;
- WebAuthn signals, which only ask a passkey manager to hide or rename passkeys;
- an honest server answering the legacy recovery link (`/v1/recover`), which it refuses for every
  account with recovery words, and so for every modeled account;
- the endpoints outside registration, sign-in, authorized requests, session restore, adding
  passkeys, replacing words and recovery: user reads, passkey and user updates, passkey deletion,
  invitables and the internal routes.

## Message format model (`cipher.pv.m4`)

**Attacker.** The attacker controls the network and every ciphertext. It can ask Alice to
encrypt plaintexts it chooses, and can send her anything to decrypt. `LEAK_*` flags also give
it Alice's secrets.

**Bounds.**
- Messages have at most 3 blocks, and loops are at most 2 deep.
- The two-loop model uses one block per loop.
- Proofs are for unbounded sessions within those shapes.

## Account model (`account.pv.m4`)

### What is modeled

**Scenarios:**
- **`SCN_LOGIN`:** registration, sign-in, authorized requests, and adding passkeys.
- **`SCN_RECOVERY`:** registration, replacing recovery words, and recovery.
- Both honest servers also answer `GET session`, which checks the cookie and a proof but not the
  CSRF token, and returns the token.
- **`SCN_MALICIOUS`:** registration, sign-in, session restore and adding passkeys against a
  malicious server. Session restore stands for both ways the browser reads a session it already
  holds back from the server: after a page load, and when it adopts the session another tab
  started. `MAL_RECOVERY` adds recovery, both from the registering browser and from a browser with
  no pin. `LINK` adds legacy recovery links that the attacker sends, opened in the registering
  browser and in a browser with no pin.
  `TWOACCOUNTS` adds a second account on the same browser, and `REAUTH` reauthentication.
  `EXISTING` starts from an account registered before tagging, with an untagged passkey and
  24-word set: the server is honest in phase 0 and the attacker takes it over in phase 1, or with
  `FIRSTUSE` the attacker is the server from the start. `STOLENWORDS` gives the attacker a
  superseded word set, one the server holds no cd_r for. `NOADDPASSKEY` leaves out adding
  passkeys, so that a forgeable handle tag still terminates.
- **`PRFUPGRADE`:** the no-PRF → PRF upgrade, on a no-PRF account. Alice's browser saves new
  words and sends them through replace words, then calls prfupgrade/options, creates a new
  passkey tagged from the session's u_c, and sends prfupgrade/verify with cd_p, cd_r and a proof
  under the new words' key. With `SCN_RECOVERY` the server is honest throughout, and the upgrade
  interleaves with replacing words and with recovery. With `SCN_LOGIN` it interleaves with
  sign-ins, requests and added passkeys. With `SCN_MALICIOUS EXISTING` Alice
  upgrades her untagged account in phase 0, and the attacker takes over the server in phase 1.
  With `FIRSTUSE` the upgrade itself meets the malicious server.

**The browser's checks.** Alice's browser compares the user id in each server reply with the one
it already holds for that flow. It also checks the u_c it resolves against the user credential
tag in her passkey's user handle, or the recovery tag in her word set. Every session writes those
tags, from the u_c it holds, into each passkey and word set it creates. The user credential tag is
long enough to be safe when public, and the model gives every one to the attacker; the recovery
tag is short and stays secret while its word set does. A credential without a tag falls back to the
browser's pin, or to trust on first use when there is none. A recovery checks its u_c against the
pin before it creates the new passkey, which matters for a recovery link: a link carries a u_c and
no tag. A failed check stops the flow.

**Account modes.** Accounts are in PRF mode unless `NOPRF` is set. With `NOPRF`, Alice's
authenticator has no PRF and the server takes the code's no-PRF branches:
- the browser creates u_c and sends it in reg/verify, and the server keeps it under a main and a
  backup KMS key;
- sign-in, recover3 and recover/verify return u_c in plaintext;
- passkeys/verify and recover/verify refuse a cd_p, and replace words refuses a cd_r.

Each variant's server serves one mode, for every account. Outside `PRFUPGRADE` an account's mode
never changes, and the server never decrypts a ciphertext a client supplied, so the attacker
gains nothing from accounts of the other mode. The exception is reg/verify itself: the server
picks the mode from which fields the request carries (`server.ts:postRegVerify`), so with TLS
broken the attacker picks Alice's mode. `DUALMODE` gives the `tls-dualmode` and `tls-stripped`
variants a server that accepts both request shapes, with Alice's PRF registration halting on a
no-PRF reply.

**The upgrade's modes.** With `PRFUPGRADE` the honest server keeps a mode per credential, not
per account:
- A passkey or word set stored without a ciphertext gets the no-PRF reply, with the KMS copy of
  u_c, and any other gets the PRF reply. An account flag would need a negative table lookup,
  whose "no entry" branch ProVerif always allows. This gives every reply the code's flag gives
  only because a credential stored with a ciphertext exists only on a PRF account, and a PRF
  account stays PRF: TLA+'s I15, with the ciphertext checks below.
- passkeys/verify, replace words and recover/verify take either form, and the form sets the
  stored credential's mode. The code takes a ciphertext only on a PRF account and requires it
  there; taking both only adds runs.
- The cost: after the switch, the phase-0 server still answers Alice's old passkeys and the
  upgrade's first word entry in no-PRF mode, with her own u_c, over private TLS. No variant lets
  the attacker read those replies. A variant where it can, such as broken TLS after the switch or
  an attacker holding an old passkey, would report attacks the real server prevents, so those are
  not modeled. The real server prevents them because, by the same I15, a request that reads the
  account after the switch never answers in no-PRF mode. A sign-in that read it before the switch
  can still answer in no-PRF mode after it (TLA+'s `NoNoPrfReplyAfterSwitch` witness), but only to
  the holder of an old passkey, who could have signed in a moment earlier.

Browser sessions hold their account mode. A sign-in, a recovery and the upgrade write it, and a
session restore takes the reply's mode after the pin's mode check
(`authenticator.service.ts:_updateLoggedInUser`). That mode selects the form of add passkey and
replace words.

The switch deletes the account's KMS copies of u_c. That the account then holds none rests on TLA+
for userCredEnc, since the switch is one transaction and I14 and I15 keep userCredEnc under the
words afterwards, and on the code for userCredEncOld, which only reg/verify writes. Tables only
grow, so a restriction stands for that delete: an account that switched (`ServerPrfUpgraded`) is
never one whose KMS copy the phase-1 dump outputs (`KmsDumped`). Accounts that never switch are
still dumped. Unlike the uniqueness restrictions, this one is on in the proof variants;
`MUT_UPG_KEEPKMS` removes it. Left out, each because it only adds runs or is checked elsewhere:
- **D6's re-authentication:** it guards an unattended browser, and `Reauth` models the sign-in
  itself.
- **authCount in the challenge binding:** as for confirm, leaving it out only adds attacker runs,
  and the model then also allows a switch between recover3 and recover/verify.
- **The switch's deletes of old passkeys, and its N and v conditions:** leaving them out only adds
  runs. Its P condition is not left out: the switch's single (pk_R, cd_r) insert stands for it,
  which rests on TLA+'s I14.
- **The browser's local decrypt check, the probe after a failed verify, the failed and unknown
  outcomes, and peer tabs:** they affect availability, not these properties.
- **The upgrade in phase 1:** a no-PRF session from before the switch cannot pass the
  upgrade's re-authentication. A session that an untagged credential starts holds the server's
  u_c, so its upgrade adds nothing beyond add passkey and replace words.

Two properties of the upgrade cannot be stated directly. Pins only grow, so "the pin moves from
no-PRF to PRF" is shown as a PRF pin being written, with the pk_U compare protecting the browser
either way. "Only untagged leftovers expose the account" is shown as every credential tagged from
Alice's own u_c staying safe.

**Who the attacker is.** The attacker is a full client of the server, with its own accounts. In
`SCN_MALICIOUS` it is the server. The browser and the static site that serves its code are
always honest.

**Channels.** TLS is a private channel with a fresh reply channel per request. `LEAK_TLS` and
`SCN_MALICIOUS` make it public, from phase 1 under `EXISTING`. The server endpoints then still
run only on the TLS channel, which the attacker can already use; a second copy on the public
channel would only multiply clauses.

**Abstractions, each chosen so the attacker is at least as strong as in the real system:**
- **Server state lives in tables, which can only grow.** Deleted passkeys and replaced recovery
  keys therefore stay usable.
- **Uniqueness restrictions are opt-in, and off in the base variants that make the proofs.** Each
  mirrors a guarantee of the real system:
  - `STORE`: each challenge and each replay nonce is used once, and each authCount value is
    incremented once (the atomic delete-on-read, conditional put and add).
  - `RCV`: each private request is received by one server session.
  - `UNIQUSER`: each user id is registered once.

  Without them, the attacker gets more traces, so a proof made without them also holds with them.
  The variants that look for an attack or for reachability turn them on, and so do the `log`
  variants, whose replay queries test the stores. Without the restrictions, ProVerif finds
  derivations in those variants that no real run can follow: one request on the private TLS
  channel "received" by several server sessions, or one user id registered twice through the "no
  such user yet" branch of a table lookup, which is always available. Reconstructing a trace from
  such a derivation does not finish in practical time. Under the restrictions the derivations are
  executable, and traces come back in seconds without backtracking (`NOBT`). The upgrade's two
  honest reach variants keep backtracking: their runs after the switch need it. `RESULTS.md`,
  "Results that rest on restrictions", lists the results that hold only under them.
- **authCount only where a challenge is bound to it.** The code binds the confirm and recover
  challenges to H(pk_R : authCount : pk_U). The model binds each to a fresh value for the
  authCount that recover3's or recover/confirm's increment produces, and the handler that
  consumes the challenge increments that value; it also binds the recover challenge to pk_U. The
  model leaves out the other increments, the comparison of pk_R, and confirm's pk_U, so a
  sign-in, a logout, another recover3 or new words leave a challenge valid where the code voids
  it. It also leaves out recover/verify's check for an empty `lastCredentialId`,
  which fails only where the binding check already fails, since the write that sets it also
  increments authCount. These only add attacker runs.

  One choice here removes runs instead: the model makes the binding check and the increment one
  step. The code reads authCount before it consumes the challenge and increments it at the end
  of the handler. With the challenge store on, no second request passes in that window. With it
  off, a replay sent inside the window would pass the binding, and the `log` variants, whose
  copy comes after the increment, do not cover it.
- **Timestamps, the skew window and TTLs are not modeled, so the stores never forget.** `STORE`
  keeps every challenge and nonce for good. The code keeps a nonce for the challenge TTL (300 s)
  and rejects a proof whose timestamp is more than 120 s off (`CHALLENGE_TTL_SECS` in the
  server's `consts.ts`, `PROOF_SKEW_MS` in `libs/api`), so replay stays closed while twice the
  skew fits in the TTL. The model assumes that check and that bound; a fault in either is outside
  it.
- **WebAuthn registration is unsigned**, as with attestation `none`.
- **The PRF output does not depend on user verification.**
- **No-PRF reg/verify does not check the submitted u_c against pk_U.** The code refuses a u_c
  that does not derive the account's pk_U (`server.ts:postRegVerify`); without the check, the
  model's server accepts more.
- **u_c at rest uses an abstract committing encryption.** Its three assumed properties are proved
  on the real format in `cipher.pv.m4` (C-A1 to C-A3).

**Termination.** Every process creates its fresh names before reading any input or table. A
name created after an attacker-influenced value can nest through the attacker without bound, and
then saturation never finishes. The browser keeps its state (passkeys, words, sessions, pins) in
tables for the same reason. This also lets Alice sign in with any passkey she holds, including
ones added later or created by recovery.

**`[precise]`.** `PRECISE` is not a restriction. It marks three actions `[precise]`: the inputs of
auth/verify and recover3, and the lookup of the words a recovery uses. Each of them receives or
reads one value per run, so it adds no assumption and removes no trace. In no-PRF mode, recover3's
reply does not depend on the words, and without it reconstruction combines two requests in one
server session, or two sets of words in one recovery, and fails. Marking every action precise
(`preciseActions`) does not finish in practical time. The recover/verify reply that ends every
recovery is always `[precise]`, since the browser reads its mode as a boolean and constraining it
to PRF or no-PRF otherwise breaks reconstruction. With `PRFUPGRADE`, `PRECISE` also marks a
recovery's recover3 and recover/confirm replies, without which the recovery that follows the
upgrade is not reconstructed. With `FIRSTUSE`, the upgrade's lookup of the session it starts from
is `[precise]`: without it, reconstruction joins an upgrade to the PRF session another upgrade
started. In the other upgrade variants that mark keeps saturation from finishing in 900 s.

**Choosing Alice's accounts.** Queries identify Alice's accounts as those whose pk_U is derived
from a u_c she created (`new ucA`). The `KEY_UI` variants identify them instead by the user id
her browser received at registration. An attacker that holds Alice's u_c, as with a KMS key in
no-PRF mode, can register an account of its own under her pk_U, so `login-noprf-db-kms` and
`login-noprf-db-kmsold` need `KEY_UI`. The TLS, PRF database and log variants use it too.
Registration needs a proof made with u_c, so in those variants the attacker cannot register her
pk_U under an account of its own, and pk_U alone may identify her accounts; that is not checked.

In no-PRF mode the server keeps the u_c a registration sends. Alice's accounts are then the ones
whose pk_U is derived from the u_c the server stored when it registered her passkey: the
registration whose user id, credential id and public key match a passkey she created (`ServerUc`
with `AliceCredCreated`). The same pairing gives the no-PRF u_c secrecy query.

## Summary of results

`RESULTS.md` gives each variant's result, the mutation that turns each proof into an attack, and
what each trace shows. The headline properties, for PRF accounts:

| ID | Property | Holds against | Fails against, as expected |
|---|---|---|---|
| C-S1 | Message blocks stay secret | an attacker missing p or u_c | an attacker with both |
| C-W1, C-H1, C-H2 | p cannot be guessed offline; the hint stays secret, and a shown hint is one Alice wrote | an attacker without u_c | an attacker with u_c |
| C-I1/2 | An accepted message is exactly one honest encryption, and each block released while streaming is a prefix of one | an attacker missing p or u_c, for V6 and later | V5 with u_c leaked (not modeled; see `RESULTS.md`) |
| C-K1 | No block 0 is accepted under two different (p, u_c) | V8 blocks, with every algorithm | V7 with AES-GCM or XChaCha20-Poly1305 |
| C-A1 to C-A3 | u_c at rest stays secret, and the at-rest format commits to (k, u_i) | an attacker without k; the commitment always | — |
| A-L1, A-R1 | The server signs Alice in only with a passkey she approved, and every passkey on her account is one she created | a network attacker; a leaked session or cd_u; an unlocked device whose passkeys require user verification; a database copy; live challenge reads; a request log | a device whose passkeys do not require user verification; broken TLS (the registration race); leaked words (A-R1, through recovery); a leaked cookie together with u_c |
| A-Z1 | Every authorized request on Alice's account is one her browser signed | the same | a device whose passkeys do not require user verification; broken TLS; a leaked cookie together with u_c |
| A-K2 | The server stores Alice's pk_U or pk_R only from a reg/verify her browser signed | all of the above, and broken TLS | a device whose passkeys do not require user verification |
| A-S1, A-K1 | Alice's u_c stays secret | all of the above, and broken TLS | a device whose passkeys do not require user verification; leaked words |
| A-V1 to A-V3 | recover3, confirm and new words on Alice's account come from her browser | a network attacker; a leaked session; a database copy; live challenge reads; a request log | leaked words; broken TLS |
| A-N1 | A logged request of Alice's is never accepted again | a request log | — |
| A-S2, A-E1 | A malicious server never learns Alice's PRF u_c, and every u_c her browsers adopt stays secret from it | a malicious server, for new accounts | a malicious server, for an existing account's untagged credentials (A-E1) |
| A-D1, A-S3, A-S4, A-S3R, A-S4R, A-T1, A-U1 | The browser's pin, tag and user-id checks keep it on Alice's account and her u_c | a malicious server | — |
| A-P1 | The browser that registered, which holds Alice's pin, never creates a passkey for her account tagged from a u_c the server knows | a malicious server sending recovery links | a browser with no pin, which takes a link's u_c as given, and another browser with no pin that signs in with the passkey such a link created (the accepted residual) |
| A-W1 | A recovery with a word set the attacker has not stolen never adopts a u_c the server knows | a malicious server holding one of Alice's superseded word sets | a recovery with that stolen set itself (the accepted residual) |
| A-S5 | Messages Alice encrypts stay secret from a malicious server, even one that learns her password | for new accounts, by A-E1 and C-S1 together (two separate models) | — |

**No-PRF accounts.** The server keeps u_c, so a malicious server knows it by design, and broken
TLS, a request log that holds the reg/verify body, or a database copy with a KMS key also expose
it.

**The no-PRF → PRF upgrade:**

| ID | Property | Holds against | Fails against, as expected |
|---|---|---|---|
| A-G1 | After the switch, a server the attacker takes over later never learns the account's u_c, and a sign-in or recovery with the switch's passkey or words never adopts a u_c it knows or treats the account as no-PRF | a malicious server after an honest switch | Alice's old untagged passkey and 24-word set on a browser with no pin (the accepted exposure) |
| A-G2 | A switch on Alice's account is one her browser made, and one that stores cd_r under one of her word sets' pk_R was built by her browser with that set | a network attacker; a leaked session; for the second part, a leaked cookie together with u_c | — |
| A-N1 | A logged prfupgrade/verify of Alice's is never accepted again | a request log | — |
