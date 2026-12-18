# ProVerif results

What each variant of the models in `README.md` proves or finds. **true** or "holds" means the
property holds. **attack** means ProVerif found a trace, and each trace was read to confirm it is
the attack its variant names. Each variant's flags, including the restrictions it runs under, are
in the `VARIANTS` block of its template.

## Message format (`cipher.pv.m4`)

All 22 variants pass. Each takes under 20 s.

### Properties

| ID | Property | Holds when | Attack, as expected, when |
|---|---|---|---|
| C-S1 | Message blocks stay secret | the attacker lacks p or u_c | it has both (`secrecy-both`) |
| C-W1 | p cannot be guessed offline | u_c is secret | u_c leaks (`secrecy-uc`): k_C and the AEAD give an offline test |
| C-H1 | The hint stays secret | u_c is secret | u_c leaks |
| C-H2 | A shown hint is one Alice wrote | u_c is secret | u_c leaks: the hint is authenticated only under u_c |
| C-I1/2 | An accepted 1-, 2- or 3-block message is exactly one honest encryption: no truncation, extension, reorder or splice | p or u_c is secret (`integrity-uc`, `integrity-p`) | — |
| C-I2 | Each block released while streaming is a prefix of an honest message | p or u_c is secret (`integrity-uc`, `integrity-p`) | — |
| C-I2 (loops) | No loop is stripped from a two-loop message, and no one-loop message is accepted as an inner layer | the inner password is secret, even when u_c and the outer password leak | — |
| C-K1 | No block 0 is accepted under two different (p, u_c) | V8: always, for all three algorithms | — |
| C-K1-v7 | The same game on V7 | AEGIS-256 | AES-GCM and XChaCha20-Poly1305 (`commit-v7`) |
| C-D1 | A V8 message is never accepted through the V7 decode path, and the reverse | u_c leaks, p secret | — |
| C-A1 | u_c at rest stays secret, and an accepted blob was encrypted under k for that same u_i | k is secret (`atrest-net`) | — |
| C-A2 | The at-rest format commits to (k, u_i) | always (`commit-*`) | — |
| C-A3 | No block is accepted both as a message and as u_c at rest | always, under any keys (`commit-*`) | — |

**About `commit-v7`.** It decodes through the V7 block 0 (`USE_V7`): one u_c, two passwords, and
one block 0 accepted under both, with AES-GCM and XChaCha20-Poly1305. It holds for AEGIS, and V8
closes it for every algorithm, in blocks whose header says V8. The decryptor also accepts V6 and
V7 blocks, and whoever crafts a block with u_c chooses its version.

**Older versions.** The models decrypt V8, and V7 in `downgrade-uc` and `commit-v7`. The
integrity rows hold for V6 and later, where each block has its own key and the terminal flag is in
the AEAD's associated data. In V5 both are covered only by a MAC keyed by u_c, so a holder of u_c
can cut a V5 message short or reorder its blocks without p; V4 needs no secret for that. Neither
is written any more, and both are still decrypted.

**About `loops-uc-pout`.** The attacker holds u_c and the outer password, so as expected it can
replace the outer layer of Alice's two-loop message. In that trace the inner layer, and so the
plaintext, is still hers. It cannot wrap her one-loop message as an inner layer, because the
inner layer's le must equal the outer layer's, and the outermost layer must have lp = le. The
reachability traces in this variant use a message the attacker built under the leaked outer
password. `loops-uc` shows honest acceptance for the same processes.

### Mutations

Each mutation removes one mechanism, and each must turn a proof into an attack. Where two
mechanisms each block the same attack, removing one alone must still hold, and removing both
must find the attack:

| Variant | Mechanism removed | Attack found |
|---|---|---|
| `commit-v8-nokc` | Comparing the stored k_C | Two passwords accepted for one ciphertext (GCM, XChaCha) |
| `integrity-uc-nof` | f in the AEAD AD (kept in the MAC) | An attacker holding u_c flips f on block 0 and truncates a 3-block message |
| `integrity-uc-non` | Block number in the k_MN derivation | A later block replayed one position early, dropping the block before it: block 2 of a three-block message, or the empty final block of a two-block message |
| `integrity-net-emptymid` | The encryptor writing an empty block only as the last one | None: the decryptor rejects an empty block without f = 1 |
| `integrity-net-noemptyf` | The decryptor checking f on an empty block | None: the encryptor writes an empty block only as the last one |
| `integrity-net-emptymid-noemptyf` | Both of the above | Truncation with no secret leaked: an empty middle block ends a 3-block message after block 0 |
| `loops-uc-pout-nolple` | The outermost lp = le check | The inner layer of a two-loop message accepted on its own, and a one-loop message wrapped under an outer layer with lp = 2 and le = 1 |
| `loops-uc-pout-nole` | Comparing the inner layer's le with the outer layer's | A one-loop message wrapped as the inner layer of a two-loop message |

## Account model (`account.pv.m4`)

### Sign-in and passkeys (`login-*`)

Variant names in the table drop the `login-` prefix.

| ID | Property | Holds in | Attack, as expected, in |
|---|---|---|---|
| A-L1 | The server signs Alice in only with a passkey she approved, for that challenge | `net`, `session`, `cookie`, `cdu`, `device` | `device-nouv` (an unlocked device without UV); `unbound-trace`, `session-noproof`, `cookie-uc` (each via the passkey A-R1 lets the attacker bind); `tls` (registration race) |
| A-R1 | Every passkey bound to Alice's account is one she created | `net`, `session`, `cookie`, `cdu`, `device` | `unbound-trace` (C1); `session-noproof`; `cookie-uc`; `device-nouv` (once u_c leaks); `tls` |
| A-Z1 | Every authorized request on Alice's account is one her browser signed | `net`, `session`, `cookie`, `cdu`, `device`, **and** `unbound` | `session-noproof` (cookie and CSRF alone); `cookie-uc` (cookie and u_c, with the CSRF token from `GET session`); `device-nouv` (once u_c leaks); `tls` (the attacker holds Alice's user id) |
| A-K2 | The server stores Alice's pk_U or pk_R only from a reg/verify her browser signed, for that challenge | every variant except `device-nouv` and `cookie-uc` | `device-nouv` and `cookie-uc` (once u_c leaks); the mutations `tls-regsigr-nopku`, `db-chal-noregsigu` and `db-noregsigr` |
| A-S1, A-K1 | Alice's u_c stays secret, including when cd_u or the session cookie leaks, or TLS is broken | every variant except `device-nouv`, and `cookie-uc`, which leaks u_c | `device-nouv` (sign-in without UV yields cd_p, and the device yields the PRF output) |

**What the mutations and leaks show:**
- **`login-unbound-trace` shows C1** as a full trace. A signed-in attacker posts `passkeys/verify` with a body naming Alice's u_i and any outstanding
  challenge. The mutated server takes the user from the body and binds the attacker's passkey to
  Alice's account, and the attacker then signs in to her account with it. Even then, A-Z1 holds
  and u_c stays secret: the proof of userCred contains the damage. `login-unbound` proves those
  two properties with no restrictions.
- **`login-session-noproof`:** the attacker sends Alice's stolen cookie and CSRF token, with an
  arbitrary signature, to `passkeys/options`, `passkeys/verify`, and the generic endpoint. It
  then signs in with the passkey it bound.
- **`login-cookie-uc`:** the attacker holds Alice's cookie and u_c but not her CSRF token.
  `GET session` checks the cookie and a proof, not the token, and returns the token, so the
  attacker then acts as Alice. The token is a CSRF defense, not a third factor. With the cookie
  alone (`login-cookie`), every property holds.
- **`login-device-nouv`:** the attacker feeds an auth challenge to the unlocked device, posts the
  assertion it made without UV, is signed in, and decrypts the returned cd_p with the device's
  PRF output.
- **`login-tls` and `recovery-tls` show the registration race.**
  - With TLS broken, the attacker answers Alice's registration options with the user id and
    challenge from registration options it requested itself, with its own pk_U. It then completes
    that registration first, with its own passkey and keys and proofs made with them.
  - With attestation `none`, nothing in a registration response says who built it. The attacker
    then holds the user id Alice's browser received, and can sign in, make requests, and recover
    on it.
  - Alice's u_c and words stay secret, and her own registration fails, so she notices.
  - Registration integrity rests on TLS.
  - With TLS broken, the attacker can also act as the server toward Alice's browser, so the
    malicious-server results apply.
- **`login-tls-dualmode` and `login-tls-stripped` show the attacker choosing Alice's account
  mode.** The server picks the mode from which fields reg/verify carries.
  - `login-tls-dualmode` traces the registration. The attacker gives Alice's browser the user id
    and challenge of registration options it requested with its own pk_U. It then sends a no-PRF
    reg/verify that pairs her new passkey's registration response with its own keys and its own
    u_c. The honest server registers the user id her browser received, with her passkey, as a
    no-PRF account whose u_c the attacker chose. Her browser never completes the registration,
    so it pins nothing.
  - `login-tls-stripped` traces the rest, and holds. Alice later signs in with that passkey, with
    no attacker involved, and the honest server answers with the attacker's u_c. Her browser
    checks it against the tag in the passkey's user handle, which it wrote from her own u_c, and
    stops. `login-tls-stripped-nohandletag` removes that check, and her browser then signs in
    holding the attacker's u_c. The query ties the reply her browser accepted to that server
    session by its cookie, which only that session can make. Without the tie, ProVerif satisfies
    the browser half with a reply the attacker builds, and reconstruction fails.
  - `STRIPLOGIN` sets up these two variants. It leaves out API requests and added passkeys, on
    both sides, because with them saturation does not finish. Leaving out honest processes only
    removes runs, so its trace is a trace of the full system. It also marks Register's two inputs
    and the reg/verify input `[precise]`.

  Her own PRF u_c stays secret throughout.

**Reachability.** `login-reach` (`REACH_ONLY`, which runs only the reachability queries) shows
Alice's own runs reaching the server:
- her sign-in with her passkey;
- a request she signed;
- a passkey she added through `passkeys/verify`;
- her browser completing a sign-in while holding her own u_c.

Each server-side query pairs the server's event with an event that only Alice's browser or
authenticator emits, so the attacker's own account cannot satisfy it. The browser query requires
the browser and the u_c to come from the same Alice (`!1 = alice`).

The variant turns on the uniqueness restrictions (`README.md`, "What is modeled"), which only
remove traces. The other login variants only add
attacker knowledge (`LEAK_*`), relax server checks (`MUT_*`), change queries (`KEY_UI`), or make
TLS public, and with TLS public the attacker can forward Alice's messages unchanged. So each trace
is also a run of every other login variant, apart from the `Rcv` events that `RCV` records.

### Recovery (`recovery-*`)

Variant names in the table drop the `recovery-` prefix.

| ID | Property | Holds in | Attack, as expected, in |
|---|---|---|---|
| A-V1 | recover3 accepts a proof on Alice's account only from her browser recovering it | every variant except these three | `words` (words leaked); `tls` (registration race); `log-onectx-noreplnonce` (a replace-words proof under one shared context) |
| A-V2 | recover/confirm on Alice's account is one her browser signed, for that challenge | every variant except `words` and `tls` | `words`; `tls` (registration race) |
| A-V3 | New recovery words on Alice's account are ones her browser created | every variant except `words` and `tls` | `words` (the original words give recovery, then a session); `tls` |
| A-R1 | Every passkey bound to Alice's account, including by recovery, is one she created | every variant except these five | `words`; `tls` (registration race); `log-noconfirmchal-nobind-noproof`, `log-norecoverchal-nobind-noproof` (a reused challenge with no binding check and no recover/verify proof, see "Replay"); `db-chalrec-norecverifyproof` (see "Database leak") |
| A-S1 | u_c, the original words, and replaced words stay secret | every variant, except u_c and the original words in `words` | `words` |

**`recovery-words`:** leaked words, then recover3, then confirm with the u_c from cd_r, then
recover/verify with the attacker's passkey.

**Reachability.** `recovery-reach` shows each step of Alice's own recovery:
- her recover3, with her nonce;
- her confirm;
- `recover/verify` binding a passkey she created;
- her browser finishing with her own u_c.

It also shows her replacing her words. As in `login-reach`, each server event is paired with
Alice's client event, and the uniqueness restrictions are on. By the same argument, each trace
is also a run of every other recovery variant.

### Replay

`LEAK_LOG` copies each request the server accepts to the attacker, as a request log or a proxy
that records traffic would. The copy is made after the server accepts the request. A copy made
on receipt could be forwarded and accepted before the original, which is the race that broken TLS
already covers, not a replay. GET requests are not logged, since the server lets them repeat
(`utils.ts:verifyUserCredNonceProof`). Nor are reg/options and auth/options, which need no
credentials, so the attacker can send its own.

A-N1 asks, for each request type, whether Alice's account accepts a request on the attacker's
channel. The attacker cannot produce her signatures or passkey assertions, so that happens only
when a logged request is used again, at its own endpoint or another. The mutations then switch
off one store at a time: `MUT_NOSTORE_<purpose>` lifts `STORE` for one challenge purpose or nonce
namespace, at every endpoint that uses it, and `MUT_NOREPLNONCE` removes only replace words'
nonce. recover/confirm and recover/verify also check their challenge's authCount binding, and
`MUT_NOBIND` removes that check. recover/verify also needs a proof made with u_c, which
`MUT_NORECVERIFYPROOF` removes. `MUT_SHAREDCTX` signs the challenge-form proofs under sc_U, the
context of authorized requests, and `GENERIC_API` adds an authorized endpoint that accepts any
path. A no-PRF reg/verify body carries u_c, so the no-PRF `log` variants other than
`login-noprf-log` leave that request out of the log (`LOG_NOREGVER`) to keep testing the stores.

| Variant | Mode | Store switched off | A-N1 | Other properties |
|---|---|---|---|---|
| `login-log`, `recovery-log`, `recovery-log-api` | PRF | none | holds | hold |
| `login-noprf-log-noregver`, `recovery-noprf-log` | no-PRF | none, with reg/verify left out of the log | holds | hold |
| `login-noprf-log` | no-PRF | none | **attack**: all but registration | A-L1, A-R1, A-Z1, A-K2 and u_c secrecy **attack**: the logged reg/verify body carries u_c |
| `login-log-sharedctx` | PRF | none, with sc_U for the challenge-form proofs | **attack**: authorized requests | A-Z1 **attack** |
| `recovery-log-api-sharedctx` | PRF | the same, with reg/verify left out of the log | **attack**: authorized requests | hold |
| `login-log-noapinonce` | PRF | `'api'` nonce | **attack**: authorized requests | hold |
| `login-log-noauthchal` | PRF | auth challenge | **attack**: auth/verify | hold |
| `login-log-noaddchal` | PRF | passkey-add challenge | **attack**: passkeys/verify | hold |
| `login-log-noapinonce-noaddchal` | PRF | both of those | **attack**: authorized requests, passkeys/verify | hold |
| `login-log-noregchal` | PRF | registration challenge | holds: the existing-user check blocks it | hold |
| `recovery-log-nowordsnonce` | PRF | `'words'`, used by recover3 and replace words | **attack**: recover3 | hold |
| `recovery-log-noconfirmchal` | PRF | confirm challenge | holds: the authCount binding blocks it | hold |
| `recovery-log-noconfirmchal-nobind` | PRF | confirm challenge, and no binding check | **attack**: confirm | hold: recover/verify needs a proof made with u_c |
| `recovery-log-noconfirmchal-nobind-noproof` | PRF | confirm challenge, no binding check, and no recover/verify proof | **attack**: confirm, recover/verify | A-R1 **attack** |
| `recovery-log-norecoverchal` | PRF | recover/verify challenge | holds: the authCount binding blocks it | hold |
| `recovery-log-norecoverchal-nobind` | PRF | recover/verify challenge, and no binding check | **attack**: recover/verify, with Alice's own passkey | hold |
| `recovery-log-norecoverchal-nobind-noproof` | PRF | recover/verify challenge, no binding check, and no recover/verify proof | **attack**: recover/verify | A-R1 **attack** |
| `recovery-log-noapinonce` | PRF | `'api'` nonce | holds: replace words' own nonce blocks it | hold |
| `recovery-log-noreplnonce` | PRF | replace words' nonce | holds: the `'api'` nonce blocks it | hold |
| `recovery-log-noreplnonce-noapinonce` | PRF | both of replace words' nonces | **attack**: replace words | hold |
| `recovery-log-onectx` | PRF | none, with one context for replace and recover | holds | hold |
| `recovery-log-onectx-noreplnonce` | PRF | replace words' nonce, with one context | **attack**: recover3 | A-V1 **attack** |
| `login-noprf-log-noauthchal` | no-PRF | auth challenge | **attack**: all but registration | A-L1, A-R1, A-Z1, A-K2 and u_c secrecy **attack** |
| `recovery-noprf-log-nowordsnonce` | no-PRF | `'words'` | **attack**: all but registration | all **attack** except word secrecy |
| `recovery-noprf-log-noconfirmchal` | no-PRF | confirm challenge | holds: the authCount binding blocks it | hold |
| `recovery-noprf-log-noconfirmchal-nobind` | no-PRF | confirm challenge, and no binding check | **attack**: confirm | hold: recover/verify needs a proof made with u_c |
| `recovery-noprf-log-noconfirmchal-nobind-noproof` | no-PRF | confirm challenge, no binding check, and no recover/verify proof | **attack**: all but registration | all **attack** except word secrecy |
| `recovery-noprf-log-onectx-noreplnonce` | no-PRF | replace words' nonce, with one context | **attack**: all but registration | all **attack** except word secrecy |
| `recovery-noprf-prfupgrade-log` | no-PRF, with the upgrade | none, with reg/verify left out of the log | holds, prfupgrade/verify included | hold |
| `recovery-noprf-prfupgrade-log-noupgchal` | no-PRF, with the upgrade | prfupgrade challenge | **attack**: prfupgrade/verify | hold |

The logged requests also carry the session cookie, CSRF token and pk_U, so the PRF base variants
show that a full request log breaks none of the other properties.

**What the traces show.** Most PRF traces replay one logged request unchanged, and the server
stores its nonce or consumes its challenge a second time. Four go further:
- **`recovery-log-noconfirmchal-nobind-noproof`:** the replayed confirm returns a fresh
  recover/verify challenge to the attacker, which binds its own passkey to Alice's account with
  it. In `recovery-log-noconfirmchal-nobind` the attacker gets the same challenge, but cannot
  bind a passkey without a proof made with u_c.
- **`recovery-log-norecoverchal-nobind-noproof`:** the attacker sends recover/verify again with
  Alice's logged challenge and its own passkey.
- **`recovery-log-onectx-noreplnonce`:** the attacker sends the proof from Alice's logged
  replace-words request to recover3, which accepts it once her new recovery key is stored.
- **`login-log-sharedctx` and `recovery-log-api-sharedctx`:** with the challenge-form proofs
  under sc_U, the attacker sends a logged reg/verify or recover/confirm proof, with the cookie
  and CSRF token from one of Alice's logged requests, as an authorized request, and the endpoint
  that accepts any path takes it. With sc_P, `recovery-log-api` holds.

A passkey the attacker binds in PRF mode carries its own cd_p, so it reveals nothing about u_c,
and every authorized request still needs Alice's proof. In the no-PRF mutations marked "all but
registration", the replayed request's reply carries u_c: auth/verify's, recover3's, or
recover/verify's for the passkey the attacker binds. With u_c the attacker signs requests of its
own, so the other A-N1 attacks in those variants are its own requests, not replays.
`recovery-noprf-log-norecoverchal-nobind` is left out, since its reconstruction does not finish
in 300 s, and `recovery-log-norecoverchal-nobind` shows the same reuse.

**Cross-use of recovery proofs.** The per-operation contexts alone keep a replace-words
proof from passing recover3: `recovery-log-noreplnonce` holds without replace words' nonce store.
The `onectx` variants sign and verify replace words under sc_R, as with one context for both
operations. The shared nonce store then keeps the two apart, and without it the logged
replace-words proof passes recover3. The tex shows the store in both stanzas to match the code,
although the replace-words request also has its own `'api'` nonce.

**What A-N1 does not cover.**
- **GET requests,** which may repeat. A recorded `GET passkeys/options`, sent again within the
  120 s skew window, gives the attacker a new add challenge for Alice's account
  (`server.ts:getPasskeyOptions`). Using that challenge takes a passkeys/verify request with a
  new proof over its body, which needs u_c.
- **Rejected requests,** which are not logged. A replay of one is rejected again, unless the
  first attempt failed from a transient error, such as a failed database read, before its
  challenge was consumed or its nonce stored. That replay can be accepted once, within the skew
  window or the challenge's lifetime, and it carries only what Alice sent.
- **Replies,** since each goes to a fresh private reply channel.
- **The timestamp check,** since the stores never forget (`README.md`, "What is modeled").
- **A replay inside one handler,** sent after recover/confirm or recover/verify reads authCount
  and before it increments, which the model makes one step. It can pass only with that
  challenge's store off (`README.md`, "What is modeled").

**Why not injective queries.** An `inj-event` correspondence states one-to-one acceptance
directly, but on the login queries saturation had not finished after 300 s. Queries that a
request is accepted at most once end in "cannot be proved", from derivations where one server
session receives two requests. The log query needs neither, and each variant finishes in under a
second, apart from the no-PRF mutations.

### Database leak

`LEAK_DB` gives the attacker a copy of the server's account tables:
- users and unverified users, each with pk_U;
- recovery keys, with pk_R and cd_r;
- passkeys, with the credential id, public key and cd_p;
- for a no-PRF account, u_c under both KMS keys.

Replay nonces are not in the copy. `LEAK_CHAL` adds live reads of the challenge table, whose
entries last 300 s (`CHALLENGE_TTL_SECS`), and `LEAK_CHAL_RECOVER` of only its recover/verify
challenges. `LEAK_KMS_NEW` and `LEAK_KMS_OLD` add the use of the
main or the backup KMS key. The main key also decrypts the session secret, so `LEAK_KMS_NEW`
gives it too. PRF mode keeps nothing under KMS, so the PRF variants leave the keys out.

| Variant | Mode | Leaked | u_c | Sign-in, binding, requests, recovery |
|---|---|---|---|---|
| `login-db` | PRF | tables | secret | hold |
| `recovery-db` | PRF | tables | secret, as are both word sets | hold |
| `login-noprf-db` | no-PRF | tables | secret | hold |
| `login-noprf-db-kms` | no-PRF | tables and the main KMS key | **exposed** | **fail**: the attacker forges her cookie and CSRF token with the session secret, signs with u_c, and binds a passkey; A-K2 fails as below |
| `login-noprf-db-kmsold` | no-PRF | tables and the backup KMS key | **exposed** | hold, except A-K2: with u_c the attacker registers an account of its own under her pk_U |
| `login-db-chal` | PRF | tables and live challenges | secret | hold |
| `recovery-db-chal` | PRF | tables and live challenges | secret, as are both word sets | hold |
| `recovery-db-chalrec` | PRF | tables and live recover/verify challenges only | secret, as are both word sets | hold |
| `recovery-noprf-db-chalrec` | no-PRF | tables and live recover/verify challenges only | secret, as are both word sets | hold |

In both exposure traces the attacker decrypts the copy of u_c under the key it holds. With the
backup key the correspondence properties still hold, because signing in still takes one of
Alice's passkeys. With the main key the session secret replaces that passkey: the attacker forges
the cookie of her current session from her Users item.

Each check that keeps a challenge reader out has a mutation that removes it:

| Variant | Check removed | Result |
|---|---|---|
| `login-db-chal-noregbind` | reg/options stores pk_U and binds the challenge to it | **attack**: sign-in, binding and requests |
| `login-db-chal-noregsigu` | reg/verify checks the u_c proof | **attack**: sign-in, binding and A-K2; requests hold |
| `recovery-db-chalrec-norecverifyproof` | recover/verify checks the u_c proof | A-R1 **attack** |
| `recovery-noprf-db-chalrec-norecverifyproof` | recover/verify checks the u_c proof | **attack** on every property but word secrecy |
| `login-db-noregsigr` | reg/verify checks the proof of sk_R | **attack**: the registration of pk_R |

The `-noregbind` trace is a registration hijack without breaking TLS. The attacker reads Alice's
registration challenge, with her user id, from the table, and submits reg/verify with them and
its own passkey and keys before she does. It then holds her user id: it signs in and makes
requests. In the `-noregsigu` trace the challenge is bound to Alice's pk_U, but nothing checks
that the request comes from her u_c. The attacker registers her user id with her pk_U and its
own passkey and recovery key, so it signs in, but its requests still need her proof.

The `-norecverifyproof` variants leak only recover/verify challenges, so the registration hijack
cannot hide anything later. Alice runs recover3 and recover/confirm. The attacker reads the
challenge recover/confirm stored for her, and submits recover/verify with its own passkey before
she does. The server binds that passkey to her account. In PRF mode its cd_p is the attacker's
own, so signing in with it reveals nothing about her u_c, and every authorized request still
needs her proof. In no-PRF mode the reply carries u_c, which gives the attacker the account.

`login-db-noregsigr` needs no challenge read. Without the check of the sk_R proof, the attacker
registers an account of its own that carries Alice's recovery public key from the tables.

### No-PRF accounts

The `noprf` variants repeat the login and recovery variants in no-PRF mode. The no-PRF `log` and
`db` variants are in "Replay" and "Database leak". Results in bold differ from PRF mode.

| ID | Property | Holds in | Attack, as expected, in |
|---|---|---|---|
| A-L1, A-R1 | Sign-in only with a passkey Alice approved; only passkeys she created are bound | `login-noprf-net`, `-session`, `-cdu`, `-device` | `-device-nouv`, `-unbound`, `-session-noproof`, `-tls` |
| A-Z1 | Every authorized request on Alice's account is one her browser signed | `login-noprf-net`, `-session`, `-cdu`, `-device` | `-device-nouv`, **`-unbound`**, `-session-noproof`, `-tls` |
| A-K2 | Alice's pk_U and pk_R are stored only from a reg/verify her browser signed | `login-noprf-net`, `-session`, `-cdu`, `-device` | `-device-nouv`, **`-unbound`**, **`-session-noproof`**, **`-tls`**: each gives the attacker u_c, which signs a registration under her pk_U |
| A-S1, A-K1 | Alice's u_c stays secret: the u_c the server stored when it registered her passkey, and the u_c her browser holds | `login-noprf-net`, `-session`, `-cdu`, `-device` | `-device-nouv`, **`-unbound`**, **`-session-noproof`**, **`-tls`** |
| A-V1 to A-V3, A-R1 | Recovery steps and new words on Alice's account are her browser's | `recovery-noprf-net`, `-session` | `-words`, `-tls` |
| A-S1 | u_c, in both forms, and both word sets stay secret | `recovery-noprf-net`, `-session`; the replaced words in every variant | `-words` (u_c, original words); **`-tls`** (u_c) |

What the traces show:
- **`login-noprf-unbound` (C1).** As in PRF mode, the attacker posts `passkeys/verify` naming
  Alice's user id, binds its own passkey to her account, and signs in with it. Here the sign-in
  reply carries her u_c, so u_c leaks and the attacker then signs requests on her account. The
  proof of userCred does not contain C1 in no-PRF mode.
- **`login-noprf-session-noproof`.** With the cookie and CSRF token alone, the attacker binds a
  passkey and signs in, and the reply carries u_c.
- **`login-noprf-device-nouv`.** A sign-in without user verification is enough. No PRF output is
  needed, since the reply carries u_c.
- **`login-noprf-tls`.** For the correspondence queries, the attacker gives Alice's browser the
  user id of a registration it opened and completes, as in `login-tls`. Her browser sends her
  u_c in plaintext in her reg/verify body, where the attacker reads it. The attacker also
  registers her passkey, under the user id her browser received, with its own keys and its own
  u_c, so the u_c the server stores for her passkey is one the attacker chose.
- **`recovery-noprf-words`.** recover3 returns u_c itself to anyone holding the words. The
  attacker then confirms, binds its own passkey at recover/verify, and replaces the words. The
  replaced words stay secret.
- **`recovery-noprf-tls`.** The correspondence traces and both u_c traces are as in
  `login-noprf-tls`.
- **`malicious-noprf`.** Alice's browser sends u_c to the server in reg/verify.

**Reachability.** `login-noprf-reach` and `recovery-noprf-reach` show the same runs of Alice's as
`login-reach` and `recovery-reach`. Her sign-in and her recovery each end holding the u_c her
browser created at registration.

### Malicious server

The attacker is the server. It answers every request and holds the database, the KMS keys and
the session keys, so Alice's browser has only its own checks (`README.md`, "The browser's
checks").

The variants:
- **`malicious`:** a new PRF account, whose passkeys and words carry tags. Alice registers, signs
  in on the registering browser and on a browser with no pin, restores sessions, and adds
  passkeys. Every malicious-server variant restores sessions.
- **`malicious-recovery`** (`MAL_RECOVERY`) adds recovery on both browsers. The model gives Alice
  her words only once registration completes, since the app shows them only in a signed-in
  session.
- **`malicious-twoaccounts`** (`TWOACCOUNTS`, `REAUTH`) adds a second account on the same browser,
  and reauthentication. The second account is added as data, with its tagged passkey, tagged
  words and pin, since a second run of `Register` does not terminate.
- **`malicious-existing`** (`EXISTING`) starts from an account with an untagged passkey and
  24-word set. The server is honest in phase 0, and the attacker takes it over in phase 1.
  `malicious-existing-firstuse` (`FIRSTUSE`) makes the attacker the server from the start.
- **`malicious-noprf`, `malicious-existing-noprf`:** the same in no-PRF mode, where the server
  knows u_c by design.
- **`malicious-recovery-stolenwords`** (`STOLENWORDS`) adds a superseded word set the attacker has
  stolen, one the server holds no cd_r for.
- **`malicious-noadd`** (`NOADDPASSKEY`) leaves out adding passkeys. It is the baseline for
  `malicious-noadd-shorthandletag`, below.
- **`malicious-link`** (`LINK`) adds legacy recovery links, opened in the registering browser and
  in a browser with no pin. The attacker sends each link, so it chooses the link's user id and
  u_c. Alice's own links are left out: opening one sends her u_c to the server, so against a
  malicious server it breaks A-S2 by design. `malicious-link-recovery` (`LINK MAL_RECOVERY`)
  adds recovery with words.

In every variant the attacker receives each passkey's user credential tag when the passkey is
created, so every result holds with that tag public.

| ID | Property | Result |
|---|---|---|
| A-S2 | In PRF mode the server never learns Alice's u_c | **true** in every PRF variant |
| A-E1 | Every u_c any of Alice's browsers adopts stays secret from the server | **true** for new accounts, except with a stolen word set; for existing ones, see below |
| A-D1 | A browser never treats Alice's PRF account as no-PRF when it uses a passkey or word set tagged with her u_c | **true**, except with a stolen word set (below) |
| A-S3 | Once registration has completed in a browser, that browser never adopts a u_c the server knows | **true**, including for an existing account's untagged credentials |
| A-S4 | A browser with no pin for the account never adopts a u_c the server knows when it signs in | **true**, except with a stolen word set |
| A-S3R, A-S4R | The same two, by recovery | **true** in `malicious-recovery`, where A-S3R is also checked for a registration whose reply named Alice's user id |
| A-T1 | A session started from a passkey holds the u_c its user credential tag was made from | **true** in every variant, including no-PRF mode |
| A-W1 | After the attacker steals a superseded word set, a recovery with Alice's registration words never adopts a u_c the server knows | **true** in `malicious-recovery-stolenwords` |
| A-U1 | A browser accepts a server reply only with the user id it already holds for the flow, including the reply to a session restore | **true** in every variant |
| A-P1 | The browser that registered never creates a passkey for Alice's account, the user id its registration pinned, with a handle tagged from a u_c the server knows | **true** in `malicious-link` and `malicious-link-recovery` |
| — | A passkey Alice creates carries the user id of the session she added it in, or of her words | **true** in every variant |
| — | In no-PRF mode, the u_c Alice's browser holds stays secret from the server | attack, by design |

**End to end (A-S5).** For new accounts, messages Alice encrypts stay secret from a malicious
server, even one that learns her password. The argument has two parts. A-E1 keeps every u_c her
browsers adopt secret from the server, and C-S1 in `cipher.pv.m4` keeps a message secret while
u_c is secret, even when the attacker holds the password. The two are separate models; a combined
model was not built.

**Existing accounts.** In `malicious-existing`, credentials tagged with Alice's own u_c hold.
Untagged credentials do not: the trace is a recovery with the 24-word set, on a new browser in
phase 1, that accepts "no-PRF" with the server's u_c. The registering browser holds through its
pin and the user-id checks. In `malicious-existing-firstuse`, a first-use session accepts the
server's u_c and writes tagged words from it, and a later recovery with those words accepts that
u_c. Credentials tagged with Alice's own u_c still hold.

**Stolen word set.** In `malicious-recovery-stolenwords` the attacker holds a superseded word set,
and the server holds no cd_r for it. A recovery with Alice's registration words holds (A-W1). A
recovery with the stolen set itself, on a browser with no pin, accepts a u_c the attacker forged
from that set's tag, in either mode, since the set's recovery secret also lets the attacker build a
cd_r. The recovered session then tags a new passkey from the forged u_c, so a later sign-in on a new
browser accepts it too (A-S4). This is the accepted residual.

**Recovery links.** A link carries a u_c and no tag, so the browser's pin is the only check on it.
In `malicious-link` the registering browser compares a link's u_c with its pin before it creates the
new passkey, and never tags a passkey for Alice's account from the attacker's u_c (A-P1). A link
for any other account makes the browser adopt the u_c the attacker put in it, so the `LINK`
variants check A-E1 only for credentials tagged from Alice's u_c, and A-S3 only for the user id
registration pinned. Both hold, and so does A-D1, since a link carries no tag made from her u_c
and cannot make one. A-S3 in this form also covers a sign-in on the registering browser with a
passkey that a link created in another browser.

A browser with no pin has nothing to compare a link's u_c with: it creates a passkey tagged from
that u_c and signs in with it. This is the accepted residual, the same trust on first use as an
untagged credential on such a browser. The passkey also carries the residual to other browsers.
A link carrying Alice's user id creates a passkey for her account tagged from the link's u_c as
soon as the ceremony ends, whether or not the recovery completes, and a sign-in with that passkey
on another browser with no pin adopts that u_c. That is why the `LINK` variants leave out A-S4.

**Mutations.** Each removes or weakens one of the browser's checks:

| Variant | Check removed | Result |
|---|---|---|
| `malicious-nohandletag` | the user credential tag check at sign-in | A-E1, A-D1 and A-S4 **attack** through a passkey, and A-T1 **attack**; the registering browser still holds, through its pin |
| `malicious-noprf-nohandletag` | the same, in no-PRF mode | A-T1 **attack** |
| `malicious-recovery-nowordstag` | the recovery tag check at recover3 | A-S4R **attack**, and A-S4: the recovered session tags a new passkey with the server's u_c, and a later sign-in on a new browser accepts it. A-E1 and A-D1 **attack** through a word set too. A-T1 holds, since that passkey's tag matches the u_c the session holds |
| `malicious-existing-nohandletag` | the user credential tag check at sign-in, on an existing account | **attack** on passkeys tagged with Alice's u_c: a passkey tagged by the registering browser's phase-1 recovery, used on a browser with no pin, accepts "no-PRF" with the server's u_c |
| `malicious-existing-nowordstag` | the recovery tag check at recover3, on an existing account | **attack** on word sets tagged with Alice's u_c: words a session tagged from her u_c, used on a browser with no pin, accept "no-PRF" with the server's u_c |
| `malicious-recovery-serverhandle` | the browser building the user handle, at add passkey and recovery | passkey-handle **attack**: a new passkey carries the server's user id. A-E1 holds, because the handle's tag protects that passkey |
| `malicious-nouicheck-login` | the sign-in user-id check | everything holds: a tagged passkey switched to another account fails the tag check, because the server cannot produce that account's u_c with Alice's tag |
| `malicious-existing-firstuse-nouicheck-login` | the sign-in user-id check, on an existing account | A-S3 and A-U1 **attack**: on the registering browser, a sign-in with its untagged passkey is switched to an account the server controls, with "no-PRF" and the server's u_c |
| `malicious-recovery-nouicheck-reg` | the registration user-id check | A-U1 **attack**: registration pins and signs in under the user id the reply carries. A-S3R holds, because the words' tag protects a later recover3 |
| `malicious-recovery-nouicheck-recoververify` | the recover/verify user-id check | A-U1 **attack**: recovery ends on another user id, with Alice's own u_c |
| `malicious-recovery-nomodecheck` | the recover/verify check that the reply's mode equals the mode the recovery started in | A-D1 **attack** through a word set: on a browser with no pin, recover3 reports PRF and recover/verify reports no-PRF, and the browser pins Alice's account as no-PRF. Only the PRF to no-PRF direction matters to the modeled properties; the code also halts on the reverse, so that a reply cannot change the mode the new passkey was created in |
| `malicious-twoaccounts-nouicheck-reauth` | the reauthentication user-id check | A-U1 **attack**: a reauthentication moves the session to Alice's other account |
| `malicious-nouicheck-session` | the session-restore user-id check | A-U1 **attack**: a browser signs in to Alice's account, and the reply to its session restore moves the session to another user id, still holding her u_c. In the code that session also fails its next userCred read, since the browser's copy of u_c is bound to the original user id and pkId |
| `malicious-link-latepin` | the pin checks before a recovery creates its passkey | A-P1 **attack**: the registering browser opens a link carrying Alice's user id and the attacker's u_c, and creates a passkey for her account tagged from that u_c before any pin check. A-S3 for the pinned user id ends in "cannot be proved", since the only pin checks left are the code's negative lookups |
| `malicious-recovery-stolenwords-unsaltedwordstag` | the recovery tag's salt: the tag comes from u_c alone | A-W1 **attack**: the tag read from the stolen set is also the registration words' tag, and a recovery with those words accepts a u_c forged from it |
| `malicious-noadd-shorthandletag` | the user credential tag's length: it can be matched once known | A-E1, A-D1, A-S4 and A-T1 **attack**: a sign-in on a browser with no pin accepts "no-PRF" with a u_c forged from the tag registration published. The registering browser holds through its pin, and `malicious-noadd` holds throughout |

So for tagged credentials, the tags protect u_c: the user credential tag even when public, and the
recovery tag while its word set stays secret. The user-id checks keep the pin and the session on
the right account. For untagged credentials, the sign-in check is what protects a
browser that holds a pin.

**Reachability.** Each query requires the browser and the u_c to come from the same Alice, so a
run that ends holding the server's u_c does not satisfy it:
- for new accounts, an honest sign-in on the registering browser, after a registration whose
  reply named Alice's user id, and on a browser with no pin;
- in `malicious-recovery`, an honest recovery on each of those browsers;
- in `malicious-twoaccounts`, honest reauthentication on the registering browser for each
  account, and on a browser with no pin;
- in `malicious-existing`, a phase-0 sign-in with the untagged passkey, and in phase 1 a sign-in
  with a tagged passkey, recoveries on a browser with no pin with tagged and with untagged words,
  and a recovery on the registering browser. The tagged-words recovery needs `PRECISE` to be
  found;
- in `malicious-link`, a link recovery on the registering browser for an account it holds no pin
  for. This one ends with the link's u_c, which the attacker chose, since Alice's own links are
  not modeled. It shows that path runs, so A-P1 does not hold only because the link flow never
  reaches the passkey. Both link variants also reach honest sign-ins with Alice's own u_c on the
  registering browser and on a browser with no pin, and `malicious-link-recovery` honest
  recoveries on each.

**Modeling note: the registering browser.** It signs in through `LoginRegistered`, recovers
through `RecoveryRegistered`, and opens links through `LinkRecoveryRegistered`. Two choices there
make A-S3R and A-P1 provable for a registration that pinned Alice's user id:
- **Positive pin lookups under the user id registration pinned:** at sign-in when the server
  names that account, and at a recovery's pin step, before the new passkey, when it is the words'
  or the link's user id. ProVerif treats the "no entry" branch of a table lookup as always
  possible. Through that branch, a sign-in with the code's negative form could pin a u_c the
  server chose under that user id, and recovery would then read that pin. The positive form drops no run of the code, because that pin exists from
  registration on. Under any other user id, the checks keep the code's negative form.
- **`[precise]` on both registration inputs:** the options and the reg/verify reply. Without
  it, ProVerif combines two registrations of one browser, under different user ids, into one
  derivation that no run follows. `[precise]` adds no assumption, since an input receives one
  message per run.

Whether A-S3R needs each of the four (either positive lookup, either `[precise]`) with tagged
words is not checked. A-P1 does need its positive lookup: with the code's negative form in the
link recovery on the registering browser, it ends in "cannot be proved".

### No-PRF → PRF upgrade (`PRFUPGRADE`)

`README.md` ("Account modes") describes how the upgrade is modeled: a mode per credential, a
restriction for the switch's delete of the KMS copy, and what is left out.

The variants:
- **`login-noprf-prfupgrade-net`:** an honest server and a network attacker. Alice's no-PRF
  account upgrades while she also signs in, sends requests and adds passkeys.
- **`recovery-noprf-prfupgrade-net`, `-session`:** an honest server. Alice's no-PRF account
  upgrades while she also replaces words and recovers, and the attacker controls the network, in
  `-session` with a leaked session too.
- **`recovery-noprf-prfupgrade-cookieuc`** (`LEAK_COOKIE_UC KEY_UI`): the attacker also holds
  Alice's cookie and u_c, but not her words. `-cookieuc-norecproof` (`MUT_UPG_NORECPROOF`) drops
  the recovery proof from prfupgrade/verify.
- **`recovery-noprf-prfupgrade-log`** (`LEAK_LOG LOG_NOREGVER KEY_UI STORE`): as `-net`, with every
  accepted request copied to the attacker, as in "Replay". `-log-noupgchal` (`MUT_NOSTORE_PUPG`)
  lets the prfupgrade challenge be consumed more than once.
- **`malicious-prfupgrade`** (`EXISTING MAL_RECOVERY NOPRF`): Alice's existing no-PRF account,
  with an untagged passkey and a 24-word set, upgrades in phase 0 on an honest server, from the
  registering browser or a browser with no pin. The attacker takes the server over in phase 1,
  with a copy of the database. Phase-1 browsers sign in and recover with every credential Alice
  holds: the switch's passkey and words, and her old untagged passkey and 24-word set. The switch
  deleted those from the server, but not from her authenticator or her paper.
- **`malicious-prfupgrade-firstuse`** (`FIRSTUSE`): the attacker is the server from the start,
  so the upgrade itself runs against it.

| ID | Property | Result |
|---|---|---|
| A-G1 | After the switch, a server the attacker takes over never learns the account's u_c | **true** in `malicious-prfupgrade` |
| A-G1 | A sign-in with the switch's passkey never adopts a u_c the server knows, and a browser with no pin never treats the account as no-PRF when it signs in with that passkey | **true** |
| A-G1 | The same for a recovery with the switch's words | **true** |
| A-E1 | Every u_c a browser adopts through a credential tagged from Alice's u_c stays secret from the server, by user credential tag and by recovery tag | **true** |
| A-S3 | The browser that registered never adopts a u_c the server knows | **true** |
| — | A browser with no pin that uses Alice's old untagged passkey or 24-word set adopts the server's u_c, and a passkey that session creates is tagged from it | attack: the accepted exposure of untagged credentials |
| A-T1, A-U1, — | As in "Malicious server" | **true** in every upgrade variant, except where a mutation removes the check |
| A-G2 | A switch on Alice's account is one her browser made | **true** in `recovery-noprf-prfupgrade-net` and `-session` |
| A-G2 | A switch that stores cd_r under the pk_R of one of Alice's word sets (from registration, from replacing words, or the upgrade's own) is one her browser built with that set | **true** in `-net`, `-session` and `-cookieuc` |
| A-N1 | Alice's account accepts no logged prfupgrade/verify request a second time | **true** in `recovery-noprf-prfupgrade-log` |
| A-L1, A-R1, A-Z1, A-K2, A-S1 | As in `login-noprf-net`, with the upgrade interleaved. A-R1 covers the switch's passkey, and A-Z1 the two upgrade requests | **true** in `login-noprf-prfupgrade-net` |
| A-V1 to A-V3, A-R1, A-S1 | As in `recovery-noprf-net`, with the upgrade interleaved | **true** in `-net` and `-session`; attack in `-cookieuc`, by design |
| A-S1 | All three of Alice's word sets stay secret | **true** in every `recovery-noprf-prfupgrade` variant |

The A-G1 queries cover the credentials the switch left: the passkey whose credential id the
switch stored, and the words whose pk_R it stored. That is how they tell the switch's own
credentials apart from Alice's old ones, which are the accepted exposure.

What the traces show:
- **u_c before the switch.** In every malicious variant, the phase-1 copy of an account that never
  switched includes the KMS copy, so the attacker decrypts u_c. This is no-PRF mode, as in
  `malicious-existing-noprf`.
- **Old credentials (`malicious-prfupgrade`).** On a browser with no pin in phase 1, a sign-in
  with Alice's old untagged passkey accepts "no-PRF" with the server's u_c, and so does a
  recovery with her 24-word set. The recovered session then creates a passkey tagged from that
  u_c. These are the accepted exposure. The switch's credentials, the registering browser and
  credentials tagged from her u_c all hold.
- **`malicious-prfupgrade-firstuse`.** A browser with no pin signs in with the server's u_c and
  completes the upgrade, so the upgrade runs against a malicious server. A-T1 and A-U1 hold.
- **`recovery-noprf-prfupgrade-cookieuc`.** As in `login-cookie-uc`, the attacker uses Alice's
  session to replace her words with its own, recover with them, and bind its own passkey. u_c
  leaks by design. Her own word sets stay secret, and the per-set A-G2 holds, because the
  recovery proof needs that set's sk_R. The whole-switch A-G2 is left out of this variant: with
  the cookie and u_c, the attacker can replace the words with its own and run the upgrade itself.

**Mutations:**

| Variant | Change | Result |
|---|---|---|
| `malicious-prfupgrade-keeppasskey` | the switch keeps the session's untagged passkey and stores a cd_p for it, instead of creating a tagged one | A-G1 **attack** through that passkey: on a browser with no pin, a phase-1 sign-in with it accepts "no-PRF" with the server's u_c. Its handle carries no tag, so the browser cannot tell |
| `malicious-prfupgrade-keepwords` | the switch keeps a word set Alice already has, instead of new words | A-G1 **attack** through the words: kept as the switch's words, the untagged 24-word set recovers on a browser with no pin and accepts "no-PRF" with the server's u_c |
| `malicious-prfupgrade-keepkms` | the switch keeps the KMS copy of u_c, so the phase-1 copy includes it | A-G1 **attack**: the attacker decrypts the account's u_c |
| `malicious-prfupgrade-nomodecheck` | the recover/verify check that the reply's mode equals the mode the recovery started in | A-G1 **attack**: with the switch's words, recover3 reports PRF and recover/verify reports no-PRF, and a browser with no pin pins the account as no-PRF |
| `malicious-prfupgrade-firstuse-nouicheck` | the user-id check on the upgrade reply | A-U1 **attack**: the browser pins the reply's user id as PRF and moves the session to it, still holding the session's u_c |
| `recovery-noprf-prfupgrade-cookieuc-norecproof` | the recovery proof in prfupgrade/verify | A-G2 **attack** for the registration words: with Alice's cookie and u_c, the attacker gets the CSRF token from `GET session`, calls prfupgrade/options, and sends prfupgrade/verify with its own passkey, cd_p and cd_r. The server stores a cd_r under her pk_R that her words cannot open. For the other two word sets the query ends in "cannot be proved": the same attack needs her to replace her words first, and reconstruction without backtracking does not finish it |
| `recovery-noprf-prfupgrade-log-noupgchal` | the prfupgrade challenge's single use | A-N1 **attack**: the attacker resends Alice's logged prfupgrade/verify, and the server consumes its challenge a second time and accepts it. The model's server keeps serving the account after the switch, so only the challenge's single use refuses the copy. The other properties hold |

In `malicious-prfupgrade-keeppasskey`, the query on passkeys tagged from server-known u_c ends in
"cannot be proved", since reconstruction there runs without backtracking. `malicious-prfupgrade`
shows that trace, and the mutation does not affect it.

**Reachability.** `malicious-prfupgrade-reach` shows:
- the upgrade from the registering browser and from a browser with no pin, each ending in PRF mode
  with Alice's own u_c;
- in phase 1, a sign-in with the switch's passkey and a recovery with the switch's words, each in
  PRF mode with her own u_c, the recovery with the words' tag.

`recovery-noprf-prfupgrade-reach` shows the recovery steps of `recovery-noprf-reach`, the upgrade,
and a recovery after the switch in PRF mode with the upgrade's words: Alice's recover3 request is
sent before the switch and answered after it, with cd_r. This variant runs with backtracking.
Without it, reconstruction answers recover3 before the switch, in no-PRF mode, and stops.

`login-noprf-prfupgrade-reach` shows the sign-in steps of `login-noprf-reach`, the upgrade, and a
sign-in with the switch's passkey that gets a PRF reply: the registering browser replaces its
no-PRF pin with a PRF pin under the same pk_U and adopts Alice's own u_c. This variant also runs
with backtracking. Without it, that sign-in ends in "cannot be proved".

### Results that rest on restrictions

Every attack in the account model is reported as a concrete trace ("is false"). The one exception
is `login-unbound`. It runs without restrictions so that its A-Z1 and u_c secrecy proofs hold for
every run, and without backtracking (`NOBT`). Its two attack queries therefore end in "cannot be
proved". `login-unbound-trace` adds `UNIQUSER`, and returns those as traces. A restriction only
removes traces, so each of those traces is also a trace of `login-unbound`. `login-noprf-unbound`
has no unrestricted counterpart: its counterpart in PRF mode exists to prove A-Z1 and u_c
secrecy, and in no-PRF mode both are attacks.

A "true" result in a restricted variant holds for runs that respect the real server's uniqueness
guarantees (`README.md`, "What is modeled"). Most such results also have an unrestricted proof in
a base variant. Four groups have none, so their results hold only under the restrictions:
- **Broken TLS:** every `tls` variant is restricted (`login-tls`, `recovery-tls`, the two no-PRF
  `tls` variants, `login-tls-dualmode`, `login-tls-stripped`, and the mutations
  `login-tls-regsigr-nopku` and `login-tls-stripped-nohandletag`). So u_c and
  recovery-word secrecy under broken TLS is proved only under their restrictions.
- **Live challenge reads:** every result of the `db-chal` variants.
- **Replay:** the `log` variants' results, with every accepted request leaked, hold only under
  `STORE`, the stores and authCount binding they test.
- **A leaked cookie and u_c during the upgrade:** the word secrecy and per-set A-G2 results of
  `recovery-noprf-prfupgrade-cookieuc`.

The upgrade's malicious-server variants also carry a restriction that is part of the model rather
than a uniqueness guarantee: an account that switched is never one whose KMS copy the phase-1
copy of the database includes. It stands for the switch's delete of that copy, since tables only
grow (`README.md`, "Account modes"). It is on in every `malicious-prfupgrade` variant except
`-keepkms`, which removes it and shows the attack it prevents. The restriction is one of the facts
this model takes from the TLA+ models and the code (`../README.md`), and so are the A-G1 results
that rest on it.

Some variants need a restriction for a reason of their own:
- `login-log-noregchal` needs `UNIQUSER`. Without it, a derivation registers Alice's user id
  twice, and the existing-user check never applies.
- `malicious-existing-nowordstag` needs `RCV`, `STORE` and `UNIQUSER`. Without them, the attack
  query ends in "cannot be proved" or does not finish in 900 s.
- The upgrade's mutation variants run under the same three, with `NOBT`. A restriction only
  removes traces, so each attack they find is also one of the unrestricted model. Without them,
  `malicious-prfupgrade-firstuse-nouicheck` does not finish in 600 s.
