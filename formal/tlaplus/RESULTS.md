# TLA+ results

What each variant of the models in `README.md` proves or finds. **holds** means TLC explored
every reachable state within the variant's bounds and the invariant held in all of them.
**violated** means TLC found a counterexample, and each counterexample was read to confirm it
is the behavior its property names. Witnesses are invariants that are expected to be violated:
their counterexamples show the behavior the proofs are about is reachable. Each variant's
constants and expected outcomes are in the `VARIANTS` block of its model.

All 16 variants pass. The whole run takes about 3.5 minutes with two TLC workers; no single TLC
run exceeds 350,000 distinct states or 35 s. Apart from the `-stale` variants of `State.tla`,
every outcome below is the same with `STALE_WINDOW = 0`, consistent reads only, because a stale
verifyCookie read of an older Users value produces the same state as a read taken before the
later writes. A stale passkey lookup has no such equivalent, which is what the `-stale` variants
show.

## Revocation model (`Revoke.tla`)

One account with two passkeys. Mallory signs in with P_old while Alice, whose session is on
P_cur, deletes P_old. The question is whether a session on P_old can be used after the delete.

| Variant | What it models |
|---|---|
| `no-lookup` | verifyCookie checks only the cookie against the Users record |
| `lookup-mutating` | verifyCookie also checks that the session's passkey item exists, on non-GET routes only |
| `lookup-all-routes` | the same check on every authorized route, as verifyCookie does |
| `transactions` | no passkey check; the sign-in's Users write and the passkey delete are transactions with a condition check on the other item |

The delete here has no session condition outside `transactions`, and the lookup and the
requests read consistently. `State.tla`'s `conditional-session` checks the server code's
sign-in and delete, with eventually consistent lookups.

| ID | Property | Holds in | Violated in |
|---|---|---|---|
| sanity | At most one cookie matches the Users record | all | — |
| A-X1 | Once a delete of P_old has returned, no cookie made from P_old verifies, GET or mutating | `lookup-all-routes`, `transactions`; mutating routes also in `lookup-mutating` | `no-lookup`; GET in `lookup-mutating` |
| A-X2 | No cookie made from P_old verifies once its Authenticators item is gone, GET or mutating | as A-X1 | as A-X1 |
| A-X3 witness | Alice's P_cur session is accepted after a delete of P_old has returned | — | all, as expected |
| A-X4 witness | A P_old session verifies at all | — | all, as expected |

**The A-X1 counterexample (`no-lookup`).** Mallory's sign-in completes: the Users record
becomes (P_old, 1) and a token is issued. Alice's delete verifies her cookie against the older
record (P_cur, 0), deletes P_old, and keeps the session because its snapshot's lastCredentialId
is P_cur. The delete returns. Mallory's GET verifies against (P_old, 1). With consistent reads
the same shape appears with Alice's verification ordered before Mallory's Users write: the race
is an ordering, not a replication lag.

**The A-X2 counterexample.** The same trace stopped after the delete's Authenticators write
and before it returns: a request on P_old verifies in that window. On GET routes this persists
in `lookup-mutating`, which is why verifyCookie's check covers every route.

**`transactions`.** With the sign-in's write conditioned on the passkey item and the delete
conditioned on the Users record still holding the verified pair, whichever commits first makes
the other fail, and every property holds without a per-request lookup.

## State model (`State.tla`)

Sign-in, logout, add passkey, replace recovery words, delete passkey with the last-passkey user
delete, recover3, confirm, recover/verify, and one consistent observer per token. Each variant
activates the handlers its properties need. The handler set `recovery` below is sign-in, add
passkey, replace words, recover3, confirm, recover/verify and all three observers.

| Variant | Handlers | Switches | What it models |
|---|---|---|---|
| `unconditional-session` | sign-in, logout, add, replace, delete, two observers | — | session-authorized writes with no conditions |
| `unconditional-recovery` | `recovery` | — | the same, with the single-query delete-all |
| `unconditional-two-recoveries` | replace, two recover3, two confirm, recover/verify, two observers | — | the same, with two recoveries |
| `conditional-session` | as `unconditional-session` | COND_WRITES, VERSION_SWEEP, CREATE_VERSION, STALE_LOOKUP, FRESH_CONSISTENT | the server code |
| `conditional-session-stale` | as `unconditional-session` | as `conditional-session` without FRESH_CONSISTENT | the server code with every cookie's reads eventually consistent |
| `conditional-two-recoveries` | as `unconditional-two-recoveries` | as `conditional-session` | the server code |
| `versioned-sweep-create-version` | `recovery` | VERSION_SWEEP, CREATE_VERSION | the versioned sweep and versioned create with no session conditions |
| `conditional-writes` | `recovery` | COND_WRITES | session conditions on the add-passkey create, the replace write and the passkey delete |
| `conditional-writes-block-signin` | `recovery` | COND_WRITES, BLOCK_SIGNIN | plus sign-in refused while a recovery is in progress |
| `versioned-sweep` | `recovery` | VERSION_SWEEP | a passkey version on Users bumped by every create and delete; confirm's delete-all retried until its session-clearing write finds the version and authCount it read |
| `versioned-sweep-conditional-writes` | `recovery` | as `conditional-session` | the server code |
| `versioned-sweep-conditional-writes-stale` | `recovery` | as `conditional-session-stale` | the server code with every cookie's reads eventually consistent |

| ID | Property | Holds in | Violated in |
|---|---|---|---|
| sanity | At most one cookie matches the Users record | all | — |
| S-L1 | The cookie that performed a logout never verifies again | the three session variants | — |
| S-R1 | Once a confirm has deleted the passkeys, no session on one of them verifies; holds by construction, since the observer's lookup requires the session's passkey | every `recovery` variant | — |
| S-B1, S-B2 | A confirm or recover challenge is consumed only if the Users record was not written between its store and its consumption | every variant that runs recovery | — |
| S-B3 | A recovery does not complete once a later recover3 has been accepted | — | `unconditional-two-recoveries`, `conditional-two-recoveries`, harmless, see below |
| S-W1 | A recovery started with the old words does not complete after a replace made by a session whose passkey it evicted | every variant with COND_WRITES, except `versioned-sweep-conditional-writes-stale` | `unconditional-recovery`, `unconditional-two-recoveries`, `versioned-sweep`, `versioned-sweep-create-version`, `versioned-sweep-conditional-writes-stale` |
| S-W2 | Old words are not accepted after a replace | every `recovery` variant | — |
| S-R2 | When a recovery completes, no passkey added by a session whose passkey it evicted remains | `conditional-writes-block-signin`, `versioned-sweep-create-version`, `versioned-sweep-conditional-writes` | `unconditional-recovery`, `conditional-writes`, `versioned-sweep`, `versioned-sweep-conditional-writes-stale` |
| S-X1 | verifyCookie never accepts a cookie issued for a passkey that was already deleted | `conditional-session`, `versioned-sweep-conditional-writes`, `conditional-two-recoveries` | `conditional-session-stale`, `versioned-sweep-conditional-writes-stale` |
| S-D1 | Once the user is deleted, no passkey item remains | `conditional-session` | `unconditional-session`, `conditional-session-stale` |
| witnesses | logout done; user deleted; a passkey deleted with the session ended; a passkey deleted with the session kept; sign-in token verified; recovery done; done with new words; done after a partial confirm; recovered token verified; a cookie issued for an already deleted passkey; a passkey added; an add retried after the version moved; a delete-all retried | — | all, as expected |

The user-delete revocation property is structural in this encoding, since a consistent read of
a deleted record fails, so it is covered by its witness only.

**The S-R2 counterexample (`unconditional-recovery`).** An add-passkey request is authorized while
the attacker's session is live. recover3 runs. Confirm consumes its challenge and queries the
passkeys. The add request's create lands. Confirm deletes the queried set, clears the session
and stores the recover challenge, and recover/verify completes with two passkeys: the one it
created and the one added. The added passkey was never in the queried set, and the create is
not conditioned on the session that authorized it.

**The S-W1 counterexample (`unconditional-recovery`).** A replace-words request is authorized at the
start and writes its key after recover/verify has consumed the recover challenge, so the
recovery completes with the replacement's words. The write is not conditioned on the session
that authorized it.

**The S-D1 counterexample (`unconditional-session`).** An add-passkey request and a delete of
c0, the only passkey, both verify the same cookie. The delete removes c0 and its consistent count
finds no passkeys. The add's create of c1 lands, and then the delete removes the user, which
leaves c1 with no user. Neither the create nor the user delete is conditioned on the other.

**S-B3.** The later recover3 has passed its proof check but not written, or writes between a
consume and the write that follows it, while the earlier recovery completes. Every consume is
guarded by S-B1 and S-B2, so this is harmless; the property stays in the block to record it.

**In `conditional-writes`, S-R2 still fails** because a sign-in with the passkey about to be
deleted can land between confirm's consume and its query, and that session is current when the
add request writes. The passkeys still exist until confirm's delete, so sign-in is possible in
that gap.

**`versioned-sweep` alone** leaves S-R2 open because a create authorized earlier lands
unconditionally after the sweep's session-clearing write.

**`versioned-sweep-create-version`** closes S-R2 with no session condition on any write. A
create that commits before the sweep's session-clearing write moves the version, so that write
fails and the sweep queries again and deletes the new passkey. A create that commits after it
fails its own version condition, and its retry finds the session ended. S-W1 stays open there,
since the replace write carries no condition.

**The server code** (`conditional-session`, `versioned-sweep-conditional-writes`,
`conditional-two-recoveries`) adds the session conditions on replace, delete and logout and the
read rules of `verifyCookie`, and holds every property it checks, S-X1 and S-D1 included. For
S-D1, a create that commits before the delete's count makes the count non-zero, so the user
stays. Deleting the session's passkey ends the session and moves the version in one write, so a
create that has not committed by then fails its version condition, and its retry finds the
cookie's session no longer current. A cookie that a late sign-in issues for the deleted passkey
fails verifyCookie's lookup (S-X1), so it cannot authorize an add. The server code's witnesses show each code path is reached: a cookie issued for an already deleted passkey (a sign-in racing
a delete, or in `conditional-two-recoveries` a second confirm deleting r1 between recover/verify's
create and its write), a committed add, an add retried after the version moved, and a delete-all
retried.

**The `-stale` variants** give every cookie eventually consistent reads. In
`conditional-session-stale` a sign-in checks c0, a delete removes c0 and ends that session, the
sign-in's Users write lands anyway and issues a cookie for c0, and a later request's stale
lookup still finds c0 (S-X1). When that request is an add and c0 was the only passkey, its
session check passes, since the sign-in's write made that cookie current. The add reads the
version after the delete moved it, so its create lands between the delete's count and its user
delete (S-D1). In `versioned-sweep-conditional-writes-stale` the same sign-in's
write lands after recover/verify has consumed its challenge, and its cookie, accepted through a
stale lookup, adds a passkey that the completed recovery keeps (S-R2) or replaces the words
before recover/verify's last write (S-W1). `FRESH_CONSISTENT`, no read older than the cookie's
issue, removes all four. The server gets that floor by reading cookies younger than
`RECENT_COOKIE_SEC` consistently, so the result rests on replica lag staying below that window,
less the second of `iat` rounding and any instance clock skew, which the model cannot check.

## Bounds

Each variant has one in-flight instance of each active handler, two recover3 and two confirm
instances in the two-recoveries variants, three passkey identities and two word sets. A variant
with all thirteen handlers active is not in the block: its plain breadth-first search passes
one hundred million states, which exceeds the disk a laptop gives TLC's state queue, and the
properties above are about one request interleaving with one state change, which the bounded
variants cover.
