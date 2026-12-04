# TLA+ results

What each variant of the models in `README.md` proves or finds. **holds** means TLC explored
every reachable state within the variant's bounds and the invariant held in all of them.
**violated** means TLC found a counterexample, and each counterexample was read to confirm it
is the behavior its property names. Witnesses are invariants that are expected to be violated:
their counterexamples show the behavior the proofs are about is reachable. Each variant's
constants and expected outcomes are in the `VARIANTS` block of its model.

All 17 variants pass. The whole run takes about 7 minutes with two TLC workers. The largest
single TLC run reaches 2.9 million distinct states, in `conditional-two-recoveries-split-verify`,
which takes about 100 s in all. Apart from the `-stale` variants of `State.tla`,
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
delete, recover3, confirm, recover/verify, and one consistent observer per token. Confirm and
recover/verify consume their challenge against the router's Users read, made before the handler
runs. Each variant activates the handlers its properties need. The handler set `recovery` below
is sign-in, add passkey, replace words, recover3, confirm, recover/verify and all three observers.

| Variant | Handlers | Switches | What it models |
|---|---|---|---|
| `unconditional-session` | sign-in, logout, add, replace, delete, two observers | — | session-authorized writes with no conditions |
| `unconditional-recovery` | `recovery` | — | the same, with the single-query delete-all |
| `unconditional-two-recoveries` | replace, two recover3, two confirm, recover/verify, two observers | — | the same, with two recoveries |
| `conditional-session` | as `unconditional-session` | COND_WRITES, VERSION_SWEEP, CREATE_VERSION, STALE_LOOKUP, FRESH_CONSISTENT | the server code |
| `conditional-session-stale` | as `unconditional-session` | as `conditional-session` without FRESH_CONSISTENT | the server code with every cookie's reads eventually consistent |
| `conditional-two-recoveries` | as `unconditional-two-recoveries`, with two recover/verify | as `conditional-session`, plus VERIFY_TX | the server code |
| `conditional-two-recoveries-split-verify` | as `conditional-two-recoveries` | as `conditional-session` | the server code with recover/verify's create and session write as two writes, the second unconditional |
| `versioned-sweep-create-version` | `recovery` | VERSION_SWEEP, CREATE_VERSION | the versioned sweep and versioned create with no session conditions |
| `conditional-writes` | `recovery` | COND_WRITES | session conditions on the add-passkey create, the replace write and the passkey delete |
| `conditional-writes-block-signin` | `recovery` | COND_WRITES, BLOCK_SIGNIN | plus sign-in refused while a recovery is in progress |
| `versioned-sweep` | `recovery` | VERSION_SWEEP | a passkey version on Users bumped by every create and delete; confirm's delete-all retried until its session-clearing write finds the version and authCount it read |
| `versioned-sweep-conditional-writes` | `recovery` | as `conditional-session`, plus VERIFY_TX | the server code |
| `versioned-sweep-conditional-writes-stale` | `recovery` | as `conditional-session-stale`, plus VERIFY_TX | the server code with every cookie's reads eventually consistent |

| ID | Property | Holds in | Violated in |
|---|---|---|---|
| sanity | At most one cookie matches the Users record | all | — |
| S-L1 | The cookie that performed a logout never verifies again | the three session variants | — |
| S-R1 | Once a confirm has deleted the passkeys, no session on one of them verifies; holds by construction, since the observer's lookup requires the session's passkey | every `recovery` variant | — |
| S-B1, S-B2 | A confirm or recover challenge is consumed only by a request whose Users read found the record unwritten since the challenge was stored | every variant that runs recovery | — |
| S-B3 | A recovery does not complete once a later recover3 has been accepted | — | `unconditional-two-recoveries`, `conditional-two-recoveries`, see below |
| S-R3 | A recover/verify creates its passkey and starts its session only while its own recovery's delete-all is the latest one committed | `conditional-two-recoveries` | `conditional-two-recoveries-split-verify` |
| S-W1 | Once a replace of the words commits, a recovery that accepted the replaced words creates no passkey and starts no session, unless the replace was made through that recovery's own new passkey | every variant with COND_WRITES that runs recovery, except `conditional-two-recoveries-split-verify` | `unconditional-recovery`, `unconditional-two-recoveries`, `versioned-sweep`, `versioned-sweep-create-version`, `conditional-two-recoveries-split-verify` |
| S-W2 | Old words are not accepted after a replace | every `recovery` variant | — |
| S-R2 | When a recovery completes, no passkey added by a session whose passkey it evicted remains | `conditional-writes-block-signin`, `versioned-sweep-create-version`, `versioned-sweep-conditional-writes`, `versioned-sweep-conditional-writes-stale` | `unconditional-recovery`, `conditional-writes`, `versioned-sweep` |
| S-X1 | verifyCookie never accepts a cookie issued for a passkey that was already deleted | `conditional-session`, `versioned-sweep-conditional-writes` | `conditional-session-stale`, `versioned-sweep-conditional-writes-stale` |
| S-D1 | Once the user is deleted, no passkey item remains | `conditional-session` | `unconditional-session`, `conditional-session-stale` |
| witnesses | logout done; user deleted; a passkey deleted with the session ended; a passkey deleted with the session kept; sign-in token verified; recovery done; done with new words; done after a partial confirm; recovered token verified; a cookie issued for an already deleted passkey; a passkey added; an add retried after the version moved; a delete-all retried; a recover/verify create retried after the version moved; both recoveries done; a confirm or recover challenge consumed after a write that followed the request's Users read | — | all, as expected |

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

**S-B3.** The later recover3 has passed its proof check but not yet written while the earlier
recovery completes. Its write then ends the completed recovery's session. The property stays in
the block to record this; S-R3 is the guarantee that holds.

**The S-R3 and S-W1 counterexamples (`conditional-two-recoveries-split-verify`).** Recover3 A
and then recover3 B are accepted. A's confirm makes its router read before B's recover3 writes,
and consumes A's challenge after that write, since the challenge's binding matches the read.
A's confirm deletes the passkeys, clears the session and stores A's recover challenge; B's
confirm consumes its own challenge and its delete-all commits, finding nothing left to delete.
A's recover/verify makes its router read before B's session-clearing write and consumes A's
recover challenge after it. Its version read follows that write, so its create commits: a
passkey for the older recovery after the newer recovery's delete-all (S-R3). For S-W1 the trace
goes on: A's recover/verify starts its session, and that session replaces the words. B's
recover/verify made its router read before both writes, consumes B's recover challenge after
them, and creates its passkey, so a recovery that accepted the replaced words completes through
a passkey other than the one that replaced them.

**`VERIFY_TX`** closes both. Recover/verify's create and session start are one transaction,
conditioned on lastCredentialId being none and authCount being that of the router's read. Every
recover3 write, session-clearing write and session start moves authCount, so one landing after
the read fails the transaction. When the read itself follows a newer delete-all, its authCount
is past the older recovery's challenge binding, and the consume fails. A replace needs a current
session, which only a session start makes. A replace after a waiting recovery's read follows
that session start, so the transaction fails; a replace before the read changes
recoveryPubKey, so the challenge binding fails. S-B1
and S-B2 still hold only for the request's own read: the witnesses show a challenge consumed
after a write that followed that read, which is why each write after a consume carries its own
condition.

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
`conditional-two-recoveries`) adds the session conditions on replace, delete and logout,
recover/verify's single transaction and the read rules of `verifyCookie`, and holds every
property it checks, S-X1, S-D1 and S-R3 included. For S-D1, a create that commits before the
delete's count makes the count non-zero, so the user stays. Deleting the session's passkey ends
the session and moves the version in one write, so a create that has not committed by then
fails its version condition, and its retry finds the cookie's session no longer current. A
cookie that a late sign-in issues for the deleted passkey fails verifyCookie's lookup (S-X1), so
it cannot authorize an add. The server code's witnesses show each code path is reached: a
cookie issued for an already deleted passkey (a sign-in racing a delete), a committed add, an
add retried after the version moved, a delete-all retried, and two recoveries completing in
turn. Recover/verify's retry after a moved version is not reached in
`conditional-two-recoveries`: every write there that moves the version also moves authCount,
and the transaction's authCount condition fails first.

**The `-stale` variants** give every cookie eventually consistent reads. In
`conditional-session-stale` a sign-in checks c0, a delete removes c0 and ends that session, the
sign-in's Users write lands anyway and issues a cookie for c0, and a later request's stale
lookup still finds c0 (S-X1). When that request is an add and c0 was the only passkey, its
session check passes, since the sign-in's write made that cookie current. The add reads the
version after the delete moved it, so its create lands between the delete's count and its user
delete (S-D1). In `versioned-sweep-conditional-writes-stale` the same sign-in issues a cookie
for a passkey confirm deleted, and a stale lookup accepts it (S-X1). With `VERIFY_TX` off, that
sign-in's write lands after recover/verify's router read, and its cookie adds a passkey that the
completed recovery keeps (S-R2) or replaces the words (S-W1). With `VERIFY_TX` on, the same write
makes recover/verify's transaction fail its authCount condition, so that recovery does not
complete and both hold. `FRESH_CONSISTENT`, no read older than the cookie's issue, removes the
S-X1 and S-D1 violations. The server gets that floor by reading cookies younger than
`RECENT_COOKIE_SEC` consistently, so the result rests on replica lag staying below that window,
less the second of `iat` rounding and any instance clock skew, which the model cannot check.

## Bounds

Each variant has one in-flight instance of each active handler, except two recover3 and two
confirm instances in the two-recoveries variants and two recover/verify instances in
`conditional-two-recoveries` and `conditional-two-recoveries-split-verify`. There are four
passkey identities and two word sets. A variant with every handler active is not in the block:
its plain breadth-first search passes one hundred million states, which exceeds the disk a
laptop gives TLC's state queue. Two requests on the same route racing each other are explored
only for recover3, confirm and recover/verify.
