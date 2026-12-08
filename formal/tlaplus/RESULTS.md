# TLA+ results

What each variant of the models in `README.md` proves or finds. **holds** means TLC explored
every reachable state within the variant's bounds and the invariant held in all of them.
**violated** means TLC found a counterexample, and each counterexample was read to confirm it
is the behavior its property names. Witnesses are invariants that are expected to be violated:
their counterexamples show the behavior the proofs are about is reachable. Each variant's
constants and expected outcomes are in the `VARIANTS` block of its model.

All 46 variants pass. The whole run takes about 11 minutes with two TLC workers, since the
properties a variant lists as holding share one TLC run. The largest single TLC run reaches 3.4
million distinct states, in `conditional-two-recoveries-split-verify`, which takes about 100 s in
all. Apart from the `-stale` variants of `State.tla`,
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
requests read consistently. `State.tla`'s `write-path-session` checks the server code's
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
| `conditional-session` | as `unconditional-session` | COND_WRITES, VERSION_SWEEP, CREATE_VERSION, STALE_LOOKUP, FRESH_CONSISTENT | separate conditional writes: (lastCredentialId, authCount) conditions on the logout, replace and passkey-delete writes, a user delete conditioned only on the user existing, and an add whose create carries only the version condition |
| `conditional-session-stale` | as `unconditional-session` | as `conditional-session` without FRESH_CONSISTENT | the same with every cookie's reads eventually consistent |
| `conditional-two-recoveries` | as `unconditional-two-recoveries`, with two recover/verify | as `conditional-session`, plus VERIFY_TX | the separate conditional writes with two recoveries |
| `conditional-two-recoveries-split-verify` | as `conditional-two-recoveries` | as `conditional-session` | the same with recover/verify's create and session write as two writes, the second unconditional |
| `versioned-sweep-create-version` | `recovery` | VERSION_SWEEP, CREATE_VERSION | the versioned sweep and versioned create with no session conditions |
| `conditional-writes` | `recovery` | COND_WRITES | session conditions on the add-passkey create, the replace write and the passkey delete |
| `conditional-writes-block-signin` | `recovery` | COND_WRITES, BLOCK_SIGNIN | plus sign-in refused while a recovery is in progress |
| `versioned-sweep` | `recovery` | VERSION_SWEEP | a passkey version on Users bumped by every create and delete; confirm's delete-all retried until its session-clearing write finds the version and authCount it read |
| `versioned-sweep-conditional-writes` | `recovery` | as `conditional-session`, plus VERIFY_TX | the separate conditional writes with a recovery |
| `versioned-sweep-conditional-writes-stale` | `recovery` | as `conditional-session-stale`, plus VERIFY_TX | the same with every cookie's reads eventually consistent |
| `conditional-delete-recovery` | add, delete, recover3, confirm, recover/verify, two observers | as `versioned-sweep-conditional-writes` | the separate conditional writes with a passkey delete racing a recovery |
| `write-path-session` | as `unconditional-session` | WRITE_PATH, VERSION_SWEEP, VERIFY_TX, STALE_LOOKUP, FRESH_CONSISTENT | the server code |
| `write-path-session-stale` | as `unconditional-session` | as `write-path-session` without FRESH_CONSISTENT | the server code with every cookie's reads eventually consistent |
| `write-path-recovery` | `recovery` | as `write-path-session` | the server code |
| `write-path-recovery-stale` | `recovery` | as `write-path-session-stale` | the server code with every cookie's reads eventually consistent |
| `write-path-two-recoveries` | as `conditional-two-recoveries` | as `write-path-session` | the server code |
| `write-path-delete-recovery` | as `conditional-delete-recovery` | as `write-path-session` | the server code |

Each `drop-*` variant is a server-code variant with the conditions in `DROP` removed, one except
in `drop-sweep-version-verify-count`. It lists the properties that hold in the server-code variant,
because only those can show what a condition adds. In the table, a last-passkey delete is the
transaction that deletes the user, and an other-passkey delete the one that writes the Users item.
The recovery forms of the version and exists drops are not in the block, since their outcomes
match the session forms'.

| Variant | Server-code variant | Condition removed | Violated without it |
|---|---|---|---|
| `drop-logout-session` | `write-path-session` | the logout write's authCount condition | I5 for logout |
| `drop-replace-session` | `write-path-session` | the replace write's authCount condition | I5 for replace words |
| `drop-add-session` | `write-path-session` | the authCount condition of add passkey's Users write | I5 for add passkey |
| `drop-add-version` | `write-path-session` | the version condition of that write | none |
| `drop-delete-last-session` | `write-path-session` | the authCount condition of a last-passkey delete's user delete | I5 for delete passkey |
| `drop-delete-last-version` | `write-path-session` | the version condition of that user delete | I1 |
| `drop-delete-last-exists` | `write-path-session` | the exists condition of a last-passkey delete's passkey delete | I1 |
| `drop-delete-other-session` | `write-path-session` | the authCount condition of an other-passkey delete's Users write | I3, I5 for logout, replace words and delete passkey, I12, I17 |
| `drop-delete-other-version` | `write-path-session` | the version condition of that write | none |
| `drop-delete-other-exists` | `write-path-session` | the exists condition of an other-passkey delete's passkey delete | none |
| `drop-add-session-recovery` | `write-path-recovery` | as `drop-add-session` | I5 for add passkey, I7 |
| `drop-add-version-recovery` | `write-path-recovery` | as `drop-add-version` | none |
| `drop-delete-last-session-recovery` | `write-path-delete-recovery` | as `drop-delete-last-session` | I5 for delete passkey |
| `drop-delete-other-session-recovery` | `write-path-delete-recovery` | as `drop-delete-other-session` | I3, I5 for delete passkey, I12, I17 |
| `drop-sweep-version` | `write-path-recovery` | the version condition of confirm's session-clearing write | none |
| `drop-verify-count` | `write-path-recovery` | recover/verify's passkey count | none |
| `drop-sweep-version-verify-count` | `write-path-recovery` | both of the above | I7 |
| `drop-sweep-session` | `write-path-two-recoveries` | the authCount condition of confirm's session-clearing write | none |
| `drop-verify-read-session` | `write-path-two-recoveries` | recover/verify's session check at its version read | none |
| `drop-verify-lempty` | `write-path-two-recoveries` | the empty-lastCredentialId condition of recover/verify's transaction | none |
| `drop-verify-session` | `write-path-two-recoveries` | the authCount condition of that transaction | none |
| `drop-verify-version` | `write-path-two-recoveries` | the version condition of that transaction | none |

| ID | Property | Holds in | Violated in |
|---|---|---|---|
| I1 | A passkey item exists only while its Users item exists | `write-path-session` and its `-stale` form, `write-path-delete-recovery`, `conditional-session`, and the `drop-*` variants not listed as violated | `unconditional-session`, `conditional-session-stale`, `conditional-delete-recovery`, `drop-delete-last-version`, `drop-delete-last-exists` |
| I2 | At most one cookie matches the Users record's (lastCredentialId, authCount) | every variant that checks it | — |
| I3 | Once the Users record's pair moves away from a cookie's pair, a consistent check never accepts that cookie again | every variant that checks it, except the two below | `drop-delete-other-session` and its recovery form |
| I4 | verifyCookie never accepts a cookie issued for a passkey that was already deleted. Once a confirm has deleted the passkeys, no session on one of them verifies; that part holds by construction, since the observer's lookup requires the session's passkey | every variant that checks it, except the `-stale` variants | `conditional-session-stale`, `versioned-sweep-conditional-writes-stale`, `write-path-session-stale`, `write-path-recovery-stale` |
| I5, logout and replace words | The write commits only while the Users record holds the cookie's pair | `write-path-session` and its `-stale` form, `conditional-session`; replace words also in `write-path-recovery`, `write-path-two-recoveries`, `versioned-sweep-conditional-writes`; and the `drop-*` variants not listed as violated | `drop-logout-session`, `drop-replace-session`, `drop-delete-other-session` |
| I5, add passkey | The create commits only while the Users record holds the cookie's pair | `write-path-session` and its `-stale` form, `write-path-recovery`, `write-path-delete-recovery`, and the `drop-*` variants not listed as violated | `conditional-session`, `versioned-sweep-conditional-writes`, `conditional-delete-recovery`, `drop-add-session` and its recovery form |
| I5, delete passkey | The passkey delete and the user delete commit only while the Users record holds the cookie's pair, or the pair the request's own transaction wrote | `write-path-session` and its `-stale` form, `write-path-delete-recovery`, and the `drop-*` variants not listed as violated | `conditional-session`, `conditional-delete-recovery`, `drop-delete-last-session` and `drop-delete-other-session` and their recovery forms |
| I6, confirm and recover/verify | A recovery's writes after its recover3 commit only while no later recover3 has committed | — | `conditional-two-recoveries`, `write-path-two-recoveries`; recover/verify also in `conditional-two-recoveries-split-verify` |
| I7 | When a recovery completes, no passkey remains that existed, or whose add had passed verifyCookie, when its delete-all committed | the `write-path-*` variants that check it, `conditional-writes-block-signin`, `versioned-sweep-create-version`, `versioned-sweep-conditional-writes` and its `-stale` form, `conditional-two-recoveries`, `conditional-delete-recovery`, and the `drop-*` variants not listed as violated | `unconditional-recovery`, `conditional-writes`, `versioned-sweep`, `drop-add-session-recovery`, `drop-sweep-version-verify-count` |
| I8, recover3 | Once a replacement of the words commits, no recover3 accepts the replaced words, and none whose proof checked them writes | — | every variant that checks it |
| I8, confirm | Once a replacement commits, no confirm of a recovery whose recover3 accepted the replaced words deletes a passkey or writes | — | `write-path-recovery`, `write-path-two-recoveries`, `conditional-two-recoveries`, `versioned-sweep-conditional-writes` |
| I8, recover/verify | Once a replacement commits, no recover/verify of a recovery whose recover3 accepted the replaced words writes | the `write-path-*` variants that check it, `conditional-writes-block-signin`, `versioned-sweep-conditional-writes` and its `-stale` form, `conditional-two-recoveries`, `conditional-delete-recovery`, and the `drop-*` variants that check it | `unconditional-recovery`, `unconditional-two-recoveries`, `versioned-sweep`, `versioned-sweep-create-version`, `conditional-writes`, `conditional-two-recoveries-split-verify` |
| I12, I17 | authCount and the passkey version only increase; a write that changes lastCredentialId increases authCount | every variant that checks them, except the two below | `drop-delete-other-session` and its recovery form |
| S-B1, S-B2 | A confirm or recover challenge is consumed only by a request whose Users read found the record unwritten since the challenge was stored | every variant that runs recovery | — |
| S-B3 | A recovery does not complete once a later recover3 has been accepted | — | `unconditional-two-recoveries`, `conditional-two-recoveries`, `write-path-two-recoveries`, see below |
| witnesses | logout done; user deleted; a passkey deleted with the session ended; a passkey deleted with the session kept; sign-in token verified; recovery done; done with new words; done after a partial confirm; recovered token verified; a cookie issued for an already deleted passkey; a passkey added; an add retried after the version moved; an add refused after authCount moved; a passkey delete retried after the version moved; a passkey delete refused after authCount moved; a delete-all retried; a recover/verify create retried after the version moved; both recoveries done; a confirm or recover challenge consumed after a write that followed the request's Users read | — | all, as expected |

The user-delete revocation property is structural in this encoding, since a consistent read of
a deleted record fails, so it is covered by its witness only.

**The I7 counterexample (`unconditional-recovery`).** An add-passkey request is authorized while
the attacker's session is live. recover3 runs. Confirm consumes its challenge and queries the
passkeys. The add request's create lands. Confirm deletes the queried set, clears the session
and stores the recover challenge, and recover/verify completes with two passkeys: the one it
created and the one added. The added passkey was never in the queried set, and the create is
not conditioned on the session that authorized it.

**The I8 counterexample for recover/verify (`unconditional-recovery`).** A replace-words request is
authorized at the start and writes its key after recover/verify has consumed the recover
challenge, so the recovery completes with the replacement's words. The write is not conditioned
on the session that authorized it.

**The I1 counterexample (`unconditional-session`).** An add-passkey request and a delete of
c0, the only passkey, both verify the same cookie. The delete removes c0 and its consistent count
finds no passkeys. The add's create of c1 lands, and then the delete removes the user, which
leaves c1 with no user. Neither the create nor the user delete is conditioned on the other.

**S-B3.** The later recover3 has passed its proof check but not yet written while the earlier
recovery completes. Its write then ends the completed recovery's session. The property stays in
the block to record this. I6 is the property to check instead, since it orders a recovery's
writes after committed recover3 writes rather than accepted proofs.

**The I6 counterexamples (`conditional-two-recoveries`).** Recover3 A writes and stores its
confirm challenge, and A's confirm makes its router read. Recover3 B then writes. A's confirm
consumes its challenge, whose binding matches the router read, reads authCount after B's write,
and deletes the passkeys after B's recover3 committed (I6 for confirm). Its session-clearing write
is conditioned on that later read, so it commits, and it binds A's recover challenge to the
authCount it wrote. A's recover/verify then consumes that challenge and its transaction's
conditions hold, so A's recovery completes after B's recover3 committed (I6 for recover/verify).
The I6 counterexample for recover/verify in `conditional-two-recoveries-split-verify` is the same.
`write-path-two-recoveries` reaches the same states as `conditional-two-recoveries`, so its
counterexamples are these. Its only handler on the write path is replace words, whose condition on
authCount alone accepts the same writes as a condition on the pair, since every write that changes
lastCredentialId also moves authCount.

**The I8 counterexample for recover/verify (`conditional-two-recoveries-split-verify`).** It
begins as above. B's confirm consumes its own challenge, its delete-all commits with nothing left
to delete, and it stores B's recover challenge. A's recover/verify creates its passkey and starts
its session, and that session replaces the words. B's recover/verify made its router read before
A's session start, consumes B's recover challenge after the replacement, and creates its passkey,
since the split create carries only the version condition. A recovery that accepted the replaced
words completes through a passkey other than the one that replaced them.

**`VERIFY_TX`** closes I8 for recover/verify. Recover/verify's create and session start are one transaction,
conditioned on lastCredentialId being none and authCount being that of the router's read. Every
recover3 write, session-clearing write and session start moves authCount, so one landing after
the read fails the transaction. When the read itself follows a newer delete-all, its authCount
is past the older recovery's challenge binding, and the consume fails. A replace needs a current
session, which only a session start makes. A replace after a waiting recovery's read follows
that session start, so the transaction fails; a replace before the read changes
recoveryPubKey, so the challenge binding fails. The transaction does not close I6 for
recover/verify: in the I6 counterexample, A's own confirm moved authCount past B's recover3
before A's recover/verify read it. S-B1
and S-B2 still hold only for the request's own read: the witnesses show a challenge consumed
after a write that followed that read, which is why each write after a consume needs its own
condition. Recover/verify's transaction carries one. Confirm's writes do not: its batch delete
has no condition and its session write is conditioned on a later read, so a confirm whose router
read preceded a later recover3 or a committed replace still deletes every passkey and ends the
session. I6 and I8 for confirm check that, and both are violated in the server code.

**In `conditional-writes`, I7 still fails** because a sign-in with the passkey about to be
deleted can land between confirm's consume and its query, and that session is current when the
add request writes. The passkeys still exist until confirm's delete, so sign-in is possible in
that gap. I8 for recover/verify fails there too, because recover/verify's session write is a
second write after its create: a sign-in on the new passkey lands between them, its session
replaces the words, and the recovery's session write then commits.

**`versioned-sweep` alone** leaves I7 open because a create authorized earlier lands
unconditionally after the sweep's session-clearing write.

**`versioned-sweep-create-version`** closes I7 with no session condition on any write. A
create that commits before the sweep's session-clearing write moves the version, so that write
fails and the sweep queries again and deletes the new passkey. A create that commits after it
fails its own version condition, and its retry finds the session ended. I8 for recover/verify
stays open there, since the replace write carries no condition.

**The server code** (the `write-path-*` variants) puts logout, add passkey, replace words and
delete passkey on one write path, with recover/verify's single transaction and the read rules of
`verifyCookie`. It holds I1 to I5, I7, I8 for recover/verify, I12 and I17, and violates I6, and I8
for recover3 and confirm, as the next paragraphs show. Every Users write of the four handlers is
conditioned on the cookie's authCount, so a write whose session ended fails. For I1, a
last-passkey delete removes the passkey and the user in one transaction, conditioned on the
version it read before its count. An add that commits after that read moves the version, so the
transaction fails and the delete counts again. An add whose Users write comes after the user
delete fails, since that write requires the item. When an add's or a delete's Users condition
fails and the version is unchanged, authCount moved and the request ends; when the version moved,
the request reads it again. A cookie that a late sign-in issues for the deleted passkey fails
verifyCookie's lookup (I4), so it cannot authorize an add. The separate conditional writes
(`conditional-session`, `versioned-sweep-conditional-writes`, `conditional-two-recoveries`) hold
the same properties except I5 for add passkey and delete passkey, and I1 when a delete races a
recovery (`conditional-delete-recovery`).

The server code's witnesses show each code path is reached: a cookie issued for an already
deleted passkey (a sign-in racing a delete), a committed add, an add retried, an add refused after
authCount moved, a passkey delete retried after the version moved and one refused after authCount
moved, a delete-all retried, and two recoveries completing in turn. The add's retry follows a
missing user in `write-path-session`, and in `write-path-recovery` a sweep that moved the version
and authCount together, after which the add is refused. The add's version condition and the
other-passkey delete's exists condition never decide an outcome within these bounds:
`drop-add-version`, `drop-add-version-recovery` and `drop-delete-other-exists` reach exactly the
states of their server-code variants.

Recover/verify's retry after a moved version is not reached in `write-path-recovery`, its
`-stale` form, or `write-path-two-recoveries`. A passkey add moves the version alone, but it needs
a session started after the recovery's read, which moved authCount. Every other write that moves
the version also moves authCount. Either way the authCount check, at the version read or in the
transaction, ends the request first. Recover/verify's passkey count never ends a request in these
variants: `drop-verify-count` reaches exactly the states of `write-path-recovery`.

**I5 for add passkey (`conditional-session`, `versioned-sweep-conditional-writes`,
`conditional-delete-recovery`).** An add request passes its session check at its version read. A
sign-in or a recover3 then moves authCount, and the create commits, since its only condition is
the version. In the `write-path-*` variants the add's Users write carries the authCount condition,
so the same create fails.

**I5 for delete passkey (`conditional-session`).** A delete of the only passkey ends the session
in its transaction, which writes (none, 1). A sign-in that looked up the passkey before the delete
writes (c0, 2) after it, and the user delete, conditioned only on the user existing, then commits
on a pair the request did not write. The sign-in's cookie is for the deleted passkey, so
verifyCookie refuses it (I4). In the `write-path-*` variants the user delete is part of the
passkey delete's transaction, conditioned on authCount and the version, so a sign-in's write
either comes first and fails the transaction or finds no user.

**`conditional-delete-recovery`** races a delete of c0, the only passkey, with a recovery. Its
transaction deletes c0 and writes (none, 1), and its count finds no passkey. Recover3 writes
(none, 2), confirm finds nothing to delete, and recover/verify creates r1. The user delete,
conditioned only on the user existing, then commits and leaves r1 with no user (I1). Stopped
earlier, the same trace has the user delete commit after recover3 moved authCount (I5 for delete
passkey). In `write-path-delete-recovery` every property holds. The user delete commits in the
delete's own transaction, before any of the recovery's writes or not at all, and a recovery that
starts after it finds no user.

**I8 for recover3 (every variant that checks it).** Recover3 checks its proof against the
words, a replace through a current session commits new words, and recover3's write, conditioned
only on the user existing, ends that session. The confirm challenge it stores binds the replaced
recoveryPubKey, so that recovery goes no further.

**I8 for confirm.** In `write-path-recovery` and `versioned-sweep-conditional-writes`, recover3
writes and confirm makes its router read. A sign-in on c0, which still exists, starts a session,
and that session replaces the words. Confirm consumes its challenge against the router read, reads
authCount after the replacement, and deletes c0. In `write-path-two-recoveries` and
`conditional-two-recoveries`, B's confirm deletes the passkey that A's completed recovery created,
after that passkey's session replaced the words.

**What the `drop-*` variants show.** The authCount conditions of the logout, the replace, the
add and the last-passkey delete are each needed for I5: without one, that write commits after a
sign-in or a recover3 moved authCount. Without the add's, an add authorized before a recovery
reads the version after the recovery completes, and the recovery keeps its passkey (I7). The
last-passkey delete's version and exists conditions are each needed for I1. Without the version
condition, an add that commits between the delete's version read and its transaction leaves its
passkey with no user. Without the exists condition, a delete of a passkey the account does not
have counts the one passkey that remains and deletes the user with it.

The other-passkey delete's Users write sets lastCredentialId and authCount to the cookie's
values, or to none and the cookie's authCount + 1 when the passkey is the session's own. Without
its authCount condition it writes an older pair back. A delete of c1 with a cookie for (c0, 0),
after a sign-in moved authCount to 1, restores (c0, 0): that ended session verifies again (I3)
and authCount moves back (I12). A delete of c0 with the same cookie writes (none, 1), which
changes lastCredentialId and leaves authCount where the sign-in put it (I17). The sign-in's
session has ended, but authCount still matches its cookie, so its logout and replace words pass
their authCount conditions (I5 for logout and replace words). Every Users write's session
condition checks only authCount, which is sound only while every write that changes
lastCredentialId also moves authCount, as I17 states.

The add's version condition and the other-passkey delete's version and exists conditions change
no checked property, because each guards a case the model leaves out. The add's version condition
keeps two concurrent adds within the passkey limit (I11), and the model does not count passkeys
against a limit. The other-passkey delete's version condition makes the second of two concurrent
deletes count again, and the model runs one delete. Its exists condition refuses a delete of a
passkey the account does not have, which changes no checked state while another passkey remains.

Confirm's version condition and recover/verify's passkey count each cover the other for I7. An
add authorized before the recovery fails its authCount condition once recover3 has written. A
sign-in with c0 after recover3, before confirm deletes c0, starts a session whose add is
authorized. Without the version condition, that add lands between confirm's query and its delete
and survives the delete, and the count then ends recover/verify. Without the count, the version
condition makes confirm query again and delete that passkey. With both removed, the recovery
completes and keeps the added passkey (`drop-sweep-version-verify-count`).

Confirm's authCount condition and the rest of recover/verify's conditions change no checked
property. The properties they would hold are I6, and I8 for recover3 and confirm, which the server
code already violates. `drop-verify-lempty` and `drop-verify-version` reach exactly the states of
`write-path-two-recoveries`, so within these bounds those two conditions never fail.

**The `-stale` variants** give every cookie eventually consistent reads. In
`conditional-session-stale` a sign-in checks c0, a delete removes c0 and ends that session, the
sign-in's Users write lands anyway and issues a cookie for c0, and a later request's stale
lookup still finds c0 (I4). When that request is an add and c0 was the only passkey, its
session check passes, since the sign-in's write made that cookie current. The add reads the
version after the delete moved it, so its create lands between the delete's count and its user
delete (I1). In `write-path-session-stale` the stale lookup accepts the same cookie (I4), but I1
holds: the passkey and user deletes are one transaction, so there is no step between them for a
create to land in. In `versioned-sweep-conditional-writes-stale` the same sign-in issues a cookie
for a passkey confirm deleted, and a stale lookup accepts it (I4). With `VERIFY_TX` off, that
sign-in's write lands after recover/verify's router read, and its cookie adds a passkey that the
completed recovery keeps (I7) or replaces the words (I8). With `VERIFY_TX` on, the same write
makes recover/verify's transaction fail its authCount condition, so that recovery does not
complete and both hold. `write-path-recovery-stale` has the same outcomes. `FRESH_CONSISTENT`,
no read older than the cookie's issue, removes the I4 and I1 violations. The server gets that
floor by reading cookies younger than `RECENT_COOKIE_SEC` consistently, so the result rests on
replica lag staying below that window, less the second of `iat` rounding and any instance clock
skew, which the model cannot check.

## Bounds

Each variant has one in-flight instance of each active handler, except two recover3 and two
confirm instances in the two-recoveries variants and two recover/verify instances in all of
those but `unconditional-two-recoveries`. There are four
passkey identities and two word sets. A variant with every handler active is not in the block:
its plain breadth-first search passes one hundred million states, which exceeds the disk a
laptop gives TLC's state queue. Two requests on the same route racing each other are explored
only for recover3, confirm and recover/verify.
