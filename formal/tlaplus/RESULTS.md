# TLA+ results

What each variant of the models in `README.md` proves or finds. **holds** means TLC explored
every reachable state within the variant's bounds and the invariant held in all of them.
**violated** means TLC found a counterexample, and each counterexample was read to confirm it
is the behavior its property names. Witnesses are invariants that are expected to be violated:
their counterexamples show the behavior the proofs are about is reachable. Each variant's
constants and expected outcomes are in the `VARIANTS` block of its model.

All 90 variants pass. The whole run takes 13 to 27 minutes with two TLC workers on a four-core
machine, depending on its load, since the properties a variant lists as holding share one TLC run.
The largest single TLC run reaches 4.4 million distinct states, in
`write-path-two-signins-recovery`, which takes about 120 s on an idle machine and 190 s on a busier
one. The 11 variants of `Registration.tla` reach under 100 states each and take under a
minute together. Apart from the `-stale` variants of `State.tla`,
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
delete, recover3, confirm, recover/verify, link recovery, and one consistent observer per token.
Confirm and recover/verify consume their challenge against the router's Users read, made before
the handler runs. Each variant activates the handlers its properties need. The handler set
`recovery` below is sign-in, add passkey, replace words, recover3, confirm, recover/verify and all
three observers. The handler set `link` is sign-in, replace words, two link recoveries,
recover/verify and all three observers, on an account that starts without words (`LEGACY`).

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
| `write-path-link` | `link` | as `write-path-session`, plus LEGACY | the server code |
| `write-path-link-add` | `link` with add passkey in place of the second link recovery | as `write-path-link` | the server code |
| `write-path-two-signins` | two sign-ins, logout, add, delete, three observers | as `write-path-session` | the server code with two sign-ins at once |
| `write-path-two-signins-replace` | two sign-ins, logout, replace, delete, three observers | as `write-path-session` | the same with replace words in place of add passkey |
| `write-path-two-signins-recovery` | `recovery` with a second sign-in and its observer | as `write-path-session` | the server code with two sign-ins at once during a recovery |
| `write-path-two-replaces-recovery` | `recovery` with a second replace | as `write-path-session` | the server code with two replaces in one session during a recovery |

Each `drop-*` variant is a server-code variant with the conditions in `DROP` removed, one except
in the two `drop-sweep-version-verify-count` variants and in `drop-verify-session-version` and
`drop-verify-session-count`. The `sweep_*` conditions belong to the
delete-all that confirm and link recovery share, so the plain names drop them for confirm and the
`-link` names for link recovery. It lists the properties that hold in the server-code variant,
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
| `drop-add-version-two-adds` | `write-path-two-adds` | as `drop-add-version` | I11 |
| `drop-delete-last-session` | `write-path-session` | the authCount condition of a last-passkey delete's user delete | I5 for delete passkey |
| `drop-delete-last-version` | `write-path-session` | the version condition of that user delete | I1 |
| `drop-delete-last-exists` | `write-path-session` | the exists condition of a last-passkey delete's passkey delete | I1 |
| `drop-delete-other-session` | `write-path-session` | the authCount condition of an other-passkey delete's Users write | I5 for delete passkey |
| `drop-delete-other-version` | `write-path-session` | the version condition of that write | none |
| `drop-delete-other-version-two-deletes` | `write-path-two-deletes` | as `drop-delete-other-version` | AccountKeepsPasskey |
| `drop-delete-flag-two-deletes` | `write-path-two-deletes-flag` | the comparison of `last` with the passkey count | AccountDeleteExpected |
| `drop-delete-other-exists` | `write-path-session` | the exists condition of an other-passkey delete's passkey delete | none |
| `drop-add-session-recovery` | `write-path-recovery` | as `drop-add-session` | I5 for add passkey, I7 |
| `drop-add-version-recovery` | `write-path-recovery` | as `drop-add-version` | none |
| `drop-delete-last-session-recovery` | `write-path-delete-recovery` | as `drop-delete-last-session` | I5 for delete passkey |
| `drop-delete-other-session-recovery` | `write-path-delete-recovery` | as `drop-delete-other-session` | I5 for delete passkey |
| `drop-sweep-version` | `write-path-recovery` | the version condition of confirm's delete-all | none |
| `drop-verify-count` | `write-path-recovery` | recover/verify's passkey count | none |
| `drop-sweep-version-verify-count` | `write-path-recovery` | both of the above | none |
| `drop-sweep-session` | `write-path-two-recoveries` | the authCount condition of confirm's delete-all | I6 for confirm |
| `drop-sweep-key` | `write-path-recovery` | the recoveryPubKey condition of confirm's delete-all | none |
| `drop-recover3-key` | `write-path-recovery` | the recoveryPubKey condition of recover3's write | I8 for recover3 |
| `drop-verify-session` | `write-path-two-recoveries` | the authCount condition of recover/verify's transaction | I6 for recover/verify |
| `drop-verify-version` | `write-path-two-recoveries` | the version condition of that transaction | none |
| `drop-verify-version-recovery` | `write-path-recovery` | as `drop-verify-version` | none |
| `drop-verify-version-delete-recovery` | `write-path-delete-recovery` | as `drop-verify-version` | none |
| `drop-verify-session-version` | `write-path-two-recoveries` | the authCount and version conditions of that transaction | I6 and I8 for recover/verify |
| `drop-verify-session-count` | `write-path-two-recoveries` | its authCount condition and recover/verify's passkey count | I6 and I8 for recover/verify |
| `drop-sweep-session-link` | `write-path-link` | the authCount condition of link recovery's delete-all | I6 for link recovery |
| `drop-sweep-key-link` | `write-path-link` | its recoveryPubKey condition | I9 |
| `drop-sweep-version-link` | `write-path-link-add` | its version condition | I7x |
| `drop-verify-version-link` | `write-path-link-add` | the version condition of recover/verify's transaction | none |
| `drop-sweep-version-verify-count-link` | `write-path-link-add` | that and recover/verify's passkey count | I7 |

| ID | Property | Holds in | Violated in |
|---|---|---|---|
| I1 | A passkey item exists only while its Users item exists | `write-path-session` and its `-stale` form, `write-path-delete-recovery`, `write-path-two-signins` and its `-replace` form, the `write-path-two-deletes` variants, `conditional-session`, and the `drop-*` variants not listed as violated | `unconditional-session`, `conditional-session-stale`, `conditional-delete-recovery`, `drop-delete-last-version`, `drop-delete-last-exists` |
| I2 | At most one cookie matches the Users record's (lastCredentialId, authCount) | every variant that checks it | — |
| I3 | Once the Users record's pair moves away from a cookie's pair, a consistent check never accepts that cookie again | every variant that checks it | — |
| I4 | verifyCookie never accepts a cookie issued for a passkey that was already deleted. Once a confirm has deleted the passkeys, no session on one of them verifies; that part holds by construction, since the observer's lookup requires the session's passkey | every variant that checks it, except the `-stale` variants | `conditional-session-stale`, `versioned-sweep-conditional-writes-stale`, `write-path-session-stale`, `write-path-recovery-stale` |
| I5, logout and replace words | The write commits only while the Users record holds the cookie's pair | `write-path-session` and its `-stale` form, `conditional-session`; logout also in `write-path-two-signins` and its `-replace` form; replace words also in `write-path-recovery`, `write-path-two-recoveries`, `write-path-link` and its add form, `write-path-two-signins-replace`, `write-path-two-signins-recovery` and `write-path-two-replaces-recovery`, `versioned-sweep-conditional-writes`; and the `drop-*` variants not listed as violated | `drop-logout-session`, `drop-replace-session` |
| I5, add passkey | The create commits only while the Users record holds the cookie's pair | `write-path-session` and its `-stale` form, `write-path-recovery`, `write-path-delete-recovery`, `write-path-two-signins` and its `-recovery` form, `write-path-two-replaces-recovery`, and the `drop-*` variants not listed as violated | `conditional-session`, `versioned-sweep-conditional-writes`, `conditional-delete-recovery`, `drop-add-session` and its recovery form |
| I5, delete passkey | The passkey delete and the user delete commit only while the Users record holds the cookie's pair, or the pair the request's own transaction wrote | `write-path-session` and its `-stale` form, `write-path-delete-recovery`, `write-path-two-signins` and its `-replace` form, and the `drop-*` variants not listed as violated | `conditional-session`, `conditional-delete-recovery`, `drop-delete-last-session` and `drop-delete-other-session` and their recovery forms |
| I6, confirm and recover/verify | A recovery's writes after its recover3 or link request commit only while no later recover3 or link request has committed | `write-path-two-recoveries`, `write-path-link` and its add form, and the `drop-*` variants not listed as violated | `conditional-two-recoveries`; recover/verify also in `conditional-two-recoveries-split-verify`; confirm in `drop-sweep-session`; recover/verify in `drop-verify-session`, `drop-verify-session-version` and `drop-verify-session-count` |
| I6, link recovery | A link request's delete-all commits only while no recover3 or link request has committed since its read | `write-path-link` and its add form, and the `drop-*` variants not listed as violated | `drop-sweep-session-link` |
| I7 | When a recovery completes, no passkey remains that existed, or whose add had passed verifyCookie, when its delete-all committed | the `write-path-*` variants that check it, `conditional-writes-block-signin`, `versioned-sweep-create-version`, `versioned-sweep-conditional-writes` and its `-stale` form, `conditional-two-recoveries`, `conditional-delete-recovery`, and the `drop-*` variants not listed as violated | `unconditional-recovery`, `conditional-writes`, `versioned-sweep`, `drop-add-session-recovery`, `drop-sweep-version-verify-count-link` |
| I7x | Once a delete-all commits, no passkey remains that existed, or whose add had passed verifyCookie, when it committed: API.md's "deletes all existing passkeys", without waiting for the recovery to complete | `write-path-recovery`, `write-path-two-recoveries`, `write-path-delete-recovery`, `write-path-two-deletes-recovery`, `write-path-link-add`, `drop-sweep-version` | `drop-sweep-version-link` |
| AccountKeepsPasskey | A Users item without passkeys exists only after a delete-all | the `write-path-two-deletes` variants | `drop-delete-other-version-two-deletes` |
| AccountDeleteExpected | A delete passkey request deletes the account only when it sent `last=true` | `write-path-two-deletes-flag` | `drop-delete-flag-two-deletes` |
| I8, recover3 | Once a replacement of the words commits, no recover3 accepts the replaced words, and none whose proof checked them writes | the `write-path-*` variants that check it, and the `drop-*` variants not listed as violated | every variant without `WRITE_PATH` that checks it, `drop-recover3-key` |
| I8, confirm | Once a replacement commits, no confirm of a recovery whose recover3 accepted the replaced words deletes a passkey or writes | the `write-path-*` variants that check it, and the `drop-*` variants that check it | `conditional-two-recoveries`, `versioned-sweep-conditional-writes` |
| I8, recover/verify | Once a replacement commits, no recover/verify of a recovery whose recover3 accepted the replaced words writes | the `write-path-*` variants that check it, `conditional-writes-block-signin`, `versioned-sweep-conditional-writes` and its `-stale` form, `conditional-two-recoveries`, `conditional-delete-recovery`, and the `drop-*` variants not listed as violated | `unconditional-recovery`, `unconditional-two-recoveries`, `versioned-sweep`, `versioned-sweep-create-version`, `conditional-writes`, `conditional-two-recoveries-split-verify`, `drop-verify-session-version`, `drop-verify-session-count` |
| I9 | No link request's delete-all commits once recoveryPubKey is set | `write-path-link` and its add form, and the `drop-*` variants not listed as violated | `drop-sweep-key-link` |
| I11 | An account never has more passkeys than the limit | `write-path-two-adds` | `drop-add-version-two-adds` |
| I12, I17 | authCount and the passkey version only increase; a write that changes lastCredentialId increases authCount | every variant that checks them | — |
| S-B1, S-B2 | A confirm or recover challenge is consumed only by a request whose Users read found the record unwritten since the challenge was stored | every variant that runs recovery | — |
| S-B3 | A recovery does not complete once a later recover3 has been accepted | — | `unconditional-two-recoveries`, `conditional-two-recoveries`, `write-path-two-recoveries`, see below |
| witnesses | logout done; user deleted; a passkey deleted with the session ended; a passkey deleted with the session kept; sign-in token verified; recovery done; done with new words; done after a partial confirm; recovered token verified; a cookie issued for an already deleted passkey; a passkey added; an add retried after the version moved; an add refused after authCount moved; a passkey delete retried after the version moved; a passkey delete refused after authCount moved; a delete-all retried; a confirm's delete-all refused; a recover3 refused after a replacement; a recover/verify create retried after the version moved; a recover/verify create refused; a link recovery done; a link recovery refused; both recoveries done; a confirm or recover challenge consumed after a write that followed the request's Users read; both sign-ins done; a sign-in's cookie issued after the other sign-in's Users write; the second sign-in's token verified; a replace that overwrote the other replace's words without reading them | the recover/verify retry in `write-path-recovery`, `write-path-link-add`, `write-path-two-signins-recovery` and `write-path-two-replaces-recovery`, see below | all others, as expected |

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
In `write-path-two-recoveries`, A's confirm conditions its delete-all on the authCount of its router
read, so after B's recover3 the transaction fails with the version unchanged and the request ends.
`drop-sweep-session` removes that condition and gives the I6 counterexample for confirm above.
Recover/verify's transaction is likewise conditioned on its router read's authCount, and
`drop-verify-session` gives the counterexample for recover/verify: A's recover/verify consumes its
challenge, B's recover3 writes, and A's transaction commits.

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
condition. Recover/verify's transaction carries one. Without `WRITE_PATH`, confirm's writes do
not: its batch delete has no condition and its session write is conditioned on a later read, so a
confirm whose router read preceded a later recover3 or a committed replace still deletes every
passkey and ends the session. I6 and I8 for confirm check that, and both are violated in
`conditional-two-recoveries`. In the server code, confirm's delete-all is one transaction
conditioned on the router read's authCount and recoveryPubKey, and both hold.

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

**The server code** (the `write-path-*` variants) puts logout, add passkey, replace words, delete
passkey and the four recovery handlers on one write path, with the read rules of `verifyCookie`. It
holds I1 to I9, I12 and I17. Every Users write of the four session handlers is conditioned on the
cookie's authCount, so a write whose session ended fails. Recover3's write is conditioned on the
recoveryPubKey it read, so after a replacement it fails (I8). Confirm's and link recovery's
delete-all and recover/verify's transaction are conditioned on the authCount of the request's own
read, so a later recover3, link request or sign-in makes them fail (I6), and the delete-all also on
recoveryPubKey, so a replacement or a move to words makes it fail (I8, I9). For I1, a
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
moved, a delete-all retried, and two recoveries completing in turn. For the recovery handlers they
show a confirm's delete-all refused after a sign-in or a later recover3, a recover3 refused after a
replacement,
a recover/verify refused after a later recover3, and a link recovery refused after a sign-in
between its read and its delete-all, the case the harness's X5 runs on the handler. A delete-all
retries after a second link request or an add moved the version. The add's retry follows a
missing user in `write-path-session`, and in `write-path-recovery` a sweep that moved the version
and authCount together, after which the add is refused. The add's version condition and the
other-passkey delete's exists condition never decide an outcome within these bounds:
`drop-add-version`, `drop-add-version-recovery` and `drop-delete-other-exists` reach exactly the
states of their server-code variants.

Recover/verify's retry after a moved version is not reached in `write-path-recovery`,
`write-path-link-add`, `write-path-two-signins-recovery` or `write-path-two-replaces-recovery`,
which check that, and is reached in
`write-path-two-recoveries` and `write-path-recovery-stale`. In neither of those does the version
move alone:
- **`write-path-two-recoveries`.** A later recovery's delete-all moves the version and authCount
  together, between an older recover/verify's version read and its transaction. That transaction
  fails, and the moved version sends the request back to the read. The next transaction fails on
  authCount with the version unchanged, which ends the request.
- **`write-path-recovery-stale`.** A sign-in in flight issues a cookie for a passkey that confirm
  deleted, and its Users write moves authCount. A stale lookup accepts that cookie, and its add
  moves the version. Recover/verify's transaction fails and the request goes back to the read,
  where its count finds the added passkey and ends it.

A passkey add moves the version alone, but it needs a session started after the recovery's read,
which moved authCount. Every other write that moves the version also moves authCount. So the
version condition never fails while the authCount condition holds, and a request that goes back
cannot commit, because authCount has moved. Recover/verify's passkey count never ends a request in
`write-path-recovery`: `drop-verify-count` reaches exactly its states.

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

**I8 for recover3 (every variant without `WRITE_PATH` that checks it, and `drop-recover3-key`).**
Recover3 checks its proof against the words, a replace through a current session commits new
words, and recover3's write, conditioned only on the user existing, ends that session. The confirm
challenge it stores binds the replaced recoveryPubKey, so that recovery goes no further. In the
server code the write is conditioned on the recoveryPubKey recover3 read, so it fails.

**I8 for confirm.** In `versioned-sweep-conditional-writes`, recover3 writes and confirm makes its
router read. A sign-in on c0, which still exists, starts a session, and that session replaces the
words. Confirm consumes its challenge against the router read, reads authCount after the
replacement, and deletes c0. In `conditional-two-recoveries`, B's confirm deletes the passkey that
A's completed recovery created, after that passkey's session replaced the words. In the server code
the sign-in moves authCount past the router read's, so the delete-all fails.

**Link recovery (`write-path-link`).** A link request reads the account consistently and requires
no recoveryPubKey, then runs confirm's delete-all, conditioned on the authCount and the absent
recoveryPubKey of that read. Without the authCount condition (`drop-sweep-session-link`), two link
requests read the same account and both delete-alls commit, the second after the first (I6).
Without the recoveryPubKey condition (`drop-sweep-key-link`), a replace sets words between the read
and the delete-all, which then commits (I9); the recover challenge it stores binds no words, so its
consume fails. A sign-in between the read and the delete-all moves authCount, so the delete-all
fails; this is the harness's X5. A sign-in that looked up c0 before the delete-all and writes after
it still issues a cookie for the deleted passkey, which verifyCookie refuses (I4), and makes the
recovery's recover/verify fail. That is accepted; see sign-in without a transaction below.

**What the `drop-*` variants show.** The authCount conditions of the logout, the replace, the
add and the last-passkey delete are each needed for I5: without one, that write commits after a
sign-in or a recover3 moved authCount. Without the add's, an add authorized before a recovery
reads the version after the recovery completes, and the recovery keeps its passkey (I7). The
last-passkey delete's version and exists conditions are each needed for I1. Without the version
condition, an add that commits between the delete's version read and its transaction leaves its
passkey with no user. Without the exists condition, a delete of a passkey the account does not
have counts the one passkey that remains and deletes the user with it.

The other-passkey delete's Users write bumps the version and, when the passkey is the session's
own, ends the session with lastCredentialId none and authCount + 1. Without its authCount
condition, a delete through a cookie for (c0, 0) commits after a sign-in or a recover3 moved
authCount, and ends the newer session when it deletes c0 (I5 for delete passkey). Every Users
write's session condition checks only authCount, which is sound only while every write that
changes lastCredentialId also moves authCount, as I17 states; the session update functions that
every such write uses keep it.

The add's version condition makes the second of two concurrent adds count again. With one add it
changes nothing; with two and a limit of two (`drop-add-version-two-adds`), both count one passkey,
both commit, and the account has three (I11). The other-passkey delete's exists condition changes
no checked property: it refuses a delete of a passkey the account does not have, which changes no
checked state while another passkey remains. The other-passkey delete's version condition makes
the second of two concurrent deletes count again. With one delete it changes nothing; with two
(`drop-delete-other-version-two-deletes`), both requests list two passkeys, both commit, and the
account is left with none (AccountKeepsPasskey).

For confirm, the delete-all's version condition and recover/verify's passkey count never fail:
`drop-sweep-version`, `drop-verify-count` and `drop-sweep-version-verify-count` reach exactly the
states of `write-path-recovery`. An add between confirm's query and its delete-all needs a session
current at that moment, and any session that could authorize one started after the router read,
which moved authCount, so the delete-all fails on authCount first. For link recovery, whose read
precedes any change to the session, the two cover each other for I7. An add through the session
the link request found lands between its query and its delete-all. Without the version condition
(`drop-sweep-version-link`), the added passkey survives the delete-all, and the count then ends
recover/verify; the passkey can still sign in until the owner recovers again, which I7x catches.
Without the count, the version condition makes the delete-all query again and delete that
passkey. With both removed, the recovery completes and keeps the added passkey
(`drop-sweep-version-verify-count-link`).

Confirm's and link recovery's authCount conditions are each needed for I6, recover/verify's
authCount condition for I6, recover3's recoveryPubKey condition for I8, and link recovery's
recoveryPubKey condition for I9. Confirm's recoveryPubKey condition changes nothing, as the plan
expects: after recover3 no session exists, so a replacement needs a sign-in, which moves authCount,
and `drop-sweep-key` reaches exactly the states of `write-path-recovery`. Recover/verify's version
condition decides no outcome either. It fails only together with the authCount condition, since
nothing changes the passkeys during a recovery without moving authCount. `drop-verify-version`
reaches exactly the states of `write-path-two-recoveries`. With add passkey, sign-in and delete
passkey running, `drop-verify-version-recovery`, `drop-verify-version-delete-recovery` and
`drop-verify-version-link` reach exactly the states of `write-path-recovery`,
`write-path-delete-recovery` and `write-path-link-add`.

The version condition and the count together are a second guard of I8, behind recover/verify's
authCount condition. Without the authCount condition alone (`drop-verify-session`), an older
recovery completes after a later recover3, which violates I6, but I8 holds. When both recoveries
reach recover/verify, the first to commit moves the version and creates a passkey. The second then
fails its version condition and goes back to its count, or it read the version after that commit,
and either way its count ends it. Without the authCount condition and one of the two, the second
commits as well. In `drop-verify-session-version` both requests read the version and count before
either commits. In `drop-verify-session-count` the second reads the version after the first
commit. In both, the first recovery's session replaces the words before the second commits, so a
recovery whose recover3 accepted the replaced words writes (I8), and the account keeps both
recoveries' passkeys.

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
complete and both hold. `write-path-recovery-stale` has the same outcomes, except that I8 for
recover3 holds there. `FRESH_CONSISTENT`,
no read older than the cookie's issue, removes the I4 and I1 violations. The server gets that
floor by reading cookies younger than `RECENT_COOKIE_SEC` consistently, so the result rests on
replica lag staying below that window, less the second of `iat` rounding and any instance clock
skew, which the model cannot check.

**Two sign-ins at once (the `write-path-two-signins` variants).** With all five session
handlers, two sign-ins pass 9.4 million states without finishing in 600 s, so the `-replace` form
runs replace words in place of add passkey; replace words writes only recoveryPubKey, which no
session handler reads. Every server-code property holds. Each cookie carries the authCount its own
sign-in wrote, so at most one matches (I2), and a cookie issued after the other sign-in's write is
already ended (I3), as the overlap witness shows.

**Two replaces in one session (`write-path-two-replaces-recovery`).** Both commit and the last one
wins, since the write is conditioned on the session, not the words. Once the second commits,
recover3 refuses the first one's words (I8), so words a user kept from its response no longer work.

**Two deletes in one session (`write-path-two-deletes` and its recovery form).** Every
server-code property holds. When one delete of two passkeys commits between the other's reads
and its transaction, the other retries, finds one passkey, and deletes the account with it: the
outcome of the two deletes in turn, although neither request was sent as the last. With `last`
(`write-path-two-deletes-flag`), that retry's count differs from the request's `last=false`, so it
ends with no write and the account stays (AccountDeleteExpected).

**Sign-in without a transaction (accepted).** Sign-in's two writes carry no conditions, and
witnesses keep the effects visible:
- In `write-path-session`, a sign-in's Users write lands after another session deleted its
  passkey. It ends that session, and verifyCookie refuses its cookie (I4). This costs
  availability only.
- A sign-in after confirm's or recover/verify's router read makes that request fail
  (`write-path-recovery`, `write-path-link`). The recovery can be started again.

### No-PRF → PRF upgrade (the `upgrade` variants)

The upgrade's verify request is one handler. Its `verifyCookie` read must find a no-PRF account
with words. It then reads the passkey version and the passkey list, and makes the switch: one
transaction that creates the new passkey with its passkey userCredEnc, deletes the listed passkeys,
and writes `prf`, a userCredEnc under the words as the cookie's read found them, L as the new
passkey and N + 1. It is conditioned on the cookie's N, on P as read and on the version. A failed
condition with the version unchanged ends the request, and a moved version retries from the version
read. The upgrade's own words replacement, the flow's first call, is the replace words handler.

The Users record gains `prf` and E, the key its userCredEnc is under: the words of P on a PRF
account, KMS on a no-PRF one. In these variants the account starts no-PRF, as a legacy account
does, and every other variant starts PRF. Add passkey and recover/verify create a passkey without
a passkey userCredEnc when their read found a no-PRF account. Replace words also stores a
userCredEnc under the new words when its cookie's read found a PRF account. The upgrade's cookie
read is a plain `verifyCookie` read, without the consistent read the server makes on that route,
so no result rests on that read. The ProVerif models rely on I14 and I15 (`../README.md`), so a
change that affects either needs both models run.

| Variant | Handlers | What it models |
|---|---|---|
| `write-path-upgrade-session` | sign-in, logout, add, upgrade, three observers | the switch against the session handlers |
| `write-path-upgrade-session-stale` | as above | the same with every cookie's reads eventually consistent |
| `write-path-upgrade-words` | sign-in, replace, delete, upgrade, three observers | the switch against a words replacement and the last passkey's delete |
| `write-path-upgrade-words-stale` | as above | the same with every cookie's reads eventually consistent |
| `write-path-upgrade-delete` | sign-in, add, delete, upgrade, three observers | the switch against the delete of another passkey or of the session's passkey |
| `write-path-upgrade-recovery` | replace, recover3, confirm, recover/verify, upgrade, three observers | the switch against a recovery |
| `write-path-two-upgrades` | sign-in, add, two upgrades, four observers | two upgrades at once |

All seven run with the server-code switches. Sign-in, logout, add, replace and delete together
with the upgrade pass 7.6 million states without finishing in 22 minutes, so replace runs in the
`-words` variant, and delete runs there and in `-delete`. In `-words` the account has one passkey,
so every delete is the last passkey's; `-delete` adds a passkey first.

| Property | Holds in | Violated in |
|---|---|---|
| I14: on a PRF account, userCredEnc is under the words of P | the seven variants above, and the `drop-*` variants below not listed as violated | `drop-upgrade-key`, `drop-replace-session-upgrade` |
| I15: no write turns a PRF account into a no-PRF one | the seven variants above | — |
| I19: every passkey of a PRF account has a passkey userCredEnc | the seven variants above, and the `drop-*` variants below not listed as violated | `drop-upgrade-version`, `drop-add-session-upgrade` |
| I5 for the upgrade: the switch commits only while N equals the cookie's | the seven variants above, and the `drop-*` variants below not listed as violated | `drop-upgrade-session` |
| RecoveryModeAgrees: recover/verify's read finds the `prf` that recover3's response gave | `write-path-upgrade-recovery` | `drop-recover3-prf-upgrade` |
| NoPrfReplySessionRefused: a sign-in whose response said `prf: false` after a switch committed never starts a session that verifyCookie accepts | `write-path-upgrade-session`, `write-path-upgrade-delete` | `write-path-upgrade-session-stale`, `write-path-upgrade-words-stale` |
| the existing server-code properties each variant lists | all seven | I4 in both `-stale` variants |

| Variant | Condition removed | Violated without it |
|---|---|---|
| `drop-upgrade-session` | the switch's N condition | I5 for the upgrade |
| `drop-upgrade-version` | the switch's version condition | I19 |
| `drop-upgrade-key` | the switch's P condition | I14 |
| `drop-add-session-upgrade` | the N condition of add passkey's Users write | I19 |
| `drop-replace-session-upgrade` | the replace write's N condition | I14 |
| `drop-recover3-prf-upgrade` | the `prf` condition of recover3's write | RecoveryModeAgrees |

**The counterexamples.**
- **N (`drop-upgrade-session`):** a sign-in moves N, which ends the session. The upgrade's stale
  cookie read still matches the old cookie, and the switch commits on the ended session.
- **Version (`drop-upgrade-version`):** an add passkey request whose read found a no-PRF account
  creates c1 after the upgrade's passkey query. The switch deletes only the queried c0, which
  leaves c1 without a passkey userCredEnc on a PRF account.
- **P (`drop-upgrade-key`):** replace words commits w1 while the account is no-PRF. The upgrade's
  cookie read is older and finds w0, and the switch stores a userCredEnc under w0 while P is w1.
- **Add's N (`drop-add-session-upgrade`):** add passkey verifies the old cookie before the switch,
  so its read finds a no-PRF account and it sends no passkey userCredEnc. It reads the version after
  the switch and creates c1 on the PRF account. With the condition, the switch's N ends that
  request.
- **Replace's N (`drop-replace-session-upgrade`):** replace words verifies the old cookie before the
  switch, so its read finds a no-PRF account and it sends no recovery ciphertext. It commits after
  the switch and moves P to w1, leaving userCredEnc under w0. With the condition, the switch's N
  ends that request.
- **recover3's `prf` (`drop-recover3-prf-upgrade`):** recover3 reads a no-PRF account. The
  switch commits, with P unchanged, so recover3's write, conditioned on P alone, commits too. Its
  response says `prf: false` from the read, confirm deletes every passkey, and recover/verify reads
  a PRF account.
- **No fresh-read floor (`write-path-upgrade-session-stale`, `write-path-upgrade-words-stale`):**
  the sign-in trace below, followed by a logout or a words replacement whose stale passkey lookup
  finds the deleted c0 and accepts the sign-in's cookie. It is the same violation as I4 in
  `write-path-session-stale`, and `FRESH_CONSISTENT` removes both. I14, I15 and I19 hold without it.
  Only `-words-stale` changes P, so it is the one that checks I14 against a stale read of P.

**A sign-in across the switch.** A sign-in reads its passkey c0 and a no-PRF account, and patches
c0's `lastLogin`. The switch deletes c0, and the sign-in's session write lands after it, so its
response says `prf: false` on a PRF account. Its cookie is for a deleted passkey, which
verifyCookie refuses (I4), so the session is never usable. The model reads the passkey and the
account in one step. The server makes two consistent reads, the passkey first. A lookup that finds
the switch's passkey is therefore followed by a read that finds `prf: true`, so only a passkey the
switch deletes gets a `prf: false` response. When the switch lands between the two reads, the
response step fails, since the passkey has no passkey userCredEnc.

**Other orders the witnesses show.**
- A switch that commits. Its cookie verifies, and replace words with that cookie stores the new
  words with a userCredEnc under them.
- A switch refused after a sign-in or a words replacement, and retried after an add moved the
  version or after the last passkey's delete removed the user, where the retry ends.
- In `-delete`, a switch retried after the delete of another passkey moved the version, which then
  commits, and a switch refused on N after the delete of the session's passkey ended the session.
- A switch between recover3's read and its write. recover3's write fails on `prf`, which ends the
  request and leaves the switch's session in place (`NoRecover3PrfRefused`). No recover3 write
  commits across a switch (`NoSwitchInsideRecover3` holds). A recover3 that reads after the switch
  recovers in PRF mode, with its passkey holding a passkey userCredEnc. Once recover3 has written,
  no cookie matches the record, so no switch lands later in a recovery.
- A second upgrade whose stale cookie read finds the account no-PRF after the first switch. Its
  transaction fails on N, which the first switch moved.

## Registration model (`Registration.tla`)

One account as reg/options leaves it, and two reg/verify requests that answer its one reg
challenge, each with its own passkey and values. A request may stop before any command after its
first read. Once both requests have ended, one step stands for DynamoDB TTL and the users cleanse:
it deletes the Users item when it still has expiresAt or is unverified.

| Variant | Switches | What it models |
|---|---|---|
| `two-writes` | STOP | the first-passkey transaction, then a second Users write that makes the account verified |
| `two-writes-no-stop` | — | the same when no request stops |
| `one-transaction` | ONE_TX, STOP | the server code: one transaction creates the passkey and makes the account verified |

Each `drop-*` variant is `one-transaction` with the conditions in `DROP` removed.

| Variant | Conditions removed | Violated without them |
|---|---|---|
| `drop-session` | the authCount condition of the first-passkey transaction | none |
| `drop-version` | its version condition | none |
| `drop-count` | the passkey count before it | none |
| `drop-challenge` | the challenge's single use | none |
| `drop-challenge-session` | the single use and the authCount condition | none |
| `drop-challenge-version-count` | the single use, the version condition and the count | none |
| `drop-challenge-session-version` | the single use and the authCount and version conditions | I13 |
| `drop-challenge-session-count` | the single use, the authCount condition and the count | I13 |

| ID | Property | Holds in | Violated in |
|---|---|---|---|
| I1 | A passkey item exists only while its Users item exists | every variant but `two-writes` | `two-writes` |
| I13 | The account gets exactly one passkey, and its registration values are stored once | every variant but the two at right | `drop-challenge-session-version`, `drop-challenge-session-count` |
| I18 | Only a verified account has a passkey | `one-transaction` and every `drop-*` variant | `two-writes`, `two-writes-no-stop` |
| witnesses | registration done; the account deleted; the transaction refused; the transaction retried | see below | registration done in all, as expected |

**The I1 counterexample (`two-writes`).** One request stops before it consumes the challenge. The
other consumes it and commits the transaction: its passkey exists and its session has started,
while the account is still unverified with expiresAt set. That request stops before its second
Users write. Expiry deletes the Users item, and the passkey remains. I18 is violated at the state
between the two writes, in `two-writes-no-stop` as well. I1 holds there: with no stop the second
write always follows, so the account is never deleted.

**`one-transaction`.** A request that stops before the transaction leaves no passkey, and the
transaction leaves a verified account without expiresAt, which expiry never deletes. The account
is deleted only when no request reached the transaction, as when both stop before consuming the
challenge.

**The challenge is the first guard of I13.** While it is single-use, only one request passes the
consume, so the transaction is never refused or retried, and the count never ends a request:
`drop-session`, `drop-version` and `drop-count` each reach exactly the states of
`one-transaction`. Without the single use, both requests reach the transaction, and I13 holds
while either the authCount condition remains, or the version condition and the count together:
- **The authCount condition** (`drop-challenge-version-count`). The first transaction moves
  authCount, so the second fails. It is refused when the request read the version after the first
  transaction, and otherwise it goes back to the version read and is refused on the next attempt.
- **The version condition and the count** (`drop-challenge-session`). A second request that read
  the version before the first transaction fails the version condition and goes back, and its
  count then finds the passkey. One that read the version after it is ended by its count.
- **Neither** (`drop-challenge-session-version`, `drop-challenge-session-count`). Without the
  authCount and version conditions, a second request that counted before the first transaction
  commits its own. Without the authCount condition and the count, one that read the version after
  the first transaction does. Either way the account has two passkeys, and the second request's
  values replace the first's.

In the server these conditions are reached only by a write that no request makes, since the
challenge ends the second request first. The retry is reached in `drop-challenge`, where the
second request's transaction fails on both conditions, and its count ends it after the new read.

## Bounds

Each variant has one in-flight instance of each active handler, except two recover3 and two
confirm instances in the two-recoveries variants, two recover/verify instances in all of
those but `unconditional-two-recoveries`, two link recoveries in `write-path-link` and its
`drop-*` forms, two sign-ins in the `write-path-two-signins` variants, two replaces in
`write-path-two-replaces-recovery`, two deletes in the `two-deletes` variants and two upgrades in
`write-path-two-upgrades`. There are seven passkey identities and three word sets. A variant with
every handler active is not in the block: its plain breadth-first search passes one hundred
million states, which exceeds the disk a laptop gives TLC's state queue. Two requests on the same
route racing each other are explored only for sign-in, replace words, delete passkey, recover3,
confirm, recover/verify, link recovery and the PRF upgrade, and for reg/verify in
`Registration.tla`, which has one account, one reg challenge and two requests.
