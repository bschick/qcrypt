# TLA+ models of the server's state

These are models of what the API server in `apps/server` does to its DynamoDB tables, one step
per database operation, checked with [TLC](https://lamport.azurewebsites.net/tla/tools.html),
the TLA+ model checker. They answer questions the ProVerif models in `../proverif` cannot:
what happens when two requests interleave at the database, including with eventually
consistent reads. They have no attacker model and no cryptography; the ProVerif models keep
those. `../README.md` says where a property belongs, and lists the properties here that the
ProVerif models rely on.

## Running

```bash
# One time: any Java 11 or later runtime
sudo apt install -y openjdk-21-jre-headless      # Ubuntu
brew install openjdk                             # macOS

pnpm verify:tlaplus                              # every variant; non-zero exit on any mismatch
node formal/tlaplus/run.mjs state/conditional    # only variants whose "model/name" contains the filter
node formal/tlaplus/run.mjs --print revoke       # show actual outcomes as VARIANTS lines
```

The runner uses `$JAVA` if set, then `$JAVA_HOME/bin/java`, then `java` on `PATH`. On its first
run it downloads `tla2tools.jar` 1.7.4 into `$XDG_CACHE_HOME/qcrypt/`, by default
`~/.cache/qcrypt/`, or it uses the jar `QC_TLC_JAR` points at, and it checks the jar's SHA-256
on every run. The GitHub release tagged v1.8.0 is a nightly whose jar changes daily, so the pin
stays on the fixed release. `QC_TLC_TIMEOUT` sets the timeout for each TLC run in seconds; the
default is 600. `QC_TLC_WORKERS` sets TLC's worker threads; the default is half the CPU count.
`QC_TLC_HEAP` sets the JVM heap; the default is `2g`. Translated modules, the TLC configuration
and the full output of every run, including counterexample traces, go to `dist/tlaplus/`.

`verify:tlaplus` is not part of any aggregate build or test script, because it needs Java. Run
it after any change to a handler's sequence of database operations, or to a model.

## Layout

| File | Contents |
|---|---|
| `Revoke.tla` | Sign-in racing a passkey deletion, and which routes must look up the session's passkey; its delete has no session condition unless `TX` is set |
| `State.tla` | Sign-in, logout, add passkey, replace words, delete passkey, user delete, recover3, confirm, recover/verify and link recovery; switches select write disciplines (the server's one write path, separate conditional writes, sign-in refused during a recovery, a versioned passkey sweep, a versioned create, recover/verify's create and session start in one transaction) and how `verifyCookie` reads (eventually consistent lookups, consistent reads for young cookies). The `write-path-*` variants model the server code, and the `drop-*` variants the server code without one of its conditions |
| `Registration.tla` | Two reg/verify requests that answer one challenge, a stop before any command, then DynamoDB TTL and the users cleanse; switches select whether the first-passkey transaction also makes the account verified, whether a request may stop, and the conditions removed |
| `run.mjs` | Translates each model's PlusCal, runs TLC for each variant, once for the properties listed as holding and once for each other property, and checks the outcomes |
| `RESULTS.md` | Each variant's outcomes and what each counterexample shows |

Each model ends with a `VARIANTS` block: one line per variant with the constants that select
it and the expected outcome of each property, `holds` or `violated`. A `DEFAULTS` line gives
the constants every variant starts from. The runner writes one TLC configuration per run, so
the block is the whole specification of a run. The properties listed as holding share one run,
since each would explore the whole state space. When that run finds a violation, the runner
checks each of them again alone, so every outcome is reported.

## How the models are built

- The models are PlusCal, with one label per DynamoDB operation, so every interleaving of
  operations across handlers is explored. The committed file holds the PlusCal only; the runner
  translates a copy under `dist/tlaplus/`.
- A record is a variable holding its latest value, plus a sequence of every value it has held.
  A consistent read is the variable; an eventually consistent read is any of the last
  `STALE_WINDOW` values. A conditional write is a step whose enabling condition is the
  condition expression, evaluated against the latest value, as DynamoDB evaluates it.
- Handlers that only read, such as an authorized GET, are single-step observers that record
  flags. They write nothing, so one observer per token, scheduled anywhere, covers every
  placement, and a loop would only multiply interleavings. TLC has no partial-order reduction;
  the number of free-running steps is what sets the cost.
- Properties are invariants over flag sets that the steps fill in, and properties over each step,
  named `Act_*`, such as authCount never decreasing; the runner checks an `Act_*` name as a TLC
  `PROPERTY` and every other name as an `INVARIANT`. Each invariant that should
  hold is paired with a witness: an invariant that should be violated, whose counterexample
  shows that the behavior the proof is about is reachable. A variant whose witnesses stop being
  violated has lost coverage, not gained safety.
- Variants that are expected to be violated stay in the block as regressions. They show that
  the model sees the behavior another variant's switch removes, which is what the ProVerif
  `MUT_*` variants do for the protocol.
- A `drop-*` variant of `State.tla` or `Registration.tla` is a server-code variant with the
  conditions in the set `DROP` removed, usually one. A property that holds in the server code and
  is violated without the condition shows what the condition is for. When every outcome matches
  the server code's, no
  checked property depends on the condition: another condition or step covers it, the property it
  would hold is already violated in the server code, or the case it guards is outside the model,
  such as the passkey limit or two concurrent deletes. A variant that removes several conditions,
  read with the variants that remove fewer, shows which conditions cover each other and which is
  a second guard behind another. Those results are rerun after every change to the handlers.
- Every run is bounded: one in-flight instance of each handler, except two each of recover3 and
  confirm in the two-recoveries variants, two of recover/verify in all of those but
  `unconditional-two-recoveries`, two link recoveries in `write-path-link` and its `drop-*`
  forms, two sign-ins in the `write-path-two-signins` variants, two replaces in
  `write-path-two-replaces-recovery`, two deletes in the `two-deletes` variants, two adds in the
  `two-adds` variants and two PRF upgrades in `write-path-two-upgrades`, and a fixed set of
  passkeys and word sets. The guarantee is for every interleaving within those bounds. Two
  requests on the same route racing each other are explored only for those nine handlers and, in
  `Registration.tla`, for reg/verify.

**To add or change a property or variant:**
1. Edit the model and its `VARIANTS` block.
2. Run with `--print` and compare the lines with the block.
3. Read every counterexample the change affects, in the `.out` files under `dist/tlaplus/`,
   and confirm each is the behavior its property names, not an artifact of the encoding.
4. Keep each variant's run under five minutes. A variant with more than about ten free-running
   processes grows past what a laptop's disk holds for TLC's state queue; split it by the
   handlers each property needs instead.

## Revocation model (`Revoke.tla`)

### What is modeled

One account with two passkeys, P_old and P_cur, and one live session on P_cur. Mallory signs
in with P_old: the passkey lookup, then the Users write and the lookup with the exists
condition in either order, then the token. Alice deletes P_old: the cookie check against an
eventually consistent read, the Authenticators delete, then the session write when the
snapshot's lastCredentialId is the deleted id; a retry that finds no item returns at the
not-found check. One GET and one mutating request per principal verify consistently.
`ROUTE_CHECK` sets which routes also look up the session's passkey item. `TX` makes the
sign-in's Users write and the delete transactions that check the other item.

This model records the choice of which routes look up the session's passkey. Without `TX` its
delete has no condition on the Users record, and its lookup and requests read consistently. The
`write-path-session` variant of `State.tla` models the server code's sign-in and delete, with
eventually consistent lookups.

## State model (`State.tla`)

### What is modeled

The account's session, passkey and recovery flows, one step per DynamoDB operation: sign-in,
logout, add passkey, replace recovery words, delete passkey including the last-passkey user
delete, recover3, confirm, recover/verify and link recovery (`POST /v1/recover`), with the
confirm and recover challenges bound to (recoveryPubKey, authCount) as buildChallenge computes
them, and one consistent observer per token. Confirm and recover/verify consume their challenge
against the router's consistent Users read, made before the handler runs, as `consumeChallenge`
does, so a write between that read and the consume goes undetected. Two recover/verify instances,
each with its own passkey and cookie, model two recoveries finishing, and two sign-in instances,
each with its own cookie, model two sign-ins at once, two replace instances, each writing its
own words, model two replaces in one session, two delete instances model two deletes in one
session, and two add instances, each creating its own passkey, model two adds against the limit.
The PRF upgrade's verify request is one handler, with two instances for two upgrades at once. Its
switch is one transaction, conditioned on the cookie's authCount, on recoveryPubKey as the
cookie's read found it and on the version, that creates the new passkey, deletes the listed
passkeys, and sets `prf`, a userCredEnc under the words and the new session. The Users record
holds `prf` and the key its userCredEnc is under. The account starts no-PRF when the upgrade is
active and in `LEGACY`, and PRF otherwise. `ACTIVE` picks the handlers
of a variant, and `LEGACY` starts the account without recovery words, which link recovery
requires. `LAST_FLAG` has each delete carry `last` from the passkey count when it is sent, and
under `WRITE_PATH` every attempt compares `last` with its own count and ends with no write when
they differ. `PASSKEY_LIMIT`, when set, has add passkey count the passkeys after its version read
and end with no write at the limit. Six switches select write disciplines:
- `WRITE_PATH`: logout, add passkey, replace words and delete passkey are on the server's one
  write path, and `COND_WRITES` and `CREATE_VERSION` do not affect them. Each Users write is
  conditioned on authCount equal to the cookie's, which also requires the item to exist. Add
  passkey reads the version, then commits the create in a transaction whose Users write bumps the
  version and is also conditioned on the version it read. Delete passkey reads the version, counts
  the passkeys, then commits one transaction: the passkey delete, conditioned on the passkey
  existing, with the user delete when the count found one passkey, and otherwise with a Users write
  that bumps the version and ends the session when the passkey is the session's own. Its Users part
  is conditioned on authCount and the version. When an add's or a delete's Users condition fails,
  an unchanged version in the item it was evaluated against ends the request, and a moved version
  or a missing item sends it back to the version read.
  The recovery handlers are on the same path, and `VERSION_SWEEP` and `VERIFY_TX` do not affect
  them. Recover3's write is conditioned on recoveryPubKey and `prf` as its read found them, and
  either failure ends the request. Confirm and link
  recovery share one delete-all: read the version, query the passkeys, then one transaction that
  deletes the queried passkeys and ends the session, conditioned on the authCount and
  recoveryPubKey of the request's own read (the router's, for confirm) and on the version. Its
  recover challenge binds that authCount + 1. Recover/verify counts the passkeys and commits its
  create and session start in one transaction conditioned on the router read's authCount and on
  the version, with no condition on lastCredentialId. A failed delete-all or recover/verify
  transaction ends the request or goes back to the version read, as an add does.
- `COND_WRITES`: the replace write, the passkey delete and the logout write are conditioned on
  the Users record still holding the lastCredentialId and authCount the cookie was verified
  against, and so is the add-passkey create unless `CREATE_VERSION` is set. The passkey delete's
  transaction sets lastCredentialId and authCount to the cookie's values, or to none and
  authCount + 1 when the passkey is the session's own, which ends the session in the same
  transaction. The user delete that follows a last-passkey delete is conditioned only on the
  user existing. A logout whose write fails still completes.
- `BLOCK_SIGNIN`: no sign-in Users write between recover3's write and recover/verify's write.
- `VERSION_SWEEP`: a passkey version on the Users record that every create and delete bumps.
  Confirm's delete-all reads the version and authCount, queries, batch-deletes, then clears the
  session with a write conditioned on both values, going back to the read when it fails.
- `CREATE_VERSION`: the add-passkey create reads the version, ending the request when the
  cookie's session is no longer current, and commits only if the version is unchanged.
- `VERIFY_TX`: recover/verify creates its passkey and starts its session in one transaction,
  conditioned on the version, an empty lastCredentialId and the authCount of the router's read.
  Between its version read and the transaction it counts the passkeys, and it ends the request
  when any exists. Without it the create carries only the version condition and the session
  write follows unconditionally, as in `conditional-two-recoveries-split-verify`.

Two switches select how `verifyCookie` reads:
- `STALE_LOOKUP`: its passkey lookup is eventually consistent, like its Users read.
- `FRESH_CONSISTENT`: no `verifyCookie` read returns a value older than the cookie's issue. The
  server gets that floor by reading cookies younger than `RECENT_COOKIE_SEC` consistently, which
  holds only while replica lag stays below `RECENT_COOKIE_SEC`, less the second of `iat`
  rounding and any instance clock skew. The model assumes this and cannot check it.

The observers read consistently, so their properties are about requests made after the replicas
have caught up. `verifyCookie` is the only read in these handlers that the server makes
eventually consistent; the others in the server only fill responses (option lists, passkey and
invitable lists). I4 for a
passkey a confirm deleted holds by construction, since an observer's lookup requires the
session's passkey and an evicted passkey never returns. `verifyCookie`'s Users read and its
passkey lookup are one step. Since a deleted passkey never returns, a lookup taken with the Users
read accepts every cookie a later lookup would, so the model accepts at least what the server
does.

### What is not modeled

- **The renames.** `PATCH /v1/user` and `PATCH /v1/passkeys/{credid}` have no session condition,
  so a rename can commit after its session ended. Names are not security state.
  `GET /v1/passkeys/options` stores an add challenge the same way; add passkey's write checks the
  session.
- **Retry limits.** The model retries without limit; the server answers 409 after three attempts.
  A failed attempt writes nothing, so that matches a request that never takes its next step.
- **Partly visible transactions.** Each transaction is one step. DynamoDB isolates a transaction
  only from single-item reads, so a query can see some of its writes before the rest. The
  passkey loops read the version and then query the passkeys, and assume an add or delete that
  moved the version is already visible to the query.
- **The operator routes** in `internal.ts` (`postConsistency`, `postCleanupTestUsers`, `postMunge`)
  are run by an operator, not through the public edge. They are best-effort: what one run misses,
  a later run removes. The cleanups skip items younger than 6 hours.
  - The users cleanse deletes only unverified accounts, and no request can verify an account that
    old. `Registration.tla` models it.
  - The authenticators and invitables cleanses delete only items whose user is gone.
  - `postCleanupTestUsers` deletes only reserved test accounts, at most 50 per call; a later
    cleanse removes their younger passkeys.
  - `postMunge` sets a missing passkey version to 0. No request writes the version on an item
    that lacks it, since each conditions that write on the version it read.

## Registration model (`Registration.tla`)

### What is modeled

One account as reg/options leaves it: unverified, with expiresAt set, no passkey, and one stored
reg challenge. Two reg/verify requests answer that challenge, each with its own passkey and its own
values (userCredEnc, the public keys and `prf`). A request makes the router's consistent Users read,
which must find the account unverified and without values. It then consumes the challenge, reads
the passkey version, counts the passkeys, and commits the first-passkey transaction, conditioned on
the authCount of its read and on the version. A failed transaction ends the request or goes back to
the version read, as in `State.tla`. Once both requests have ended, one step deletes the Users item
when it still has expiresAt or is unverified, which stands for DynamoDB TTL and the users cleanse.
That step waits because a reg challenge lasts 300 seconds, while expiresAt is 24 hours after
reg/options and the cleanse skips accounts younger than 6 hours. Three switches:
- `ONE_TX`: the transaction also stores `verified` and the values and removes expiresAt, which is
  the server code (`one-transaction`). Without it the transaction only starts the session, and a
  second Users write stores them (`two-writes`).
- `STOP`: a request may stop before any command after its first read: a Lambda timeout, a crash,
  or a failed call to KMS.
- `DROP`: the conditions removed. They are the challenge's single use, the transaction's authCount
  and version conditions, and the passkey count.

Registration is a separate model because it shares no step with `State.tla`, which starts from a
registered account. No other request changes an unverified account's passkeys, authCount or
version: the account's only reg challenge is stored when the account is created, and every other
writer needs a verified account. Joining the two would multiply `State.tla`'s interleavings without
adding one that either model lacks. The commands between the modeled ones, on AAGUIDs and
Invitables and to KMS, change nothing the model holds, so a stop at one of them equals a stop
before the next modeled command.

## Summary of results

`RESULTS.md` gives each variant's outcome and what each counterexample shows. The server code holds
every property it checks. The violations below are in the earlier write disciplines, which stay as
regressions, and in the `drop-*` variants, each of which shows what one condition is for. The
headline properties:

| ID | Property | Holds in | Violated, as expected, in |
|---|---|---|---|
| A-X1, A-X2 | No cookie made from a deleted passkey verifies, once the delete returned or once the item is gone (Revoke's lookup reads consistently) | `lookup-all-routes`, `transactions` | `no-lookup`; GET routes in `lookup-mutating` |
| I1 | A passkey item exists only while its Users item exists | the server code, `conditional-session` | `unconditional-session`, `conditional-session-stale`, `conditional-delete-recovery`, `drop-delete-last-version`, `drop-delete-last-exists`; `two-writes` of `Registration.tla` |
| I2 | At most one cookie matches the Users item's (lastCredentialId, authCount) | every variant that checks it | — |
| I3 | Once the Users item's pair moves away from a cookie's pair, a consistent check never accepts that cookie again | every session variant | — |
| I4 | `verifyCookie` never accepts a cookie issued for a passkey that was already deleted, and no session on a passkey a confirm deleted verifies (by construction) | the server code | the `-stale` variants |
| I5 | A write that a cookie authorized commits only while the Users item holds that cookie's pair | logout, add passkey, replace words, delete passkey and the PRF upgrade in the server code | add passkey and delete passkey in the separate conditional writes (`conditional-session`, `versioned-sweep-conditional-writes`, `conditional-delete-recovery`); each write without its authCount condition |
| I6 | A recovery's writes after its recover3 or link request commit only while no later recover3 or link request has committed | the server code | confirm and recover/verify in `conditional-two-recoveries`; recover/verify in `conditional-two-recoveries-split-verify`; confirm, recover/verify and link recovery each without its authCount condition |
| I7 | When a recovery completes, no passkey remains that existed, or whose add had passed `verifyCookie`, when its delete-all committed | the server code, `versioned-sweep-create-version`, `conditional-writes-block-signin` | `unconditional-recovery`, `conditional-writes`, `versioned-sweep`, `drop-add-session-recovery`, `drop-sweep-version-verify-count-link` |
| I8 | Once a replacement of the words commits, no recover3 accepts the replaced words, and no recovery whose recover3 accepted them writes | the server code; recover/verify also in `conditional-writes-block-signin` | recover3 in every variant without `WRITE_PATH`, and in the server code without its recoveryPubKey condition; confirm in `conditional-two-recoveries` and `versioned-sweep-conditional-writes`; recover/verify in the other variants that run recovery, and in the server code without its authCount condition and either its version condition or its passkey count |
| I9 | Once recoveryPubKey is set, no link request's delete-all commits | the server code | link recovery without its recoveryPubKey condition |
| I11 | An account never has more passkeys than the limit | the server code | add passkey without its version condition |
| I12, I17 | authCount and the passkey version only increase; a write that changes lastCredentialId increases authCount | every variant that checks them | — |
| I13 | Registration gives the account exactly one passkey and stores its values once | the server code, also without any one of its conditions | `Registration.tla` without the challenge's single use and the authCount condition, once the version condition or the passkey count is also removed |
| I14 | On a PRF account, userCredEnc is under the words of recoveryPubKey | the server code with the PRF upgrade | the upgrade without its recoveryPubKey condition; replace words without its authCount condition |
| I15 | No write turns a PRF account into a no-PRF one | the server code with the PRF upgrade | — |
| I18 | Only a verified account has a passkey | the server code | `two-writes` and `two-writes-no-stop` of `Registration.tla` |
| I19 | Every passkey of a PRF account has a passkey userCredEnc | the server code with the PRF upgrade | the upgrade without its version condition; add passkey without its authCount condition |
| — | A recovery's recover/verify finds the `prf` that its recover3 response gave | the server code with the PRF upgrade | recover3's write without its `prf` condition (`drop-recover3-prf-upgrade`) |
| — | A sign-in that answered `prf: false` after an upgrade committed never starts a usable session | the server code with the PRF upgrade | `write-path-upgrade-session-stale` and `write-path-upgrade-words-stale`, the same violation as I4's |
| S-B1, S-B2 | A confirm or recover challenge is consumed only by a request whose Users read found the record unwritten since the challenge was stored | every variant that runs recovery | — |
| S-B3 | A recovery does not complete once a later recover3 was accepted | — | `unconditional-two-recoveries`, `conditional-two-recoveries`, `write-path-two-recoveries`; the later recover3's write then ends the completed recovery's session |
