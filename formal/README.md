# Formal models

Two tools check two different questions about Quick Crypt. Each model is meant to stand on its own.

| | ProVerif (`proverif/`) | TLA+ (`tlaplus/`) |
|---|---|---|
| Question | What can an attacker learn, forge, or get a browser or the server to accept? | What can concurrent requests do to the server's stored state? |
| Who acts | an unbounded attacker, which can also be the server | honest browsers and an honest server, with no attacker |
| Cryptography | symbolic primitives | none |
| Server state | tables that only grow | the DynamoDB items, one step per operation, with stale reads |
| Bounds | any number of sessions | one or two requests in flight per handler |

**Where a property goes.** A property that matters with an honest server and honest browsers,
because their requests interleave, goes in TLA+. A property about what an attacker can learn,
forge or get accepted goes in ProVerif. When a behavior needs both, each model checks its own half,
and the table of paired properties below says how the halves fit.

## Keep the models independent

A model should not rest on a result of the other. Prefer an abstraction that only adds behavior:
attacker runs in ProVerif, interleavings in TLA+. A result proved with more behavior also holds
with less, so such an abstraction needs nothing from the other model.

Rely on the other model only when that keeps the relying model simpler, or closer to the code, than
modeling the fact itself would. Then:
1. List the dependency in the table below, with what checks it.
2. Note it where the model uses it, in the model and in its README.
3. When a change touches a listed property or the code behind it, run both models.

## Shared assumptions

Neither model proves these, and both take them as given:
- A DynamoDB single-item operation or transaction is atomic, and its conditions are evaluated
  with its writes. A consistent read sees every committed write. A challenge's delete-on-read lets
  one request consume it.
- Cryptographic primitives are ideal. In TLA+ that means a cookie verifies only against the
  (lastCredentialId, authCount) pair it was issued under, and a recovery proof only against the
  recoveryPubKey of the words that made it.

## Dependencies

TLA+ relies on nothing that ProVerif proves. ProVerif relies on three facts about the server's
state, all from the no-PRF → PRF upgrade:

| ProVerif relies on | Where | Checked by | Why rely on it |
|---|---|---|---|
| A credential stored with a ciphertext exists only on a PRF account, and a PRF account stays PRF | the per-credential account mode, which must give every reply the code's account flag gives; and leaving out runs where the attacker reads old credentials' replies after the switch | TLA+ I15 (`Act_I15_PrfOnlyToPrf`), and the code: each handler takes a ciphertext only when its read finds a PRF account | an account flag needs a negative table lookup, whose "no entry" branch ProVerif always allows |
| The switch stores cd_r only while recoveryPubKey is the pk_R its challenge bound | the switch's single (pk_R, cd_r) insert | TLA+ I14, which fails without the switch's recoveryPubKey condition (`drop-upgrade-key`) | ProVerif tables cannot be updated in place |
| After the switch, the account holds no KMS copy of u_c | the `KmsDumped` restriction | for userCredEnc, TLA+: the switch is one transaction, and I14 and I15 keep userCredEnc under the words afterwards; for userCredEncOld, the code: only reg/verify writes it, and the switch's Users update removes it, which neither model checks | tables only grow, so a delete has to be a restriction |

## Paired properties

Some behavior is checked in both models, each for its own threat. Neither result rests on the
other.

| Behavior | ProVerif | TLA+ |
|---|---|---|
| A recovery's replies agree on the account mode | the browser's mode check stops a recovery that a lying server answers inconsistently (`malicious-prfupgrade-nomodecheck`) | an honest server's replies agree, even with a switch inside the recovery, through recover3's `prf` condition (RecoveryModeAgrees, `drop-recover3-prf-upgrade`), so the check never stops an honest recovery |
| The switch's deletes of old passkeys, and its authCount and version conditions | left out: old credentials stay usable, which only adds attacker runs | I5 for the upgrade, and I19 |
