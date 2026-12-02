---------------------------- MODULE State ----------------------------
(*
  Server state at DynamoDB operation granularity for the account's session, passkey and recovery
  flows. With every switch off the handlers write without conditions: sign-in writes in either
  order, deletePasskey with the snapshot check, and the passkey lookup in verifyCookie on every
  authorized route. The variants conditional-session, versioned-sweep-conditional-writes and
  conditional-two-recoveries set COND_WRITES, VERSION_SWEEP, CREATE_VERSION, STALE_LOOKUP and
  FRESH_CONSISTENT, which is the server code.

  Legend: L = lastCredentialId, N = authCount, P = recoveryPubKey, written as the word set it
  hashes ("w0", then "w1" after a replacement). `users` is the latest Users record and `hist`
  every value it has held: a consistent read is `users`, an eventually consistent read is any of
  the last STALE_WINDOW values. `auths` is the set of Authenticators items and `authsHist` every
  value it has held; every read of it is consistent except verifyCookie's under STALE_LOOKUP.
  `chals` holds the confirm and recover challenges with the binding buildChallenge computes,
  (P, N), and the index of the Users write they were stored after; consuming one is the
  conditional delete, so it succeeds only against a record with the same (P, N). A cookie is the
  pair (L, N) it was derived from. Every token is usable by every handler: the properties are
  about server state, not about who acts.

  Handlers, one label per DynamoDB operation:
    si   sign-in          M1 lookup; M3a lookup and M3b write in either order; M4 token
    lo   logout           verifyCookie; write L = none, N + 1
    ap   add passkey      verifyCookie; create c1
    rw   replace words    verifyCookie; write P = w1
    dp   delete passkey   verifyCookie; delete; consistent count; last one: delete the user,
                          else if the snapshot's L is the deleted id: write L = none, N + 1
    r3a  recover3         consistent read, proof against P; write L = none, N + 1; store confirm
    r3b                   challenge bound to (P as read, N after the write)
    cfa  confirm          consistent read; consume confirm challenge against (P, N) as read;
    cfb                   query the passkeys; delete the queried ones; write L = none, N + 1;
                          store recover challenge bound to (P as read, N after the write)
    rv   recover/verify   consistent read with L = none; consume recover challenge; create r1;
                          write L = r1, N + 1; token
    obs_* observers       one consistent verification per token holder; a request writes nothing,
                          so one observer per token, scheduled anywhere, covers every placement
  ACTIVE selects the handlers of a variant; an inactive handler never starts.
  COND_WRITES makes the replace-words write, the passkey delete and the logout write conditional
  on the Users record still holding the (L, N) pair the cookie was verified against, and the
  add-passkey create too unless CREATE_VERSION is set. Deleting the session's own passkey ends
  the session in the same transaction as the delete. A logout whose condition fails writes
  nothing and still completes.
  BLOCK_SIGNIN refuses a sign-in's Users write while a recovery is in progress, from recover3's
  session-clearing write until recover/verify's write, as a flag on the Users record would.
  VERSION_SWEEP gives the Users record a version that every passkey create and delete bumps in
  the same transaction. Confirm's delete-all then reads the version and N, queries the passkeys,
  batch-deletes the queried ones, and clears the session with a write conditioned on the version
  and N it read, which also bumps the version; when that condition fails it goes back to the
  read. The recover challenge binds P as read at the consume and N as that write set it.
  CREATE_VERSION makes the add-passkey create read the version consistently, ending the request
  when the cookie's session is no longer current, and commit only if the version is unchanged,
  going back to the read otherwise. The commit carries no session condition.
  STALE_LOOKUP makes verifyCookie's passkey lookup eventually consistent like its Users read: it
  may return any of the last STALE_WINDOW values of `auths`. Without it the lookup is consistent.
  FRESH_CONSISTENT keeps every verifyCookie read no older than the values current when the cookie
  was issued. The server gets that floor by reading cookies younger than RECENT_COOKIE_SEC
  consistently, which holds only while replica lag stays below RECENT_COOKIE_SEC, less the second
  of iat rounding and any instance clock skew; the model assumes it and cannot check it.
  The observers read consistently, so the properties they check are about requests made after
  the replicas have caught up.
  The variants and their expected outcomes are in the VARIANTS block at the end.
*)
EXTENDS Naturals, Sequences, FiniteSets

CONSTANTS ACTIVE, STALE_WINDOW, COND_WRITES, BLOCK_SIGNIN, VERSION_SWEEP, CREATE_VERSION, STALE_LOOKUP,
          FRESH_CONSISTENT

ASSUME STALE_WINDOW \in Nat
ASSUME {COND_WRITES, BLOCK_SIGNIN, VERSION_SWEEP, CREATE_VERSION, STALE_LOOKUP, FRESH_CONSISTENT} \subseteq BOOLEAN

NONE == "none"
Holders == {"a", "s", "r"}
Rec3Ids == {"r3a", "r3b"}
ConfirmIds == {"cfa", "cfb"}
ObsIds == {"obs_a", "obs_s", "obs_r"}
HolderOf == [id \in ObsIds |-> IF id = "obs_a" THEN "a" ELSE IF id = "obs_s" THEN "s" ELSE "r"]
NOTOK == [L |-> NONE, N |-> 0]
NOREC == [L |-> NONE, N |-> 0, P |-> NONE]
Matches(rec, t) == rec.L = t.L /\ rec.N = t.N

(* --algorithm state {
variables
   users = [L |-> "c0", N |-> 0, P |-> "w0"],
   userExists = TRUE,
   recovering = FALSE,
   credVersion = 0,
   hist = << [L |-> "c0", N |-> 0, P |-> "w0"] >>,
   auths = {"c0"},
   authsHist = << {"c0"} >>,
   chals = {},
   tok = [a |-> [L |-> "c0", N |-> 0], s |-> NOTOK, r |-> NOTOK],
   issued = [a |-> TRUE, s |-> FALSE, r |-> FALSE],
   issueH = [hld \in Holders |-> 1],
   issueA = [hld \in Holders |-> 1],
   bornDead = [hld \in Holders |-> FALSE],
   loggedOut = {},
   evicted = {},
   accepted = <<>>,
   recWords = [r3 \in Rec3Ids |-> NONE],
   revokedByReplace = {},
   replacedWords = {},
   deleteAllRids = {},
   c1By = NONE,
   rwBy = NONE,
   violations = {},
   seen = {};

define {
   Max(x, y) == IF x > y THEN x ELSE y
   Oldest == IF Len(hist) > STALE_WINDOW THEN Len(hist) - STALE_WINDOW ELSE 1
   AuthsOldest == IF Len(authsHist) > STALE_WINDOW THEN Len(authsHist) - STALE_WINDOW ELSE 1
   \* verifyCookie's reads for holder h's cookie. Under FRESH_CONSISTENT no read returns a value older
   \* than the cookie's issue: the server reads cookies younger than RECENT_COOKIE_SEC consistently,
   \* which gives that floor only while replica lag stays below RECENT_COOKIE_SEC, less the second
   \* of iat rounding and any instance clock skew
   UsersReads(h) ==
      { hist[i] : i \in (IF FRESH_CONSISTENT THEN Max(Oldest, issueH[h]) ELSE Oldest)..Len(hist) }
   AuthsReads(h) ==
      IF ~STALE_LOOKUP THEN {auths}
      ELSE { authsHist[i] : i \in (IF FRESH_CONSISTENT THEN Max(AuthsOldest, issueA[h]) ELSE AuthsOldest)..Len(authsHist) }
   LiveTokens == { hld \in Holders : issued[hld] }
   Consumable(purpose) == { c \in chals : c.purpose = purpose /\ c.P = users.P /\ c.N = users.N }
   SessionCurrent(auth) == ~COND_WRITES \/ (users.L = auth.t.L /\ users.N = auth.t.N)
}

\* verifyCookie: a Users read equal to the cookie, and a lookup that finds the session's passkey item
macro VerifyCookie(auth) {
   with (h \in LiveTokens,
         rec \in { rr \in UsersReads(h) : Matches(rr, tok[h]) },
         seenAuths \in { aa \in AuthsReads(h) : tok[h].L \in aa }) {
      auth := [t |-> tok[h], snap |-> rec];
      violations := violations \cup (IF bornDead[h] THEN {"deleted_passkey_session_accepted"} ELSE {});
   };
}

process (SignIn \in {"si"})
variables cred = NONE, patched = FALSE, nAfter = 0, usersFirst = TRUE;
{
M1: await self \in ACTIVE;
    with (c \in auths) { cred := c; };
    either { usersFirst := TRUE; } or { usersFirst := FALSE; };
M2: if (usersFirst) {
Mb1:   await userExists /\ (~BLOCK_SIGNIN \/ ~recovering);
       with (newRec = [L |-> cred, N |-> users.N + 1, P |-> users.P]) {
          users := newRec; hist := Append(hist, newRec); nAfter := newRec.N;
       };
Ma1:   patched := cred \in auths;
    } else {
Ma2:   patched := cred \in auths;
Mb2:   await userExists /\ (~BLOCK_SIGNIN \/ ~recovering);
       with (newRec = [L |-> cred, N |-> users.N + 1, P |-> users.P]) {
          users := newRec; hist := Append(hist, newRec); nAfter := newRec.N;
       };
    };
M4: if (patched) {
       tok["s"] := [L |-> cred, N |-> nAfter];
       issued["s"] := TRUE;
       issueH["s"] := Len(hist);
       issueA["s"] := Len(authsHist);
       bornDead["s"] := cred \notin auths;
       seen := seen \cup (IF cred \notin auths THEN {"born_dead_cookie"} ELSE {});
    };
}

process (Logout \in {"lo"})
variables loAuth = [t |-> NOTOK, snap |-> NOREC];
{
LO1: await self \in ACTIVE;
     VerifyCookie(loAuth);
LO2: await userExists;
     if (SessionCurrent(loAuth)) {
        with (newRec = [L |-> NONE, N |-> users.N + 1, P |-> users.P]) {
           users := newRec; hist := Append(hist, newRec);
        };
     };
     loggedOut := loggedOut \cup {loAuth.t};
     seen := seen \cup {"logout_done"};
}

process (AddPasskey \in {"ap"})
variables apAuth = [t |-> NOTOK, snap |-> NOREC], apVer = 0;
{
PV1: await self \in ACTIVE;
     VerifyCookie(apAuth);
PV2: if (CREATE_VERSION) {
        await userExists /\ Matches(users, apAuth.t);
        apVer := credVersion;
PV3:    if (userExists /\ credVersion = apVer) {
           with (newAuths = auths \cup {"c1"}) { auths := newAuths; authsHist := Append(authsHist, newAuths); };
           c1By := apAuth.t.L;
           credVersion := credVersion + 1;
           seen := seen \cup {"passkey_added"};
        } else {
           seen := seen \cup {"add_retried"};
           goto PV2;
        };
     } else {
        await SessionCurrent(apAuth);
        with (newAuths = auths \cup {"c1"}) { auths := newAuths; authsHist := Append(authsHist, newAuths); };
        c1By := apAuth.t.L;
        credVersion := credVersion + 1;
        seen := seen \cup {"passkey_added"};
     };
}

process (Replace \in {"rw"})
variables rwAuth = [t |-> NOTOK, snap |-> NOREC];
{
RW1: await self \in ACTIVE;
     VerifyCookie(rwAuth);
RW2: await userExists /\ SessionCurrent(rwAuth);
     with (oldP = users.P, newRec = [L |-> users.L, N |-> users.N, P |-> "w1"]) {
        users := newRec; hist := Append(hist, newRec);
        rwBy := rwAuth.t.L;
        replacedWords := replacedWords \cup {oldP};
        revokedByReplace := revokedByReplace \cup { rr3 \in Rec3Ids : recWords[rr3] = oldP };
     };
}

process (Delete \in {"dp"})
variables dpAuth = [t |-> NOTOK, snap |-> NOREC], cid = NONE, dpAction = "keep";
{
A1: await self \in ACTIVE;
    VerifyCookie(dpAuth);
    with (c \in {"c0", "c1"}) { cid := c; };
A3: await SessionCurrent(dpAuth) /\ (~COND_WRITES \/ userExists);
    if (cid \in auths) {
       with (newAuths = auths \ {cid}) { auths := newAuths; authsHist := Append(authsHist, newAuths); };
       credVersion := credVersion + 1;
       if (COND_WRITES /\ dpAuth.snap.L = cid) {
          with (newRec = [L |-> NONE, N |-> users.N + 1, P |-> users.P]) {
             users := newRec; hist := Append(hist, newRec);
          };
       };
    } else {
       goto Done;
    };
A4: dpAction := IF auths = {} THEN "deleteUser" ELSE IF dpAuth.snap.L = cid THEN "endSession" ELSE "keep";
A5: if (dpAction = "deleteUser") {
       await userExists;
       userExists := FALSE;
       seen := seen \cup {"user_deleted"};
    } else {
       if (dpAction = "endSession") {
          if (~COND_WRITES) {
             await userExists;
             with (newRec = [L |-> NONE, N |-> users.N + 1, P |-> users.P]) {
                users := newRec; hist := Append(hist, newRec);
             };
          };
          seen := seen \cup {"passkey_deleted_session_ended"};
       } else {
          seen := seen \cup {"passkey_deleted_kept"};
       };
    };
}

process (Rec3 \in Rec3Ids)
variables pRead = NONE, nAfter3 = 0;
{
R1: await self \in ACTIVE /\ userExists;
    pRead := users.P;
    recWords[self] := users.P;
    accepted := Append(accepted, self);
    violations := violations \cup (IF users.P \in replacedWords THEN {"old_words_accepted"} ELSE {});
R2: await userExists;
    with (newRec = [L |-> NONE, N |-> users.N + 1, P |-> users.P]) {
       users := newRec; hist := Append(hist, newRec); nAfter3 := newRec.N;
    };
    recovering := TRUE;
R3: chals := chals \cup {[purpose |-> "confirm", rec3 |-> self, P |-> pRead, N |-> nAfter3, len |-> Len(hist)]};
}

process (Confirm \in ConfirmIds)
variables cRid = NONE, pReadC = NONE, snapAuths = {}, snapVer = 0, snapN = 0, nAfterC = 0;
{
C1: await self \in ACTIVE /\ userExists;
    with (ch \in Consumable("confirm")) {
       chals := chals \ {ch};
       cRid := ch.rec3;
       pReadC := users.P;
       violations := violations \cup (IF ch.len # Len(hist) THEN {"confirm_binding"} ELSE {});
    };
C2: await userExists;
    snapVer := credVersion; snapN := users.N;
C2q: snapAuths := auths;
C3: with (newAuths = auths \ snapAuths) { auths := newAuths; authsHist := Append(authsHist, newAuths); };
    if (~VERSION_SWEEP) { credVersion := credVersion + 1; };
    evicted := evicted \cup snapAuths;
    deleteAllRids := deleteAllRids \cup {cRid};
C4: await userExists;
    if (~VERSION_SWEEP) {
       with (newRec = [L |-> NONE, N |-> users.N + 1, P |-> users.P]) {
          users := newRec; hist := Append(hist, newRec); nAfterC := newRec.N;
       };
    } else if (credVersion = snapVer /\ users.N = snapN) {
       with (newRec = [L |-> NONE, N |-> snapN + 1, P |-> users.P]) {
          users := newRec; hist := Append(hist, newRec); nAfterC := newRec.N;
       };
       credVersion := credVersion + 1;
    } else {
       seen := seen \cup {"sweep_retried"};
       goto C2;
    };
C5: chals := chals \cup {[purpose |-> "recover", rec3 |-> cRid, P |-> pReadC, N |-> nAfterC, len |-> Len(hist)]};
}

process (RecVerify \in {"rv"})
variables ridV = NONE;
{
V1: await self \in ACTIVE /\ userExists /\ users.L = NONE;
    with (ch \in Consumable("recover")) {
       chals := chals \ {ch};
       ridV := ch.rec3;
       violations := violations \cup (IF ch.len # Len(hist) THEN {"recover_binding"} ELSE {});
    };
V2: with (newAuths = auths \cup {"r1"}) { auths := newAuths; authsHist := Append(authsHist, newAuths); };
    credVersion := credVersion + 1;
V3: await userExists;
    with (newRec = [L |-> "r1", N |-> users.N + 1, P |-> users.P]) {
       issueH["r"] := Len(hist) + 1;
       users := newRec; hist := Append(hist, newRec);
       tok["r"] := [L |-> "r1", N |-> newRec.N];
    };
    issued["r"] := TRUE;
    issueA["r"] := Len(authsHist);
    bornDead["r"] := "r1" \notin auths;
    recovering := FALSE;
    violations := violations
       \cup (IF ridV \in revokedByReplace /\ rwBy \in evicted THEN {"replace_revokes_old_words"} ELSE {})
       \cup (IF accepted[Len(accepted)] # ridV THEN {"recoveries_interleave"} ELSE {})
       \cup (IF "c1" \in auths /\ c1By \in evicted THEN {"passkey_survives_recovery"} ELSE {});
    seen := seen
       \cup {"recovery_done"}
       \cup (IF recWords[ridV] = "w1" THEN {"recovery_done_new_words"} ELSE {})
       \cup (IF \E other \in deleteAllRids : other # ridV THEN {"recovery_done_after_partial_confirm"} ELSE {})
       \cup (IF "r1" \notin auths THEN {"born_dead_cookie"} ELSE {});
}

process (Obs \in ObsIds)
variables holder = HolderOf[self];
{
O1: await self \in ACTIVE /\ issued[holder] /\ userExists /\ Matches(users, tok[holder]) /\ tok[holder].L \in auths;
    violations := violations
       \cup (IF tok[holder] \in loggedOut THEN {"logout_session_verified"} ELSE {})
       \cup (IF tok[holder].L \in evicted THEN {"evicted_session_verified"} ELSE {});
    seen := seen \cup {"verified_" \o holder};
}
} *)
\* BEGIN TRANSLATION
\* END TRANSLATION

\* Sanity: at most one cookie matches the Users record
Inv_OneLive == Cardinality({hld \in Holders : issued[hld] /\ Matches(users, tok[hld])}) <= 1
\* S-L1: the cookie that performed a logout never verifies again
Inv_Logout == "logout_session_verified" \notin violations
\* S-R1: once a confirm has deleted the passkeys, no session on one of them verifies. It holds by
\* construction: the observer's lookup requires the session's passkey, and no evicted passkey returns
Inv_RecoveryRevokes == "evicted_session_verified" \notin violations
\* S-B1, S-B2: a challenge is consumed only if the record was not written between store and consume
Inv_ConfirmBinding == "confirm_binding" \notin violations
Inv_RecoverBinding == "recover_binding" \notin violations
\* S-B3 as first stated: a recovery cannot complete once a later recover3 was accepted. Violated
\* and harmless: the later recover3 sits between its proof check and its write, or writes between
\* a consume and the write that follows it; every consume is still guarded by S-B1 and S-B2
Inv_NoInterleave == "recoveries_interleave" \notin violations
\* S-W1: a recovery started with the old words does not complete after a replace made by a session
\* whose passkey it evicted (the recovered owner may replace words again as soon as the new passkey exists)
Inv_ReplaceRevokes == "replace_revokes_old_words" \notin violations
\* S-W2: old words are not accepted after a replacement
Inv_OldWordsRejected == "old_words_accepted" \notin violations
\* S-R2: when a recovery completes, no passkey added by a session whose passkey it evicted remains
Inv_NoPasskeySurvives == "passkey_survives_recovery" \notin violations
\* S-X1: a cookie issued for a passkey that was already deleted is never accepted by verifyCookie
Inv_DeletedPasskeySession == "deleted_passkey_session_accepted" \notin violations
\* S-D1: once the user is deleted, no passkey item remains
Inv_NoOrphanPasskey == userExists \/ auths = {}

\* Witnesses, expected to be violated
NoLogout == "logout_done" \notin seen
NoUserDelete == "user_deleted" \notin seen
NoDeleteEndedSession == "passkey_deleted_session_ended" \notin seen
NoDeleteKept == "passkey_deleted_kept" \notin seen
NoSigninVerified == "verified_s" \notin seen
NoRecoveryDone == "recovery_done" \notin seen
NoRecoveryNewWords == "recovery_done_new_words" \notin seen
NoRecoveryAfterPartial == "recovery_done_after_partial_confirm" \notin seen
NoRecoveryTokenVerified == "verified_r" \notin seen
NoBornDeadCookie == "born_dead_cookie" \notin seen
NoPasskeyAdded == "passkey_added" \notin seen
NoAddRetry == "add_retried" \notin seen
NoSweepRetry == "sweep_retried" \notin seen

(* VARIANTS
DEFAULTS STALE_WINDOW=1 COND_WRITES=FALSE BLOCK_SIGNIN=FALSE VERSION_SWEEP=FALSE CREATE_VERSION=FALSE STALE_LOOKUP=FALSE FRESH_CONSISTENT=FALSE
unconditional-session ACTIVE={"si","lo","ap","rw","dp","obs_a","obs_s"} Inv_OneLive:holds Inv_Logout:holds Inv_NoOrphanPasskey:violated NoLogout:violated NoUserDelete:violated NoDeleteEndedSession:violated NoDeleteKept:violated NoSigninVerified:violated
unconditional-recovery ACTIVE={"si","ap","rw","r3a","cfa","rv","obs_a","obs_s","obs_r"} Inv_OneLive:holds Inv_RecoveryRevokes:holds Inv_ConfirmBinding:holds Inv_RecoverBinding:holds Inv_OldWordsRejected:holds Inv_ReplaceRevokes:violated Inv_NoPasskeySurvives:violated NoRecoveryDone:violated NoRecoveryNewWords:violated NoRecoveryTokenVerified:violated
unconditional-two-recoveries ACTIVE={"rw","r3a","r3b","cfa","cfb","rv","obs_a","obs_r"} Inv_NoInterleave:violated Inv_ConfirmBinding:holds Inv_RecoverBinding:holds Inv_ReplaceRevokes:violated NoRecoveryDone:violated NoRecoveryAfterPartial:violated
conditional-session ACTIVE={"si","lo","ap","rw","dp","obs_a","obs_s"} COND_WRITES=TRUE VERSION_SWEEP=TRUE CREATE_VERSION=TRUE STALE_LOOKUP=TRUE FRESH_CONSISTENT=TRUE Inv_OneLive:holds Inv_Logout:holds Inv_DeletedPasskeySession:holds Inv_NoOrphanPasskey:holds NoLogout:violated NoUserDelete:violated NoDeleteEndedSession:violated NoDeleteKept:violated NoSigninVerified:violated NoBornDeadCookie:violated NoPasskeyAdded:violated NoAddRetry:violated
conditional-session-stale ACTIVE={"si","lo","ap","rw","dp","obs_a","obs_s"} COND_WRITES=TRUE VERSION_SWEEP=TRUE CREATE_VERSION=TRUE STALE_LOOKUP=TRUE Inv_OneLive:holds Inv_Logout:holds Inv_DeletedPasskeySession:violated Inv_NoOrphanPasskey:violated NoLogout:violated NoUserDelete:violated NoDeleteEndedSession:violated NoDeleteKept:violated NoSigninVerified:violated
conditional-two-recoveries ACTIVE={"rw","r3a","r3b","cfa","cfb","rv","obs_a","obs_r"} COND_WRITES=TRUE VERSION_SWEEP=TRUE CREATE_VERSION=TRUE STALE_LOOKUP=TRUE FRESH_CONSISTENT=TRUE Inv_NoInterleave:violated Inv_ConfirmBinding:holds Inv_RecoverBinding:holds Inv_ReplaceRevokes:holds Inv_DeletedPasskeySession:holds NoRecoveryDone:violated NoRecoveryAfterPartial:violated NoBornDeadCookie:violated NoSweepRetry:violated
versioned-sweep-create-version ACTIVE={"si","ap","rw","r3a","cfa","rv","obs_a","obs_s","obs_r"} VERSION_SWEEP=TRUE CREATE_VERSION=TRUE Inv_OneLive:holds Inv_RecoveryRevokes:holds Inv_ConfirmBinding:holds Inv_RecoverBinding:holds Inv_OldWordsRejected:holds Inv_ReplaceRevokes:violated Inv_NoPasskeySurvives:holds NoRecoveryDone:violated NoRecoveryNewWords:violated NoRecoveryTokenVerified:violated
conditional-writes ACTIVE={"si","ap","rw","r3a","cfa","rv","obs_a","obs_s","obs_r"} COND_WRITES=TRUE Inv_OneLive:holds Inv_RecoveryRevokes:holds Inv_ConfirmBinding:holds Inv_RecoverBinding:holds Inv_OldWordsRejected:holds Inv_ReplaceRevokes:holds Inv_NoPasskeySurvives:violated NoRecoveryDone:violated NoRecoveryNewWords:violated NoRecoveryTokenVerified:violated
conditional-writes-block-signin ACTIVE={"si","ap","rw","r3a","cfa","rv","obs_a","obs_s","obs_r"} COND_WRITES=TRUE BLOCK_SIGNIN=TRUE Inv_OneLive:holds Inv_RecoveryRevokes:holds Inv_ConfirmBinding:holds Inv_RecoverBinding:holds Inv_OldWordsRejected:holds Inv_ReplaceRevokes:holds Inv_NoPasskeySurvives:holds NoRecoveryDone:violated NoRecoveryNewWords:violated NoRecoveryTokenVerified:violated
versioned-sweep ACTIVE={"si","ap","rw","r3a","cfa","rv","obs_a","obs_s","obs_r"} VERSION_SWEEP=TRUE Inv_OneLive:holds Inv_RecoveryRevokes:holds Inv_ConfirmBinding:holds Inv_RecoverBinding:holds Inv_OldWordsRejected:holds Inv_ReplaceRevokes:violated Inv_NoPasskeySurvives:violated NoRecoveryDone:violated NoRecoveryNewWords:violated NoRecoveryTokenVerified:violated
versioned-sweep-conditional-writes ACTIVE={"si","ap","rw","r3a","cfa","rv","obs_a","obs_s","obs_r"} VERSION_SWEEP=TRUE COND_WRITES=TRUE CREATE_VERSION=TRUE STALE_LOOKUP=TRUE FRESH_CONSISTENT=TRUE Inv_OneLive:holds Inv_RecoveryRevokes:holds Inv_ConfirmBinding:holds Inv_RecoverBinding:holds Inv_OldWordsRejected:holds Inv_ReplaceRevokes:holds Inv_NoPasskeySurvives:holds Inv_DeletedPasskeySession:holds NoRecoveryDone:violated NoRecoveryNewWords:violated NoRecoveryTokenVerified:violated NoBornDeadCookie:violated NoPasskeyAdded:violated NoAddRetry:violated NoSweepRetry:violated
versioned-sweep-conditional-writes-stale ACTIVE={"si","ap","rw","r3a","cfa","rv","obs_a","obs_s","obs_r"} VERSION_SWEEP=TRUE COND_WRITES=TRUE CREATE_VERSION=TRUE STALE_LOOKUP=TRUE Inv_OneLive:holds Inv_RecoveryRevokes:holds Inv_ConfirmBinding:holds Inv_RecoverBinding:holds Inv_OldWordsRejected:holds Inv_ReplaceRevokes:violated Inv_NoPasskeySurvives:violated Inv_DeletedPasskeySession:violated NoRecoveryDone:violated NoRecoveryNewWords:violated NoRecoveryTokenVerified:violated
END VARIANTS *)
=============================================================================
