---------------------------- MODULE State ----------------------------
(*
  Server state at DynamoDB operation granularity for the account's session, passkey and recovery
  flows. With every switch off the handlers write without conditions: sign-in writes in either
  order, deletePasskey with the snapshot check, and the passkey lookup in verifyCookie on every
  authorized route. The write-path-* variants set WRITE_PATH, VERSION_SWEEP, VERIFY_TX, STALE_LOOKUP
  and FRESH_CONSISTENT, which is the server code; the write-path-link* variants also set LEGACY. The
  variants conditional-session,
  versioned-sweep-conditional-writes, conditional-two-recoveries and conditional-delete-recovery set
  COND_WRITES and CREATE_VERSION in place of WRITE_PATH: separate conditional writes, with no one
  write path.
  The drop-* variants are the server code with the conditions in DROP removed.

  Legend: L = lastCredentialId, N = authCount, P = recoveryPubKey, written as the word set it
  hashes ("w0", then "w1" or "w2" after a replacement), or none on a legacy account until replace
  words sets one. `users` is the latest Users record and `hist`
  every value it has held: a consistent read is `users`, an eventually consistent read is any of
  the last STALE_WINDOW values. `auths` is the set of Authenticators items and `authsHist` every
  value it has held; every read of it is consistent except verifyCookie's under STALE_LOOKUP.
  `chals` holds the confirm and recover challenges with the binding buildChallenge computes,
  (P, N), and the index of the Users write they were stored after; consuming one is the
  conditional delete, which compares that binding with the (P, N) of the request's own Users read,
  made by the router before the handler runs. A cookie is the
  pair (L, N) it was derived from. Every token is usable by every handler: the properties are
  about server state, not about who acts. verifyCookie's Users read and its lookup of the session's
  passkey are two DynamoDB commands taken as one step. A lookup made with the Users read accepts
  every cookie that a later lookup would accept, since a deleted passkey never returns, so the
  model's verifyCookie accepts at least what the server's does.

  Handlers, one label per DynamoDB operation:
    si   sign-in          M1 lookup; the Ma1 or Ma2 lookup and the Mb1 or Mb2 write in either
    si2                   order; M4 token. si2 is a second sign-in, whose cookie goes to holder t
    lo   logout           verifyCookie; write L = none, N + 1
    ap   add passkey      verifyCookie; read the version (CREATE_VERSION, WRITE_PATH); count the
    ap2                   passkeys when PASSKEY_LIMIT is set; create c1, or c2 for ap2, a second add
    rw   replace words    verifyCookie; write P = w1, or w2 for rw2, a second replace
    rw2
    dp   delete passkey   verifyCookie; delete; consistent count; last one: delete the user,
    dp2                   else if the snapshot's L is the deleted id: write L = none, N + 1.
                          Under WRITE_PATH: read the version; consistent count; one transaction
                          that deletes the passkey together with the user when the count found
                          one passkey, and otherwise together with a Users write. dp2 is a second
                          delete request in the same session
    r3a  recover3         consistent read, proof against P; write L = none, N + 1; store confirm
    r3b                   challenge bound to (P as read, N after the write). Under WRITE_PATH a
                          write that fails on P or prf ends the request
    cfa  confirm          the router's consistent read; consume the confirm challenge against (P, N)
    cfb                   as read; query the passkeys; delete the queried ones; write L = none, N + 1;
                          store recover challenge bound to (P as read, N after the write)
    rva  recover/verify   the router's consistent read with L = none; consume the recover challenge
    rvb                   against (P, N) as read; read the version; count the passkeys; create r1
                          (rvb: r2) conditioned on the version, back to the read when it moved;
                          write L = r1, N + 1; token
    lka  link recovery    consistent read, which must find no P, as on an account registered before
    lkb                   recovery words; the delete-all that confirm makes under WRITE_PATH; store
                          recover challenge bound to (no P, N as read + 1)
    up   PRF upgrade      verifyCookie, whose read must find a no-PRF account with P; read the version;
    up2                   query the passkeys; one transaction that creates u1 (up2: u2), deletes the
                          queried passkeys and writes prf, userCredEnc under P as read, L = u1 and
                          N + 1, bumping the version. It is conditioned on the cookie's N, on P as read
                          and on the version, and a failure is decided as for add passkey. up2 is a
                          second upgrade, with its own passkey and cookie
    obs_* observers       one consistent verification for each of holders a, s, t, r, u and w; a request
                          writes nothing, so one observer per token, scheduled anywhere, covers
                          every placement. Holder q, the second recover/verify's cookie, has none:
                          no variant runs logout together with a second recover/verify, and I4's
                          part about passkeys a confirm deleted holds by construction for every
                          cookie
  ACTIVE selects the handlers of a variant; an inactive handler never starts.
  COND_WRITES makes the replace-words write, the passkey delete and the logout write conditional
  on the Users record still holding the (L, N) pair the cookie was verified against, and the
  add-passkey create too unless CREATE_VERSION is set. The passkey delete's transaction sets L and
  N to the cookie's, or to none and N + 1 when the passkey is the session's own, so deleting the
  session's passkey ends the session in the same transaction. A logout whose write does not commit
  still completes.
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
  VERIFY_TX makes recover/verify's version read end the request unless L is none and N is still
  the router's, and makes its create one transaction with the session write, conditioned on the
  version, L being none and N being the router's. A failed session condition ends the request. Its
  passkey count, between the version read and the transaction, ends the request when any passkey
  exists.
  WRITE_PATH puts logout, add passkey, replace words and delete passkey on the server's one write
  path; COND_WRITES and CREATE_VERSION then no longer affect them. Their Users writes are
  conditioned on N equal to the cookie's (_sessionUnchanged) rather than on (L, N), since every
  write of L also moves N (I17). Add passkey reads the version, then commits c1 in a transaction
  whose Users write bumps the version, conditioned on N and on the version it read. Delete passkey
  reads the version, counts the passkeys, then commits one transaction: the passkey delete,
  conditioned on the passkey existing, with the user delete when the count found one passkey, and
  otherwise with a Users write that bumps the version and ends the session when the passkey is the
  session's own. Its Users part is conditioned on N and on the version, which also requires the
  item to exist. When an add's or a delete's Users condition fails, the Users item it was evaluated
  against decides: an unchanged version means N moved and the request ends, while a moved version or
  a missing item sends it back to the version read.
  WRITE_PATH also puts the recovery handlers on that path. Recover3's write is conditioned on P and
  prf as its read found them (_recoveryKeyUnchanged, _prfUnchanged), and either failure ends the
  request, so the response's prf is the read the committed write was conditioned on. Confirm and
  link recovery share one delete-all: read the version, query the passkeys, then one transaction
  that deletes the queried passkeys and writes L = none, N + 1, bumping the version. It is
  conditioned on N and P as the request's own read found them, the router's for confirm, and on the
  version it read, and a failure is decided as for add passkey. The recover challenge binds that
  read's N + 1. Recover/verify reads the version without checking the session, counts the passkeys,
  and commits its create and session start in one transaction conditioned on the router read's N and
  on the version, a failure decided the same way. It has no condition on L, since every write of L
  also moves N. VERIFY_TX and VERSION_SWEEP no longer affect these handlers.
  LEGACY starts the account without recovery words, as one registered before them, which link
  recovery requires.
  LAST_FLAG has each delete passkey request carry last, set from the passkey count when the client
  sends it. Under WRITE_PATH the server compares last with its count on every attempt and ends the
  request with no write when they differ. Without LAST_FLAG the request has no last, as from a client
  before it.
  PASSKEY_LIMIT, when above 0, is the passkey limit (MAX_PASSKEYS) under WRITE_PATH: after its version
  read, add passkey counts the passkeys and ends with no write at the limit. At 0 the count has no
  step, since the server's limit is above the passkeys the model creates.
  STALE_LOOKUP makes verifyCookie's passkey lookup eventually consistent like its Users read: it
  may return any of the last STALE_WINDOW values of `auths`. Without it the lookup is consistent.
  FRESH_CONSISTENT keeps every verifyCookie read no older than the values current when the cookie
  was issued. The server gets that floor by reading cookies younger than RECENT_COOKIE_SEC
  consistently, which holds only while replica lag stays below RECENT_COOKIE_SEC, less the second
  of iat rounding and any instance clock skew; the model assumes it and cannot check it.
  The observers read consistently, so the properties they check are about requests made after
  the replicas have caught up.
  DROP is the set of server-code conditions that a drop-* variant removes. logout_session and
  replace_session are those writes' session conditions. add_session and add_version are the N and
  version conditions of add passkey's Users write. delete_last_session, delete_last_version and
  delete_last_exists are the N, version and passkey-exists conditions of the delete transaction
  that also deletes the user, and the delete_other_* conditions are those of the one with the
  Users write. delete_flag is the comparison of last with the count. Without WRITE_PATH the
  conditions are those of the separate conditional writes: delete_session is the passkey delete's
  condition on the cookie's (L, N), add_read_session add
  passkey's check of that pair at its version read, and add_version the version condition of its
  create. sweep_session and sweep_version are the N and version conditions of confirm's
  session-clearing write; under WRITE_PATH they and sweep_key, its P condition, belong to the
  delete-all that confirm and link recovery share, so each drops the condition for both.
  recover3_key is recover3's P condition. verify_read_session is recover/verify's check of L and N at
  its version read, verify_count its passkey count; verify_lempty, verify_session and verify_version
  are the L, N and version conditions of its transaction. Under WRITE_PATH recover/verify has no
  verify_read_session or verify_lempty. upgrade_session, upgrade_key and upgrade_version are the N,
  P and version conditions of the PRF upgrade's transaction. recover3_prf is recover3's prf
  condition.
  The Users record also holds prf and E, the key its userCredEnc is under: the word set of P on a PRF
  account, KMS on a no-PRF one. The account starts no-PRF in a variant that runs the PRF upgrade and
  on a legacy account, and PRF otherwise. A passkey that add passkey or recover/verify creates on a read that found a no-PRF
  account has no passkey userCredEnc, which noCdp records.
  The variants and their expected outcomes are in the VARIANTS block at the end.
*)
EXTENDS Naturals, Sequences, FiniteSets

CONSTANTS ACTIVE, STALE_WINDOW, COND_WRITES, BLOCK_SIGNIN, VERSION_SWEEP, CREATE_VERSION, STALE_LOOKUP,
          FRESH_CONSISTENT, VERIFY_TX, WRITE_PATH, LEGACY, LAST_FLAG, PASSKEY_LIMIT, DROP

ASSUME STALE_WINDOW \in Nat
ASSUME PASSKEY_LIMIT \in Nat
ASSUME {COND_WRITES, BLOCK_SIGNIN, VERSION_SWEEP, CREATE_VERSION, STALE_LOOKUP, FRESH_CONSISTENT, VERIFY_TX,
        WRITE_PATH, LEGACY, LAST_FLAG} \subseteq BOOLEAN
\* The conditions a mutation variant removes, empty for every other variant
ASSUME DROP \subseteq {"logout_session", "replace_session", "delete_session", "add_read_session", "add_version",
                       "add_session", "delete_last_session", "delete_last_version", "delete_last_exists",
                       "delete_other_session", "delete_other_version", "delete_other_exists", "delete_flag",
                       "sweep_session", "sweep_version", "sweep_key", "recover3_key", "verify_read_session",
                       "verify_count", "verify_lempty", "verify_session", "verify_version", "upgrade_session",
                       "upgrade_key", "upgrade_version", "recover3_prf"}

NONE == "none"
Holders == {"a", "s", "t", "r", "q", "u", "w"}
\* Each sign-in request receives its own cookie
SignInIds == {"si", "si2"}
SHolderOf == [id \in SignInIds |-> IF id = "si" THEN "s" ELSE "t"]
\* Each replace-words request writes its own words
ReplaceIds == {"rw", "rw2"}
NewWords == [id \in ReplaceIds |-> IF id = "rw" THEN "w1" ELSE "w2"]
Rec3Ids == {"r3a", "r3b"}
\* Each add passkey request creates its own passkey
AddIds == {"ap", "ap2"}
NewPasskey == [id \in AddIds |-> IF id = "ap" THEN "c1" ELSE "c2"]
\* Two delete requests, so that each can commit between the other's reads and its transaction
DeleteIds == {"dp", "dp2"}
LinkIds == {"lka", "lkb"}
\* The requests that start a recovery: recover3 and link recovery
RecIds == Rec3Ids \cup LinkIds
InitWords == IF LEGACY THEN NONE ELSE "w0"
ConfirmIds == {"cfa", "cfb"}
\* Each recover/verify request registers its own passkey and receives its own cookie
VerifyIds == {"rva", "rvb"}
PkOf == [id \in VerifyIds |-> IF id = "rva" THEN "r1" ELSE "r2"]
VHolderOf == [id \in VerifyIds |-> IF id = "rva" THEN "r" ELSE "q"]
\* Each PRF upgrade request registers its own passkey and receives its own cookie
UpgradeIds == {"up", "up2"}
UPkOf == [id \in UpgradeIds |-> IF id = "up" THEN "u1" ELSE "u2"]
UHolderOf == [id \in UpgradeIds |-> IF id = "up" THEN "u" ELSE "w"]
ObsIds == {"obs_a", "obs_s", "obs_t", "obs_r", "obs_u", "obs_w"}
HolderOf == [id \in ObsIds |-> CASE id = "obs_a" -> "a" [] id = "obs_s" -> "s" [] id = "obs_t" -> "t"
                                 [] id = "obs_r" -> "r" [] id = "obs_u" -> "u" [] OTHER -> "w"]
NOTOK == [L |-> NONE, N |-> 0]
NOREC == [L |-> NONE, N |-> 0, P |-> NONE, prf |-> FALSE, E |-> NONE]
\* E is the key the Users userCredEnc is under: the word set of P on a PRF account, KMS on a no-PRF one
KMS == "kms"
\* The account starts no-PRF in a variant that runs the PRF upgrade, and on a legacy account, which
\* predates PRF
PrfAtStart == ~LEGACY /\ UpgradeIds \cap ACTIVE = {}
InitUsers == [L |-> "c0", N |-> 0, P |-> InitWords, prf |-> PrfAtStart, E |-> IF PrfAtStart THEN InitWords ELSE KMS]
NOCHAL == [purpose |-> NONE, rec3 |-> NONE, P |-> NONE, N |-> 0, len |-> 0]
Matches(rec, t) == rec.L = t.L /\ rec.N = t.N

(* --algorithm state {
variables
   users = InitUsers,
   userExists = TRUE,
   recovering = FALSE,
   credVersion = 0,
   hist = << InitUsers >>,
   auths = {"c0"},
   authsHist = << {"c0"} >>,
   chals = {},
   tok = [a |-> [L |-> "c0", N |-> 0], s |-> NOTOK, t |-> NOTOK, r |-> NOTOK, q |-> NOTOK, u |-> NOTOK, w |-> NOTOK],
   issued = [a |-> TRUE, s |-> FALSE, t |-> FALSE, r |-> FALSE, q |-> FALSE, u |-> FALSE, w |-> FALSE],
   issueH = [hld \in Holders |-> 1],
   issueA = [hld \in Holders |-> 1],
   bornDead = [hld \in Holders |-> FALSE],
   evicted = {},
   accepted = <<>>,
   \* Recover3 requests in the order their Users writes committed, and link requests in the order their
   \* delete-alls committed
   rec3Done = <<>>,
   recWords = [rid \in RecIds |-> NONE],
   replacedWords = {},
   deleteAllRids = {},
   \* For each recovery whose delete-all committed: the passkeys that existed, or whose add request had passed
   \* verifyCookie, by that commit
   sweptBefore = [rid \in RecIds |-> {}],
   \* Recoveries whose recover/verify started a session
   completed = {},
   \* The passkeys whose add request has passed verifyCookie
   addAuthorized = {},
   \* The passkeys created without a passkey userCredEnc
   noCdp = IF PrfAtStart THEN {} ELSE {"c0"},
   \* For each holder: the sign-in that issued its cookie answered prf: false, from a read made before a
   \* PRF upgrade's switch that had committed by the time the cookie was issued
   noPrfReply = [hld \in Holders |-> FALSE],
   \* The prf of each recover3 response
   rec3Prf = [rid \in Rec3Ids |-> FALSE],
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
   \* The condition `name` passes: its test holds, or DROP removes that condition
   Checked(name, test) == name \in DROP \/ test
   SessionCurrent(auth) == ~COND_WRITES \/ Matches(users, auth.t)
   \* _sessionUnchanged: the Users item's N equals the cookie's
   SessionUnchanged(auth) == users.N = auth.t.N
   \* The session condition of the logout and replace-words writes
   SessionCondition(auth) == IF WRITE_PATH THEN SessionUnchanged(auth) ELSE SessionCurrent(auth)
   EverExisted == UNION { authsHist[i] : i \in 1..Len(authsHist) }
   \* A recover3 or link request committed its write after recovery rid's recover3 or link request committed
   \* its own
   LaterRecover3(rid) == \E i \in 1..Len(rec3Done) : rec3Done[i] = rid /\ i < Len(rec3Done)
   \* I5 flag for a write that a cookie authorized. auth.t is the cookie's (L, N), or the pair that an
   \* earlier write of the same request left
   SessionWriteFlags(auth, flag) == IF Matches(users, auth.t) THEN {} ELSE {flag}
   \* I6 and I8 flags for a write that recovery rid makes after its recover3: a later recover3 has
   \* committed, or a committed replace changed the words rid's recover3 proved
   RecoveryWriteFlags(rid, i6Flag, i8Flag) ==
      (IF LaterRecover3(rid) THEN {i6Flag} ELSE {}) \cup (IF recWords[rid] \in replacedWords THEN {i8Flag} ELSE {})
}

\* verifyCookie: a Users read equal to the cookie, and a lookup that finds the session's passkey item
macro VerifyCookie(auth) {
   with (h \in LiveTokens,
         rec \in { rr \in UsersReads(h) : Matches(rr, tok[h]) },
         seenAuths \in { aa \in AuthsReads(h) : tok[h].L \in aa }) {
      auth := [t |-> tok[h], snap |-> rec];
      violations := violations
         \cup (IF bornDead[h] THEN {"deleted_passkey_session_accepted"} ELSE {})
         \cup (IF noPrfReply[h] THEN {"noprf_reply_session_accepted"} ELSE {});
   };
}

\* recover/verify's session start: L set to the request's passkey, N incremented, and the cookie issued
macro StartSession(pk, hld, rid) {
   with (newRec = [users EXCEPT !.L = pk, !.N = users.N + 1]) {
      issueH[hld] := Len(hist) + 1;
      users := newRec; hist := Append(hist, newRec);
      tok[hld] := [L |-> pk, N |-> newRec.N];
   };
   issued[hld] := TRUE;
   issueA[hld] := Len(authsHist);
   bornDead[hld] := pk \notin auths;
   recovering := FALSE;
   completed := completed \cup {rid};
   violations := violations
      \cup RecoveryWriteFlags(rid, "I6_recover_verify", "I8_recover_verify")
      \cup (IF accepted[Len(accepted)] # rid THEN {"recoveries_interleave"} ELSE {});
   seen := seen
      \cup {"recovery_done"}
      \cup (IF recWords[rid] \in {"w1", "w2"} THEN {"recovery_done_new_words"} ELSE {})
      \cup (IF \E other \in deleteAllRids : other # rid THEN {"recovery_done_after_partial_confirm"} ELSE {})
      \cup (IF pk \notin auths THEN {"born_dead_cookie"} ELSE {})
      \cup (IF \E other \in {"r", "q"} : other # hld /\ issued[other] THEN {"both_recoveries_done"} ELSE {})
      \cup (IF users.prf /\ ~PrfAtStart THEN {"recovery_done_after_upgrade"} ELSE {});
}

process (SignIn \in SignInIds)
variables cred = NONE, patched = FALSE, nAfter = 0, usersFirst = TRUE, siHolder = SHolderOf[self], siPrf = FALSE;
{
\* The passkey lookup, and the Users read whose prf and userCredEnc the response carries
M1: await self \in ACTIVE;
    with (c \in auths) { cred := c; };
    siPrf := users.prf;
    either { usersFirst := TRUE; } or { usersFirst := FALSE; };
M2: if (usersFirst) {
Mb1:   await userExists /\ (~BLOCK_SIGNIN \/ ~recovering);
       with (newRec = [users EXCEPT !.L = cred, !.N = users.N + 1]) {
          users := newRec; hist := Append(hist, newRec); nAfter := newRec.N;
       };
Ma1:   patched := cred \in auths;
    } else {
Ma2:   patched := cred \in auths;
Mb2:   await userExists /\ (~BLOCK_SIGNIN \/ ~recovering);
       with (newRec = [users EXCEPT !.L = cred, !.N = users.N + 1]) {
          users := newRec; hist := Append(hist, newRec); nAfter := newRec.N;
       };
    };
M4: if (patched) {
       tok[siHolder] := [L |-> cred, N |-> nAfter];
       issued[siHolder] := TRUE;
       issueH[siHolder] := Len(hist);
       issueA[siHolder] := Len(authsHist);
       bornDead[siHolder] := cred \notin auths;
       \* A PRF upgrade's switch committed after M1's read, so the response says prf: false on a PRF account
       noPrfReply[siHolder] := ~siPrf /\ users.prf;
       seen := seen
          \cup (IF cred \notin auths THEN {"born_dead_cookie"} ELSE {})
          \cup (IF ~siPrf /\ users.prf THEN {"signin_noprf_reply_after_switch"} ELSE {})
          \cup (IF \E other \in {"s", "t"} : other # siHolder /\ issued[other] THEN {"both_signins_done"} ELSE {})
          \* N moved since this request's write, and only a sign-in sets L to c0 or c1, so the other sign-in's
          \* write came after this one's
          \cup (IF users.N # nAfter /\ users.L \in {"c0", "c1"} THEN {"signins_overlap"} ELSE {});
    };
}

process (Logout \in {"lo"})
variables loAuth = [t |-> NOTOK, snap |-> NOREC];
{
LO1: await self \in ACTIVE;
     VerifyCookie(loAuth);
\* The patch is conditioned on the Users item existing and, under WRITE_PATH, on the cookie's N, or under
\* COND_WRITES on the cookie's (L, N). The request answers 200 whether or not the patch commits
LO2: if (userExists /\ Checked("logout_session", SessionCondition(loAuth))) {
        violations := violations \cup SessionWriteFlags(loAuth, "I5_logout");
        with (newRec = [users EXCEPT !.L = NONE, !.N = users.N + 1]) {
           users := newRec; hist := Append(hist, newRec);
        };
     };
     seen := seen \cup {"logout_done"};
}

process (AddPasskey \in AddIds)
variables apAuth = [t |-> NOTOK, snap |-> NOREC], apVer = 0;
{
PV1: await self \in ACTIVE;
     VerifyCookie(apAuth);
     addAuthorized := addAuthorized \cup {NewPasskey[self]};
     \* The passkey carries a passkey userCredEnc only when the cookie's read found a PRF account
     noCdp := noCdp \cup (IF apAuth.snap.prf THEN {} ELSE {NewPasskey[self]});
     if (~WRITE_PATH) {
        goto PV2;
     };
\* _getPasskeysState's consistent read of the version; a missing Users item ends the request
P1:  if (~userExists) {
        goto Done;
     } else {
        apVer := credVersion;
        if (PASSKEY_LIMIT = 0) {
           goto P2;
        };
     };
\* _checkAuthenticatorLimit's consistent count; at the limit the request ends with no write
PC:  if (Cardinality(auths) >= PASSKEY_LIMIT) {
        seen := seen \cup {"add_limit_refused"};
        goto Done;
     };
\* The transaction creates the passkey, and its Users write bumps the version, conditioned on the cookie's N
\* and on the version P1 read. A failed Users condition with the version unchanged ends the request, since N
\* moved
P2:  if (userExists /\ Checked("add_session", SessionUnchanged(apAuth)) /\ Checked("add_version", credVersion = apVer)) {
        violations := violations \cup SessionWriteFlags(apAuth, "I5_add_passkey");
        with (newAuths = auths \cup {NewPasskey[self]}) { auths := newAuths; authsHist := Append(authsHist, newAuths); };
        credVersion := credVersion + 1;
        seen := seen \cup {"passkey_added"};
        goto Done;
     } else if (userExists /\ credVersion = apVer) {
        seen := seen \cup {"add_refused"};
        goto Done;
     } else {
        seen := seen \cup {"add_retried"};
        goto P1;
     };
\* Under CREATE_VERSION, _getPasskeysState's consistent read: the request ends unless the cookie's (L, N)
\* is current, and the version is read. The passkey count that follows enforces only MAX_PASSKEYS, which
\* the model never reaches, so it has no step
PV2: if (CREATE_VERSION) {
        await userExists /\ Checked("add_read_session", Matches(users, apAuth.t));
        apVer := credVersion;
\* The transaction creates the passkey and bumps the version, conditioned on the version PV2 read and on the Users
\* item existing. A failed condition goes back to PV2
PV3:    if (userExists /\ Checked("add_version", credVersion = apVer)) {
           violations := violations \cup SessionWriteFlags(apAuth, "I5_add_passkey");
           with (newAuths = auths \cup {NewPasskey[self]}) { auths := newAuths; authsHist := Append(authsHist, newAuths); };
           credVersion := credVersion + 1;
           seen := seen \cup {"passkey_added"};
        } else {
           seen := seen \cup {"add_retried"};
           goto PV2;
        };
     } else {
        await SessionCurrent(apAuth);
        violations := violations \cup SessionWriteFlags(apAuth, "I5_add_passkey");
        with (newAuths = auths \cup {NewPasskey[self]}) { auths := newAuths; authsHist := Append(authsHist, newAuths); };
        credVersion := credVersion + 1;
        seen := seen \cup {"passkey_added"};
     };
}

process (Replace \in ReplaceIds)
variables rwAuth = [t |-> NOTOK, snap |-> NOREC];
{
RW1: await self \in ACTIVE;
     VerifyCookie(rwAuth);
RW2: await userExists /\ Checked("replace_session", SessionCondition(rwAuth));
     violations := violations \cup SessionWriteFlags(rwAuth, "I5_replace_words");
     \* On an account the cookie's read found PRF, the write also stores userCredEnc under the new words
     with (oldP = users.P,
           newRec = [users EXCEPT !.P = NewWords[self], !.E = IF rwAuth.snap.prf THEN NewWords[self] ELSE users.E]) {
        users := newRec; hist := Append(hist, newRec);
        \* A legacy account has no words to replace
        replacedWords := replacedWords \cup (IF oldP = NONE THEN {} ELSE {oldP});
        \* The other replace's words, overwritten although this request's read did not return them
        seen := seen
           \cup (IF \E other \in ReplaceIds : other # self /\ oldP = NewWords[other] /\ rwAuth.snap.P # oldP
                 THEN {"replaces_overlap"} ELSE {})
           \cup (IF rwAuth.snap.prf /\ ~PrfAtStart THEN {"words_replaced_after_upgrade"} ELSE {});
     };
}

process (Delete \in DeleteIds)
variables dpAuth = [t |-> NOTOK, snap |-> NOREC], cid = NONE, dpAction = "keep", dpVer = 0, dpLast = FALSE,
          dpExpect = FALSE;
{
A1: await self \in ACTIVE;
    VerifyCookie(dpAuth);
    with (c \in {"c0", "c1"}) { cid := c; };
    \* The client's last, from the passkey count when it sends the request
    dpExpect := LAST_FLAG /\ Cardinality(auths) = 1;
    if (~WRITE_PATH) {
       goto A3;
    };
\* _getPasskeysState's consistent read of the version; a missing Users item ends the request
D1: if (~userExists) {
       goto Done;
    } else {
       dpVer := credVersion;
    };
\* loadAuthenticators' consistent query. Finding exactly one passkey selects the transaction that also
\* deletes the user, whichever passkey that is
D2: dpLast := Cardinality(auths) = 1;
    \* Each attempt compares last with its own count, and a difference ends the request with no write
    if (LAST_FLAG /\ ~Checked("delete_flag", dpExpect = (Cardinality(auths) = 1))) {
       seen := seen \cup {"delete_flag_refused"};
       goto Done;
    };
\* The transaction. The passkey delete is conditioned on the passkey existing, and the Users part, either
\* the user delete or the Users write, on the cookie's N and on the version D1 read. A failed Users
\* condition with the version unchanged ends the request, since N moved. A failed passkey condition alone
\* ends it as well
D3: if (userExists
        /\ Checked(IF dpLast THEN "delete_last_session" ELSE "delete_other_session", SessionUnchanged(dpAuth))
        /\ Checked(IF dpLast THEN "delete_last_version" ELSE "delete_other_version", credVersion = dpVer)) {
       if (Checked(IF dpLast THEN "delete_last_exists" ELSE "delete_other_exists", cid \in auths)) {
          violations := violations \cup SessionWriteFlags(dpAuth, "I5_delete_passkey")
                        \cup (IF LAST_FLAG /\ dpLast /\ ~dpExpect THEN {"account_delete_unexpected"} ELSE {});
          with (newAuths = auths \ {cid}) { auths := newAuths; authsHist := Append(authsHist, newAuths); };
          if (dpLast) {
             userExists := FALSE;
             seen := seen \cup {"user_deleted"};
          } else {
             \* The Users write bumps the version and, when the passkey is the session's own, ends the session
             credVersion := credVersion + 1;
             with (own = (dpAuth.snap.L = cid)) {
                if (own) {
                   with (newRec = [users EXCEPT !.L = NONE, !.N = users.N + 1]) {
                      users := newRec; hist := Append(hist, newRec);
                   };
                };
                seen := seen \cup {IF own THEN "passkey_deleted_session_ended" ELSE "passkey_deleted_kept"};
             };
          };
       };
       goto Done;
    } else if (userExists /\ credVersion = dpVer) {
       seen := seen \cup {"delete_refused"};
       goto Done;
    } else {
       seen := seen \cup {"delete_retried"};
       goto D1;
    };
\* The transaction deletes the passkey, conditioned on it existing. Under COND_WRITES it also patches the
\* Users item, conditioned on the cookie's (L, N): it bumps the version and sets L and N to the cookie's,
\* or to none and N + 1 when the passkey is the session's own. dpAuth.t then holds the pair this write left
A3: await Checked("delete_session", SessionCurrent(dpAuth)) /\ (~COND_WRITES \/ userExists);
    if (cid \in auths) {
       violations := violations \cup SessionWriteFlags(dpAuth, "I5_delete_passkey");
       with (newAuths = auths \ {cid}) { auths := newAuths; authsHist := Append(authsHist, newAuths); };
       credVersion := credVersion + 1;
       if (COND_WRITES) {
          with (own = (dpAuth.snap.L = cid)) {
             with (newRec = [users EXCEPT !.L = IF own THEN NONE ELSE dpAuth.t.L,
                                          !.N = IF own THEN dpAuth.t.N + 1 ELSE dpAuth.t.N]) {
                if (~Matches(users, newRec)) {
                   users := newRec; hist := Append(hist, newRec);
                };
                dpAuth.t := [L |-> newRec.L, N |-> newRec.N];
             };
          };
       };
    } else {
       goto Done;
    };
A4: dpAction := IF auths = {} THEN "deleteUser" ELSE IF dpAuth.snap.L = cid THEN "endSession" ELSE "keep";
A5: if (dpAction = "deleteUser") {
       await userExists;
       violations := violations \cup SessionWriteFlags(dpAuth, "I5_delete_passkey");
       userExists := FALSE;
       seen := seen \cup {"user_deleted"};
    } else {
       if (dpAction = "endSession") {
          if (~COND_WRITES) {
             await userExists;
             violations := violations \cup SessionWriteFlags(dpAuth, "I5_delete_passkey");
             with (newRec = [users EXCEPT !.L = NONE, !.N = users.N + 1]) {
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
variables pRead = NONE, nAfter3 = 0, prfRead3 = FALSE;
{
\* The consistent Users read; the words proof needs P, so a legacy account has none to prove until words are set
R1: await self \in ACTIVE /\ userExists /\ users.P # NONE;
    pRead := users.P;
    prfRead3 := users.prf;
    recWords[self] := users.P;
    accepted := Append(accepted, self);
    violations := violations \cup (IF users.P \in replacedWords THEN {"I8_recover3"} ELSE {});
\* The session-clearing patch, conditioned on the Users item existing and, under WRITE_PATH, on P and
\* prf as R1 read them. A failed write is classified from the item it was evaluated against: an
\* unchanged prf means P failed (401), and a moved prf means a switch landed (409). Either ends the
\* request. The response's prf is the read this write was conditioned on
R2: await userExists;
    if (WRITE_PATH /\ ~(Checked("recover3_key", users.P = pRead) /\ Checked("recover3_prf", users.prf = prfRead3))) {
       seen := seen \cup (IF users.prf = prfRead3 THEN {"recover3_refused"} ELSE {"recover3_prf_refused"});
       goto Done;
    } else {
       violations := violations \cup (IF recWords[self] \in replacedWords THEN {"I8_recover3"} ELSE {});
       with (newRec = [users EXCEPT !.L = NONE, !.N = users.N + 1]) {
          users := newRec; hist := Append(hist, newRec); nAfter3 := newRec.N;
          rec3Prf[self] := prfRead3;
          seen := seen \cup (IF prfRead3 # newRec.prf THEN {"switch_inside_recover3"} ELSE {});
       };
       rec3Done := Append(rec3Done, self);
       recovering := TRUE;
    };
R3: chals := chals \cup {[purpose |-> "confirm", rec3 |-> self, P |-> pRead, N |-> nAfter3, len |-> Len(hist)]};
    goto Done;
}

process (Confirm \in ConfirmIds)
variables cChal = NOCHAL, cSnap = NOREC, cSnapLen = 0, cRid = NONE, pReadC = NONE, snapAuths = {}, snapVer = 0,
          snapN = 0, nAfterC = 0;
{
\* The router's consistent Users read, for a confirm challenge that recover3 has returned
C0: await self \in ACTIVE /\ userExists;
    with (ch \in { c \in chals : c.purpose = "confirm" }) { cChal := ch; };
    cSnap := users; cSnapLen := Len(hist);
\* The conditional delete compares the stored binding with the one built from C0's read
C1: if (cChal \in chals /\ cChal.P = cSnap.P /\ cChal.N = cSnap.N) {
       chals := chals \ {cChal};
       cRid := cChal.rec3;
       pReadC := cSnap.P;
       violations := violations \cup (IF cChal.len # cSnapLen THEN {"confirm_binding"} ELSE {});
       seen := seen \cup (IF cChal.len # Len(hist) THEN {"confirm_consumed_after_write"} ELSE {});
       if (~WRITE_PATH) {
          goto C2;
       };
    } else {
       goto Done;
    };
\* Under WRITE_PATH, the delete-all that link recovery shares. _getPasskeysState's consistent read of the
\* version; a missing Users item ends the request
CW1: if (~userExists) {
        goto Done;
     } else {
        snapVer := credVersion;
     };
\* The consistent query of the passkeys
CW2: snapAuths := auths;
\* One transaction deletes the queried passkeys and writes L = none, N + 1, bumping the version. It is
\* conditioned on the N and P of C0's read and on the version CW1 read. A failed condition with the version
\* unchanged ends the request, while a moved version or a missing item goes back to CW1
CW3: if (userExists /\ Checked("sweep_session", users.N = cSnap.N) /\ Checked("sweep_key", users.P = cSnap.P)
         /\ Checked("sweep_version", credVersion = snapVer)) {
        violations := violations \cup RecoveryWriteFlags(cRid, "I6_confirm", "I8_confirm");
        with (newAuths = auths \ snapAuths) { auths := newAuths; authsHist := Append(authsHist, newAuths); };
        evicted := evicted \cup snapAuths;
        deleteAllRids := deleteAllRids \cup {cRid};
        with (newRec = [users EXCEPT !.L = NONE, !.N = users.N + 1]) {
           users := newRec; hist := Append(hist, newRec);
        };
        nAfterC := cSnap.N + 1;
        credVersion := credVersion + 1;
        sweptBefore[cRid] := EverExisted \cup addAuthorized;
        goto C5;
     } else if (userExists /\ credVersion = snapVer) {
        seen := seen \cup {"sweep_refused"};
        goto Done;
     } else {
        seen := seen \cup {"sweep_retried"};
        goto CW1;
     };
C2: await userExists;
    snapVer := credVersion; snapN := users.N;
C2q: snapAuths := auths;
\* The server sends no batch delete for an empty query, and deleting passkeys that are already gone
\* changes nothing, so only a delete that removes a passkey counts as a write
C3: if (snapAuths \cap auths # {}) {
       violations := violations \cup RecoveryWriteFlags(cRid, "I6_confirm", "I8_confirm");
    };
    with (newAuths = auths \ snapAuths) { auths := newAuths; authsHist := Append(authsHist, newAuths); };
    if (~VERSION_SWEEP) { credVersion := credVersion + 1; };
    evicted := evicted \cup snapAuths;
    deleteAllRids := deleteAllRids \cup {cRid};
\* The Users patch adds 1 to N, under VERSION_SWEEP in a transaction conditioned on the version and N that
\* C2 read, which also bumps the version; the recover challenge binds C2's N + 1, as the code computes it
C4: await userExists;
    if (~VERSION_SWEEP) {
       violations := violations \cup RecoveryWriteFlags(cRid, "I6_confirm", "I8_confirm");
       with (newRec = [users EXCEPT !.L = NONE, !.N = users.N + 1]) {
          users := newRec; hist := Append(hist, newRec); nAfterC := newRec.N;
       };
       sweptBefore[cRid] := EverExisted \cup addAuthorized;
    } else if (Checked("sweep_version", credVersion = snapVer) /\ Checked("sweep_session", users.N = snapN)) {
       violations := violations \cup RecoveryWriteFlags(cRid, "I6_confirm", "I8_confirm");
       with (newRec = [users EXCEPT !.L = NONE, !.N = users.N + 1]) {
          users := newRec; hist := Append(hist, newRec);
       };
       nAfterC := snapN + 1;
       credVersion := credVersion + 1;
       sweptBefore[cRid] := EverExisted \cup addAuthorized;
    } else {
       seen := seen \cup {"sweep_retried"};
       goto C2;
    };
C5: chals := chals \cup {[purpose |-> "recover", rec3 |-> cRid, P |-> pReadC, N |-> nAfterC, len |-> Len(hist)]};
}

process (RecVerify \in VerifyIds)
variables vChal = NOCHAL, vSnap = NOREC, vSnapLen = 0, ridV = NONE, vVer = 0, myPk = PkOf[self],
          myHolder = VHolderOf[self];
{
\* The router's consistent Users read, for a recover challenge that confirm has returned; the handler
\* requires the read's L to be none
V0: await self \in ACTIVE /\ userExists /\ users.L = NONE;
    with (ch \in { c \in chals : c.purpose = "recover" }) { vChal := ch; };
    vSnap := users; vSnapLen := Len(hist);
\* The conditional delete compares the stored binding with the one built from V0's read
V1: if (vChal \in chals /\ vChal.P = vSnap.P /\ vChal.N = vSnap.N) {
       chals := chals \ {vChal};
       ridV := vChal.rec3;
       \* The client runs the recovery in the mode recover3's response gave. A read that found the other mode
       \* refuses its passkey
       violations := violations
          \cup (IF vChal.len # vSnapLen THEN {"recover_binding"} ELSE {})
          \cup (IF vChal.rec3 \in Rec3Ids /\ rec3Prf[vChal.rec3] # vSnap.prf THEN {"recovery_mode_split"} ELSE {});
       seen := seen \cup (IF vChal.len # Len(hist) THEN {"recover_consumed_after_write"} ELSE {});
       \* The passkey carries a passkey userCredEnc only when V0's read found a PRF account
       noCdp := noCdp \cup (IF vSnap.prf THEN {} ELSE {myPk});
    } else {
       goto Done;
    };
\* _getPasskeysState's consistent read of the version. Under VERIFY_TX without WRITE_PATH it ends the
\* request unless L and N are still those of V0's read
V2: if (~userExists \/ (VERIFY_TX /\ ~WRITE_PATH /\ ~Checked("verify_read_session", users.L = NONE /\ users.N = vSnap.N))) {
       goto Done;
    } else {
       vVer := credVersion;
    };
\* _checkAuthenticatorLimit's consistent count. Under VERIFY_TX or WRITE_PATH its limit is one, so the
\* request ends when any passkey exists. Without them the limit is MAX_PASSKEYS, which the model never reaches
V2q: if ((VERIFY_TX \/ WRITE_PATH) /\ ~Checked("verify_count", auths = {})) {
        goto Done;
     };
\* Under WRITE_PATH, one transaction creates the passkey and starts the session, conditioned on V0's N and on
\* the version V2 read. A failed condition with the version unchanged ends the request, while a moved
\* version or a missing item goes back to V2.
\* Otherwise the create transaction is conditioned on the version V2 read and on the Users item existing; a
\* moved version goes back to V2. Under VERIFY_TX the same transaction starts the session, conditioned on L
\* and N being those of V0's read, and a failed condition ends the request
V2c: if (WRITE_PATH) {
        if (userExists /\ Checked("verify_session", users.N = vSnap.N) /\ Checked("verify_version", credVersion = vVer)) {
           with (newAuths = auths \cup {myPk}) { auths := newAuths; authsHist := Append(authsHist, newAuths); };
           credVersion := credVersion + 1;
           StartSession(myPk, myHolder, ridV);
           goto Done;
        } else if (userExists /\ credVersion = vVer) {
           seen := seen \cup {"recover_create_refused"};
           goto Done;
        } else {
           seen := seen \cup {"recover_create_retried"};
           goto V2;
        };
     } else if (~userExists \/ (VERIFY_TX /\ ~(Checked("verify_lempty", users.L = NONE)
                                        /\ Checked("verify_session", users.N = vSnap.N)))) {
        goto Done;
     } else if (~Checked("verify_version", credVersion = vVer)) {
        seen := seen \cup {"recover_create_retried"};
        goto V2;
     } else if (VERIFY_TX) {
        with (newAuths = auths \cup {myPk}) { auths := newAuths; authsHist := Append(authsHist, newAuths); };
        credVersion := credVersion + 1;
        StartSession(myPk, myHolder, ridV);
        goto Done;
     } else {
        with (newAuths = auths \cup {myPk}) { auths := newAuths; authsHist := Append(authsHist, newAuths); };
        credVersion := credVersion + 1;
        violations := violations \cup RecoveryWriteFlags(ridV, "I6_recover_verify", "I8_recover_verify");
     };
\* _startSession: a Users write conditioned only on the item existing
V3: await userExists;
    StartSession(myPk, myHolder, ridV);
}

process (Link \in LinkIds)
variables lSnap = NOREC, lSnapRecs = 0, lVer = 0, lAuths = {};
{
\* postRecover's consistent Users read. An account with P has moved to recovery words, and the request ends.
\* The userCred proof always matches in the model
K1: await self \in ACTIVE /\ userExists;
    if (users.P # NONE) {
       goto Done;
    } else {
       lSnap := users;
       lSnapRecs := Len(rec3Done);
       accepted := Append(accepted, self);
    };
\* The delete-all that confirm makes under WRITE_PATH. _getPasskeysState's consistent read of the version; a
\* missing Users item ends the request
K2: if (~userExists) {
       goto Done;
    } else {
       lVer := credVersion;
    };
\* The consistent query of the passkeys
K3: lAuths := auths;
\* One transaction deletes the queried passkeys and writes L = none, N + 1, bumping the version. It is
\* conditioned on the N and P of K1's read and on the version K2 read, and a failure is decided as in CW3
K4: if (userExists /\ Checked("sweep_session", users.N = lSnap.N) /\ Checked("sweep_key", users.P = lSnap.P)
        /\ Checked("sweep_version", credVersion = lVer)) {
       violations := violations
          \cup (IF Len(rec3Done) > lSnapRecs THEN {"I6_link"} ELSE {})
          \cup (IF users.P # NONE THEN {"I9_link"} ELSE {});
       with (newAuths = auths \ lAuths) { auths := newAuths; authsHist := Append(authsHist, newAuths); };
       evicted := evicted \cup lAuths;
       deleteAllRids := deleteAllRids \cup {self};
       with (newRec = [users EXCEPT !.L = NONE, !.N = users.N + 1]) {
          users := newRec; hist := Append(hist, newRec);
       };
       credVersion := credVersion + 1;
       sweptBefore[self] := EverExisted \cup addAuthorized;
       rec3Done := Append(rec3Done, self);
       recovering := TRUE;
       seen := seen \cup {"link_done"};
    } else if (userExists /\ credVersion = lVer) {
       seen := seen \cup {"link_refused"};
       goto Done;
    } else {
       seen := seen \cup {"sweep_retried"};
       goto K2;
    };
\* registrationOptions stores the recover challenge, bound to K1's P (none) and K1's N + 1
K5: chals := chals \cup {[purpose |-> "recover", rec3 |-> self, P |-> lSnap.P, N |-> lSnap.N + 1, len |-> Len(hist)]};
}

process (Upgrade \in UpgradeIds)
variables upAuth = [t |-> NOTOK, snap |-> NOREC], upVer = 0, upList = {}, upPk = UPkOf[self], upHolder = UHolderOf[self];
{
\* prfupgrade/verify. verifyCookie's read, without the consistent read the server makes on this route, so that
\* no property rests on it. The request ends unless the read found a no-PRF account with P. The prfupgrade
\* challenge, bound at options to the (P, N) of that route's read, is consumed against this read's; a binding
\* that fails only ends the request, so the model takes it as passing
U1: await self \in ACTIVE;
    VerifyCookie(upAuth);
    if (upAuth.snap.prf \/ upAuth.snap.P = NONE) {
       goto Done;
    };
\* _getPasskeysState's consistent read of the version; a missing Users item ends the request
U2: if (~userExists) {
       goto Done;
    } else {
       upVer := credVersion;
    };
\* The consistent query of the passkeys the switch deletes
U3: upList := auths;
\* The switch, one transaction: create the new passkey with its passkey userCredEnc, delete the queried
\* passkeys, and write prf := true, userCredEnc under P as U1 read it, L := the new passkey and N + 1, bumping
\* the version. Its Users write is conditioned on the cookie's N, on P as U1 read it and on the version U2
\* read. A failed condition with the version unchanged ends the request, while a moved version or a missing
\* item goes back to U2
U4: if (userExists /\ Checked("upgrade_session", SessionUnchanged(upAuth))
        /\ Checked("upgrade_key", users.P = upAuth.snap.P) /\ Checked("upgrade_version", credVersion = upVer)) {
       violations := violations \cup SessionWriteFlags(upAuth, "I5_upgrade");
       with (newAuths = (auths \ upList) \cup {upPk}) { auths := newAuths; authsHist := Append(authsHist, newAuths); };
       credVersion := credVersion + 1;
       with (newRec = [users EXCEPT !.L = upPk, !.N = users.N + 1, !.prf = TRUE, !.E = upAuth.snap.P]) {
          issueH[upHolder] := Len(hist) + 1;
          users := newRec; hist := Append(hist, newRec);
          tok[upHolder] := [L |-> upPk, N |-> newRec.N];
       };
       issued[upHolder] := TRUE;
       issueA[upHolder] := Len(authsHist);
       seen := seen \cup {"upgrade_done"};
       goto Done;
    } else if (userExists /\ credVersion = upVer) {
       seen := seen \cup {"upgrade_refused"} \cup (IF users.prf THEN {"upgrade_refused_after_switch"} ELSE {});
       goto Done;
    } else {
       seen := seen \cup {"upgrade_retried"};
       goto U2;
    };
}

process (Obs \in ObsIds)
variables holder = HolderOf[self];
{
O1: await self \in ACTIVE /\ issued[holder] /\ userExists /\ Matches(users, tok[holder]) /\ tok[holder].L \in auths;
    \* I3: the cookie's (L, N) verifies although the Users item had moved away from that pair before
    violations := violations
       \cup (IF \E i \in 1..(Len(hist) - 1) : Matches(hist[i], tok[holder]) /\ ~Matches(hist[i + 1], tok[holder])
             THEN {"I3_ended_session_verified"} ELSE {})
       \cup (IF tok[holder].L \in evicted THEN {"evicted_session_verified"} ELSE {});
    seen := seen \cup {"verified_" \o holder};
}
} *)
\* BEGIN TRANSLATION
\* END TRANSLATION

\* The properties named I<n> are numbered account invariants, each stated where it is defined. I5, I6
\* and I8 are checked per handler, so that one handler's violation does not hide another's.

\* I1, no orphan passkey: a passkey item exists only while its Users item exists
Inv_I1_NoOrphanPasskey == userExists \/ auths = {}
\* I2, one current session: at most one cookie matches the Users item's (L, N)
Inv_I2_OneSession == Cardinality({hld \in Holders : issued[hld] /\ Matches(users, tok[hld])}) <= 1
\* I3, an ended session stays ended: once the Users item's (L, N) moves away from a cookie's pair, a
\* consistent check never accepts that cookie again, the cookie of a logout included
Inv_I3_EndedSessionStaysEnded == "I3_ended_session_verified" \notin violations
\* I4, no session on a deleted passkey: verifyCookie never accepts a cookie issued for a passkey that was
\* already deleted, and a consistent check never accepts a session on a passkey a confirm deleted. The
\* second part holds by construction, since the observer's lookup requires the session's passkey
Inv_I4_NoSessionOnDeletedPasskey ==
   {"deleted_passkey_session_accepted", "evicted_session_verified"} \cap violations = {}
\* I5, session writes need a current session: a write that a cookie authorized commits only while the
\* Users item holds that cookie's (L, N), or the pair that an earlier write of the same request left
Inv_I5_Logout == "I5_logout" \notin violations
Inv_I5_AddPasskey == "I5_add_passkey" \notin violations
Inv_I5_ReplaceWords == "I5_replace_words" \notin violations
Inv_I5_DeletePasskey == "I5_delete_passkey" \notin violations
Inv_I5_Upgrade == "I5_upgrade" \notin violations
\* I6, one recovery at a time: a recovery's writes after its recover3 or link request commit only while no
\* later recover3 or link request has committed, and a link request's delete-all commits only while no
\* recover3 or link request has committed since its read
Inv_I6_Confirm == "I6_confirm" \notin violations
Inv_I6_RecoverVerify == "I6_recover_verify" \notin violations
Inv_I6_Link == "I6_link" \notin violations
\* I7, recovery evicts: once a recovery has completed, no passkey remains that existed, or whose add request
\* had passed verifyCookie, when its delete-all committed
Inv_I7_RecoveryEvicts == \A rid \in completed : auths \cap sweptBefore[rid] = {}
\* I7x, a delete-all evicts: once a delete-all has committed, no passkey remains that existed, or whose add
\* request had passed verifyCookie, when it committed. Unlike I7 it does not wait for the recovery to complete
Inv_I7x_DeleteAllEvicts == \A rid \in deleteAllRids : auths \cap sweptBefore[rid] = {}
\* An account keeps a passkey: a Users item has no passkey only after a delete-all, which starts a recovery
Inv_AccountKeepsPasskey == (userExists /\ auths = {}) => deleteAllRids # {}
\* An account is deleted only on purpose: under LAST_FLAG, a delete passkey request deletes the account only
\* when its last was true
Inv_AccountDeleteExpected == "account_delete_unexpected" \notin violations
\* I11, the passkey limit holds: an account never has more than PASSKEY_LIMIT passkeys, when it is set
Inv_I11_PasskeyLimit == PASSKEY_LIMIT = 0 \/ Cardinality(auths) <= PASSKEY_LIMIT
\* I8, replaced words are dead: once a replacement commits, no recover3 accepts the replaced words, and no
\* recovery whose recover3 accepted them writes
Inv_I8_Recover3 == "I8_recover3" \notin violations
Inv_I8_Confirm == "I8_confirm" \notin violations
Inv_I8_RecoverVerify == "I8_recover_verify" \notin violations
\* I9, the link ends at the move to words: no link request's delete-all commits once P is set. A recover
\* challenge that a link request stored binds no P, so its consume fails once P is set
Inv_I9_Link == "I9_link" \notin violations
\* I12, N and v only increase
Act_I12_CountersOnlyIncrease == [][users'.N >= users.N /\ credVersion' >= credVersion]_vars
\* I17, L never changes alone: every write that changes L also increases N
Act_I17_LChangesWithN == [][users'.L # users.L => users'.N > users.N]_vars
\* I14, the recovery key and its userCred stay paired: on a PRF account, userCredEnc is under the words of P
Inv_I14_RecoveryKeyPaired == users.prf => users.E = users.P
\* I15, PRF state only moves to PRF: no write turns a PRF account into a no-PRF one
Act_I15_PrfOnlyToPrf == [][users.prf => users'.prf]_vars
\* I19, every passkey of a PRF account holds userCred: each has a passkey userCredEnc
Inv_I19_PasskeysHoldUserCred == users.prf => auths \cap noCdp = {}
\* A recovery's responses agree on prf: recover/verify's read finds the mode recover3's response gave
Inv_RecoveryModeAgrees == "recovery_mode_split" \notin violations
\* A sign-in whose response said prf: false from a read made before a PRF upgrade's switch never starts a
\* session that verifyCookie accepts
Inv_NoPrfReplySessionRefused == "noprf_reply_session_accepted" \notin violations

\* S-B1, S-B2: a challenge is consumed only by a request whose Users read found the record unwritten
\* since the challenge was stored. A write between that read and the consume goes undetected; the
\* witnesses NoConfirmConsumeAfterWrite and NoRecoverConsumeAfterWrite show it is reachable, so each
\* write that follows a consume needs a condition of its own
Inv_ConfirmBinding == "confirm_binding" \notin violations
Inv_RecoverBinding == "recover_binding" \notin violations
\* S-B3 as first stated: a recovery cannot complete once a later recover3 was accepted. Violated: the
\* later recover3 sits between its proof check and its write, which then ends the completed recovery's
\* session. I6, which orders writes by committed recover3 writes rather than accepted proofs, is the
\* guarantee to check instead
Inv_NoInterleave == "recoveries_interleave" \notin violations

\* Witnesses, expected to be violated
NoLogout == "logout_done" \notin seen
NoUserDelete == "user_deleted" \notin seen
NoDeleteEndedSession == "passkey_deleted_session_ended" \notin seen
NoDeleteKept == "passkey_deleted_kept" \notin seen
NoSigninVerified == "verified_s" \notin seen
NoSignin2Verified == "verified_t" \notin seen
NoBothSigninsDone == "both_signins_done" \notin seen
NoSigninsOverlap == "signins_overlap" \notin seen
NoRecoveryDone == "recovery_done" \notin seen
NoRecoveryNewWords == "recovery_done_new_words" \notin seen
NoReplacesOverlap == "replaces_overlap" \notin seen
NoRecoveryAfterPartial == "recovery_done_after_partial_confirm" \notin seen
NoRecoveryTokenVerified == "verified_r" \notin seen
NoBornDeadCookie == "born_dead_cookie" \notin seen
NoPasskeyAdded == "passkey_added" \notin seen
NoAddRetry == "add_retried" \notin seen
NoAddRefused == "add_refused" \notin seen
NoAddLimitRefused == "add_limit_refused" \notin seen
NoDeleteRetry == "delete_retried" \notin seen
NoDeleteRefused == "delete_refused" \notin seen
NoDeleteFlagRefused == "delete_flag_refused" \notin seen
NoSweepRetry == "sweep_retried" \notin seen
NoSweepRefused == "sweep_refused" \notin seen
NoRecover3Refused == "recover3_refused" \notin seen
NoRecoverCreateRetry == "recover_create_retried" \notin seen
NoRecoverCreateRefused == "recover_create_refused" \notin seen
NoLinkDone == "link_done" \notin seen
NoLinkRefused == "link_refused" \notin seen
NoBothRecoveriesDone == "both_recoveries_done" \notin seen
NoConfirmConsumeAfterWrite == "confirm_consumed_after_write" \notin seen
NoRecoverConsumeAfterWrite == "recover_consumed_after_write" \notin seen
NoUpgradeDone == "upgrade_done" \notin seen
NoUpgradeRetry == "upgrade_retried" \notin seen
NoUpgradeRefused == "upgrade_refused" \notin seen
NoUpgradeRefusedAfterSwitch == "upgrade_refused_after_switch" \notin seen
NoWordsReplacedAfterUpgrade == "words_replaced_after_upgrade" \notin seen
NoUpgradeTokenVerified == "verified_u" \notin seen
NoNoPrfReplyAfterSwitch == "signin_noprf_reply_after_switch" \notin seen
NoSwitchInsideRecover3 == "switch_inside_recover3" \notin seen
NoRecover3PrfRefused == "recover3_prf_refused" \notin seen
NoRecoveryAfterUpgrade == "recovery_done_after_upgrade" \notin seen
NoUpgradeAfterOtherDelete == ~({"passkey_deleted_kept", "upgrade_retried", "upgrade_done"} \subseteq seen)
NoUpgradeRefusedAfterOwnDelete == ~({"passkey_deleted_session_ended", "upgrade_refused"} \subseteq seen)

(* VARIANTS
DEFAULTS STALE_WINDOW=1 COND_WRITES=FALSE BLOCK_SIGNIN=FALSE VERSION_SWEEP=FALSE CREATE_VERSION=FALSE STALE_LOOKUP=FALSE FRESH_CONSISTENT=FALSE VERIFY_TX=FALSE WRITE_PATH=FALSE LEGACY=FALSE LAST_FLAG=FALSE PASSKEY_LIMIT=0 DROP={}
unconditional-session ACTIVE={"si","lo","ap","rw","dp","obs_a","obs_s"} Inv_I2_OneSession:holds Inv_I3_EndedSessionStaysEnded:holds Inv_I1_NoOrphanPasskey:violated NoLogout:violated NoUserDelete:violated NoDeleteEndedSession:violated NoDeleteKept:violated NoSigninVerified:violated
unconditional-recovery ACTIVE={"si","ap","rw","r3a","cfa","rva","obs_a","obs_s","obs_r"} Inv_I2_OneSession:holds Inv_I4_NoSessionOnDeletedPasskey:holds Inv_ConfirmBinding:holds Inv_RecoverBinding:holds Inv_I8_Recover3:violated Inv_I8_RecoverVerify:violated Inv_I7_RecoveryEvicts:violated NoRecoveryDone:violated NoRecoveryNewWords:violated NoRecoveryTokenVerified:violated
unconditional-two-recoveries ACTIVE={"rw","r3a","r3b","cfa","cfb","rva","obs_a","obs_r"} Inv_NoInterleave:violated Inv_ConfirmBinding:holds Inv_RecoverBinding:holds Inv_I8_RecoverVerify:violated NoRecoveryDone:violated NoRecoveryAfterPartial:violated
conditional-session ACTIVE={"si","lo","ap","rw","dp","obs_a","obs_s"} COND_WRITES=TRUE VERSION_SWEEP=TRUE CREATE_VERSION=TRUE STALE_LOOKUP=TRUE FRESH_CONSISTENT=TRUE Inv_I1_NoOrphanPasskey:holds Inv_I2_OneSession:holds Inv_I3_EndedSessionStaysEnded:holds Inv_I4_NoSessionOnDeletedPasskey:holds Inv_I5_Logout:holds Inv_I5_AddPasskey:violated Inv_I5_ReplaceWords:holds Inv_I5_DeletePasskey:violated Act_I12_CountersOnlyIncrease:holds Act_I17_LChangesWithN:holds NoLogout:violated NoUserDelete:violated NoDeleteEndedSession:violated NoDeleteKept:violated NoSigninVerified:violated NoBornDeadCookie:violated NoPasskeyAdded:violated NoAddRetry:violated
conditional-session-stale ACTIVE={"si","lo","ap","rw","dp","obs_a","obs_s"} COND_WRITES=TRUE VERSION_SWEEP=TRUE CREATE_VERSION=TRUE STALE_LOOKUP=TRUE Inv_I2_OneSession:holds Inv_I3_EndedSessionStaysEnded:holds Inv_I4_NoSessionOnDeletedPasskey:violated Inv_I1_NoOrphanPasskey:violated NoLogout:violated NoUserDelete:violated NoDeleteEndedSession:violated NoDeleteKept:violated NoSigninVerified:violated
conditional-two-recoveries ACTIVE={"rw","r3a","r3b","cfa","cfb","rva","rvb","obs_a","obs_r"} COND_WRITES=TRUE VERSION_SWEEP=TRUE CREATE_VERSION=TRUE STALE_LOOKUP=TRUE FRESH_CONSISTENT=TRUE VERIFY_TX=TRUE Inv_NoInterleave:violated Inv_ConfirmBinding:holds Inv_RecoverBinding:holds Inv_I6_Confirm:violated Inv_I6_RecoverVerify:violated Inv_I7_RecoveryEvicts:holds Inv_I8_Recover3:violated Inv_I8_Confirm:violated Inv_I8_RecoverVerify:holds Act_I12_CountersOnlyIncrease:holds Act_I17_LChangesWithN:holds NoRecoveryDone:violated NoRecoveryAfterPartial:violated NoSweepRetry:violated NoBothRecoveriesDone:violated NoConfirmConsumeAfterWrite:violated NoRecoverConsumeAfterWrite:violated
conditional-two-recoveries-split-verify ACTIVE={"rw","r3a","r3b","cfa","cfb","rva","rvb","obs_a","obs_r"} COND_WRITES=TRUE VERSION_SWEEP=TRUE CREATE_VERSION=TRUE STALE_LOOKUP=TRUE FRESH_CONSISTENT=TRUE Inv_ConfirmBinding:holds Inv_RecoverBinding:holds Inv_I8_RecoverVerify:violated Inv_I6_RecoverVerify:violated NoRecoverCreateRetry:violated NoBothRecoveriesDone:violated
versioned-sweep-create-version ACTIVE={"si","ap","rw","r3a","cfa","rva","obs_a","obs_s","obs_r"} VERSION_SWEEP=TRUE CREATE_VERSION=TRUE Inv_I2_OneSession:holds Inv_I4_NoSessionOnDeletedPasskey:holds Inv_ConfirmBinding:holds Inv_RecoverBinding:holds Inv_I8_Recover3:violated Inv_I8_RecoverVerify:violated Inv_I7_RecoveryEvicts:holds NoRecoveryDone:violated NoRecoveryNewWords:violated NoRecoveryTokenVerified:violated
conditional-writes ACTIVE={"si","ap","rw","r3a","cfa","rva","obs_a","obs_s","obs_r"} COND_WRITES=TRUE Inv_I2_OneSession:holds Inv_I4_NoSessionOnDeletedPasskey:holds Inv_ConfirmBinding:holds Inv_RecoverBinding:holds Inv_I8_Recover3:violated Inv_I8_RecoverVerify:violated Inv_I7_RecoveryEvicts:violated NoRecoveryDone:violated NoRecoveryNewWords:violated NoRecoveryTokenVerified:violated
conditional-writes-block-signin ACTIVE={"si","ap","rw","r3a","cfa","rva","obs_a","obs_s","obs_r"} COND_WRITES=TRUE BLOCK_SIGNIN=TRUE Inv_I2_OneSession:holds Inv_I4_NoSessionOnDeletedPasskey:holds Inv_ConfirmBinding:holds Inv_RecoverBinding:holds Inv_I8_Recover3:violated Inv_I8_RecoverVerify:holds Inv_I7_RecoveryEvicts:holds NoRecoveryDone:violated NoRecoveryNewWords:violated NoRecoveryTokenVerified:violated
versioned-sweep ACTIVE={"si","ap","rw","r3a","cfa","rva","obs_a","obs_s","obs_r"} VERSION_SWEEP=TRUE Inv_I2_OneSession:holds Inv_I4_NoSessionOnDeletedPasskey:holds Inv_ConfirmBinding:holds Inv_RecoverBinding:holds Inv_I8_Recover3:violated Inv_I8_RecoverVerify:violated Inv_I7_RecoveryEvicts:violated NoRecoveryDone:violated NoRecoveryNewWords:violated NoRecoveryTokenVerified:violated
versioned-sweep-conditional-writes ACTIVE={"si","ap","rw","r3a","cfa","rva","obs_a","obs_s","obs_r"} VERSION_SWEEP=TRUE COND_WRITES=TRUE CREATE_VERSION=TRUE STALE_LOOKUP=TRUE FRESH_CONSISTENT=TRUE VERIFY_TX=TRUE Inv_I2_OneSession:holds Inv_I4_NoSessionOnDeletedPasskey:holds Inv_ConfirmBinding:holds Inv_RecoverBinding:holds Inv_I7_RecoveryEvicts:holds Inv_I8_Recover3:violated Inv_I8_Confirm:violated Inv_I8_RecoverVerify:holds Inv_I5_AddPasskey:violated Inv_I5_ReplaceWords:holds Act_I12_CountersOnlyIncrease:holds Act_I17_LChangesWithN:holds NoRecoveryDone:violated NoRecoveryNewWords:violated NoRecoveryTokenVerified:violated NoBornDeadCookie:violated NoPasskeyAdded:violated NoAddRetry:violated NoSweepRetry:violated
versioned-sweep-conditional-writes-stale ACTIVE={"si","ap","rw","r3a","cfa","rva","obs_a","obs_s","obs_r"} VERSION_SWEEP=TRUE COND_WRITES=TRUE CREATE_VERSION=TRUE STALE_LOOKUP=TRUE VERIFY_TX=TRUE Inv_I2_OneSession:holds Inv_I4_NoSessionOnDeletedPasskey:violated Inv_ConfirmBinding:holds Inv_RecoverBinding:holds Inv_I8_Recover3:violated Inv_I8_RecoverVerify:holds Inv_I7_RecoveryEvicts:holds NoRecoveryDone:violated NoRecoveryNewWords:violated NoRecoveryTokenVerified:violated
conditional-delete-recovery ACTIVE={"ap","dp","r3a","cfa","rva","obs_a","obs_r"} COND_WRITES=TRUE VERSION_SWEEP=TRUE CREATE_VERSION=TRUE STALE_LOOKUP=TRUE FRESH_CONSISTENT=TRUE VERIFY_TX=TRUE Inv_I1_NoOrphanPasskey:violated Inv_I2_OneSession:holds Inv_I3_EndedSessionStaysEnded:holds Inv_I4_NoSessionOnDeletedPasskey:holds Inv_I5_AddPasskey:violated Inv_I5_DeletePasskey:violated Inv_I7_RecoveryEvicts:holds Inv_ConfirmBinding:holds Inv_RecoverBinding:holds Inv_I8_RecoverVerify:holds Act_I12_CountersOnlyIncrease:holds Act_I17_LChangesWithN:holds NoUserDelete:violated NoDeleteEndedSession:violated NoDeleteKept:violated NoPasskeyAdded:violated NoRecoveryDone:violated NoRecoveryTokenVerified:violated
write-path-session ACTIVE={"si","lo","ap","rw","dp","obs_a","obs_s"} WRITE_PATH=TRUE VERSION_SWEEP=TRUE VERIFY_TX=TRUE STALE_LOOKUP=TRUE FRESH_CONSISTENT=TRUE Inv_I1_NoOrphanPasskey:holds Inv_I2_OneSession:holds Inv_I3_EndedSessionStaysEnded:holds Inv_I4_NoSessionOnDeletedPasskey:holds Inv_I5_Logout:holds Inv_I5_AddPasskey:holds Inv_I5_ReplaceWords:holds Inv_I5_DeletePasskey:holds Act_I12_CountersOnlyIncrease:holds Act_I17_LChangesWithN:holds NoLogout:violated NoUserDelete:violated NoDeleteEndedSession:violated NoDeleteKept:violated NoSigninVerified:violated NoBornDeadCookie:violated NoPasskeyAdded:violated NoAddRetry:violated NoAddRefused:violated NoDeleteRetry:violated NoDeleteRefused:violated
write-path-session-stale ACTIVE={"si","lo","ap","rw","dp","obs_a","obs_s"} WRITE_PATH=TRUE VERSION_SWEEP=TRUE VERIFY_TX=TRUE STALE_LOOKUP=TRUE Inv_I1_NoOrphanPasskey:holds Inv_I2_OneSession:holds Inv_I3_EndedSessionStaysEnded:holds Inv_I4_NoSessionOnDeletedPasskey:violated Inv_I5_Logout:holds Inv_I5_AddPasskey:holds Inv_I5_ReplaceWords:holds Inv_I5_DeletePasskey:holds Act_I12_CountersOnlyIncrease:holds Act_I17_LChangesWithN:holds NoLogout:violated NoUserDelete:violated NoDeleteEndedSession:violated NoDeleteKept:violated NoSigninVerified:violated
write-path-recovery ACTIVE={"si","ap","rw","r3a","cfa","rva","obs_a","obs_s","obs_r"} WRITE_PATH=TRUE VERSION_SWEEP=TRUE VERIFY_TX=TRUE STALE_LOOKUP=TRUE FRESH_CONSISTENT=TRUE Inv_I2_OneSession:holds Inv_I4_NoSessionOnDeletedPasskey:holds Inv_ConfirmBinding:holds Inv_RecoverBinding:holds Inv_I7_RecoveryEvicts:holds Inv_I7x_DeleteAllEvicts:holds Inv_I8_Recover3:holds Inv_I8_Confirm:holds Inv_I8_RecoverVerify:holds Inv_I5_AddPasskey:holds Inv_I5_ReplaceWords:holds Act_I12_CountersOnlyIncrease:holds Act_I17_LChangesWithN:holds NoRecoverCreateRetry:holds NoRecoveryDone:violated NoRecoveryNewWords:violated NoRecoveryTokenVerified:violated NoBornDeadCookie:violated NoPasskeyAdded:violated NoAddRetry:violated NoAddRefused:violated NoSweepRetry:violated NoSweepRefused:violated NoRecover3Refused:violated NoRecoverCreateRefused:violated
write-path-recovery-stale ACTIVE={"si","ap","rw","r3a","cfa","rva","obs_a","obs_s","obs_r"} WRITE_PATH=TRUE VERSION_SWEEP=TRUE VERIFY_TX=TRUE STALE_LOOKUP=TRUE Inv_I2_OneSession:holds Inv_I4_NoSessionOnDeletedPasskey:violated Inv_ConfirmBinding:holds Inv_RecoverBinding:holds Inv_I8_Recover3:holds Inv_I8_RecoverVerify:holds Inv_I7_RecoveryEvicts:holds NoRecoveryDone:violated NoRecoveryNewWords:violated NoRecoveryTokenVerified:violated NoRecoverCreateRetry:violated
write-path-two-recoveries ACTIVE={"rw","r3a","r3b","cfa","cfb","rva","rvb","obs_a","obs_r"} WRITE_PATH=TRUE VERSION_SWEEP=TRUE VERIFY_TX=TRUE STALE_LOOKUP=TRUE FRESH_CONSISTENT=TRUE Inv_NoInterleave:violated Inv_ConfirmBinding:holds Inv_RecoverBinding:holds Inv_I6_Confirm:holds Inv_I6_RecoverVerify:holds Inv_I7_RecoveryEvicts:holds Inv_I7x_DeleteAllEvicts:holds Inv_I8_Recover3:holds Inv_I8_Confirm:holds Inv_I8_RecoverVerify:holds Inv_I5_ReplaceWords:holds Act_I12_CountersOnlyIncrease:holds Act_I17_LChangesWithN:holds NoRecoveryDone:violated NoRecoveryAfterPartial:violated NoSweepRetry:violated NoSweepRefused:violated NoRecover3Refused:violated NoRecoverCreateRetry:violated NoRecoverCreateRefused:violated NoBothRecoveriesDone:violated NoConfirmConsumeAfterWrite:violated NoRecoverConsumeAfterWrite:violated
write-path-delete-recovery ACTIVE={"ap","dp","r3a","cfa","rva","obs_a","obs_r"} WRITE_PATH=TRUE VERSION_SWEEP=TRUE VERIFY_TX=TRUE STALE_LOOKUP=TRUE FRESH_CONSISTENT=TRUE Inv_I1_NoOrphanPasskey:holds Inv_I2_OneSession:holds Inv_I3_EndedSessionStaysEnded:holds Inv_I4_NoSessionOnDeletedPasskey:holds Inv_I5_AddPasskey:holds Inv_I5_DeletePasskey:holds Inv_I7_RecoveryEvicts:holds Inv_I7x_DeleteAllEvicts:holds Inv_ConfirmBinding:holds Inv_RecoverBinding:holds Inv_I8_RecoverVerify:holds Act_I12_CountersOnlyIncrease:holds Act_I17_LChangesWithN:holds NoUserDelete:violated NoDeleteEndedSession:violated NoDeleteKept:violated NoPasskeyAdded:violated NoRecoveryDone:violated NoRecoveryTokenVerified:violated NoAddRefused:violated NoDeleteRetry:violated NoDeleteRefused:violated
write-path-two-signins ACTIVE={"si","si2","lo","ap","dp","obs_a","obs_s","obs_t"} WRITE_PATH=TRUE VERSION_SWEEP=TRUE VERIFY_TX=TRUE STALE_LOOKUP=TRUE FRESH_CONSISTENT=TRUE Inv_I1_NoOrphanPasskey:holds Inv_I2_OneSession:holds Inv_I3_EndedSessionStaysEnded:holds Inv_I4_NoSessionOnDeletedPasskey:holds Inv_I5_Logout:holds Inv_I5_AddPasskey:holds Inv_I5_DeletePasskey:holds Act_I12_CountersOnlyIncrease:holds Act_I17_LChangesWithN:holds NoBothSigninsDone:violated NoSigninsOverlap:violated NoSignin2Verified:violated NoLogout:violated NoUserDelete:violated NoDeleteEndedSession:violated NoDeleteKept:violated NoSigninVerified:violated NoBornDeadCookie:violated NoPasskeyAdded:violated NoAddRetry:violated NoAddRefused:violated NoDeleteRetry:violated NoDeleteRefused:violated
write-path-two-signins-replace ACTIVE={"si","si2","lo","rw","dp","obs_a","obs_s","obs_t"} WRITE_PATH=TRUE VERSION_SWEEP=TRUE VERIFY_TX=TRUE STALE_LOOKUP=TRUE FRESH_CONSISTENT=TRUE Inv_I1_NoOrphanPasskey:holds Inv_I2_OneSession:holds Inv_I3_EndedSessionStaysEnded:holds Inv_I4_NoSessionOnDeletedPasskey:holds Inv_I5_Logout:holds Inv_I5_ReplaceWords:holds Inv_I5_DeletePasskey:holds Act_I12_CountersOnlyIncrease:holds Act_I17_LChangesWithN:holds NoBothSigninsDone:violated NoSigninsOverlap:violated NoSignin2Verified:violated NoLogout:violated NoUserDelete:violated NoSigninVerified:violated NoDeleteRefused:violated
write-path-two-signins-recovery ACTIVE={"si","si2","ap","rw","r3a","cfa","rva","obs_a","obs_s","obs_t","obs_r"} WRITE_PATH=TRUE VERSION_SWEEP=TRUE VERIFY_TX=TRUE STALE_LOOKUP=TRUE FRESH_CONSISTENT=TRUE Inv_I2_OneSession:holds Inv_I4_NoSessionOnDeletedPasskey:holds Inv_ConfirmBinding:holds Inv_RecoverBinding:holds Inv_I7_RecoveryEvicts:holds Inv_I8_Recover3:holds Inv_I8_Confirm:holds Inv_I8_RecoverVerify:holds Inv_I5_AddPasskey:holds Inv_I5_ReplaceWords:holds Act_I12_CountersOnlyIncrease:holds Act_I17_LChangesWithN:holds NoRecoverCreateRetry:holds NoBothSigninsDone:violated NoSigninsOverlap:violated NoSignin2Verified:violated NoRecoveryDone:violated NoRecoveryNewWords:violated NoRecoveryTokenVerified:violated NoBornDeadCookie:violated NoPasskeyAdded:violated NoAddRetry:violated NoAddRefused:violated NoSweepRetry:violated NoSweepRefused:violated NoRecover3Refused:violated NoRecoverCreateRefused:violated
write-path-two-replaces-recovery ACTIVE={"si","ap","rw","rw2","r3a","cfa","rva","obs_a","obs_s","obs_r"} WRITE_PATH=TRUE VERSION_SWEEP=TRUE VERIFY_TX=TRUE STALE_LOOKUP=TRUE FRESH_CONSISTENT=TRUE Inv_I2_OneSession:holds Inv_I4_NoSessionOnDeletedPasskey:holds Inv_ConfirmBinding:holds Inv_RecoverBinding:holds Inv_I7_RecoveryEvicts:holds Inv_I8_Recover3:holds Inv_I8_Confirm:holds Inv_I8_RecoverVerify:holds Inv_I5_AddPasskey:holds Inv_I5_ReplaceWords:holds Act_I12_CountersOnlyIncrease:holds Act_I17_LChangesWithN:holds NoRecoverCreateRetry:holds NoReplacesOverlap:violated NoRecoveryDone:violated NoRecoveryNewWords:violated NoRecoveryTokenVerified:violated NoBornDeadCookie:violated NoPasskeyAdded:violated NoAddRetry:violated NoAddRefused:violated NoSweepRetry:violated NoSweepRefused:violated NoRecover3Refused:violated NoRecoverCreateRefused:violated
write-path-two-adds ACTIVE={"si","ap","ap2","obs_a","obs_s"} WRITE_PATH=TRUE VERSION_SWEEP=TRUE VERIFY_TX=TRUE STALE_LOOKUP=TRUE FRESH_CONSISTENT=TRUE PASSKEY_LIMIT=2 Inv_I1_NoOrphanPasskey:holds Inv_I2_OneSession:holds Inv_I3_EndedSessionStaysEnded:holds Inv_I4_NoSessionOnDeletedPasskey:holds Inv_I5_AddPasskey:holds Inv_I11_PasskeyLimit:holds Act_I12_CountersOnlyIncrease:holds Act_I17_LChangesWithN:holds NoPasskeyAdded:violated NoAddRetry:violated NoAddRefused:violated NoAddLimitRefused:violated
drop-add-version-two-adds ACTIVE={"si","ap","ap2","obs_a","obs_s"} WRITE_PATH=TRUE VERSION_SWEEP=TRUE VERIFY_TX=TRUE STALE_LOOKUP=TRUE FRESH_CONSISTENT=TRUE PASSKEY_LIMIT=2 DROP={"add_version"} Inv_I1_NoOrphanPasskey:holds Inv_I11_PasskeyLimit:violated
write-path-two-deletes ACTIVE={"si","ap","dp","dp2","obs_a","obs_s"} WRITE_PATH=TRUE VERSION_SWEEP=TRUE VERIFY_TX=TRUE STALE_LOOKUP=TRUE FRESH_CONSISTENT=TRUE Inv_I1_NoOrphanPasskey:holds Inv_I2_OneSession:holds Inv_I3_EndedSessionStaysEnded:holds Inv_I4_NoSessionOnDeletedPasskey:holds Inv_I5_AddPasskey:holds Inv_I5_DeletePasskey:holds Inv_AccountKeepsPasskey:holds Act_I12_CountersOnlyIncrease:holds Act_I17_LChangesWithN:holds NoUserDelete:violated NoDeleteEndedSession:violated NoDeleteKept:violated NoDeleteRetry:violated NoDeleteRefused:violated
write-path-two-deletes-flag ACTIVE={"si","ap","dp","dp2","obs_a","obs_s"} WRITE_PATH=TRUE VERSION_SWEEP=TRUE VERIFY_TX=TRUE STALE_LOOKUP=TRUE FRESH_CONSISTENT=TRUE LAST_FLAG=TRUE Inv_I1_NoOrphanPasskey:holds Inv_I2_OneSession:holds Inv_I3_EndedSessionStaysEnded:holds Inv_I4_NoSessionOnDeletedPasskey:holds Inv_I5_AddPasskey:holds Inv_I5_DeletePasskey:holds Inv_AccountKeepsPasskey:holds Inv_AccountDeleteExpected:holds Act_I12_CountersOnlyIncrease:holds Act_I17_LChangesWithN:holds NoUserDelete:violated NoDeleteEndedSession:violated NoDeleteKept:violated NoDeleteRetry:violated NoDeleteRefused:violated NoDeleteFlagRefused:violated
drop-delete-flag-two-deletes ACTIVE={"si","ap","dp","dp2","obs_a","obs_s"} WRITE_PATH=TRUE VERSION_SWEEP=TRUE VERIFY_TX=TRUE STALE_LOOKUP=TRUE FRESH_CONSISTENT=TRUE LAST_FLAG=TRUE DROP={"delete_flag"} Inv_I1_NoOrphanPasskey:holds Inv_AccountDeleteExpected:violated
write-path-two-deletes-recovery ACTIVE={"ap","dp","dp2","r3a","cfa","rva","obs_a","obs_r"} WRITE_PATH=TRUE VERSION_SWEEP=TRUE VERIFY_TX=TRUE STALE_LOOKUP=TRUE FRESH_CONSISTENT=TRUE Inv_I1_NoOrphanPasskey:holds Inv_I2_OneSession:holds Inv_I3_EndedSessionStaysEnded:holds Inv_I4_NoSessionOnDeletedPasskey:holds Inv_I5_AddPasskey:holds Inv_I5_DeletePasskey:holds Inv_I7_RecoveryEvicts:holds Inv_I7x_DeleteAllEvicts:holds Inv_AccountKeepsPasskey:holds Inv_ConfirmBinding:holds Inv_RecoverBinding:holds Inv_I8_RecoverVerify:holds Act_I12_CountersOnlyIncrease:holds Act_I17_LChangesWithN:holds NoUserDelete:violated NoDeleteEndedSession:violated NoDeleteKept:violated NoPasskeyAdded:violated NoRecoveryDone:violated NoRecoveryTokenVerified:violated NoAddRefused:violated NoDeleteRetry:violated NoDeleteRefused:violated
drop-logout-session ACTIVE={"si","lo","ap","rw","dp","obs_a","obs_s"} WRITE_PATH=TRUE VERSION_SWEEP=TRUE VERIFY_TX=TRUE STALE_LOOKUP=TRUE FRESH_CONSISTENT=TRUE DROP={"logout_session"} Inv_I1_NoOrphanPasskey:holds Inv_I2_OneSession:holds Inv_I3_EndedSessionStaysEnded:holds Inv_I4_NoSessionOnDeletedPasskey:holds Inv_I5_Logout:violated Inv_I5_AddPasskey:holds Inv_I5_ReplaceWords:holds Inv_I5_DeletePasskey:holds Act_I12_CountersOnlyIncrease:holds Act_I17_LChangesWithN:holds
drop-replace-session ACTIVE={"si","lo","ap","rw","dp","obs_a","obs_s"} WRITE_PATH=TRUE VERSION_SWEEP=TRUE VERIFY_TX=TRUE STALE_LOOKUP=TRUE FRESH_CONSISTENT=TRUE DROP={"replace_session"} Inv_I1_NoOrphanPasskey:holds Inv_I2_OneSession:holds Inv_I3_EndedSessionStaysEnded:holds Inv_I4_NoSessionOnDeletedPasskey:holds Inv_I5_Logout:holds Inv_I5_AddPasskey:holds Inv_I5_ReplaceWords:violated Inv_I5_DeletePasskey:holds Act_I12_CountersOnlyIncrease:holds Act_I17_LChangesWithN:holds
drop-add-session ACTIVE={"si","lo","ap","rw","dp","obs_a","obs_s"} WRITE_PATH=TRUE VERSION_SWEEP=TRUE VERIFY_TX=TRUE STALE_LOOKUP=TRUE FRESH_CONSISTENT=TRUE DROP={"add_session"} Inv_I1_NoOrphanPasskey:holds Inv_I2_OneSession:holds Inv_I3_EndedSessionStaysEnded:holds Inv_I4_NoSessionOnDeletedPasskey:holds Inv_I5_Logout:holds Inv_I5_AddPasskey:violated Inv_I5_ReplaceWords:holds Inv_I5_DeletePasskey:holds Act_I12_CountersOnlyIncrease:holds Act_I17_LChangesWithN:holds
drop-add-version ACTIVE={"si","lo","ap","rw","dp","obs_a","obs_s"} WRITE_PATH=TRUE VERSION_SWEEP=TRUE VERIFY_TX=TRUE STALE_LOOKUP=TRUE FRESH_CONSISTENT=TRUE DROP={"add_version"} Inv_I1_NoOrphanPasskey:holds Inv_I2_OneSession:holds Inv_I3_EndedSessionStaysEnded:holds Inv_I4_NoSessionOnDeletedPasskey:holds Inv_I5_Logout:holds Inv_I5_AddPasskey:holds Inv_I5_ReplaceWords:holds Inv_I5_DeletePasskey:holds Act_I12_CountersOnlyIncrease:holds Act_I17_LChangesWithN:holds
drop-delete-last-session ACTIVE={"si","lo","ap","rw","dp","obs_a","obs_s"} WRITE_PATH=TRUE VERSION_SWEEP=TRUE VERIFY_TX=TRUE STALE_LOOKUP=TRUE FRESH_CONSISTENT=TRUE DROP={"delete_last_session"} Inv_I1_NoOrphanPasskey:holds Inv_I2_OneSession:holds Inv_I3_EndedSessionStaysEnded:holds Inv_I4_NoSessionOnDeletedPasskey:holds Inv_I5_Logout:holds Inv_I5_AddPasskey:holds Inv_I5_ReplaceWords:holds Inv_I5_DeletePasskey:violated Act_I12_CountersOnlyIncrease:holds Act_I17_LChangesWithN:holds
drop-delete-last-version ACTIVE={"si","lo","ap","rw","dp","obs_a","obs_s"} WRITE_PATH=TRUE VERSION_SWEEP=TRUE VERIFY_TX=TRUE STALE_LOOKUP=TRUE FRESH_CONSISTENT=TRUE DROP={"delete_last_version"} Inv_I1_NoOrphanPasskey:violated Inv_I2_OneSession:holds Inv_I3_EndedSessionStaysEnded:holds Inv_I4_NoSessionOnDeletedPasskey:holds Inv_I5_Logout:holds Inv_I5_AddPasskey:holds Inv_I5_ReplaceWords:holds Inv_I5_DeletePasskey:holds Act_I12_CountersOnlyIncrease:holds Act_I17_LChangesWithN:holds
drop-delete-last-exists ACTIVE={"si","lo","ap","rw","dp","obs_a","obs_s"} WRITE_PATH=TRUE VERSION_SWEEP=TRUE VERIFY_TX=TRUE STALE_LOOKUP=TRUE FRESH_CONSISTENT=TRUE DROP={"delete_last_exists"} Inv_I1_NoOrphanPasskey:violated Inv_I2_OneSession:holds Inv_I3_EndedSessionStaysEnded:holds Inv_I4_NoSessionOnDeletedPasskey:holds Inv_I5_Logout:holds Inv_I5_AddPasskey:holds Inv_I5_ReplaceWords:holds Inv_I5_DeletePasskey:holds Act_I12_CountersOnlyIncrease:holds Act_I17_LChangesWithN:holds
drop-delete-other-session ACTIVE={"si","lo","ap","rw","dp","obs_a","obs_s"} WRITE_PATH=TRUE VERSION_SWEEP=TRUE VERIFY_TX=TRUE STALE_LOOKUP=TRUE FRESH_CONSISTENT=TRUE DROP={"delete_other_session"} Inv_I1_NoOrphanPasskey:holds Inv_I2_OneSession:holds Inv_I3_EndedSessionStaysEnded:holds Inv_I4_NoSessionOnDeletedPasskey:holds Inv_I5_Logout:holds Inv_I5_AddPasskey:holds Inv_I5_ReplaceWords:holds Inv_I5_DeletePasskey:violated Act_I12_CountersOnlyIncrease:holds Act_I17_LChangesWithN:holds
drop-delete-other-version ACTIVE={"si","lo","ap","rw","dp","obs_a","obs_s"} WRITE_PATH=TRUE VERSION_SWEEP=TRUE VERIFY_TX=TRUE STALE_LOOKUP=TRUE FRESH_CONSISTENT=TRUE DROP={"delete_other_version"} Inv_I1_NoOrphanPasskey:holds Inv_I2_OneSession:holds Inv_I3_EndedSessionStaysEnded:holds Inv_I4_NoSessionOnDeletedPasskey:holds Inv_I5_Logout:holds Inv_I5_AddPasskey:holds Inv_I5_ReplaceWords:holds Inv_I5_DeletePasskey:holds Act_I12_CountersOnlyIncrease:holds Act_I17_LChangesWithN:holds
drop-delete-other-exists ACTIVE={"si","lo","ap","rw","dp","obs_a","obs_s"} WRITE_PATH=TRUE VERSION_SWEEP=TRUE VERIFY_TX=TRUE STALE_LOOKUP=TRUE FRESH_CONSISTENT=TRUE DROP={"delete_other_exists"} Inv_I1_NoOrphanPasskey:holds Inv_I2_OneSession:holds Inv_I3_EndedSessionStaysEnded:holds Inv_I4_NoSessionOnDeletedPasskey:holds Inv_I5_Logout:holds Inv_I5_AddPasskey:holds Inv_I5_ReplaceWords:holds Inv_I5_DeletePasskey:holds Act_I12_CountersOnlyIncrease:holds Act_I17_LChangesWithN:holds
drop-delete-other-version-two-deletes ACTIVE={"si","ap","dp","dp2","obs_a","obs_s"} WRITE_PATH=TRUE VERSION_SWEEP=TRUE VERIFY_TX=TRUE STALE_LOOKUP=TRUE FRESH_CONSISTENT=TRUE DROP={"delete_other_version"} Inv_I1_NoOrphanPasskey:holds Inv_AccountKeepsPasskey:violated
drop-add-session-recovery ACTIVE={"si","ap","rw","r3a","cfa","rva","obs_a","obs_s","obs_r"} WRITE_PATH=TRUE VERSION_SWEEP=TRUE VERIFY_TX=TRUE STALE_LOOKUP=TRUE FRESH_CONSISTENT=TRUE DROP={"add_session"} Inv_I2_OneSession:holds Inv_I4_NoSessionOnDeletedPasskey:holds Inv_ConfirmBinding:holds Inv_RecoverBinding:holds Inv_I7_RecoveryEvicts:violated Inv_I8_RecoverVerify:holds Inv_I5_AddPasskey:violated Inv_I5_ReplaceWords:holds Act_I12_CountersOnlyIncrease:holds Act_I17_LChangesWithN:holds
drop-add-version-recovery ACTIVE={"si","ap","rw","r3a","cfa","rva","obs_a","obs_s","obs_r"} WRITE_PATH=TRUE VERSION_SWEEP=TRUE VERIFY_TX=TRUE STALE_LOOKUP=TRUE FRESH_CONSISTENT=TRUE DROP={"add_version"} Inv_I2_OneSession:holds Inv_I4_NoSessionOnDeletedPasskey:holds Inv_ConfirmBinding:holds Inv_RecoverBinding:holds Inv_I7_RecoveryEvicts:holds Inv_I8_RecoverVerify:holds Inv_I5_AddPasskey:holds Inv_I5_ReplaceWords:holds Act_I12_CountersOnlyIncrease:holds Act_I17_LChangesWithN:holds
drop-delete-last-session-recovery ACTIVE={"ap","dp","r3a","cfa","rva","obs_a","obs_r"} WRITE_PATH=TRUE VERSION_SWEEP=TRUE VERIFY_TX=TRUE STALE_LOOKUP=TRUE FRESH_CONSISTENT=TRUE DROP={"delete_last_session"} Inv_I1_NoOrphanPasskey:holds Inv_I2_OneSession:holds Inv_I3_EndedSessionStaysEnded:holds Inv_I4_NoSessionOnDeletedPasskey:holds Inv_I5_AddPasskey:holds Inv_I5_DeletePasskey:violated Inv_I7_RecoveryEvicts:holds Inv_ConfirmBinding:holds Inv_RecoverBinding:holds Inv_I8_RecoverVerify:holds Act_I12_CountersOnlyIncrease:holds Act_I17_LChangesWithN:holds
drop-delete-other-session-recovery ACTIVE={"ap","dp","r3a","cfa","rva","obs_a","obs_r"} WRITE_PATH=TRUE VERSION_SWEEP=TRUE VERIFY_TX=TRUE STALE_LOOKUP=TRUE FRESH_CONSISTENT=TRUE DROP={"delete_other_session"} Inv_I1_NoOrphanPasskey:holds Inv_I2_OneSession:holds Inv_I3_EndedSessionStaysEnded:holds Inv_I4_NoSessionOnDeletedPasskey:holds Inv_I5_AddPasskey:holds Inv_I5_DeletePasskey:violated Inv_I7_RecoveryEvicts:holds Inv_ConfirmBinding:holds Inv_RecoverBinding:holds Inv_I8_RecoverVerify:holds Act_I12_CountersOnlyIncrease:holds Act_I17_LChangesWithN:holds
drop-sweep-version ACTIVE={"si","ap","rw","r3a","cfa","rva","obs_a","obs_s","obs_r"} WRITE_PATH=TRUE VERSION_SWEEP=TRUE VERIFY_TX=TRUE STALE_LOOKUP=TRUE FRESH_CONSISTENT=TRUE DROP={"sweep_version"} Inv_I2_OneSession:holds Inv_I4_NoSessionOnDeletedPasskey:holds Inv_ConfirmBinding:holds Inv_RecoverBinding:holds Inv_I7_RecoveryEvicts:holds Inv_I7x_DeleteAllEvicts:holds Inv_I8_RecoverVerify:holds Inv_I5_AddPasskey:holds Inv_I5_ReplaceWords:holds Act_I12_CountersOnlyIncrease:holds Act_I17_LChangesWithN:holds
drop-verify-count ACTIVE={"si","ap","rw","r3a","cfa","rva","obs_a","obs_s","obs_r"} WRITE_PATH=TRUE VERSION_SWEEP=TRUE VERIFY_TX=TRUE STALE_LOOKUP=TRUE FRESH_CONSISTENT=TRUE DROP={"verify_count"} Inv_I2_OneSession:holds Inv_I4_NoSessionOnDeletedPasskey:holds Inv_ConfirmBinding:holds Inv_RecoverBinding:holds Inv_I7_RecoveryEvicts:holds Inv_I8_RecoverVerify:holds Inv_I5_AddPasskey:holds Inv_I5_ReplaceWords:holds Act_I12_CountersOnlyIncrease:holds Act_I17_LChangesWithN:holds
drop-sweep-version-verify-count ACTIVE={"si","ap","rw","r3a","cfa","rva","obs_a","obs_s","obs_r"} WRITE_PATH=TRUE VERSION_SWEEP=TRUE VERIFY_TX=TRUE STALE_LOOKUP=TRUE FRESH_CONSISTENT=TRUE DROP={"sweep_version","verify_count"} Inv_I2_OneSession:holds Inv_I4_NoSessionOnDeletedPasskey:holds Inv_ConfirmBinding:holds Inv_RecoverBinding:holds Inv_I7_RecoveryEvicts:holds Inv_I8_RecoverVerify:holds Inv_I5_AddPasskey:holds Inv_I5_ReplaceWords:holds Act_I12_CountersOnlyIncrease:holds Act_I17_LChangesWithN:holds
drop-sweep-session ACTIVE={"rw","r3a","r3b","cfa","cfb","rva","rvb","obs_a","obs_r"} WRITE_PATH=TRUE VERSION_SWEEP=TRUE VERIFY_TX=TRUE STALE_LOOKUP=TRUE FRESH_CONSISTENT=TRUE DROP={"sweep_session"} Inv_ConfirmBinding:holds Inv_RecoverBinding:holds Inv_I6_Confirm:violated Inv_I6_RecoverVerify:holds Inv_I7_RecoveryEvicts:holds Inv_I8_Recover3:holds Inv_I8_Confirm:holds Inv_I8_RecoverVerify:holds Inv_I5_ReplaceWords:holds Act_I12_CountersOnlyIncrease:holds Act_I17_LChangesWithN:holds
drop-sweep-key ACTIVE={"si","ap","rw","r3a","cfa","rva","obs_a","obs_s","obs_r"} WRITE_PATH=TRUE VERSION_SWEEP=TRUE VERIFY_TX=TRUE STALE_LOOKUP=TRUE FRESH_CONSISTENT=TRUE DROP={"sweep_key"} Inv_I2_OneSession:holds Inv_I4_NoSessionOnDeletedPasskey:holds Inv_ConfirmBinding:holds Inv_RecoverBinding:holds Inv_I7_RecoveryEvicts:holds Inv_I8_Recover3:holds Inv_I8_Confirm:holds Inv_I8_RecoverVerify:holds Inv_I5_AddPasskey:holds Inv_I5_ReplaceWords:holds Act_I12_CountersOnlyIncrease:holds Act_I17_LChangesWithN:holds
drop-recover3-key ACTIVE={"si","ap","rw","r3a","cfa","rva","obs_a","obs_s","obs_r"} WRITE_PATH=TRUE VERSION_SWEEP=TRUE VERIFY_TX=TRUE STALE_LOOKUP=TRUE FRESH_CONSISTENT=TRUE DROP={"recover3_key"} Inv_I2_OneSession:holds Inv_I4_NoSessionOnDeletedPasskey:holds Inv_ConfirmBinding:holds Inv_RecoverBinding:holds Inv_I7_RecoveryEvicts:holds Inv_I8_Recover3:violated Inv_I8_Confirm:holds Inv_I8_RecoverVerify:holds Inv_I5_AddPasskey:holds Inv_I5_ReplaceWords:holds Act_I12_CountersOnlyIncrease:holds Act_I17_LChangesWithN:holds
drop-verify-session ACTIVE={"rw","r3a","r3b","cfa","cfb","rva","rvb","obs_a","obs_r"} WRITE_PATH=TRUE VERSION_SWEEP=TRUE VERIFY_TX=TRUE STALE_LOOKUP=TRUE FRESH_CONSISTENT=TRUE DROP={"verify_session"} Inv_ConfirmBinding:holds Inv_RecoverBinding:holds Inv_I6_Confirm:holds Inv_I6_RecoverVerify:violated Inv_I7_RecoveryEvicts:holds Inv_I8_RecoverVerify:holds Inv_I5_ReplaceWords:holds Act_I12_CountersOnlyIncrease:holds Act_I17_LChangesWithN:holds
drop-verify-version ACTIVE={"rw","r3a","r3b","cfa","cfb","rva","rvb","obs_a","obs_r"} WRITE_PATH=TRUE VERSION_SWEEP=TRUE VERIFY_TX=TRUE STALE_LOOKUP=TRUE FRESH_CONSISTENT=TRUE DROP={"verify_version"} Inv_ConfirmBinding:holds Inv_RecoverBinding:holds Inv_I6_Confirm:holds Inv_I6_RecoverVerify:holds Inv_I7_RecoveryEvicts:holds Inv_I8_RecoverVerify:holds Inv_I5_ReplaceWords:holds Act_I12_CountersOnlyIncrease:holds Act_I17_LChangesWithN:holds
drop-verify-version-recovery ACTIVE={"si","ap","rw","r3a","cfa","rva","obs_a","obs_s","obs_r"} WRITE_PATH=TRUE VERSION_SWEEP=TRUE VERIFY_TX=TRUE STALE_LOOKUP=TRUE FRESH_CONSISTENT=TRUE DROP={"verify_version"} Inv_I2_OneSession:holds Inv_I4_NoSessionOnDeletedPasskey:holds Inv_ConfirmBinding:holds Inv_RecoverBinding:holds Inv_I7_RecoveryEvicts:holds Inv_I8_Recover3:holds Inv_I8_Confirm:holds Inv_I8_RecoverVerify:holds Inv_I5_AddPasskey:holds Inv_I5_ReplaceWords:holds Act_I12_CountersOnlyIncrease:holds Act_I17_LChangesWithN:holds
drop-verify-version-delete-recovery ACTIVE={"ap","dp","r3a","cfa","rva","obs_a","obs_r"} WRITE_PATH=TRUE VERSION_SWEEP=TRUE VERIFY_TX=TRUE STALE_LOOKUP=TRUE FRESH_CONSISTENT=TRUE DROP={"verify_version"} Inv_I1_NoOrphanPasskey:holds Inv_I2_OneSession:holds Inv_I3_EndedSessionStaysEnded:holds Inv_I4_NoSessionOnDeletedPasskey:holds Inv_I5_AddPasskey:holds Inv_I5_DeletePasskey:holds Inv_I7_RecoveryEvicts:holds Inv_ConfirmBinding:holds Inv_RecoverBinding:holds Inv_I8_RecoverVerify:holds Act_I12_CountersOnlyIncrease:holds Act_I17_LChangesWithN:holds
drop-verify-session-version ACTIVE={"rw","r3a","r3b","cfa","cfb","rva","rvb","obs_a","obs_r"} WRITE_PATH=TRUE VERSION_SWEEP=TRUE VERIFY_TX=TRUE STALE_LOOKUP=TRUE FRESH_CONSISTENT=TRUE DROP={"verify_session","verify_version"} Inv_ConfirmBinding:holds Inv_RecoverBinding:holds Inv_I6_Confirm:holds Inv_I6_RecoverVerify:violated Inv_I7_RecoveryEvicts:holds Inv_I8_RecoverVerify:violated Inv_I5_ReplaceWords:holds Act_I12_CountersOnlyIncrease:holds Act_I17_LChangesWithN:holds
drop-verify-session-count ACTIVE={"rw","r3a","r3b","cfa","cfb","rva","rvb","obs_a","obs_r"} WRITE_PATH=TRUE VERSION_SWEEP=TRUE VERIFY_TX=TRUE STALE_LOOKUP=TRUE FRESH_CONSISTENT=TRUE DROP={"verify_session","verify_count"} Inv_ConfirmBinding:holds Inv_RecoverBinding:holds Inv_I6_Confirm:holds Inv_I6_RecoverVerify:violated Inv_I7_RecoveryEvicts:holds Inv_I8_RecoverVerify:violated Inv_I5_ReplaceWords:holds Act_I12_CountersOnlyIncrease:holds Act_I17_LChangesWithN:holds
write-path-link ACTIVE={"si","rw","lka","lkb","rva","obs_a","obs_s","obs_r"} LEGACY=TRUE WRITE_PATH=TRUE VERSION_SWEEP=TRUE VERIFY_TX=TRUE STALE_LOOKUP=TRUE FRESH_CONSISTENT=TRUE Inv_I2_OneSession:holds Inv_I4_NoSessionOnDeletedPasskey:holds Inv_RecoverBinding:holds Inv_I6_Link:holds Inv_I6_RecoverVerify:holds Inv_I7_RecoveryEvicts:holds Inv_I9_Link:holds Inv_I5_ReplaceWords:holds Act_I12_CountersOnlyIncrease:holds Act_I17_LChangesWithN:holds NoRecoveryDone:violated NoRecoveryTokenVerified:violated NoLinkDone:violated NoLinkRefused:violated NoSweepRetry:violated NoRecoverCreateRefused:violated NoBornDeadCookie:violated
write-path-link-add ACTIVE={"si","ap","rw","lka","rva","obs_a","obs_s","obs_r"} LEGACY=TRUE WRITE_PATH=TRUE VERSION_SWEEP=TRUE VERIFY_TX=TRUE STALE_LOOKUP=TRUE FRESH_CONSISTENT=TRUE Inv_I2_OneSession:holds Inv_I4_NoSessionOnDeletedPasskey:holds Inv_RecoverBinding:holds Inv_I6_Link:holds Inv_I6_RecoverVerify:holds Inv_I7_RecoveryEvicts:holds Inv_I7x_DeleteAllEvicts:holds Inv_I9_Link:holds Inv_I5_AddPasskey:holds Inv_I5_ReplaceWords:holds Act_I12_CountersOnlyIncrease:holds Act_I17_LChangesWithN:holds NoRecoverCreateRetry:holds NoRecoveryDone:violated NoLinkDone:violated NoPasskeyAdded:violated NoSweepRetry:violated NoRecoverCreateRefused:violated
drop-sweep-session-link ACTIVE={"si","rw","lka","lkb","rva","obs_a","obs_s","obs_r"} LEGACY=TRUE WRITE_PATH=TRUE VERSION_SWEEP=TRUE VERIFY_TX=TRUE STALE_LOOKUP=TRUE FRESH_CONSISTENT=TRUE DROP={"sweep_session"} Inv_I2_OneSession:holds Inv_I4_NoSessionOnDeletedPasskey:holds Inv_RecoverBinding:holds Inv_I6_Link:violated Inv_I6_RecoverVerify:holds Inv_I7_RecoveryEvicts:holds Inv_I9_Link:holds Inv_I5_ReplaceWords:holds Act_I12_CountersOnlyIncrease:holds Act_I17_LChangesWithN:holds
drop-sweep-key-link ACTIVE={"si","rw","lka","lkb","rva","obs_a","obs_s","obs_r"} LEGACY=TRUE WRITE_PATH=TRUE VERSION_SWEEP=TRUE VERIFY_TX=TRUE STALE_LOOKUP=TRUE FRESH_CONSISTENT=TRUE DROP={"sweep_key"} Inv_I2_OneSession:holds Inv_I4_NoSessionOnDeletedPasskey:holds Inv_RecoverBinding:holds Inv_I6_Link:holds Inv_I6_RecoverVerify:holds Inv_I7_RecoveryEvicts:holds Inv_I9_Link:violated Inv_I5_ReplaceWords:holds Act_I12_CountersOnlyIncrease:holds Act_I17_LChangesWithN:holds
drop-sweep-version-link ACTIVE={"si","ap","rw","lka","rva","obs_a","obs_s","obs_r"} LEGACY=TRUE WRITE_PATH=TRUE VERSION_SWEEP=TRUE VERIFY_TX=TRUE STALE_LOOKUP=TRUE FRESH_CONSISTENT=TRUE DROP={"sweep_version"} Inv_I2_OneSession:holds Inv_I4_NoSessionOnDeletedPasskey:holds Inv_RecoverBinding:holds Inv_I6_Link:holds Inv_I6_RecoverVerify:holds Inv_I7_RecoveryEvicts:holds Inv_I7x_DeleteAllEvicts:violated Inv_I9_Link:holds Inv_I5_AddPasskey:holds Inv_I5_ReplaceWords:holds Act_I12_CountersOnlyIncrease:holds Act_I17_LChangesWithN:holds
drop-verify-version-link ACTIVE={"si","ap","rw","lka","rva","obs_a","obs_s","obs_r"} LEGACY=TRUE WRITE_PATH=TRUE VERSION_SWEEP=TRUE VERIFY_TX=TRUE STALE_LOOKUP=TRUE FRESH_CONSISTENT=TRUE DROP={"verify_version"} Inv_I2_OneSession:holds Inv_I4_NoSessionOnDeletedPasskey:holds Inv_RecoverBinding:holds Inv_I6_Link:holds Inv_I6_RecoverVerify:holds Inv_I7_RecoveryEvicts:holds Inv_I9_Link:holds Inv_I5_AddPasskey:holds Inv_I5_ReplaceWords:holds Act_I12_CountersOnlyIncrease:holds Act_I17_LChangesWithN:holds
drop-sweep-version-verify-count-link ACTIVE={"si","ap","rw","lka","rva","obs_a","obs_s","obs_r"} LEGACY=TRUE WRITE_PATH=TRUE VERSION_SWEEP=TRUE VERIFY_TX=TRUE STALE_LOOKUP=TRUE FRESH_CONSISTENT=TRUE DROP={"sweep_version","verify_count"} Inv_I2_OneSession:holds Inv_I4_NoSessionOnDeletedPasskey:holds Inv_RecoverBinding:holds Inv_I6_Link:holds Inv_I6_RecoverVerify:holds Inv_I7_RecoveryEvicts:violated Inv_I9_Link:holds Inv_I5_AddPasskey:holds Inv_I5_ReplaceWords:holds Act_I12_CountersOnlyIncrease:holds Act_I17_LChangesWithN:holds
write-path-upgrade-session ACTIVE={"si","lo","ap","up","obs_a","obs_s","obs_u"} WRITE_PATH=TRUE VERSION_SWEEP=TRUE VERIFY_TX=TRUE STALE_LOOKUP=TRUE FRESH_CONSISTENT=TRUE Inv_I1_NoOrphanPasskey:holds Inv_I2_OneSession:holds Inv_I3_EndedSessionStaysEnded:holds Inv_I4_NoSessionOnDeletedPasskey:holds Inv_I5_Logout:holds Inv_I5_AddPasskey:holds Inv_I5_Upgrade:holds Inv_I14_RecoveryKeyPaired:holds Inv_I19_PasskeysHoldUserCred:holds Inv_NoPrfReplySessionRefused:holds Act_I12_CountersOnlyIncrease:holds Act_I15_PrfOnlyToPrf:holds Act_I17_LChangesWithN:holds NoUpgradeDone:violated NoUpgradeRetry:violated NoUpgradeRefused:violated NoUpgradeTokenVerified:violated NoNoPrfReplyAfterSwitch:violated
write-path-upgrade-session-stale ACTIVE={"si","lo","ap","up","obs_a","obs_s","obs_u"} WRITE_PATH=TRUE VERSION_SWEEP=TRUE VERIFY_TX=TRUE STALE_LOOKUP=TRUE Inv_I1_NoOrphanPasskey:holds Inv_I2_OneSession:holds Inv_I3_EndedSessionStaysEnded:holds Inv_I4_NoSessionOnDeletedPasskey:violated Inv_I5_Logout:holds Inv_I5_AddPasskey:holds Inv_I5_Upgrade:holds Inv_I14_RecoveryKeyPaired:holds Inv_I19_PasskeysHoldUserCred:holds Inv_NoPrfReplySessionRefused:violated Act_I15_PrfOnlyToPrf:holds NoUpgradeDone:violated
write-path-upgrade-words ACTIVE={"si","rw","dp","up","obs_a","obs_s","obs_u"} WRITE_PATH=TRUE VERSION_SWEEP=TRUE VERIFY_TX=TRUE STALE_LOOKUP=TRUE FRESH_CONSISTENT=TRUE Inv_I1_NoOrphanPasskey:holds Inv_I2_OneSession:holds Inv_I3_EndedSessionStaysEnded:holds Inv_I4_NoSessionOnDeletedPasskey:holds Inv_I5_ReplaceWords:holds Inv_I5_DeletePasskey:holds Inv_I5_Upgrade:holds Inv_I14_RecoveryKeyPaired:holds Inv_I19_PasskeysHoldUserCred:holds Act_I12_CountersOnlyIncrease:holds Act_I15_PrfOnlyToPrf:holds Act_I17_LChangesWithN:holds NoUpgradeDone:violated NoUpgradeRetry:violated NoUpgradeRefused:violated NoUserDelete:violated NoWordsReplacedAfterUpgrade:violated
write-path-upgrade-words-stale ACTIVE={"si","rw","dp","up","obs_a","obs_s","obs_u"} WRITE_PATH=TRUE VERSION_SWEEP=TRUE VERIFY_TX=TRUE STALE_LOOKUP=TRUE Inv_I1_NoOrphanPasskey:holds Inv_I2_OneSession:holds Inv_I3_EndedSessionStaysEnded:holds Inv_I5_ReplaceWords:holds Inv_I5_DeletePasskey:holds Inv_I5_Upgrade:holds Inv_I14_RecoveryKeyPaired:holds Inv_I19_PasskeysHoldUserCred:holds Act_I12_CountersOnlyIncrease:holds Act_I15_PrfOnlyToPrf:holds Act_I17_LChangesWithN:holds Inv_I4_NoSessionOnDeletedPasskey:violated Inv_NoPrfReplySessionRefused:violated NoUpgradeDone:violated NoUpgradeRefused:violated NoWordsReplacedAfterUpgrade:violated
write-path-upgrade-delete ACTIVE={"si","ap","dp","up","obs_a","obs_s","obs_u"} WRITE_PATH=TRUE VERSION_SWEEP=TRUE VERIFY_TX=TRUE STALE_LOOKUP=TRUE FRESH_CONSISTENT=TRUE Inv_I1_NoOrphanPasskey:holds Inv_I2_OneSession:holds Inv_I3_EndedSessionStaysEnded:holds Inv_I4_NoSessionOnDeletedPasskey:holds Inv_I5_AddPasskey:holds Inv_I5_DeletePasskey:holds Inv_I5_Upgrade:holds Inv_I14_RecoveryKeyPaired:holds Inv_I19_PasskeysHoldUserCred:holds Inv_NoPrfReplySessionRefused:holds Act_I12_CountersOnlyIncrease:holds Act_I15_PrfOnlyToPrf:holds Act_I17_LChangesWithN:holds NoUpgradeDone:violated NoUpgradeRetry:violated NoUpgradeRefused:violated NoUpgradeAfterOtherDelete:violated NoUpgradeRefusedAfterOwnDelete:violated
write-path-upgrade-recovery ACTIVE={"rw","r3a","cfa","rva","up","obs_a","obs_r","obs_u"} WRITE_PATH=TRUE VERSION_SWEEP=TRUE VERIFY_TX=TRUE STALE_LOOKUP=TRUE FRESH_CONSISTENT=TRUE Inv_I2_OneSession:holds Inv_I4_NoSessionOnDeletedPasskey:holds Inv_ConfirmBinding:holds Inv_RecoverBinding:holds Inv_I7_RecoveryEvicts:holds Inv_I7x_DeleteAllEvicts:holds Inv_I8_Recover3:holds Inv_I8_Confirm:holds Inv_I8_RecoverVerify:holds Inv_I5_ReplaceWords:holds Inv_I5_Upgrade:holds Inv_I14_RecoveryKeyPaired:holds Inv_I19_PasskeysHoldUserCred:holds Inv_RecoveryModeAgrees:holds Act_I12_CountersOnlyIncrease:holds Act_I15_PrfOnlyToPrf:holds Act_I17_LChangesWithN:holds NoUpgradeDone:violated NoUpgradeRefused:violated NoSwitchInsideRecover3:holds NoRecover3PrfRefused:violated NoRecoveryDone:violated NoRecoveryAfterUpgrade:violated
drop-recover3-prf-upgrade ACTIVE={"rw","r3a","cfa","rva","up","obs_a","obs_r","obs_u"} WRITE_PATH=TRUE VERSION_SWEEP=TRUE VERIFY_TX=TRUE STALE_LOOKUP=TRUE FRESH_CONSISTENT=TRUE DROP={"recover3_prf"} Inv_I14_RecoveryKeyPaired:holds Inv_I19_PasskeysHoldUserCred:holds Inv_RecoveryModeAgrees:violated NoSwitchInsideRecover3:violated
write-path-two-upgrades ACTIVE={"si","ap","up","up2","obs_a","obs_s","obs_u","obs_w"} WRITE_PATH=TRUE VERSION_SWEEP=TRUE VERIFY_TX=TRUE STALE_LOOKUP=TRUE FRESH_CONSISTENT=TRUE Inv_I1_NoOrphanPasskey:holds Inv_I2_OneSession:holds Inv_I3_EndedSessionStaysEnded:holds Inv_I4_NoSessionOnDeletedPasskey:holds Inv_I5_AddPasskey:holds Inv_I5_Upgrade:holds Inv_I14_RecoveryKeyPaired:holds Inv_I19_PasskeysHoldUserCred:holds Act_I12_CountersOnlyIncrease:holds Act_I15_PrfOnlyToPrf:holds Act_I17_LChangesWithN:holds NoUpgradeDone:violated NoUpgradeRefused:violated NoUpgradeRefusedAfterSwitch:violated
drop-upgrade-session ACTIVE={"si","lo","ap","up","obs_a","obs_s","obs_u"} WRITE_PATH=TRUE VERSION_SWEEP=TRUE VERIFY_TX=TRUE STALE_LOOKUP=TRUE FRESH_CONSISTENT=TRUE DROP={"upgrade_session"} Inv_I5_Upgrade:violated Inv_I14_RecoveryKeyPaired:holds Inv_I19_PasskeysHoldUserCred:holds
drop-upgrade-version ACTIVE={"si","lo","ap","up","obs_a","obs_s","obs_u"} WRITE_PATH=TRUE VERSION_SWEEP=TRUE VERIFY_TX=TRUE STALE_LOOKUP=TRUE FRESH_CONSISTENT=TRUE DROP={"upgrade_version"} Inv_I5_Upgrade:holds Inv_I14_RecoveryKeyPaired:holds Inv_I19_PasskeysHoldUserCred:violated
drop-upgrade-key ACTIVE={"si","rw","dp","up","obs_a","obs_s","obs_u"} WRITE_PATH=TRUE VERSION_SWEEP=TRUE VERIFY_TX=TRUE STALE_LOOKUP=TRUE FRESH_CONSISTENT=TRUE DROP={"upgrade_key"} Inv_I5_Upgrade:holds Inv_I14_RecoveryKeyPaired:violated Inv_I19_PasskeysHoldUserCred:holds
drop-add-session-upgrade ACTIVE={"si","lo","ap","up","obs_a","obs_s","obs_u"} WRITE_PATH=TRUE VERSION_SWEEP=TRUE VERIFY_TX=TRUE STALE_LOOKUP=TRUE FRESH_CONSISTENT=TRUE DROP={"add_session"} Inv_I5_Upgrade:holds Inv_I14_RecoveryKeyPaired:holds Inv_I19_PasskeysHoldUserCred:violated
drop-replace-session-upgrade ACTIVE={"si","rw","dp","up","obs_a","obs_s","obs_u"} WRITE_PATH=TRUE VERSION_SWEEP=TRUE VERIFY_TX=TRUE STALE_LOOKUP=TRUE FRESH_CONSISTENT=TRUE DROP={"replace_session"} Inv_I5_Upgrade:holds Inv_I14_RecoveryKeyPaired:violated Inv_I19_PasskeysHoldUserCred:holds
END VARIANTS *)
=============================================================================
