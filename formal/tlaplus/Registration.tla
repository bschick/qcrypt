---------------------------- MODULE Registration ----------------------------
(*
  Registration at DynamoDB operation granularity: reg/verify on an account that reg/options has
  created, then DynamoDB TTL and the users cleanse, which delete an account that is still unverified.

  State.tla starts from a registered account and has no registration handler, so that it does not
  grow. The two models share no step. While an account is unverified, no other route changes its
  passkeys, N or v: each of them requires a verified account, a session or a passkey, and reg/verify
  ends at its first read once the account is verified.

  Legend: N = authCount, v = passkeySetVersion (`credVersion`). `users` is the Users item:
  `verified`; `expires`, whether expiresAt is set; N; and `vals`, the request whose userCredEnc,
  recoveryPubKey and prf values it holds, or none. Each write of N here also writes
  lastCredentialId, which no step reads. `auths` is the set of Authenticators items, and `chal`
  whether the reg challenge that reg/options stored still exists.

  Handlers, one label per DynamoDB operation on Users, Authenticators and Challenges:
    ra, rb  reg/verify   two requests that answer the same challenge, each with its own passkey and
                         its own values. G0 the router's consistent read, which must find the
                         account unverified and without values; G1 consume the challenge; G2 read v;
                         G3 count the passkeys, with a limit of one; G4 one transaction that creates
                         the passkey and writes Users, conditioned on G0's N and G2's v. A failed
                         Users condition ends the request when v is still G2's, and goes back to G2
                         when v moved. G5, without ONE_TX only: the Users write that stores verified
                         and the values and removes expiresAt, conditioned on the item existing
    exp     expiry       DynamoDB TTL deletes a Users item that has expiresAt, and the users cleanse
                         deletes one that is unverified; one step stands for both
  Two requests that sent the same passkey would also be told apart by the create's own condition
  that the passkey is absent, so the requests here carry different passkeys.
  The commands in between, on AAGUIDs and Invitables and to KMS, change nothing the model holds, so
  a stop at one of them equals a stop before the next modeled step.
  The expiry step runs only after both requests have ended. A reg challenge lasts
  CHALLENGE_TTL_SECS, 300 seconds, while the cleanse skips accounts younger than 6 hours and
  expiresAt is 24 hours after reg/options.

  Constants:
    ONE_TX  G4 also stores verified and the values and removes expiresAt, which is the server code.
            Without it G4 only starts the session, and G5 follows
    STOP    a request may stop before any command after its first: a Lambda timeout, a crash, or a
            failed call to KMS
    DROP    the conditions removed. challenge: G1 no longer requires the challenge to exist, so both
            requests pass it. session and version: G4's conditions on N and v. count: G3's limit
  The variants and their expected outcomes are in the VARIANTS block at the end.
*)
EXTENDS Naturals, FiniteSets

CONSTANTS ONE_TX, STOP, DROP

ASSUME {ONE_TX, STOP} \subseteq BOOLEAN
ASSUME DROP \subseteq {"challenge", "session", "version", "count"}

NONE == "none"
RegIds == {"ra", "rb"}

(* --algorithm registration {
variables
   users = [verified |-> FALSE, expires |-> TRUE, N |-> 0, vals |-> NONE],
   userExists = TRUE,
   credVersion = 0,
   auths = {},
   chal = TRUE,
   violations = {},
   seen = {};

define {
   Checked(name, test) == name \in DROP \/ test
   Overwrite == IF users.vals # NONE THEN {"I13_values_overwritten"} ELSE {}
}

process (Reg \in RegIds)
variables snapN = 0, vVer = 0;
{
\* server.ts:handler's consistent Users read. postRegVerify requires an unverified account without userCredEnc
G0: if (~userExists \/ users.verified \/ users.vals # NONE) {
       goto Done;
    } else {
       snapN := users.N;
    };
\* utils.ts:consumeChallenge, a conditional delete
G1: either { await STOP; goto Done; } or {
       if (Checked("challenge", chal)) {
          chal := FALSE;
       } else {
          goto Done;
       };
    };
\* _getPasskeysState's consistent read of the version
G2: either { await STOP; goto Done; } or {
       if (userExists) {
          vVer := credVersion;
       } else {
          goto Done;
       };
    };
\* _checkAuthenticatorLimit's consistent count with a limit of one
G3: either { await STOP; goto Done; } or {
       if (~Checked("count", auths = {})) {
          goto Done;
       };
    };
\* _createFirstAuthenticator's transaction: the passkey create and the Users write that starts the session,
\* conditioned on G0's N and on the version G2 read. Under ONE_TX the same Users write stores verified and
\* the values and removes expiresAt. A failed condition with the version unchanged ends the request, while a
\* moved version or a missing item goes back to G2
G4: either { await STOP; goto Done; } or {
       if (userExists /\ Checked("session", users.N = snapN) /\ Checked("version", credVersion = vVer)) {
          auths := auths \cup {self};
          credVersion := credVersion + 1;
          violations := violations \cup (IF ONE_TX THEN Overwrite ELSE {});
          users := IF ONE_TX
                      THEN [verified |-> TRUE, expires |-> FALSE, N |-> users.N + 1, vals |-> self]
                      ELSE [users EXCEPT !.N = @ + 1];
          if (ONE_TX) {
             goto Done;
          };
       } else if (userExists /\ credVersion = vVer) {
          seen := seen \cup {"create_refused"};
          goto Done;
       } else {
          seen := seen \cup {"create_retried"};
          goto G2;
       };
    };
\* Without ONE_TX: postRegVerify's Users write of verified and the values, conditioned only on the item existing
G5: either { await STOP; } or {
       if (userExists) {
          violations := violations \cup Overwrite;
          users := [users EXCEPT !.verified = TRUE, !.expires = FALSE, !.vals = self];
       };
    };
}

process (Expiry \in {"exp"})
{
E0: await \A id \in RegIds : pc[id] = "Done";
    if (userExists /\ (users.expires \/ ~users.verified)) {
       userExists := FALSE;
    };
}
} *)
\* BEGIN TRANSLATION
\* END TRANSLATION

\* The properties named I<n> are the numbered account invariants that registration writes the state of

\* I1, no orphan passkey: a passkey item exists only while its Users item exists
Inv_I1_NoOrphanPasskey == userExists \/ auths = {}

\* I13, registration completes once: the account gets exactly one passkey, and its values are stored once
Inv_I13_OnePasskey == Cardinality(auths) <= 1
Inv_I13_ValuesStoredOnce == "I13_values_overwritten" \notin violations

\* I18, only a verified account has a passkey
Inv_I18_PasskeyOnlyIfVerified == auths = {} \/ users.verified

\* Witnesses: these are expected to be violated, which shows the model can reach the states
NoRegistration == ~users.verified
NoExpiry == userExists
\* The transaction's Users condition failed, and the request ended or went back to its version read.
\* With the challenge single-use, neither is reached: the second request ends at G1
NoCreateRefused == "create_refused" \notin seen
NoCreateRetry == "create_retried" \notin seen

(* VARIANTS
DEFAULTS ONE_TX=TRUE STOP=TRUE DROP={}
two-writes ONE_TX=FALSE Inv_I1_NoOrphanPasskey:violated Inv_I18_PasskeyOnlyIfVerified:violated Inv_I13_OnePasskey:holds Inv_I13_ValuesStoredOnce:holds NoCreateRefused:holds NoCreateRetry:holds NoRegistration:violated NoExpiry:violated
two-writes-no-stop ONE_TX=FALSE STOP=FALSE Inv_I1_NoOrphanPasskey:holds Inv_I18_PasskeyOnlyIfVerified:violated Inv_I13_OnePasskey:holds Inv_I13_ValuesStoredOnce:holds NoCreateRefused:holds NoCreateRetry:holds NoExpiry:holds NoRegistration:violated
one-transaction Inv_I1_NoOrphanPasskey:holds Inv_I18_PasskeyOnlyIfVerified:holds Inv_I13_OnePasskey:holds Inv_I13_ValuesStoredOnce:holds NoCreateRefused:holds NoCreateRetry:holds NoRegistration:violated NoExpiry:violated
drop-session DROP={"session"} Inv_I1_NoOrphanPasskey:holds Inv_I18_PasskeyOnlyIfVerified:holds Inv_I13_OnePasskey:holds Inv_I13_ValuesStoredOnce:holds NoCreateRefused:holds NoCreateRetry:holds NoRegistration:violated
drop-version DROP={"version"} Inv_I1_NoOrphanPasskey:holds Inv_I18_PasskeyOnlyIfVerified:holds Inv_I13_OnePasskey:holds Inv_I13_ValuesStoredOnce:holds NoCreateRefused:holds NoCreateRetry:holds NoRegistration:violated
drop-count DROP={"count"} Inv_I1_NoOrphanPasskey:holds Inv_I18_PasskeyOnlyIfVerified:holds Inv_I13_OnePasskey:holds Inv_I13_ValuesStoredOnce:holds NoCreateRefused:holds NoCreateRetry:holds NoRegistration:violated
drop-challenge DROP={"challenge"} Inv_I1_NoOrphanPasskey:holds Inv_I18_PasskeyOnlyIfVerified:holds Inv_I13_OnePasskey:holds Inv_I13_ValuesStoredOnce:holds NoCreateRefused:holds NoCreateRetry:violated NoRegistration:violated
drop-challenge-session DROP={"challenge","session"} Inv_I1_NoOrphanPasskey:holds Inv_I18_PasskeyOnlyIfVerified:holds Inv_I13_OnePasskey:holds Inv_I13_ValuesStoredOnce:holds NoCreateRefused:holds NoCreateRetry:violated NoRegistration:violated
drop-challenge-version-count DROP={"challenge","version","count"} Inv_I1_NoOrphanPasskey:holds Inv_I18_PasskeyOnlyIfVerified:holds Inv_I13_OnePasskey:holds Inv_I13_ValuesStoredOnce:holds NoCreateRefused:violated NoCreateRetry:violated NoRegistration:violated
drop-challenge-session-version DROP={"challenge","session","version"} Inv_I1_NoOrphanPasskey:holds Inv_I18_PasskeyOnlyIfVerified:holds Inv_I13_OnePasskey:violated Inv_I13_ValuesStoredOnce:violated NoRegistration:violated
drop-challenge-session-count DROP={"challenge","session","count"} Inv_I1_NoOrphanPasskey:holds Inv_I18_PasskeyOnlyIfVerified:holds Inv_I13_OnePasskey:violated Inv_I13_ValuesStoredOnce:violated NoRegistration:violated
END VARIANTS *)
=============================================================================
