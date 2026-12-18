m4_changequote({{,}})m4_dnl
(* Quick Crypt accounts, with an honest or a malicious server: the main.tex stanzas from u_c
   Encryption at Rest Variables through Recovery from Lost Passkey by A. Accounts are in PRF
   mode, or in no-PRF mode with NOPRF, where Alice's authenticator has no PRF and the server
   keeps the u_c her browser created.

   Each honest user (Alice) registers once from her browser, then logs in with any passkey she
   holds, sends authorized requests, adds passkeys, replaces her recovery words, and recovers.
   Her browser checks the user id in every server reply, and checks the u_c it resolves against
   the tag in her passkey's user handle or her recovery words. Every challenge that creates a
   passkey is bound to pk_U and answered with a proof under sk_U.
   The server keeps its state in tables, which in ProVerif can only grow. So deletions are not
   modeled: old passkeys and recovery keys stay usable, which only helps the attacker.
   Single-use challenges, replay nonces and authCount values are uniqueness restrictions; they
   stand for the atomic DynamoDB conditional delete in utils.ts:consumeChallenge, the
   conditional put in utils.ts:storeSingleUseNonce and the atomic add in
   server.ts:_startSessionUpdate. Timestamps and the skew window are not modeled.

   TLS is a private channel, with a fresh reply channel per request. Every server handler also
   runs on the public channel, where the attacker is a client like any other and chooses its own
   reply channel; LEAK_TLS makes the private channel public too.

   WebAuthn registration is unsigned, as with attestation 'none': the server checks the
   challenge, origin, rpId and flags in the response, and nothing proves who built it.

{{   VARIANTS:
     login-net            SCN_LOGIN
     login-session        SCN_LOGIN LEAK_SESSION
     login-session-noproof  SCN_LOGIN LEAK_SESSION MUT_NOPROOF STORE NOBT
     login-cookie         SCN_LOGIN LEAK_COOKIE
     login-cookie-uc      SCN_LOGIN LEAK_COOKIE_UC KEY_UI STORE RCV UNIQUSER NOBT
     login-cdu            SCN_LOGIN LEAK_CDU
     login-device         SCN_LOGIN LEAK_DEVICE
     login-device-nouv    SCN_LOGIN LEAK_DEVICE MUT_NOUV RCV STORE NOBT
     login-unbound        SCN_LOGIN MUT_UNBOUND NOBT
     login-unbound-trace  SCN_LOGIN MUT_UNBOUND UNIQUSER NOBT
     login-tls            SCN_LOGIN LEAK_TLS KEY_UI STORE UNIQUSER NOBT
     login-tls-regsigr-nopku  SCN_LOGIN LEAK_TLS KEY_UI STORE UNIQUSER NOBT MUT_REGSIGR_NOPKU
     login-reach          SCN_LOGIN REACH_ONLY RCV STORE UNIQUSER NOBT
     login-log            SCN_LOGIN LEAK_LOG KEY_UI STORE
     login-log-sharedctx  SCN_LOGIN LEAK_LOG KEY_UI STORE MUT_SHAREDCTX
     login-log-noapinonce  SCN_LOGIN LEAK_LOG KEY_UI STORE MUT_NOSTORE_NAPI RCV UNIQUSER NOBT
     login-log-noauthchal  SCN_LOGIN LEAK_LOG KEY_UI STORE MUT_NOSTORE_PAUTH RCV UNIQUSER NOBT
     login-log-noaddchal  SCN_LOGIN LEAK_LOG KEY_UI STORE MUT_NOSTORE_PADD
     login-log-noapinonce-noaddchal  SCN_LOGIN LEAK_LOG KEY_UI STORE MUT_NOSTORE_NAPI MUT_NOSTORE_PADD RCV UNIQUSER NOBT
     login-log-noregchal  SCN_LOGIN LEAK_LOG KEY_UI STORE MUT_NOSTORE_PREG UNIQUSER
     malicious            SCN_MALICIOUS
     malicious-recovery   SCN_MALICIOUS MAL_RECOVERY
     recovery-net         SCN_RECOVERY
     recovery-session     SCN_RECOVERY LEAK_SESSION
     recovery-words       SCN_RECOVERY LEAK_WORDS RCV NOBT
     recovery-tls         SCN_RECOVERY LEAK_TLS KEY_UI UNIQUSER NOBT
     recovery-reach       SCN_RECOVERY REACH_ONLY RCV STORE UNIQUSER NOBT
     recovery-log         SCN_RECOVERY LEAK_LOG KEY_UI STORE
     recovery-log-api     SCN_RECOVERY LEAK_LOG KEY_UI STORE GENERIC_API
     recovery-log-api-sharedctx  SCN_RECOVERY LEAK_LOG LOG_NOREGVER KEY_UI STORE GENERIC_API MUT_SHAREDCTX
     recovery-log-nowordsnonce  SCN_RECOVERY LEAK_LOG KEY_UI STORE MUT_NOSTORE_NWORDS RCV UNIQUSER NOBT
     recovery-log-noconfirmchal  SCN_RECOVERY LEAK_LOG KEY_UI STORE MUT_NOSTORE_PCONFIRM RCV UNIQUSER NOBT
     recovery-log-noconfirmchal-nobind  SCN_RECOVERY LEAK_LOG KEY_UI STORE MUT_NOSTORE_PCONFIRM MUT_NOBIND RCV UNIQUSER NOBT
     recovery-log-norecoverchal  SCN_RECOVERY LEAK_LOG KEY_UI STORE MUT_NOSTORE_PRECOVER RCV UNIQUSER NOBT
     recovery-log-norecoverchal-nobind  SCN_RECOVERY LEAK_LOG KEY_UI STORE MUT_NOSTORE_PRECOVER MUT_NOBIND RCV UNIQUSER NOBT
     recovery-log-noapinonce  SCN_RECOVERY LEAK_LOG KEY_UI STORE MUT_NOSTORE_NAPI
     recovery-log-noreplnonce  SCN_RECOVERY LEAK_LOG KEY_UI STORE MUT_NOREPLNONCE
     recovery-log-noreplnonce-noapinonce  SCN_RECOVERY LEAK_LOG KEY_UI STORE MUT_NOREPLNONCE MUT_NOSTORE_NAPI RCV UNIQUSER NOBT
     recovery-log-onectx  SCN_RECOVERY LEAK_LOG KEY_UI STORE MUT_ONECTX
     recovery-log-onectx-noreplnonce  SCN_RECOVERY LEAK_LOG KEY_UI STORE MUT_ONECTX MUT_NOREPLNONCE RCV UNIQUSER NOBT
     login-db             SCN_LOGIN LEAK_DB KEY_UI
     recovery-db          SCN_RECOVERY LEAK_DB KEY_UI
     login-noprf-net      SCN_LOGIN NOPRF
     login-noprf-session  SCN_LOGIN NOPRF LEAK_SESSION
     login-noprf-session-noproof  SCN_LOGIN NOPRF LEAK_SESSION MUT_NOPROOF STORE NOBT
     login-noprf-cdu      SCN_LOGIN NOPRF LEAK_CDU
     login-noprf-device   SCN_LOGIN NOPRF LEAK_DEVICE
     login-noprf-device-nouv  SCN_LOGIN NOPRF LEAK_DEVICE MUT_NOUV RCV STORE NOBT
     login-noprf-unbound  SCN_LOGIN NOPRF MUT_UNBOUND RCV STORE UNIQUSER NOBT PRECISE
     login-noprf-tls      SCN_LOGIN NOPRF LEAK_TLS KEY_UI STORE UNIQUSER NOBT
     login-noprf-reach    SCN_LOGIN NOPRF REACH_ONLY RCV STORE UNIQUSER NOBT
     login-noprf-log      SCN_LOGIN NOPRF LEAK_LOG KEY_UI STORE RCV UNIQUSER NOBT
     login-noprf-log-noregver  SCN_LOGIN NOPRF LEAK_LOG LOG_NOREGVER KEY_UI STORE
     login-noprf-log-noauthchal  SCN_LOGIN NOPRF LEAK_LOG LOG_NOREGVER KEY_UI STORE MUT_NOSTORE_PAUTH RCV UNIQUSER NOBT
     login-noprf-db       SCN_LOGIN NOPRF LEAK_DB
     login-noprf-db-kms   SCN_LOGIN NOPRF LEAK_DB LEAK_KMS_NEW KEY_UI STORE RCV UNIQUSER NOBT
     login-noprf-db-kmsold  SCN_LOGIN NOPRF LEAK_DB LEAK_KMS_OLD KEY_UI
     login-noprf-prfupgrade-net  SCN_LOGIN NOPRF PRFUPGRADE
     login-noprf-prfupgrade-reach  SCN_LOGIN NOPRF PRFUPGRADE REACH_ONLY RCV STORE UNIQUSER
     recovery-noprf-net   SCN_RECOVERY NOPRF
     recovery-noprf-session  SCN_RECOVERY NOPRF LEAK_SESSION
     recovery-noprf-words  SCN_RECOVERY NOPRF LEAK_WORDS RCV STORE UNIQUSER NOBT PRECISE
     recovery-noprf-tls   SCN_RECOVERY NOPRF LEAK_TLS KEY_UI STORE UNIQUSER NOBT PRECISE
     recovery-noprf-reach  SCN_RECOVERY NOPRF REACH_ONLY RCV STORE UNIQUSER NOBT PRECISE
     recovery-noprf-log   SCN_RECOVERY NOPRF LEAK_LOG LOG_NOREGVER KEY_UI STORE
     recovery-noprf-log-nowordsnonce  SCN_RECOVERY NOPRF LEAK_LOG LOG_NOREGVER KEY_UI STORE MUT_NOSTORE_NWORDS RCV UNIQUSER NOBT PRECISE
     recovery-noprf-log-noconfirmchal  SCN_RECOVERY NOPRF LEAK_LOG LOG_NOREGVER KEY_UI STORE MUT_NOSTORE_PCONFIRM RCV UNIQUSER NOBT PRECISE
     recovery-noprf-log-noconfirmchal-nobind  SCN_RECOVERY NOPRF LEAK_LOG LOG_NOREGVER KEY_UI STORE MUT_NOSTORE_PCONFIRM MUT_NOBIND RCV UNIQUSER NOBT PRECISE
     recovery-noprf-log-onectx-noreplnonce  SCN_RECOVERY NOPRF LEAK_LOG LOG_NOREGVER KEY_UI STORE MUT_ONECTX MUT_NOREPLNONCE RCV UNIQUSER NOBT
     malicious-noprf      SCN_MALICIOUS NOPRF
     login-db-chal        SCN_LOGIN LEAK_DB LEAK_CHAL KEY_UI STORE UNIQUSER NOBT
     recovery-db-chal     SCN_RECOVERY LEAK_DB LEAK_CHAL KEY_UI STORE UNIQUSER NOBT
     login-tls-dualmode   SCN_LOGIN LEAK_TLS KEY_UI DUALMODE STORE UNIQUSER NOBT
     recovery-db-chalrec  SCN_RECOVERY LEAK_DB LEAK_CHAL_RECOVER KEY_UI STORE UNIQUSER NOBT
     login-tls-stripped   SCN_LOGIN LEAK_TLS KEY_UI DUALMODE STORE UNIQUSER NOBT STRIPLOGIN
     login-tls-stripped-nohandletag  SCN_LOGIN LEAK_TLS KEY_UI DUALMODE STORE UNIQUSER NOBT STRIPLOGIN MUT_NOHANDLETAG
     recovery-log-noconfirmchal-nobind-noproof  SCN_RECOVERY LEAK_LOG KEY_UI STORE MUT_NOSTORE_PCONFIRM MUT_NOBIND MUT_NORECVERIFYPROOF RCV UNIQUSER NOBT
     recovery-log-norecoverchal-nobind-noproof  SCN_RECOVERY LEAK_LOG KEY_UI STORE MUT_NOSTORE_PRECOVER MUT_NOBIND MUT_NORECVERIFYPROOF RCV UNIQUSER NOBT
     recovery-noprf-log-noconfirmchal-nobind-noproof  SCN_RECOVERY NOPRF LEAK_LOG LOG_NOREGVER KEY_UI STORE MUT_NOSTORE_PCONFIRM MUT_NOBIND MUT_NORECVERIFYPROOF RCV UNIQUSER NOBT PRECISE
     login-db-chal-noregbind  SCN_LOGIN LEAK_DB LEAK_CHAL KEY_UI STORE UNIQUSER NOBT MUT_NOREGBIND
     login-db-chal-noregsigu  SCN_LOGIN LEAK_DB LEAK_CHAL KEY_UI STORE UNIQUSER MUT_NOREGSIG_U
     login-db-noregsigr   SCN_LOGIN LEAK_DB KEY_UI STORE UNIQUSER NOBT MUT_NOREGSIG_R
     recovery-db-chalrec-norecverifyproof  SCN_RECOVERY LEAK_DB LEAK_CHAL_RECOVER KEY_UI STORE UNIQUSER NOBT MUT_NORECVERIFYPROOF
     recovery-noprf-db-chalrec  SCN_RECOVERY NOPRF LEAK_DB LEAK_CHAL_RECOVER KEY_UI STORE UNIQUSER NOBT PRECISE
     recovery-noprf-db-chalrec-norecverifyproof  SCN_RECOVERY NOPRF LEAK_DB LEAK_CHAL_RECOVER KEY_UI STORE UNIQUSER PRECISE MUT_NORECVERIFYPROOF
     malicious-nohandletag  SCN_MALICIOUS MUT_NOHANDLETAG
     malicious-noprf-nohandletag  SCN_MALICIOUS NOPRF MUT_NOHANDLETAG
     malicious-recovery-nowordstag  SCN_MALICIOUS MAL_RECOVERY MUT_NOWORDSTAG
     malicious-recovery-serverhandle  SCN_MALICIOUS MAL_RECOVERY MUT_SERVERHANDLE
     malicious-noadd      SCN_MALICIOUS NOADDPASSKEY
     malicious-noadd-shorthandletag  SCN_MALICIOUS NOADDPASSKEY MUT_SHORTHANDLETAG
     malicious-recovery-stolenwords  SCN_MALICIOUS MAL_RECOVERY STOLENWORDS PRECISE
     malicious-recovery-stolenwords-unsaltedwordstag  SCN_MALICIOUS MAL_RECOVERY STOLENWORDS PRECISE MUT_UNSALTEDWORDSTAG
     malicious-nouicheck-login  SCN_MALICIOUS MUT_NOUICHECK_LOGIN
     malicious-recovery-nouicheck-reg  SCN_MALICIOUS MAL_RECOVERY MUT_NOUICHECK_REG
     malicious-recovery-nouicheck-recoververify  SCN_MALICIOUS MAL_RECOVERY MUT_NOUICHECK_RECOVERVERIFY
     malicious-twoaccounts  SCN_MALICIOUS TWOACCOUNTS REAUTH
     malicious-twoaccounts-nouicheck-reauth  SCN_MALICIOUS TWOACCOUNTS REAUTH MUT_NOUICHECK_REAUTH
     malicious-existing   SCN_MALICIOUS EXISTING MAL_RECOVERY PRECISE
     malicious-existing-nohandletag  SCN_MALICIOUS EXISTING MAL_RECOVERY PRECISE MUT_NOHANDLETAG
     malicious-existing-nowordstag  SCN_MALICIOUS EXISTING MAL_RECOVERY MUT_NOWORDSTAG STORE RCV UNIQUSER
     malicious-existing-noprf  SCN_MALICIOUS EXISTING MAL_RECOVERY NOPRF
     malicious-existing-firstuse  SCN_MALICIOUS EXISTING FIRSTUSE MAL_RECOVERY
     malicious-existing-firstuse-nouicheck-login  SCN_MALICIOUS EXISTING FIRSTUSE MUT_NOUICHECK_LOGIN
     malicious-nouicheck-session  SCN_MALICIOUS MUT_NOUICHECK_SESSION
     malicious-link       SCN_MALICIOUS LINK
     malicious-link-recovery  SCN_MALICIOUS LINK MAL_RECOVERY
     malicious-link-latepin  SCN_MALICIOUS LINK MUT_LATEPIN
     malicious-recovery-nomodecheck  SCN_MALICIOUS MAL_RECOVERY MUT_NOMODECHECK
     malicious-prfupgrade  SCN_MALICIOUS EXISTING MAL_RECOVERY NOPRF PRFUPGRADE
     malicious-prfupgrade-reach  SCN_MALICIOUS EXISTING MAL_RECOVERY NOPRF PRFUPGRADE REACH_ONLY STORE RCV UNIQUSER NOBT PRECISE
     malicious-prfupgrade-keeppasskey  SCN_MALICIOUS EXISTING MAL_RECOVERY NOPRF PRFUPGRADE MUT_UPG_KEEPPASSKEY STORE RCV UNIQUSER NOBT
     malicious-prfupgrade-keepwords  SCN_MALICIOUS EXISTING MAL_RECOVERY NOPRF PRFUPGRADE MUT_UPG_KEEPWORDS STORE RCV UNIQUSER NOBT
     malicious-prfupgrade-keepkms  SCN_MALICIOUS EXISTING MAL_RECOVERY NOPRF PRFUPGRADE MUT_UPG_KEEPKMS STORE RCV UNIQUSER NOBT
     malicious-prfupgrade-nomodecheck  SCN_MALICIOUS EXISTING MAL_RECOVERY NOPRF PRFUPGRADE MUT_NOMODECHECK STORE RCV UNIQUSER NOBT PRECISE
     malicious-prfupgrade-firstuse  SCN_MALICIOUS EXISTING FIRSTUSE NOPRF PRFUPGRADE
     malicious-prfupgrade-firstuse-nouicheck  SCN_MALICIOUS EXISTING FIRSTUSE NOPRF PRFUPGRADE MUT_NOUICHECK_UPG STORE RCV UNIQUSER NOBT
     recovery-noprf-prfupgrade-net  SCN_RECOVERY NOPRF PRFUPGRADE
     recovery-noprf-prfupgrade-session  SCN_RECOVERY NOPRF PRFUPGRADE LEAK_SESSION
     recovery-noprf-prfupgrade-reach  SCN_RECOVERY NOPRF PRFUPGRADE REACH_ONLY RCV STORE UNIQUSER PRECISE
     recovery-noprf-prfupgrade-cookieuc  SCN_RECOVERY NOPRF PRFUPGRADE LEAK_COOKIE_UC KEY_UI STORE RCV UNIQUSER NOBT PRECISE
     recovery-noprf-prfupgrade-cookieuc-norecproof  SCN_RECOVERY NOPRF PRFUPGRADE LEAK_COOKIE_UC KEY_UI STORE RCV UNIQUSER NOBT PRECISE MUT_UPG_NORECPROOF
     recovery-noprf-prfupgrade-log  SCN_RECOVERY NOPRF PRFUPGRADE LEAK_LOG LOG_NOREGVER KEY_UI STORE
     recovery-noprf-prfupgrade-log-noupgchal  SCN_RECOVERY NOPRF PRFUPGRADE LEAK_LOG LOG_NOREGVER KEY_UI STORE MUT_NOSTORE_PUPG RCV UNIQUSER NOBT PRECISE
   END VARIANTS}} *)

(* NOBT turns off backtracking in trace reconstruction. Under the restrictions, a derivation can
   be followed without backtracking, and when one cannot, ProVerif stops at once and prints the
   partial trace up to the step that blocked. *)
m4_ifdef({{NOBT}}, {{
set traceBacktracking = false.
}})

(* PRECISE marks three actions [precise]: the inputs of auth/verify and recover3, and the lookup
   of the words a recovery uses. Each receives or reads one value per run, so this adds no
   assumption. In no-PRF mode, recover3's reply does not depend on the words, and without it
   some reconstructions combine two requests in one server session, or two sets of words in one
   recovery. Marking every action precise does not finish in practical time. *)
m4_ifdef({{PRECISE}}, {{m4_define({{PREC}}, {{ [precise]}})}}, {{m4_define({{PREC}}, {{}})}})

(* With PRFUPGRADE, PRECISE also marks Recovery's recover3 and recover/confirm reply inputs, for
   the same reason. Without them, the recovery that follows the upgrade on an honest server is not
   reconstructed: the derivation takes its recover/verify from Alice's registration. *)
m4_ifdef({{PRFUPGRADE}}, {{m4_define({{UPGPREC}}, {{PREC}})}}, {{m4_define({{UPGPREC}}, {{}})}})

(* With a malicious server there is no honest server process: the attacker answers on the public
   channel and learns every reply channel from the requests. EXISTING starts from an account
   that exists when the release deploys. Then the server is honest in phase 0 and the attacker
   takes it over in phase 1 (PHASED), or with FIRSTUSE the attacker is the server from the start. *)
m4_ifdef({{EXISTING}}, {{m4_ifdef({{FIRSTUSE}}, {{}}, {{m4_define({{PHASED}})}})}})
m4_ifdef({{LEAK_TLS}}, {{m4_define({{TLS_PUBLIC}})}})
m4_ifdef({{SCN_MALICIOUS}}, {{m4_ifdef({{PHASED}}, {{}}, {{m4_define({{TLS_PUBLIC}})}})}})
m4_ifdef({{TLS_PUBLIC}}, {{
free tls: channel.
}}, {{
free tls: channel [private].
}})

(* Server secret behind the session cookie and CSRF token (server.ts:getSessionKey) *)
free skJWT: key [private].

(* ---------------------------------------------------------------------------------------- *)
(* Wire constants *)

const REGOPT, REGVER, AUTHOPT, AUTHVER, API, PKOPT, PKVER, SESSION, OK: bitstring [data].
const REPLACE, REC3, CONFIRM, RECVER, RECLINK: bitstring [data].
const GET, POST, PUT: bitstring [data].
const PATH_API, PATH_PKOPT, PATH_PKVER, PATH_REPLACE, PATH_CONFIRM, PATH_REGVER, PATH_RECVER, PATH_SESSION: bitstring [data].
const PREG, PADD, PAUTH, PCONFIRM, PRECOVER: bitstring [data].

(* Replay-nonce namespaces: 'api' for authorized requests, 'words' for both recovery proofs *)
const NAPI, NWORDS: bitstring [data].

(* Recovery signature contexts: sc_R, sc_W, and sc_G for the proof of sk_R at registration. The
   code also accepts, for recover and replace, the one context that clients before 8.0.0 signed
   both with (libs/api proof.ts). Current clients do not create it, and it is treated as removed;
   MUT_ONECTX checks what one context for both operations allows. *)
const SCR, SCW, SCG: bitstring [data].

(* m_R = u_i, n_R; the timestamp is not modeled *)
fun mR(bitstring, bitstring): bitstring [data].
(* The message of the proof under sk_R at registration: u_i, the registration challenge and pk_U *)
fun mG(bitstring, bitstring, bitstring): bitstring [data].
m4_ifdef({{PRFUPGRADE}}, {{
(* The PRF upgrade's requests and paths, its challenge purpose, and sc_GU, the context of its
   proof under the new words' sk_R over mG (qcrypt/recovery/prfupgrade/v1) *)
const UPGOPT, UPGVER, PATH_UPGOPT, PATH_UPGVER, PUPG, SCGU: bitstring [data].
}})
m4_ifdef({{MUT_REGSIGR_NOPKU}}, {{
(* MUTATION: the proof under sk_R leaves out pk_U *)
m4_define({{REGSIGR_PKU}}, {{EMPTY}})
}}, {{
m4_define({{REGSIGR_PKU}}, {{$1}})
}})
(* reg/options stores pk_U on the new account and binds the challenge to it, and reg/verify
   checks against that stored pk_U. REGBIND is the value reg/options stores, REGSTORED the name
   reg/verify reads it into, and BODY_PKU adds pk_U to the reg/verify body. *)
m4_ifdef({{MUT_NOREGBIND}}, {{
(* MUTATION: reg/options stores no pk_U and binds the challenge to the user id alone, so
   reg/verify takes pk_U from its body *)
m4_define({{REGBIND}}, {{NOBIND}})
m4_define({{REGSTORED}}, {{upk}})
m4_define({{BODY_PKU}}, {{$1, }})
}}, {{
m4_define({{REGBIND}}, {{$1}})
m4_define({{REGSTORED}}, {{pkU}})
m4_define({{BODY_PKU}}, {{}})
}})
const NOUSER, NOBIND: bitstring [data].
const PRF0, PRF1: bitstring [data].
const ORIGIN, RPID, UV0, UV1, WA_CREATE, WA_GET: bitstring [data].
const SLOT: bitstring [data].

(* p_S, the fixed PRF salt, the proof signature context sc_U for the nonce form, and sc_P for the
   challenge form. The challenge form signs a server-issued challenge: at reg/verify,
   recover/confirm and recover/verify, which carry no session, and at passkeys/verify, which
   does. With sc_P, no challenge-form proof verifies as a nonce-form request, whatever path a
   request carries. *)
const PS: bitstring [data].
const SCU: bitstring [data].
m4_ifdef({{MUT_SHAREDCTX}}, {{
(* MUTATION: the challenge form uses sc_U *)
m4_define({{SCP}}, {{SCU}})
}}, {{
const SCP: bitstring [data].
}})

(* WebAuthn clientDataJSON (type, challenge, origin) and authenticator data (rpId, UV flag) *)
fun cdj(bitstring, bitstring, bitstring): bitstring [data].
fun adata(bitstring, bitstring): bitstring [data].

(* Registration response: credential id, public key, authenticator data, clientDataJSON *)
fun regr(bitstring, bitstring, bitstring, bitstring): bitstring [data].

(* Recovery secret u_r || u_i *)
fun rsec(bitstring, bitstring): key [data].

(* m_U = u_i, method, path, n_P, H_2(body); the timestamp is not modeled *)
fun mU(bitstring, bitstring, bitstring, bitstring, bitstring): bitstring [data].

(* Session cookie: u_i, session id, and a MAC under the server key. CSRF token: a second MAC. *)
fun ckmac(key, bitstring, bitstring): bitstring.
fun csmac(key, bitstring, bitstring): bitstring.
letfun cookie(ui: bitstring, sid: bitstring) = (ui, sid, ckmac(skJWT, ui, sid)).

(* ---------------------------------------------------------------------------------------- *)
(* u_c at rest under k (tex: u_c Encryption Under k by B, cd_x Decryption Under k by B), with
   e = u_i. This is an abstract authenticated encryption that commits to k and e. The real V8
   format is modeled in cipher.pv.m4, where the atrest-net and commit-* variants prove the three
   properties this abstraction assumes: secrecy and integrity under a secret k for a given u_i,
   commitment to (k, u_i), and that no block is accepted both as a message and as u_c at rest.
   Expanding the real format here exhausts memory during saturation. *)

fun ar_enc(key, bitstring, bitstring, bitstring): bitstring.
reduc forall k: key, e: bitstring, n: bitstring, m: bitstring; ar_dec(k, e, ar_enc(k, e, n, m)) = m.

letfun mkAtRest(k: key, e: bitstring, n: bitstring, m: bitstring) = ar_enc(k, e, n, m).
letfun openAtRest(k: key, e: bitstring, cd: bitstring) = bs2key(ar_dec(k, e, cd)).

letfun userCredKey(uc: key) = kdf(ID1, kpU, uc).
letfun recoveryKey(ur: bitstring, ui: bitstring) = kdf(ID1, kpR, rsec(ur, ui)).

(* The user credential tag u_t in a passkey's user handle: 128 bits of D_H under kp_T, keyed with
   H_{u_c}(u_i), where u_i is the handle's user id. Modeled as a one-way function with no inverse,
   so the attacker computes a tag only from a u_c it knows. The tag is public: older clients send
   the whole handle to the server, so every passkey's tag is output on c when it is created.
   MUT_SHORTHANDLETAG makes the tag short enough to match by search once known, as the 32-bit tag
   of earlier builds was: whoever knows a handle's user id v and tag t can compute a u_c whose tag
   under v is t. *)
fun uctag(key, bitstring): bitstring.
m4_ifdef({{MUT_SHORTHANDLETAG}}, {{
(* MUTATION: the handle tag can be matched once known *)
fun ucforge(bitstring, bitstring): key.
equation forall v: bitstring, t: bitstring; uctag(ucforge(v, t), v) = t.
}})

(* The recovery words tag u_w in a 27-word set: 32 bits of D_H under kp_W, keyed with
   H_{u_c}(u_r || u_i), so each set has its own tag. 32 bits can be matched by search once known:
   whoever holds a set's recovery secret s and its tag t can compute a u_c whose tag under s is
   t, which rcforge models. The 2^-32 chance of matching a tag that is not known is outside the
   model. The equation is defined only where the attacker can hold a recovery secret, with
   LEAK_WORDS or STOLENWORDS; elsewhere it cannot apply, and it stops trace reconstruction in
   some variants. MUT_UNSALTEDWORDSTAG derives the tag from u_c alone, with the public NOSALT in
   place of the recovery secret. *)
fun rctag(key, key): bitstring.
m4_ifdef({{LEAK_WORDS}}, {{m4_define({{WORDSFORGE}})}})
m4_ifdef({{STOLENWORDS}}, {{m4_define({{WORDSFORGE}})}})
m4_ifdef({{WORDSFORGE}}, {{
fun rcforge(key, bitstring): key.
equation forall s: key, t: bitstring; rctag(rcforge(s, t), s) = t.
}})
const NOSALT: key [data].
m4_ifdef({{MUT_UNSALTEDWORDSTAG}}, {{
(* MUTATION: the words tag ignores the recovery secret *)
m4_define({{WORDSTAG}}, {{rctag($1, NOSALT)}})
}}, {{
m4_define({{WORDSTAG}}, {{rctag($1, rsec($2, $3))}})
}})

(* NOTAG marks an untagged handle or a 24-word set *)
const NOTAG: bitstring [data].

(* KMS (server.ts:encryptField): encryption under a key only the server's role can use, with the
   user id as encryption context. A no-PRF account keeps u_c under a main and a backup key. *)
fun kms_enc(key, bitstring, key): bitstring.
reduc forall k: key, ctx: bitstring, m: key; kms_dec(k, ctx, kms_enc(k, ctx, m)) = m.
free kmsNew, kmsOld: key [private].

(* ---------------------------------------------------------------------------------------- *)
(* State *)

(* Server. unverified holds a user id from reg/options and the pk_U stored with it. *)
table unverified(bitstring, bitstring).
table users(bitstring, bitstring).
table recov(bitstring, bitstring, bitstring).
table creds(bitstring, bitstring, bitstring, bitstring).
table chal(bitstring, bitstring, bitstring, bitstring).

(* A no-PRF account's u_c under the main and the backup KMS keys (server.ts:postRegVerify). The
   server decrypts only the main copy. *)
table ucenc(bitstring, bitstring, bitstring).

(* Per-browser pin: browser, u_i, account mode, pk_U (authenticator.service.ts:_pinAccount) *)
table pins(bitstring, bitstring, bitstring, bitstring).

(* ---------------------------------------------------------------------------------------- *)
(* Events and restrictions *)

event AliceCredCreated(bitstring, bitstring, bitstring).
event UserApproves(bitstring, bitstring, bitstring).
event ClientSigned(bitstring, bitstring, bitstring, bitstring, bitstring).
event SessionStarted(bitstring, bitstring, key).
event ClientSignedIn(bitstring, bitstring, key).
(* Server events end with the account's pk_U, which is how the queries pick out Alice's
   accounts: hers are the ones whose pk_U comes from her own u_c. *)
event ServerCredAdded(bitstring, bitstring, bitstring, bitstring).
event ServerLogin(bitstring, bitstring, bitstring, bitstring).
event ServerAccept(bitstring, bitstring, bitstring, bitstring, bitstring, bitstring).
event Consumed(bitstring, bitstring, bitstring).
event NonceStored(bitstring, bitstring, bitstring).
event Incremented(bitstring, bitstring).

event ClientRecoverIntent(bitstring, bitstring).
event ClientConfirm(bitstring, bitstring).
event ClientReplace(bitstring, bitstring).
event ClientRecovered(bitstring, bitstring, key).
event ServerRecover3(bitstring, bitstring, bitstring).
event ServerConfirm(bitstring, bitstring, bitstring).
event ServerReplaced(bitstring, bitstring, bitstring).
event ServerRecovered(bitstring, bitstring, bitstring).

(* The user id Alice's browser received at registration *)
event AliceUi(bitstring).

(* Registration completed in a browser: the user id in the options, and the user id in the
   reg/verify reply *)
event Registered(bitstring, bitstring, bitstring).

(* No-PRF: the u_c the server drew at a registration, with the user id, credential id and
   passkey public key it registered; and the u_c Alice's browser received in the reply *)
event ServerUc(bitstring, bitstring, bitstring, key).
event AliceUc(bitstring, key).

(* A passkey Alice created in a session or a recovery: the session's or the words' user id, and
   the passkey's user handle *)
event PasskeyHandle(bitstring, bitstring).

(* A passkey Alice's browser created: the browser, the user id in the passkey's handle, and the
   u_c its handle tag was made from *)
event HandleTagged(bitstring, bitstring, key).

(* A browser session starts: browser, user id, the u_c it holds, the tag of the credential it
   started from (NOTAG for an untagged one, the browser's own tag at registration), and the
   account mode the server returned *)
event Adopted(bitstring, bitstring, key, bitstring, bitstring).

m4_ifdef({{STOLENWORDS}}, {{m4_define({{RECWORDS}})}})
m4_ifdef({{PRFUPGRADE}}, {{m4_define({{RECWORDS}})}})
m4_ifdef({{RECWORDS}}, {{
(* A recovery's u_c passed the words' tag check: browser, the u_r of the words used, and that
   u_c *)
event RecoveryWords(bitstring, bitstring, key).
}})

m4_ifdef({{PRFUPGRADE}}, {{
(* prfupgrade/verify switched the account to PRF: user id, the new passkey's credential id, the
   pk_R its challenge was bound to, cd_r, pk_U *)
event ServerPrfUpgraded(bitstring, bitstring, bitstring, bitstring, bitstring).
(* A browser sent prfupgrade/verify: browser, user id, the new passkey's credential id, the
   words' pk_R, the challenge *)
event ClientUpgrade(bitstring, bitstring, bitstring, bitstring, bitstring).
(* The upgrade's reply passed the browser's checks: browser, user id, the u_c the PRF session
   holds *)
event ClientUpgraded(bitstring, bitstring, key).
(* A sign-in that passed the browser's checks: browser, user id, the credential id the assertion
   used, the u_c the session holds, the account mode *)
event SignedInCred(bitstring, bitstring, bitstring, key, bitstring).
}})

(* A server reply's user id passed the browser's checks: the user id the browser already held
   for the flow (the passkey handle's, the one from reg/options, or the recovery words'), and the
   reply's *)
event SessionUser(bitstring, bitstring).

(* reg/verify: Alice's browser signed it with sk_U and sk_R, and the server registered it. User
   id, challenge, pk_U, pk_R. *)
event RegSigned(bitstring, bitstring, bitstring, bitstring).
event ServerRegistered(bitstring, bitstring, bitstring, bitstring).

m4_ifdef({{STRIPLOGIN}}, {{
(* A browser sign-in that passed the pin checks: browser, the user id the server returned, the
   passkey and challenge the assertion used, the cookie the reply carried, and the u_c the
   session holds *)
event SignedInWith(bitstring, bitstring, bitstring, bitstring, bitstring, key).
(* auth/verify answered an assertion with u_c in plaintext: user, passkey, challenge, the
   session cookie of the reply, and that u_c *)
event ServerReplyUc(bitstring, bitstring, bitstring, bitstring, key).
(* One request per reg/verify session, and one options message and one reply per registration.
   Without them, reconstruction of the stripped sign-in merges two runs that no execution can
   join. They add no assumption. *)
m4_define({{PREC_STRIP}}, {{ [precise]}})
}}, {{
m4_define({{PREC_STRIP}}, {{}})
}})

(* Restrictions mirror what the real system guarantees. The base variants, whose results are
   proofs, run without them: leaving them off gives the attacker more traces, so a property
   proved without them also holds with them. Variants that look for an attack or for
   reachability turn them on, and so do the log variants, whose replay queries test the stores.
   Without them, ProVerif finds derivations no real run can follow, such as one private request
   received by two server sessions, or one user id registered twice. Reconstructing a trace from
   such a derivation then runs for hours, while a trace found under the restrictions is a trace
   of the real system.

   STORE: a challenge is consumed at most once, and a replay nonce is stored at most once
   (utils.ts:consumeChallenge, utils.ts:storeSingleUseNonce). A MUT_NOSTORE_<purpose> mutation
   lifts this for one challenge purpose or nonce namespace, at every handler that uses it:
   MUT_NOSTORE_NWORDS opens both recover3 and replace words, while MUT_NOREPLNONCE removes only
   replace words' nonce.

   STORE also increments each authCount value at most once, as the code's atomic add does
   (server.ts:_startSessionUpdate). recover3 and recover/confirm bind the challenge they create to
   the value their own increment produced (server.ts:buildChallenge). recover/confirm and
   recover/verify increment the value their challenge is bound to, so a second use of one
   challenge fails. The code reads authCount before it consumes the challenge and increments at
   the end of the handler; the model makes these one step. MUT_NOBIND removes the binding check.

   Without STORE these mutations would change nothing, so m4 stops with an error instead. *)
m4_define({{REUSE}}, {{m4_ifdef({{MUT_NOSTORE_$1}}, {{ || pu = $1 }})}})
m4_define({{REUSABLE}},
   REUSE(NAPI)REUSE(NWORDS)REUSE(PREG)REUSE(PAUTH)REUSE(PADD)REUSE(PCONFIRM)REUSE(PRECOVER)REUSE(PUPG))
m4_ifdef({{STORE}}, {{
restriction pu: bitstring, ch: bitstring, s1: bitstring, s2: bitstring;
   event(Consumed(pu, ch, s1)) && event(Consumed(pu, ch, s2)) ==> s1 = s2 REUSABLE.
restriction pu: bitstring, n: bitstring, s1: bitstring, s2: bitstring;
   event(NonceStored(pu, n, s1)) && event(NonceStored(pu, n, s2)) ==> s1 = s2 REUSABLE.
restriction n: bitstring, s1: bitstring, s2: bitstring;
   event(Incremented(n, s1)) && event(Incremented(n, s2)) ==> s1 = s2.
}}, {{
m4_ifelse(REUSABLE, {{}}, {{}}, {{m4_errprint({{MUT_NOSTORE_<purpose> needs STORE
}})m4_m4exit(1)}})
m4_ifdef({{MUT_NOBIND}}, {{m4_errprint({{MUT_NOBIND needs STORE
}})m4_m4exit(1)}})
m4_ifdef({{MUT_NOREPLNONCE}}, {{m4_errprint({{MUT_NOREPLNONCE needs STORE
}})m4_m4exit(1)}})
}})

(* RCV: each request, identified by its fresh reply channel, is received by one server session.
   Over the private TLS channel that is exactly what happens; on the public channel the attacker
   can always choose a new reply channel. *)
event Rcv(channel, bitstring).
m4_ifdef({{RCV}}, {{
restriction rc: channel, s1: bitstring, s2: bitstring;
   event(Rcv(rc, s1)) && event(Rcv(rc, s2)) ==> s1 = s2.
m4_define({{RECEIVED}}, {{event Rcv(rc, rq);}})
}}, {{
m4_define({{RECEIVED}}, {{}})
}})

(* LEAK_LOG: each request a handler accepts is then copied to the attacker, as by a request log
   or a proxy that records traffic. A copy made on receipt instead could be forwarded and
   accepted before the original, which is the race LEAK_TLS covers, not a replay. GET requests
   are not logged, since repeating one is allowed. Nor are reg/options and auth/options, which
   need no credentials. The copies carry cookies and CSRF tokens. These variants use KEY_UI,
   which picks out Alice's accounts by user id whatever pk_U values the attacker learns. The
   no-PRF ones use it too, so both modes answer the same queries.

   A-N1: the attacker cannot produce Alice's signatures or passkey assertions, so her account
   accepts a request on the public channel only when a logged request is used again, at the
   same endpoint or another. One query per request type shows which endpoint a mutation opens.

   A no-PRF reg/verify carries u_c in its body, so a full log hands the attacker u_c and then
   the account (login-noprf-log). LOG_NOREGVER leaves that request out of the log, so the other
   no-PRF log variants test the stores instead. recovery-log-api-sharedctx also sets it, so the
   attack it finds must reuse a recovery proof rather than the reg/verify proof. *)
m4_ifdef({{LEAK_LOG}}, {{
event Accepted(channel, bitstring, bitstring).
m4_define({{LOGGED}}, {{event Accepted(net, $1, $2); out(c, req);}})
query ui: bitstring; event(Accepted(c, REGVER, ui)) && event(AliceUi(ui)).
m4_ifdef({{SCN_LOGIN}}, {{
query ui: bitstring; event(Accepted(c, AUTHVER, ui)) && event(AliceUi(ui)).
query ui: bitstring; event(Accepted(c, API, ui)) && event(AliceUi(ui)).
query ui: bitstring; event(Accepted(c, PKVER, ui)) && event(AliceUi(ui)).
}})
m4_ifdef({{SCN_RECOVERY}}, {{
query ui: bitstring; event(Accepted(c, REPLACE, ui)) && event(AliceUi(ui)).
query ui: bitstring; event(Accepted(c, REC3, ui)) && event(AliceUi(ui)).
query ui: bitstring; event(Accepted(c, CONFIRM, ui)) && event(AliceUi(ui)).
query ui: bitstring; event(Accepted(c, RECVER, ui)) && event(AliceUi(ui)).
m4_ifdef({{GENERIC_API}}, {{
query ui: bitstring; event(Accepted(c, API, ui)) && event(AliceUi(ui)).
}})
}})
m4_ifdef({{PRFUPGRADE}}, {{
query ui: bitstring; event(Accepted(c, UPGVER, ui)) && event(AliceUi(ui)).
}})
}}, {{
m4_define({{LOGGED}}, {{}})
}})

(* UNIQUSER:a user id is registered at most once, as the server's check for an existing
   verified user ensures (server.ts:postRegVerify) *)
event UserCreated(bitstring, bitstring).
m4_ifdef({{UNIQUSER}}, {{
restriction ui: bitstring, s1: bitstring, s2: bitstring;
   event(UserCreated(ui, s1)) && event(UserCreated(ui, s2)) ==> s1 = s2.
}})

m4_ifdef({{PRFUPGRADE}}, {{
(* The PRF upgrade's switch deletes the account's KMS copies of u_c, so the phase-1 database copy
   holds none for an account that switched in phase 0: TLA+'s I14 and I15 for userCredEnc, and
   reg/verify as the only writer of userCredEncOld (formal/README.md). Tables only grow, so this
   restriction stands for the delete: an account the dump outputs a KMS copy for (KmsDumped)
   never switched. Accounts that never switch are still dumped. Unlike the restrictions above, it
   is on in the proof variants. MUT_UPG_KEEPKMS removes it, as for a backup or point-in-time copy
   that still holds the KMS copy. *)
event KmsDumped(bitstring).
m4_ifdef({{MUT_UPG_KEEPKMS}}, {{}}, {{
restriction ui: bitstring, id: bitstring, pkR: bitstring, cdr: bitstring, pkU: bitstring;
   event(ServerPrfUpgraded(ui, id, pkR, cdr, pkU)) && event(KmsDumped(ui)) ==> false.
}})
}})

(* ---------------------------------------------------------------------------------------- *)
(* Server endpoints (METHODMAP in server.ts).

   Each handler creates its fresh names before its input. ProVerif parameterizes a name by the
   inputs received before it, so a name created after an attacker-chosen request can be fed back
   into the next request, and saturation never terminates. Creating the names first gives the
   same one-fresh-value-per-request semantics. *)

(* POST reg/options: a new unverified user that stores the pk_U in the request, and a challenge
   bound to that user and pk_U (server.ts:postRegOptions, server.ts:registrationOptions) *)
let SRegOptions(net: channel) =
   new ui: bitstring; new ch: bitstring;
   new rq: bitstring;
   in(net, (req: bitstring, rc: channel));
   RECEIVED
   let (=REGOPT, pkU: bitstring) = req in
   insert unverified(ui, REGBIND(pkU));
   insert chal(PREG, ch, ui, REGBIND(pkU));
   out(rc, (ch, ui)).

(* The checks both reg/verify handlers make on the body bd, which carries the user id ui, the
   challenge ch, pk_R and the proof under sk_R (server.ts:postRegVerify). pk_U is the one
   reg/options stored for ui. First the proof under sk_U, over the user id, the challenge and the
   whole body, and the proof under sk_R, over the user id, the challenge and pk_U. A proof under sk_R that
   left out pk_U would let an attacker with TLS broken pair it with its own pk_U, on an account
   it opened with that pk_U. Then the challenge is consumed only if it is bound to that user id
   and pk_U, as one conditional delete, so a request that fails either check leaves the challenge
   for Alice. *)
m4_define({{REGCHECKS}}, {{
m4_ifdef({{MUT_NOREGSIG_U}}, {{
   (* MUTATION: the proof under sk_U is not checked *)
}}, {{
   if sig_verify(pkU, mU(ui, POST, PATH_REGVER, ch, sha256(bd)), sigU, SCP) then
}})
m4_ifdef({{MUT_NOREGSIG_R}}, {{
   (* MUTATION: the proof under sk_R is not checked *)
}}, {{
   if sig_verify(pkR, mG(ui, ch, REGSIGR_PKU(pkU)), sigR, SCG) then
}})
m4_ifdef({{MUT_UNBOUND}}, {{
   get chal(pu: bitstring, =ch, cu: bitstring, bnd: bitstring) in
   event Consumed(pu, ch, st);
}}, {{
   get chal(=PREG, =ch, =ui, =REGBIND(pkU)) in
   event Consumed(PREG, ch, st);
}})
}})

(* POST reg/verify for a PRF registration, which carries cd_p and cd_r (server.ts:postRegVerify,
   server.ts:_createFirstAuthenticator) *)
let SRegVerify(net: channel) =
   new st: bitstring; new sid: bitstring;
   new rq: bitstring;
   in(net, (req: bitstring, rc: channel))PREC_STRIP;
   RECEIVED
   let (=REGVER, bd: bitstring, sigU: bitstring) = req in
   let (rr: bitstring, ui: bitstring, ch: bitstring, pkR: bitstring, BODY_PKU({{pkU: bitstring}})cdp: bitstring, cdr: bitstring, sigR: bitstring) = bd in
   get unverified(=ui, REGSTORED: bitstring) in
   get users(=ui, pkU0: bitstring) in 0 else
REGCHECKS
   let regr(credId: bitstring, credPk: bitstring, adata(=RPID, =UV1), cdj(=WA_CREATE, =ch, =ORIGIN)) = rr in
   event UserCreated(ui, st);
   event ServerRegistered(ui, ch, pkU, pkR);
   insert users(ui, pkU);
   insert recov(ui, pkR, cdr);
   insert creds(ui, credId, credPk, cdp);
   event ServerCredAdded(ui, credId, credPk, pkU);
m4_ifdef({{LOG_NOREGVER}}, {{}}, {{
   LOGGED(REGVER, ui)
}})
m4_ifdef({{DUALMODE}}, {{
   out(rc, (ui, PRF1, EMPTY, cookie(ui, sid), csmac(skJWT, ui, sid))).
}}, {{
   out(rc, (ui, cookie(ui, sid), csmac(skJWT, ui, sid))).
}})

(* POST reg/verify for a no-PRF registration, which carries u_c itself in place of cd_p and
   cd_r. The server keeps u_c under both KMS keys and returns it in the reply, which the browser
   does not read (server.ts:postRegVerify). The server picks the mode from which fields the
   request carries. *)
let SRegVerifyNoPrf(net: channel) =
   new st: bitstring; new sid: bitstring;
   new rq: bitstring;
   in(net, (req: bitstring, rc: channel))PREC_STRIP;
   RECEIVED
   let (=REGVER, bd: bitstring, sigU: bitstring) = req in
   let (rr: bitstring, ui: bitstring, ch: bitstring, pkR: bitstring, BODY_PKU({{pkU: bitstring}})ucbs: bitstring, sigR: bitstring) = bd in
   get unverified(=ui, REGSTORED: bitstring) in
   get users(=ui, pkU0: bitstring) in 0 else
REGCHECKS
   let regr(credId: bitstring, credPk: bitstring, adata(=RPID, =UV1), cdj(=WA_CREATE, =ch, =ORIGIN)) = rr in
   event UserCreated(ui, st);
   event ServerRegistered(ui, ch, pkU, pkR);
   let uc = bs2key(ucbs) in
   insert users(ui, pkU);
   insert ucenc(ui, kms_enc(kmsNew, ui, uc), kms_enc(kmsOld, ui, uc));
   insert recov(ui, pkR, EMPTY);
   insert creds(ui, credId, credPk, EMPTY);
   event ServerUc(ui, credId, credPk, uc);
   event ServerCredAdded(ui, credId, credPk, pkU);
m4_ifdef({{LOG_NOREGVER}}, {{}}, {{
   LOGGED(REGVER, ui)
}})
   out(rc, (ui, PRF0, ucbs, cookie(ui, sid), csmac(skJWT, ui, sid))).

(* POST auth/options: an auth challenge, bound to a user only if the request carries one
   (server.ts:postAuthOptions) *)
let SAuthOptions(net: channel) =
   new ch: bitstring;
   new rq: bitstring;
   in(net, (req: bitstring, rc: channel));
   RECEIVED
   let (=AUTHOPT, cu: bitstring) = req in
   insert chal(PAUTH, ch, cu, NOBIND);
   out(rc, ch).

(* POST auth/verify (server.ts:postAuthVerify). The user is the assertion's userHandle; NOUSER
   matches any. *)
let SAuthVerify(net: channel) =
   new st: bitstring; new sid: bitstring;
   new rq: bitstring;
   in(net, (req: bitstring, rc: channel))PREC;
   RECEIVED
   let (=AUTHVER, credId: bitstring, uh: bitstring, ad: bitstring, cd: bitstring, sig: bitstring, ch: bitstring) = req in
   let cdj(=WA_GET, =ch, =ORIGIN) = cd in
m4_ifdef({{MUT_NOUV}}, {{
   (* MUTATION: user verification is not required *)
   let adata(=RPID, uvf: bitstring) = ad in
}}, {{
   let adata(=RPID, =UV1) = ad in
}})
   get chal(=PAUTH, =ch, cu: bitstring, =NOBIND) in
   if cu = NOUSER || cu = uh then
   event Consumed(PAUTH, ch, st);
   get creds(=uh, =credId, credPk: bitstring, cdp: bitstring) in
   if wa_verify(credPk, (ad, cd), sig) then
   get users(=uh, pkU: bitstring) in
   event ServerLogin(uh, credId, ch, pkU);
   LOGGED(AUTHVER, uh)
m4_ifdef({{PRFUPGRADE}}, {{
   (* The mode follows the passkey: one stored without cd_p gets the no-PRF reply. The code
      answers from the account's prf flag, which the switch sets together with storing the new
      passkey and deleting the old ones. *)
   if cdp = EMPTY then (
      get ucenc(=uh, enc: bitstring, encOld: bitstring) in
      out(rc, (uh, PRF0, credId, key2bs(kms_dec(kmsNew, uh, enc)), cookie(uh, sid), csmac(skJWT, uh, sid)))
   ) else out(rc, (uh, PRF1, credId, cdp, cookie(uh, sid), csmac(skJWT, uh, sid))).
}}, {{
m4_ifdef({{NOPRF}}, {{
   (* A no-PRF reply carries u_c, decrypted with the main KMS key
      (server.ts:makeLoginUserInfoResponse) *)
   get ucenc(=uh, enc: bitstring, encOld: bitstring) in
   out(rc, (uh, PRF0, credId, key2bs(kms_dec(kmsNew, uh, enc)), cookie(uh, sid), csmac(skJWT, uh, sid))).
}}, {{
m4_ifdef({{DUALMODE}}, {{
   (* Only a no-PRF account has a KMS copy of u_c *)
m4_ifdef({{STRIPLOGIN}}, {{
   get ucenc(=uh, enc: bitstring, encOld: bitstring) in (
      event ServerReplyUc(uh, credId, ch, (uh, sid, ckmac(skJWT, uh, sid)), kms_dec(kmsNew, uh, enc));
      out(rc, (uh, PRF0, credId, key2bs(kms_dec(kmsNew, uh, enc)), cookie(uh, sid), csmac(skJWT, uh, sid)))
   ) else out(rc, (uh, PRF1, credId, cdp, cookie(uh, sid), csmac(skJWT, uh, sid))).
}}, {{
   get ucenc(=uh, enc: bitstring, encOld: bitstring) in
   out(rc, (uh, PRF0, credId, key2bs(kms_dec(kmsNew, uh, enc)), cookie(uh, sid), csmac(skJWT, uh, sid)))
   else out(rc, (uh, PRF1, credId, cdp, cookie(uh, sid), csmac(skJWT, uh, sid))).
}})
}}, {{
   out(rc, (uh, PRF1, credId, cdp, cookie(uh, sid), csmac(skJWT, uh, sid))).
}})
}})
}})

(* Cookie, CSRF, and proof checks for every authorized request (server.ts:handler). The caller has
   taken u_i from the cookie and looked up its pk_U. nP is the nonce or the challenge the proof
   signs, and ctx the context of that proof form. The caller makes nP single use: a non-GET nonce
   through the nonce store, a challenge by consuming it. *)
letfun authorized(ck: bitstring, cs: bitstring, pkU: bitstring, mth: bitstring, pth: bitstring, bd: bitstring, nP: bitstring, sig: bitstring, ctx: bitstring) =
   let (ui: bitstring, sid: bitstring, tag: bitstring) = ck in
m4_ifdef({{MUT_NOPROOF}}, {{
   (* MUTATION: the cookie and CSRF token are enough *)
   tag = ckmac(skJWT, ui, sid) && cs = csmac(skJWT, ui, sid).
}}, {{
   tag = ckmac(skJWT, ui, sid) && cs = csmac(skJWT, ui, sid) &&
   sig_verify(pkU, mU(ui, mth, pth, nP, sha256(bd)), sig, ctx).
}})

letfun cookieUser(ck: bitstring) = let (ui: bitstring, sid: bitstring, tag: bitstring) = ck in ui.

(* Any authorized endpoint, as an opaque method, path and body. It accepts any path, so the model
   does not rely on the server's routing to keep other proofs out. *)
let SApi(net: channel) =
   new st: bitstring;
   new rq: bitstring;
   in(net, (req: bitstring, rc: channel));
   RECEIVED
   let (=API, ck: bitstring, cs: bitstring, mth: bitstring, pth: bitstring, bd: bitstring, nP: bitstring, sig: bitstring) = req in
   let ui = cookieUser(ck) in
   get users(=ui, pkU: bitstring) in
   if authorized(ck, cs, pkU, mth, pth, bd, nP, sig, SCU) then
   if mth = GET then (
      event ServerAccept(ui, mth, pth, bd, nP, pkU);
      out(rc, OK)
   ) else (
      event NonceStored(NAPI, nP, st);
      event ServerAccept(ui, mth, pth, bd, nP, pkU);
      LOGGED(API, ui)
      out(rc, OK)
   ).

(* GET session, authorized (server.ts:getSession). It takes the cookie and a nonce-form proof and
   returns the CSRF token. It does not check the token, which a new tab does not have
   (METHODMAP: checkCsrf false). So the token keeps out only a caller that cannot make a proof.
   Its variables are not named like any query's, so ProVerif's renaming leaves every EXPECTPV
   line unchanged. *)
let SSession(net: channel) =
   new rq: bitstring;
   in(net, (req: bitstring, rc: channel));
   RECEIVED
   let (=SESSION, sck: bitstring, nP: bitstring, sig: bitstring) = req in
   let (sui: bitstring, sid: bitstring, tag: bitstring) = sck in
   get users(=sui, spk: bitstring) in
   if tag = ckmac(skJWT, sui, sid) then
   if sig_verify(spk, mU(sui, GET, PATH_SESSION, nP, sha256(EMPTY)), sig, SCU) then
   event ServerAccept(sui, GET, PATH_SESSION, EMPTY, nP, spk);
   out(rc, (sui, csmac(skJWT, sui, sid))).

(* GET passkeys/options, authorized (server.ts:getPasskeyOptions) *)
let SPasskeyOptions(net: channel) =
   new ch: bitstring;
   new rq: bitstring;
   in(net, (req: bitstring, rc: channel));
   RECEIVED
   let (=PKOPT, ck: bitstring, cs: bitstring, nP: bitstring, sig: bitstring) = req in
   let ui = cookieUser(ck) in
   get users(=ui, pkU: bitstring) in
   if authorized(ck, cs, pkU, GET, PATH_PKOPT, EMPTY, nP, sig, SCU) then
   event ServerAccept(ui, GET, PATH_PKOPT, EMPTY, nP, pkU);
   insert chal(PADD, ch, ui, pkU);
   (* Registration options, whose user.id becomes the new passkey's user handle *)
   out(rc, (ch, ui)).

(* POST passkeys/verify, authorized, with a challenge-form proof over the add challenge. The user
   is the session's, never the body's (server.ts:postPasskeyVerify). Consuming the challenge makes
   the proof single use, so no nonce is stored. *)
let SPasskeyVerify(net: channel) =
   new st: bitstring;
   new rq: bitstring;
   in(net, (req: bitstring, rc: channel));
   RECEIVED
   let (=PKVER, ck: bitstring, cs: bitstring, sig: bitstring, bd: bitstring) = req in
   let (rr: bitstring, ch: bitstring, cdp: bitstring, bui: bitstring) = bd in
   let sui = cookieUser(ck) in
   get users(=sui, pkU: bitstring) in
   if authorized(ck, cs, pkU, POST, PATH_PKVER, bd, ch, sig, SCP) then
   event ServerAccept(sui, POST, PATH_PKVER, bd, ch, pkU);
m4_ifdef({{PRFUPGRADE}}, {{
   (* Either form is taken, and the cd_p stored with the passkey sets its mode. The code takes cd_p
      only on a PRF account and requires it there; taking both forms only adds runs. *)
}}, {{
m4_ifdef({{NOPRF}}, {{
   (* A no-PRF account takes no cd_p (server.ts:postPasskeyVerify) *)
   if cdp = EMPTY then
}})
}})
m4_ifdef({{MUT_UNBOUND}}, {{
   (* MUTATION: the pre-fix server took the user from the body and matched the challenge alone *)
   let ui = bui in
   get chal(pu: bitstring, =ch, cu: bitstring, bnd: bitstring) in
   event Consumed(pu, ch, st);
}}, {{
   let ui = sui in
   get chal(=PADD, =ch, =ui, =pkU) in
   event Consumed(PADD, ch, st);
}})
   let regr(credId: bitstring, credPk: bitstring, adata(=RPID, =UV1), cdj(=WA_CREATE, =ch, =ORIGIN)) = rr in
   insert creds(ui, credId, credPk, cdp);
   get users(=ui, pkUi: bitstring) in
   event ServerCredAdded(ui, credId, credPk, pkUi);
   LOGGED(PKVER, ui)
   out(rc, OK).

(* A recovery proof verifies under the operation's own context (verifyRecoveryNonceProof in
   libs/api) *)
letfun recoveryProofOK(pkR: bitstring, ui: bitstring, nP: bitstring, sig: bitstring, ctx: bitstring) =
   sig_verify(pkR, mR(ui, nP), sig, ctx).

(* PUT recover3/key, authorized: new recovery words, proved by a signature under the submitted
   key (server.ts:putRecover3Key, utils.ts:verifyRecoveryNonceProof) *)
let SReplaceWords(net: channel) =
   new st: bitstring; new st2: bitstring;
   new rq: bitstring;
   in(net, (req: bitstring, rc: channel));
   RECEIVED
   let (=REPLACE, ck: bitstring, cs: bitstring, nP: bitstring, sig: bitstring, bd: bitstring) = req in
   let (pkR: bitstring, nR: bitstring, sigR: bitstring, cdr: bitstring) = bd in
   let ui = cookieUser(ck) in
   get users(=ui, pkU: bitstring) in
   if authorized(ck, cs, pkU, PUT, PATH_REPLACE, bd, nP, sig, SCU) then
   event ServerAccept(ui, PUT, PATH_REPLACE, bd, nP, pkU);
   event NonceStored(NAPI, nP, st);
m4_ifdef({{MUT_ONECTX}}, {{
   (* MUTATION: replace words verifies under sc_R, as with one context for both operations, so
      only the nonce stores keep its proof from passing recover3 *)
   if recoveryProofOK(pkR, ui, nR, sigR, SCR) then
}}, {{
   if recoveryProofOK(pkR, ui, nR, sigR, SCW) then
}})
m4_ifdef({{MUT_NOREPLNONCE}}, {{
   (* MUTATION: the replace proof's nonce is not stored *)
}}, {{
   event NonceStored(NWORDS, nR, st2);
}})
m4_ifdef({{PRFUPGRADE}}, {{
   (* Either form is taken, and the cd_r stored with the words sets their mode, as at
      passkeys/verify *)
   insert recov(ui, pkR, cdr);
}}, {{
m4_ifdef({{NOPRF}}, {{
   (* A no-PRF account takes no cd_r (server.ts:putRecover3Key) *)
   if cdr = EMPTY then
   insert recov(ui, pkR, EMPTY);
}}, {{
   insert recov(ui, pkR, cdr);
}})
}})
   event ServerReplaced(ui, pkR, pkU);
   LOGGED(REPLACE, ui)
   out(rc, OK).

(* POST recover3: proof of the recovery words, then a confirm challenge and cd_r
   (server.ts:postRecover3). Every recovery key ever stored for the user is accepted, since tables
   only grow. The challenge is bound to pk_R and cnt, the authCount value this handler's increment
   produces. Only cnt is compared, so unlike the code, the model lets a sign-in,
   a logout, another recover3 or new words leave the challenge valid. Leaving that out only adds
   attacker runs. *)
let SRecover3(net: channel) =
   new st: bitstring; new chC: bitstring; new cnt: bitstring;
   new rq: bitstring;
   in(net, (req: bitstring, rc: channel))PREC;
   RECEIVED
   let (=REC3, ui: bitstring, nR: bitstring, sigR: bitstring) = req in
   get recov(=ui, pkR: bitstring, cdr: bitstring) in
   if recoveryProofOK(pkR, ui, nR, sigR, SCR) then
   event NonceStored(NWORDS, nR, st);
   get users(=ui, pkU: bitstring) in
   event ServerRecover3(ui, nR, pkU);
   LOGGED(REC3, ui)
   insert chal(PCONFIRM, chC, ui, (pkR, cnt));
m4_ifdef({{PRFUPGRADE}}, {{
   (* The mode follows the words: a set stored without cd_r gets the no-PRF reply *)
   if cdr = EMPTY then (
      get ucenc(=ui, enc: bitstring, encOld: bitstring) in
      out(rc, (PRF0, chC, key2bs(kms_dec(kmsNew, ui, enc))))
   ) else out(rc, (PRF1, chC, cdr)).
}}, {{
m4_ifdef({{NOPRF}}, {{
   (* A no-PRF reply carries u_c itself, decrypted with the main KMS key (server.ts:postRecover3) *)
   get ucenc(=ui, enc: bitstring, encOld: bitstring) in
   out(rc, (PRF0, chC, key2bs(kms_dec(kmsNew, ui, enc)))).
}}, {{
   out(rc, (PRF1, chC, cdr)).
}})
}})

(* POST recover/confirm: a proof under sk_U over the user id, the confirm challenge and the body,
   then a registration challenge (server.ts:postRecoverConfirm). The proof comes before the
   consume, as at recover/verify, so a request that fails it leaves the challenge for Alice. *)
let SRecoverConfirm(net: channel) =
   new st: bitstring; new ch: bitstring; new st2: bitstring; new cnt: bitstring;
   new rq: bitstring;
   in(net, (req: bitstring, rc: channel));
   RECEIVED
   let (=CONFIRM, bd: bitstring, sigU: bitstring) = req in
   let (ui: bitstring, chC: bitstring) = bd in
   get users(=ui, pkU: bitstring) in
   if sig_verify(pkU, mU(ui, POST, PATH_CONFIRM, chC, sha256(bd)), sigU, SCP) then
   get chal(=PCONFIRM, =chC, =ui, bnd: bitstring) in
   event Consumed(PCONFIRM, chC, st);
   let (pkRb: bitstring, cntb: bitstring) = bnd in
m4_ifdef({{MUT_NOBIND}}, {{
   (* MUTATION: the binding is not compared *)
}}, {{
   (* The binding check and the increment, as one step (server.ts:postRecoverConfirm) *)
   event Incremented(cntb, st2);
}})
   event ServerConfirm(ui, chC, pkU);
   LOGGED(CONFIRM, ui)
   insert chal(PRECOVER, ch, ui, (pkRb, cnt, pkU));
   (* Registration options, whose user.id becomes the new passkey's user handle *)
   out(rc, (ch, ui)).

(* POST recover/verify: the new passkey, with a proof under sk_U over the user id, the challenge
   and the body (server.ts:postRecoverVerify, server.ts:_createFirstAuthenticator). The challenge
   is bound to the account's pk_R, authCount and pk_U. The check for an empty lastCredentialId is
   left out: the write that sets it also increments authCount, so it fails only where the binding
   check already fails. *)
let SRecoverVerify(net: channel) =
   new st: bitstring; new sid: bitstring; new st2: bitstring;
   new rq: bitstring;
   in(net, (req: bitstring, rc: channel));
   RECEIVED
   let (=RECVER, bd: bitstring, sigU: bitstring) = req in
   let (rr: bitstring, ui: bitstring, ch: bitstring, cdp: bitstring) = bd in
m4_ifdef({{PRFUPGRADE}}, {{
   (* Either form is taken, as at passkeys/verify *)
}}, {{
m4_ifdef({{NOPRF}}, {{
   (* A no-PRF account takes no cd_p (server.ts:postRecoverVerify) *)
   if cdp = EMPTY then
}})
}})
   get users(=ui, pkU: bitstring) in
m4_ifdef({{MUT_NORECVERIFYPROOF}}, {{
   (* MUTATION: the recover/verify proof is not checked *)
}}, {{
   if sig_verify(pkU, mU(ui, POST, PATH_RECVER, ch, sha256(bd)), sigU, SCP) then
}})
   (* The proof comes first, so a request that fails it leaves the challenge for Alice. The
      server consumes the challenge with one conditional delete on the whole binding. Here the
      pk_U part is checked with the consume, and the authCount part with the increment below,
      which differs only in whether a failed request uses up the challenge. *)
   get chal(=PRECOVER, =ch, =ui, bnd: bitstring) in
   let (pkRb: bitstring, cntb: bitstring, pkUb: bitstring) = bnd in
   if pkUb = pkU then
   event Consumed(PRECOVER, ch, st);
   let regr(credId: bitstring, credPk: bitstring, adata(=RPID, =UV1), cdj(=WA_CREATE, =ch, =ORIGIN)) = rr in
m4_ifdef({{MUT_NOBIND}}, {{
   (* MUTATION: the authCount binding is not compared *)
}}, {{
   (* The authCount binding check and the increment, as one step (server.ts:_createFirstAuthenticator) *)
   event Incremented(cntb, st2);
}})
   insert creds(ui, credId, credPk, cdp);
   event ServerCredAdded(ui, credId, credPk, pkU);
   event ServerRecovered(ui, credId, pkU);
   LOGGED(RECVER, ui)
m4_ifdef({{PRFUPGRADE}}, {{
   (* The reply's mode follows the request's form. The PRF reply ends with EMPTY so both replies
      have the five fields that the browser's one input matches. *)
   if cdp = EMPTY then (
      get ucenc(=ui, enc: bitstring, encOld: bitstring) in
      out(rc, (ui, PRF0, cookie(ui, sid), csmac(skJWT, ui, sid), key2bs(kms_dec(kmsNew, ui, enc))))
   ) else out(rc, (ui, PRF1, cookie(ui, sid), csmac(skJWT, ui, sid), EMPTY)).
}}, {{
m4_ifdef({{NOPRF}}, {{
   (* A no-PRF reply carries u_c again (server.ts:postRecoverVerify) *)
   get ucenc(=ui, enc: bitstring, encOld: bitstring) in
   out(rc, (ui, PRF0, cookie(ui, sid), csmac(skJWT, ui, sid), key2bs(kms_dec(kmsNew, ui, enc)))).
}}, {{
   out(rc, (ui, PRF1, cookie(ui, sid), csmac(skJWT, ui, sid))).
}})
}})

m4_ifdef({{PRFUPGRADE}}, {{
(* GET prfupgrade/options, authorized: registration options for the new passkey, a challenge bound
   to the account's pk_R and pk_U, and pk_R itself in place of its recoveryKeyId
   (server.ts:getPrfUpgradeOptions). Only a no-PRF account, which has a KMS copy, is served. The
   code also binds authCount. As at recover3, leaving it out only adds attacker runs. Since tables
   only grow, any recovery key ever stored can be bound, and an account that switched is still
   served. Both only add runs. *)
let SPrfUpgradeOptions(net: channel) =
   new ch: bitstring;
   new rq: bitstring;
   in(net, (req: bitstring, rc: channel));
   RECEIVED
   let (=UPGOPT, ck: bitstring, cs: bitstring, nP: bitstring, sig: bitstring) = req in
   let ui = cookieUser(ck) in
   get users(=ui, pkU: bitstring) in
   if authorized(ck, cs, pkU, GET, PATH_UPGOPT, EMPTY, nP, sig, SCU) then
   event ServerAccept(ui, GET, PATH_UPGOPT, EMPTY, nP, pkU);
   get ucenc(=ui, enc: bitstring, encOld: bitstring) in
   get recov(=ui, pkR: bitstring, cdr: bitstring) in
   insert chal(PUPG, ch, ui, (pkR, pkU));
   out(rc, (ch, ui, pkR)).

(* POST prfupgrade/verify, authorized with a challenge-form proof over the body: the recovery proof
   under the bound pk_R, before the consume so a request that fails it leaves the challenge; then
   the new passkey, with UV, stored with cd_p, and the words' cd_r stored under that pk_R
   (server.ts:postPrfUpgradeVerify). The switch's delete of the KMS copies is the restriction on
   KmsDumped. Its deletes of the old passkeys and its N and v conditions are left out, which only
   adds runs. The single (pk_R, cd_r) insert stands for its P condition, which TLA+'s I14 checks
   (formal/README.md). *)
let SPrfUpgradeVerify(net: channel) =
   new st: bitstring; new sid: bitstring;
   new rq: bitstring;
   in(net, (req: bitstring, rc: channel));
   RECEIVED
   let (=UPGVER, ck: bitstring, cs: bitstring, sig: bitstring, bd: bitstring) = req in
   let (rr: bitstring, ch: bitstring, cdp: bitstring, cdr: bitstring, sigR: bitstring) = bd in
   let ui = cookieUser(ck) in
   get users(=ui, pkU: bitstring) in
   if authorized(ck, cs, pkU, POST, PATH_UPGVER, bd, ch, sig, SCP) then
   event ServerAccept(ui, POST, PATH_UPGVER, bd, ch, pkU);
   get ucenc(=ui, enc: bitstring, encOld: bitstring) in
   if cdp <> EMPTY && cdr <> EMPTY then
   get chal(=PUPG, =ch, =ui, bnd: bitstring) in
   let (pkR: bitstring, pkUb: bitstring) = bnd in
   if pkUb = pkU then
m4_ifdef({{MUT_UPG_NORECPROOF}}, {{
   (* MUTATION: the recovery proof is not checked *)
}}, {{
   if sig_verify(pkR, mG(ui, ch, pkU), sigR, SCGU) then
}})
   event Consumed(PUPG, ch, st);
m4_ifdef({{MUT_UPG_KEEPPASSKEY}}, {{
   (* MUTATION: the in-place upgrade keeps a passkey the account already has. rr carries its
      credential id in place of a registration response. *)
   let credId = rr in
   get creds(=ui, =credId, credPk: bitstring, cdp0: bitstring) in
}}, {{
   let regr(credId: bitstring, credPk: bitstring, adata(=RPID, =UV1), cdj(=WA_CREATE, =ch, =ORIGIN)) = rr in
   event ServerCredAdded(ui, credId, credPk, pkU);
}})
   event ServerPrfUpgraded(ui, credId, pkR, cdr, pkU);
   insert creds(ui, credId, credPk, cdp);
   insert recov(ui, pkR, cdr);
   LOGGED(UPGVER, ui)
   out(rc, (ui, PRF1, credId, cookie(ui, sid), csmac(skJWT, ui, sid))).
}})

(* Each endpoint serves honest browsers over TLS and the attacker's own client on c. Forwarding
   attacker requests into the TLS channel through a relay process gives the same access but
   makes query solving take hours. *)
(* Each variant's server serves one account mode, or with DUALMODE both, picked at reg/verify.
   With PRFUPGRADE the accounts start no-PRF, and each passkey and word set has its own mode. *)
m4_ifdef({{NOPRF}}, {{m4_define({{REGVERIFY}}, {{!SRegVerifyNoPrf(net)}})}},
   {{m4_ifdef({{DUALMODE}}, {{m4_define({{REGVERIFY}}, {{!SRegVerify(net) | !SRegVerifyNoPrf(net)}})}},
   {{m4_define({{REGVERIFY}}, {{!SRegVerify(net)}})}})}})
m4_ifdef({{PRFUPGRADE}}, {{
m4_define({{UPGRADE_ENDPOINTS}}, {{ | !SPrfUpgradeOptions(net) | !SPrfUpgradeVerify(net)}})
}}, {{
m4_define({{UPGRADE_ENDPOINTS}}, {{}})
}})
m4_ifdef({{PHASED}}, {{
(* The honest server of phase 0, for an account that already exists: no registration *)
let Endpoints(net: channel) =
   !SAuthOptions(net) | !SAuthVerify(net) | !SPasskeyOptions(net) | !SPasskeyVerify(net) |
   !SReplaceWords(net) | !SRecover3(net) | !SRecoverConfirm(net) | !SRecoverVerify(net) | !SSession(net)UPGRADE_ENDPOINTS.
}}, {{
m4_ifdef({{SCN_RECOVERY}}, {{
(* GENERIC_API adds the generic authorized endpoint, which Alice's recovery never calls, so the
   log variants can test whether a recovery proof passes there *)
let Endpoints(net: channel) =
   !SRegOptions(net) | REGVERIFY | !SReplaceWords(net) | !SRecover3(net) | !SRecoverConfirm(net) |
   !SRecoverVerify(net) | !SSession(net)m4_ifdef({{GENERIC_API}}, {{ | !SApi(net)}})UPGRADE_ENDPOINTS.
}}, {{
m4_ifdef({{STRIPLOGIN}}, {{
(* Registration and sign-in only: with requests and added passkeys present, saturation of the
   stripped sign-in does not finish. Leaving out honest processes only removes runs. *)
let Endpoints(net: channel) =
   !SRegOptions(net) | REGVERIFY | !SAuthOptions(net) | !SAuthVerify(net).
}}, {{
let Endpoints(net: channel) =
   !SRegOptions(net) | REGVERIFY | !SAuthOptions(net) | !SAuthVerify(net) | !SApi(net) |
   !SPasskeyOptions(net) | !SPasskeyVerify(net) | !SSession(net)m4_ifdef({{PRFUPGRADE}}, {{ | !SReplaceWords(net)}})UPGRADE_ENDPOINTS.
}})
}})
}})

(* With the TLS channel public, the attacker already reaches every endpoint through it, and the
   copy on c only multiplies clauses *)
m4_ifdef({{TLS_PUBLIC}}, {{
let Server() = Endpoints(tls).
}}, {{
let Server() = Endpoints(tls) | Endpoints(c).
}})

(* ---------------------------------------------------------------------------------------- *)
(* Alice's browser and authenticator.

   Each activity is its own replicated process that creates its fresh names first, then reads
   Alice's state from the tables below, and only then talks to the server. ProVerif
   parameterizes a name by the inputs and table reads before it, so a name created after an
   attacker-influenced value can nest through the attacker without bound, and saturation does
   not terminate. Keeping state in tables also lets every passkey Alice holds be used to sign
   in, including ones added later or created by recovery.

   aid identifies one Alice, with her authenticator; bid identifies one of her browsers. Her
   first browser has bid = aid. *)

(* Alice's passkeys: authenticator, the user handle's user id and tag, credential id, and key *)
table passkeys(bitstring, bitstring, bitstring, bitstring, key).
(* Browser, the user id in the registration options, and the user id in the reg/verify reply,
   which is the one registration pinned *)
table registered(bitstring, bitstring, bitstring).
(* Alice's recovery word sets: u_i, u_r, and the tag (NOTAG for a 24-word set) *)
table words(bitstring, bitstring, bitstring, bitstring).
(* A browser's session: authenticator, browser, user id, u_c, pkId, cookie and CSRF token. With
   PRFUPGRADE, also the account mode the session holds, which selects the form of add passkey and
   replace words; SESSMODE adds that column. *)
m4_ifdef({{PRFUPGRADE}}, {{m4_define({{SESSMODE}}, {{, $1}})}}, {{m4_define({{SESSMODE}}, {{}})}})
table sessions(bitstring, bitstring, bitstring, key, bitstring, bitstring, bitstring{{}}SESSMODE(bitstring)).

(* A signed authorized request, as apifetch.ts:nonceFetch builds it *)
letfun mkProof(uc: key, ui: bitstring, mth: bitstring, pth: bitstring, bd: bitstring, nP: bitstring, r: bitstring) =
   sig_sign(userCredKey(uc), mU(ui, mth, pth, nP, sha256(bd)), SCU, r).

(* Records a signed-in browser session. k_KS is replaced at every login
   (authenticator.service.ts:_loginUser), and cd_u is u_c under k_L. ctag is the tag of the
   credential the session started from, and sprf the account mode the server returned. *)
let StartSession(aid: bitstring, bid: bitstring, ui: bitstring, uc: key, pkId: bitstring, ck: bitstring, cs: bitstring, kKS: key, nS: bitstring, ctag: bitstring, sprf: bitstring) =
   insert sessions(aid, bid, ui, uc, pkId, ck, cs{{}}SESSMODE(sprf));
   event SessionStarted(bid, ui, uc);
   event Adopted(bid, ui, uc, ctag, sprf);
   let cdu = mkAtRest(dsl(kKS, (SLOT, pkId)), ui, nS, key2bs(uc)) in
m4_ifdef({{LEAK_SESSION}}, {{   out(c, (ck, cs)); }})
m4_ifdef({{LEAK_COOKIE}}, {{   out(c, ck); }})
m4_ifdef({{LEAK_COOKIE_UC}}, {{   out(c, (ck, uc)); }})
m4_ifdef({{LEAK_CDU}}, {{   out(c, (cdu, pkId)); }})
   0.

(* Alice sends a request to an endpoint other than the ones modeled separately, with a method
   and body the attacker suggests: a body can carry user-supplied text, such as a passkey name.
   The app picks the path, and the path is signed, so the attacker cannot steer Alice into
   signing an add-passkey request. *)
let ApiRequests(aid: bitstring) =
   !new nP: bitstring; new r: bitstring; new rc: channel;
   get sessions(=aid, bid: bitstring, ui: bitstring, uc: key, pkId: bitstring, ck: bitstring, cs: bitstring{{}}SESSMODE({{smode: bitstring}})) in
   in(c, (mth: bitstring, bd: bitstring));
   let pth = PATH_API in
   event ClientSigned(ui, mth, pth, bd, nP);
   out(tls, ((API, ck, cs, mth, pth, bd, nP, mkProof(uc, ui, mth, pth, bd, nP, r)), rc));
   in(rc, resp: bitstring).

(* The user id in a new passkey's handle (authenticator.service.ts:_startRegistration). The
   browser stops before the ceremony unless the options carry the user id it already holds, and
   builds the handle from that user id. MUT_SERVERHANDLE takes the options' user id instead,
   unchecked. *)
m4_define({{HANDLEUSER}}, {{
m4_ifdef({{MUT_SERVERHANDLE}}, {{
   (* MUTATION: the handle carries the options' user id *)
   let hui = $1 in
}}, {{
   if $1 = $2 then
   let hui = $2 in
}})
}})

(* addPasskey (authenticator.service.ts:addPasskey). The authenticator keeps the passkey once
   created. Its handle carries the session's user id and the tag of the session's u_c. passkeys/options carries a
   nonce-form proof, and passkeys/verify a challenge-form proof over the add challenge. *)
let AddPasskey(aid: bitstring) =
   !new nP1: bitstring; new r1: bitstring; new rc1: channel;
   new credKey: key; new credId: bitstring; new nS: bitstring;
   new r2: bitstring; new rc2: channel;
   get sessions(=aid, bid: bitstring, ui: bitstring, uc: key, pkId: bitstring, ck: bitstring, cs: bitstring{{}}SESSMODE({{smode: bitstring}})) in
   event ClientSigned(ui, GET, PATH_PKOPT, EMPTY, nP1);
   out(tls, ((PKOPT, ck, cs, nP1, mkProof(uc, ui, GET, PATH_PKOPT, EMPTY, nP1, r1)), rc1));
   in(rc1, (ch: bitstring, oui: bitstring));
HANDLEUSER(oui, ui)
   let credPk = wa_pk(credKey) in
   event AliceCredCreated(ui, credId, credPk);
   event PasskeyHandle(ui, hui);
   event HandleTagged(bid, hui, uc);
   let htg = uctag(uc, hui) in
   insert passkeys(aid, hui, htg, credId, credKey);
   out(c, htg);
   let rr = regr(credId, credPk, adata(RPID, UV1), cdj(WA_CREATE, ch, ORIGIN)) in
m4_ifdef({{PRFUPGRADE}}, {{
   (* cd_p only in a session whose account mode is PRF (authenticator.service.ts:addPasskey) *)
   let bd = (rr, ch, (if smode = PRF1 then mkAtRest(wa_prf(credKey, PS), ui, nS, key2bs(uc)) else EMPTY), ui) in
}}, {{
m4_ifdef({{NOPRF}}, {{
   (* A no-PRF account sends no cd_p (authenticator.service.ts:addPasskey) *)
   let bd = (rr, ch, EMPTY, ui) in
}}, {{
   let bd = (rr, ch, mkAtRest(wa_prf(credKey, PS), ui, nS, key2bs(uc)), ui) in
}})
}})
   event ClientSigned(ui, POST, PATH_PKVER, bd, ch);
   out(tls, ((PKVER, ck, cs, sig_sign(userCredKey(uc), mU(ui, POST, PATH_PKVER, ch, sha256(bd)), SCP, r2), bd), rc2));
   in(rc2, resp: bitstring).

(* The tag check on a credential with tag $2: a tagged credential's tag must equal $3, the tag
   computed from the u_c the browser resolved. MUT_NO$1TAG removes it. On a mismatch the browser
   halts. *)
m4_define({{TAGCHECK}}, {{
m4_ifdef({{MUT_NO$1TAG}}, {{
   (* MUTATION: the tag is not checked *)
}}, {{
   if $2 = NOTAG || $3 = $2 then
}})
}})

(* The user-id check on a server reply: the reply's user id $3 must be the one the browser
   already holds for the flow, $2. MUT_NOUICHECK_$1 removes it. *)
m4_define({{UICHECK}}, {{
m4_ifdef({{MUT_NOUICHECK_$1}}, {{
   (* MUTATION: the reply's user id is not compared *)
}}, {{
   if $3 = $2 then
}})
}})

(* Sign in from browser bid with the given passkey, whose handle carries ui and the tag tg
   (authenticator.service.ts:createSession, _resolveUserCred and _loginUser) *)
let LoginWith(aid: bitstring, bid: bitstring, ui: bitstring, tg: bitstring, credId: bitstring, credKey: key, rc1: channel, rc2: channel, kKS: key, nS: bitstring) =
   out(tls, ((AUTHOPT, NOUSER), rc1));
   in(rc1, ch: bitstring);
   event UserApproves(ui, credId, ch);
   let ad = adata(RPID, UV1) in
   let cd = cdj(WA_GET, ch, ORIGIN) in
   out(tls, ((AUTHVER, credId, ui, ad, cd, wa_sign(credKey, (ad, cd)), ch), rc2));
   in(rc2, (sui: bitstring, sprf: bitstring, spkId: bitstring, sdata: bitstring, ck: bitstring, cs: bitstring));
UICHECK({{LOGIN}}, ui, sui)
   (* _checkAccountPinPrf, then _resolveUserCred: a PRF account sends cd_p, a no-PRF account
      sends u_c itself. Then the tag check, and _pinAccount. *)
   get pins(=bid, =sui, =PRF1, ppk: bitstring) suchthat sprf = PRF0 in 0 else
   let uc = (if sprf = PRF1 then openAtRest(wa_prf(credKey, PS), sui, sdata) else if sprf = PRF0 then bs2key(sdata)) in
TAGCHECK({{HANDLE}}, tg, uctag(uc, ui))
   get pins(=bid, =sui, pprf: bitstring, ppk: bitstring) suchthat ppk <> sig_pk(userCredKey(uc)) in 0 else
   insert pins(bid, sui, sprf, sig_pk(userCredKey(uc)));
m4_ifdef({{STRIPLOGIN}}, {{   event SignedInWith(bid, sui, credId, ch, ck, uc);}})
m4_ifdef({{PRFUPGRADE}}, {{   event SignedInCred(bid, sui, credId, uc, sprf);}})
   event SessionUser(ui, sui);
   event ClientSignedIn(bid, sui, uc);
   StartSession(aid, bid, sui, uc, spkId, ck, cs, kKS, nS, tg, sprf).

(* Sign in from browser bid, at any time, with any passkey Alice holds *)
let Login(aid: bitstring, bid: bitstring) =
   new rc1: channel; new rc2: channel; new kKS: key; new nS: bitstring;
   get passkeys(=aid, ui: bitstring, tg: bitstring, credId: bitstring, credKey: key) in
   LoginWith(aid, bid, ui, tg, credId, credKey, rc1, rc2, kKS, nS).

(* Sign in from the browser that registered, once registration has completed there. When the
   reply carries the user id registration pinned, the pin checks read that pin with a positive
   lookup, which drops no run because the pin exists from registration on. That lookup is what
   lets A-S3 be proved for an untagged credential: ProVerif treats the "no entry" branch of a
   negative lookup as always possible, and through it a sign-in could pin a u_c the server chose
   under that user id. When the reply carries another user id, which takes a user-id check
   mutation, the checks are the code's negative lookups. *)
let LoginRegistered(aid: bitstring) =
   new rc1: channel; new rc2: channel; new kKS: key; new nS: bitstring;
   get registered(=aid, ui: bitstring, rui: bitstring) in
   get passkeys(=aid, =ui, tg: bitstring, credId: bitstring, credKey: key) in
   out(tls, ((AUTHOPT, NOUSER), rc1));
   in(rc1, ch: bitstring);
   event UserApproves(ui, credId, ch);
   let ad = adata(RPID, UV1) in
   let cd = cdj(WA_GET, ch, ORIGIN) in
   out(tls, ((AUTHVER, credId, ui, ad, cd, wa_sign(credKey, (ad, cd)), ch), rc2));
   in(rc2, (sui: bitstring, sprf: bitstring, spkId: bitstring, sdata: bitstring, ck: bitstring, cs: bitstring));
UICHECK({{LOGIN}}, ui, sui)
   (* _checkAccountPinPrf, then _resolveUserCred: a PRF account sends cd_p, a no-PRF account
      sends u_c itself. Then the tag check, and _pinAccount. *)
   if sui = rui then (
      get pins(=aid, =rui, pprf: bitstring, ppk: bitstring) in
      if pprf = PRF1 && sprf = PRF0 then 0 else
      let uc = (if sprf = PRF1 then openAtRest(wa_prf(credKey, PS), sui, sdata) else if sprf = PRF0 then bs2key(sdata)) in
TAGCHECK({{HANDLE}}, tg, uctag(uc, ui))
      if ppk = sig_pk(userCredKey(uc)) then
      insert pins(aid, rui, sprf, sig_pk(userCredKey(uc)));
m4_ifdef({{PRFUPGRADE}}, {{      event SignedInCred(aid, rui, credId, uc, sprf);}})
      event SessionUser(ui, rui);
      event ClientSignedIn(aid, rui, uc);
      StartSession(aid, aid, rui, uc, spkId, ck, cs, kKS, nS, tg, sprf)
   ) else (
      get pins(=aid, =sui, =PRF1, ppk: bitstring) suchthat sprf = PRF0 in 0 else
      let uc = (if sprf = PRF1 then openAtRest(wa_prf(credKey, PS), sui, sdata) else if sprf = PRF0 then bs2key(sdata)) in
TAGCHECK({{HANDLE}}, tg, uctag(uc, ui))
      get pins(=aid, =sui, pprf: bitstring, ppk: bitstring) suchthat ppk <> sig_pk(userCredKey(uc)) in 0 else
      insert pins(aid, sui, sprf, sig_pk(userCredKey(uc)));
m4_ifdef({{PRFUPGRADE}}, {{      event SignedInCred(aid, sui, credId, uc, sprf);}})
      event SessionUser(ui, sui);
      event ClientSignedIn(aid, sui, uc);
      StartSession(aid, aid, sui, uc, spkId, ck, cs, kKS, nS, tg, sprf)
   ).

(* _checkAccountPin at the top of _finishRecovery (authenticator.service.ts), once the
   registration options for the new passkey have arrived and before the passkey is created: in
   browser $1, under the flow's user id $2, the account-mode pin check for mode $3, then the
   comparison with the pinned pk_U of u_c $4. It writes no pin; _loginUser does, after
   recover/verify. CHECKPIN_REGISTERED is the same check on the browser that registered, when the
   pin is the one registration wrote: its lookups are positive, as in LoginRegistered. Both sit in
   FinishRecovery's callers, since only a caller knows which form applies. *)
m4_define({{CHECKPIN}}, {{
   get pins(=$1, =$2, =PRF1, ppk: bitstring) suchthat $3 = PRF0 in 0 else
   get pins(=$1, =$2, pprf: bitstring, ppk: bitstring) suchthat ppk <> sig_pk(userCredKey($4)) in 0 else
}})
m4_define({{CHECKPIN_REGISTERED}}, {{
   get pins(=$1, =$2, pprf: bitstring, ppk: bitstring) in
   if pprf = PRF1 && $3 = PRF0 then 0 else
   if ppk = sig_pk(userCredKey($4)) then
}})

(* The rest of a recovery, once the browser holds the registration options for the new passkey
   and u_c has passed the pin checks under the flow's u_i: the new passkey and recover/verify
   (authenticator.service.ts:_finishRecovery) *)
let FinishRecovery(aid: bitstring, bid: bitstring, ui: bitstring, uc: key, sprf: bitstring, ch: bitstring,
                   oui: bitstring, r3: bitstring, credKey: key, credId: bitstring, nS: bitstring,
                   rc3: channel, kKS: key, nS2: bitstring, wtg: bitstring) =
   (* The new passkey's handle carries the flow's user id and the tag of the u_c that passed the
      pin checks *)
HANDLEUSER(oui, ui)
   let credPk = wa_pk(credKey) in
   event AliceCredCreated(ui, credId, credPk);
   event PasskeyHandle(ui, hui);
   event HandleTagged(bid, hui, uc);
   let htg = uctag(uc, hui) in
   insert passkeys(aid, hui, htg, credId, credKey);
   out(c, htg);
   let rr = regr(credId, credPk, adata(RPID, UV1), cdj(WA_CREATE, ch, ORIGIN)) in
   (* cd_p is sent only for a PRF account (authenticator.service.ts:_finishRecovery) *)
   let cdp = (if sprf = PRF1 then mkAtRest(wa_prf(credKey, PS), ui, nS, key2bs(uc)) else EMPTY) in
   let bd = (rr, ui, ch, cdp) in
   out(tls, ((RECVER, bd, sig_sign(userCredKey(uc), mU(ui, POST, PATH_RECVER, ch, sha256(bd)), SCP, r3)), rc3));
m4_ifdef({{NOPRF}}, {{
   (* The browser does not read the u_c a no-PRF reply also carries
      (authenticator.service.ts:_finishRecovery) *)
   in(rc3, (sui: bitstring, sprf2: bitstring, ck: bitstring, cs: bitstring, sdata2: bitstring)) [precise];
}}, {{
   in(rc3, (sui: bitstring, sprf2: bitstring, ck: bitstring, cs: bitstring)) [precise];
}})
   (* The browser reads prf as a boolean (authenticator.service.ts:_checkAccountPinPrf), so the
      mode it pins is one of the two. [precise] keeps that constraint from breaking trace
      reconstruction. *)
   if sprf2 = PRF0 || sprf2 = PRF1 then
UICHECK({{RECOVERVERIFY}}, ui, sui)
   (* The reply's mode must equal the mode the flow started in
      (authenticator.service.ts:_finishRecovery). Then _loginUser's checks and pin
      (authenticator.service.ts:_loginUser and _pinAccount): the account-mode pin check, the
      userCred compare and the pin, under the reply's u_i, which the user-id check has made the
      flow's. *)
m4_ifdef({{MUT_NOMODECHECK}}, {{
   (* MUTATION: the reply's mode is not compared with the mode the flow started in *)
}}, {{
   if sprf <> sprf2 then 0 else
}})
   get pins(=bid, =sui, =PRF1, ppk3: bitstring) suchthat sprf2 = PRF0 in 0 else
   get pins(=bid, =sui, pprf4: bitstring, ppk4: bitstring) suchthat ppk4 <> sig_pk(userCredKey(uc)) in 0 else
   insert pins(bid, sui, sprf2, sig_pk(userCredKey(uc)));
   event SessionUser(ui, sui);
   event ClientRecovered(bid, sui, uc);
   StartSession(aid, bid, sui, uc, credId, ck, cs, kKS, nS2, wtg, sprf2).

(* recover/confirm, with a proof under sk_U of the u_c that passed the words' tag check
   (authenticator.service.ts:recover3). Its reply holds the registration options for the new
   passkey. *)
m4_define({{CONFIRMRECOVERY}}, {{
   event ClientConfirm(ui, chC);
   let cbd = (ui, chC) in
   out(tls, ((CONFIRM, cbd, sig_sign(userCredKey(uc), mU(ui, POST, PATH_CONFIRM, chC, sha256(cbd)), SCP, r2)), rc2));
   in(rc2, (ch: bitstring, oui: bitstring))UPGPREC;
}})

(* recover3, recover/confirm, then recover/verify with a new passkey
   (authenticator.service.ts:recover3), using any recovery words Alice has written down *)
let Recovery(aid: bitstring, bid: bitstring) =
   new nR: bitstring; new r1: bitstring; new r2: bitstring; new r3: bitstring;
   new credKey: key; new credId: bitstring; new nS: bitstring;
   new rc1: channel; new rc2: channel; new rc3: channel;
   new kKS: key; new nS2: bitstring;
   get words(=aid, ui: bitstring, ur: bitstring, wtg: bitstring)PREC in
   event ClientRecoverIntent(ui, nR);
   out(tls, ((REC3, ui, nR, sig_sign(recoveryKey(ur, ui), mR(ui, nR), SCR, r1)), rc1));
   in(rc1, (sprf: bitstring, chC: bitstring, sdata: bitstring))UPGPREC;
   (* A PRF account sends cd_r, a no-PRF account sends u_c itself
      (authenticator.service.ts:recover3). Then the words' tag check, recover/confirm, and
      _finishRecovery's _checkAccountPin under the words' u_i. *)
   let uc = (if sprf = PRF1 then openAtRest(rsec(ur, ui), ui, sdata) else if sprf = PRF0 then bs2key(sdata)) in
TAGCHECK({{WORDS}}, wtg, WORDSTAG(uc, ur, ui))
m4_ifdef({{RECWORDS}}, {{   event RecoveryWords(bid, ur, uc);}})
CONFIRMRECOVERY
CHECKPIN(bid, ui, sprf, uc)
   FinishRecovery(aid, bid, ui, uc, sprf, ch, oui, r3, credKey, credId, nS, rc3, kKS, nS2, wtg).

(* Recovery from the browser that registered, once registration has completed there. When
   registration pinned the words' user id, _finishRecovery's pin checks read that pin with a
   positive lookup, as in LoginRegistered. Otherwise registration left this browser no pin for
   that user id, and the checks are the code's negative lookups. The recover/verify checks are
   the code's in both cases: u_c is fixed at recover3, so their "no entry" branch pins the u_c
   that passed the earlier checks. *)
let RecoveryRegistered(aid: bitstring) =
   new nR: bitstring; new r1: bitstring; new r2: bitstring; new r3: bitstring;
   new credKey: key; new credId: bitstring; new nS: bitstring;
   new rc1: channel; new rc2: channel; new rc3: channel;
   new kKS: key; new nS2: bitstring;
   get registered(=aid, ui: bitstring, rui: bitstring) in
   get words(=aid, =ui, ur: bitstring, wtg: bitstring) in
   event ClientRecoverIntent(ui, nR);
   out(tls, ((REC3, ui, nR, sig_sign(recoveryKey(ur, ui), mR(ui, nR), SCR, r1)), rc1));
   in(rc1, (sprf: bitstring, chC: bitstring, sdata: bitstring));
   (* A PRF account sends cd_r, a no-PRF account sends u_c itself
      (authenticator.service.ts:recover3). Then the words' tag check, recover/confirm, and
      _finishRecovery's _checkAccountPin under the words' u_i. *)
   let uc = (if sprf = PRF1 then openAtRest(rsec(ur, ui), ui, sdata) else if sprf = PRF0 then bs2key(sdata)) in
TAGCHECK({{WORDS}}, wtg, WORDSTAG(uc, ur, ui))
m4_ifdef({{RECWORDS}}, {{   event RecoveryWords(aid, ur, uc);}})
CONFIRMRECOVERY
   if rui = ui then (
CHECKPIN_REGISTERED(aid, ui, sprf, uc)
      FinishRecovery(aid, aid, ui, uc, sprf, ch, oui, r3, credKey, credId, nS, rc3, kKS, nS2, wtg)
   ) else (
CHECKPIN(aid, ui, sprf, uc)
      FinishRecovery(aid, aid, ui, uc, sprf, ch, oui, r3, credKey, credId, nS, rc3, kKS, nS2, wtg)
   ).

m4_ifdef({{LINK}}, {{
(* recover (authenticator.service.ts:recover), the legacy recovery link. The link carries a user
   id and a u_c, and the browser takes both from it. The attacker sends Alice the link, so it
   chooses both. POST /v1/recover sends them to the server, and the reply carries the
   registration options. Only no-PRF accounts can recover with a link, so the browser runs the
   flow in no-PRF mode. An honest server refuses the link for every account with recovery
   words, which is every account here, so only a malicious server answers it. *)
m4_define({{LINKSTART}}, {{
   in(c, (ui: bitstring, ucb: bitstring));
   let uc = bs2key(ucb) in
   out(tls, ((RECLINK, ui, ucb), rc2));
   in(rc2, (ch: bitstring, oui: bitstring));
   let sprf = PRF0 in
}})

(* MUT_LATEPIN leaves out _finishRecovery's _checkAccountPin before the passkey is created, so
   the first pin checks come after recover/verify *)
m4_ifdef({{MUT_LATEPIN}}, {{
m4_define({{LINKPIN}}, {{
   (* MUTATION: no pin checks before the passkey is created *)
}})
m4_define({{LINKPIN_REGISTERED}}, {{
   (* MUTATION: no pin checks before the passkey is created *)
}})
}}, {{
m4_define({{LINKPIN}}, {{CHECKPIN($1, $2, $3, $4)}})
m4_define({{LINKPIN_REGISTERED}}, {{CHECKPIN_REGISTERED($1, $2, $3, $4)}})
}})

(* A recovery link opened in a browser with no pin *)
let LinkRecovery(aid: bitstring, bid: bitstring) =
   new r3: bitstring; new credKey: key; new credId: bitstring; new nS: bitstring;
   new rc2: channel; new rc3: channel; new kKS: key; new nS2: bitstring;
LINKSTART
LINKPIN(bid, ui, sprf, uc)
   FinishRecovery(aid, bid, ui, uc, sprf, ch, oui, r3, credKey, credId, nS, rc3, kKS, nS2, NOTAG).

(* A recovery link opened in the browser that registered, once registration has completed there.
   When the link carries the user id registration pinned, the pin checks read that pin with a
   positive lookup, as in RecoveryRegistered. *)
let LinkRecoveryRegistered(aid: bitstring) =
   new r3: bitstring; new credKey: key; new credId: bitstring; new nS: bitstring;
   new rc2: channel; new rc3: channel; new kKS: key; new nS2: bitstring;
   get registered(=aid, regui: bitstring, rui: bitstring) in
LINKSTART
   if rui = ui then (
LINKPIN_REGISTERED(aid, ui, sprf, uc)
      FinishRecovery(aid, aid, ui, uc, sprf, ch, oui, r3, credKey, credId, nS, rc3, kKS, nS2, NOTAG)
   ) else (
LINKPIN(aid, ui, sprf, uc)
      FinishRecovery(aid, aid, ui, uc, sprf, ch, oui, r3, credKey, credId, nS, rc3, kKS, nS2, NOTAG)
   ).
}})

(* changeRecoveryWords and _putRecoveryKey in authenticator.service.ts. The words are shown, and
   so written down, even when the server does not confirm them. *)
let ReplaceWords(aid: bitstring) =
   !new ur2: bitstring; new nR: bitstring; new rR: bitstring; new nP: bitstring; new r: bitstring;
   new nS: bitstring; new rc: channel;
   get sessions(=aid, bid: bitstring, ui: bitstring, uc: key, pkId: bitstring, ck: bitstring, cs: bitstring{{}}SESSMODE({{smode: bitstring}})) in
   (* 27 words, tagged with the session's u_c *)
   insert words(aid, ui, ur2, WORDSTAG(uc, ur2, ui));
   let skR = recoveryKey(ur2, ui) in
m4_ifdef({{MUT_ONECTX}}, {{
   (* MUTATION: the replace proof is signed under sc_R *)
   let sigR = sig_sign(skR, mR(ui, nR), SCR, rR) in
}}, {{
   let sigR = sig_sign(skR, mR(ui, nR), SCW, rR) in
}})
m4_ifdef({{PRFUPGRADE}}, {{
   (* cd_r only in a session whose account mode is PRF (authenticator.service.ts:changeRecoveryWords) *)
   let bd = (sig_pk(skR), nR, sigR, (if smode = PRF1 then mkAtRest(rsec(ur2, ui), ui, nS, key2bs(uc)) else EMPTY)) in
}}, {{
m4_ifdef({{NOPRF}}, {{
   (* A no-PRF account sends no cd_r (authenticator.service.ts:changeRecoveryWords) *)
   let bd = (sig_pk(skR), nR, sigR, EMPTY) in
}}, {{
   let bd = (sig_pk(skR), nR, sigR, mkAtRest(rsec(ur2, ui), ui, nS, key2bs(uc))) in
}})
}})
   event ClientReplace(ui, sig_pk(skR));
   event ClientSigned(ui, PUT, PATH_REPLACE, bd, nP);
   out(tls, ((REPLACE, ck, cs, nP, mkProof(uc, ui, PUT, PATH_REPLACE, bd, nP, r), bd), rc));
   in(rc, resp: bitstring).

m4_ifdef({{PRFUPGRADE}}, {{
(* The PRF upgrade, from a no-PRF session (authenticator.service.ts, the upgrade's steps 2 and 3):
   new words through replace words, saved before the PUT as above, and the rest only after its
   OK; then prfupgrade/options, whose pk_R must be the new words' (R3); a new passkey whose handle
   is tagged from the session's u_c; and prfupgrade/verify with cd_p, cd_r and the proof under
   sk_R over the challenge and pk_U. The reply must carry the session's user id, the new passkey
   and the PRF mode, and it starts a PRF session. D6's re-authentication is left out: it guards an
   unattended browser, and Reauth models the sign-in itself. MUT_UPG_KEEPWORDS keeps a word set
   Alice already has, and MUT_UPG_KEEPPASSKEY the session's passkey. *)
let PrfUpgrade(aid: bitstring) =
   !new urU: bitstring; new nR: bitstring; new rR: bitstring; new nP: bitstring; new r: bitstring; new rc: channel;
   new nP1: bitstring; new r1: bitstring; new rc1: channel;
   new credKeyN: key; new credIdN: bitstring; new nS: bitstring; new nS2: bitstring; new rG: bitstring;
   new r2: bitstring; new rc2: channel; new kKS: key; new nS3: bitstring;
   (* With FIRSTUSE the lookup is [precise]. It reads one session per run, so this adds no
      assumption. Without it, reconstruction there joins an upgrade to the PRF session another
      upgrade started, which no run can follow. In the other variants it makes saturation run
      past 900 s. *)
   get sessions(=aid, bid: bitstring, ui: bitstring, uc: key, pkId: bitstring, ck: bitstring, cs: bitstring, =PRF0)m4_ifdef({{FIRSTUSE}}, {{ [precise]}}) in
m4_ifdef({{MUT_UPG_KEEPWORDS}}, {{
   (* MUTATION: no new words. cd_r and the proof under sk_R use a set Alice already has. *)
   get words(=aid, =ui, ur: bitstring, wtgK: bitstring) in
   let skR = recoveryKey(ur, ui) in
}}, {{
   let ur = urU in
   let skR = recoveryKey(ur, ui) in
   insert words(aid, ui, ur, WORDSTAG(uc, ur, ui));
   let sigR = sig_sign(skR, mR(ui, nR), SCW, rR) in
   let bd1 = (sig_pk(skR), nR, sigR, EMPTY) in
   event ClientReplace(ui, sig_pk(skR));
   event ClientSigned(ui, PUT, PATH_REPLACE, bd1, nP);
   out(tls, ((REPLACE, ck, cs, nP, mkProof(uc, ui, PUT, PATH_REPLACE, bd1, nP, r), bd1), rc));
   in(rc, =OK);
}})
   event ClientSigned(ui, GET, PATH_UPGOPT, EMPTY, nP1);
   out(tls, ((UPGOPT, ck, cs, nP1, mkProof(uc, ui, GET, PATH_UPGOPT, EMPTY, nP1, r1)), rc1));
   in(rc1, (ch: bitstring, oui: bitstring, pkR: bitstring));
HANDLEUSER(oui, ui)
   if pkR = sig_pk(skR) then
m4_ifdef({{MUT_UPG_KEEPPASSKEY}}, {{
   (* MUTATION: the in-place upgrade keeps the session's passkey and its handle, and sends its
      credential id in place of a registration response *)
   get passkeys(=aid, =ui, htg: bitstring, =pkId, credKey: key) in
   let credId = pkId in
   let rr = credId in
}}, {{
   let credKey = credKeyN in
   let credId = credIdN in
   let credPk = wa_pk(credKey) in
   event AliceCredCreated(ui, credId, credPk);
   event PasskeyHandle(ui, hui);
   event HandleTagged(bid, hui, uc);
   let htg = uctag(uc, hui) in
   insert passkeys(aid, hui, htg, credId, credKey);
   out(c, htg);
   let rr = regr(credId, credPk, adata(RPID, UV1), cdj(WA_CREATE, ch, ORIGIN)) in
}})
   let cdp = mkAtRest(wa_prf(credKey, PS), ui, nS, key2bs(uc)) in
   let cdr = mkAtRest(rsec(ur, ui), ui, nS2, key2bs(uc)) in
   let sigG = sig_sign(skR, mG(ui, ch, sig_pk(userCredKey(uc))), SCGU, rG) in
   let bd = (rr, ch, cdp, cdr, sigG) in
   event ClientUpgrade(bid, ui, credId, sig_pk(skR), ch);
   event ClientSigned(ui, POST, PATH_UPGVER, bd, ch);
   out(tls, ((UPGVER, ck, cs, sig_sign(userCredKey(uc), mU(ui, POST, PATH_UPGVER, ch, sha256(bd)), SCP, r2), bd), rc2));
   in(rc2, (sui: bitstring, sprf: bitstring, spkId: bitstring, ck2: bitstring, cs2: bitstring));
UICHECK({{UPG}}, ui, sui)
   if spkId = credId then
   if sprf = PRF1 then
   (* _loginUser: the userCred compare with the pin, then a PRF pin *)
   get pins(=bid, =sui, pprf: bitstring, ppk: bitstring) suchthat ppk <> sig_pk(userCredKey(uc)) in 0 else
   insert pins(bid, sui, PRF1, sig_pk(userCredKey(uc)));
   event SessionUser(ui, sui);
   event ClientUpgraded(bid, sui, uc);
   StartSession(aid, bid, sui, uc, credId, ck2, cs2, kKS, nS3, htg, PRF1).
}})

(* The account mode the browser pins at registration *)
m4_ifdef({{NOPRF}}, {{m4_define({{ACCTMODE}}, {{PRF0}})}}, {{m4_define({{ACCTMODE}}, {{PRF1}})}})

(* Registration (tex: Registration by A; authenticator.service.ts:newUser). The browser creates
   u_c in both modes and sends pk_U in reg/options. The passkey's handle and the words carry
   their tags of that u_c, and reg/verify carries proofs under sk_U and sk_R. u_i is public: it is in the
   recovery words and in URLs. *)
let Register(aid: bitstring) =
   new rc1: channel; new rc2: channel;
   new credKey: key; new credId: bitstring; new ur: bitstring; new ucA: key;
   new nS1: bitstring; new nS2: bitstring; new kKS: key; new nS3: bitstring;
   new rU: bitstring; new rR: bitstring;
m4_ifdef({{STOLENWORDS}}, {{   new urS: bitstring;}})
   let uc = ucA in
   let pkU = sig_pk(userCredKey(uc)) in
   out(tls, ((REGOPT, pkU), rc1));
m4_ifdef({{SCN_MALICIOUS}}, {{
   (* [precise], here and on the reg/verify reply, tells ProVerif that one registration receives
      one options message and one reply. Without it, the Horn-clause abstraction can combine two
      registrations of this browser, under different user ids the server chose, into one
      derivation that no run follows. It adds no assumption, and only the malicious-server
      variants need it. *)
   in(rc1, (ch: bitstring, ui: bitstring)) [precise];
}}, {{
   in(rc1, (ch: bitstring, ui: bitstring))PREC_STRIP;
}})
   event AliceUi(ui);
   let tg = uctag(uc, ui) in
   let credPk = wa_pk(credKey) in
   let rr = regr(credId, credPk, adata(RPID, UV1), cdj(WA_CREATE, ch, ORIGIN)) in
   event AliceCredCreated(ui, credId, credPk);
   event HandleTagged(aid, ui, uc);
   insert passkeys(aid, ui, tg, credId, credKey);
   out(c, tg);
m4_ifdef({{LEAK_WORDS}}, {{   out(c, ur); }})
   let skR = recoveryKey(ur, ui) in
   let sigR = sig_sign(skR, mG(ui, ch, REGSIGR_PKU(pkU)), SCG, rR) in
m4_ifdef({{NOPRF}}, {{
   (* A no-PRF registration sends u_c itself in place of cd_p and cd_r *)
   event AliceUc(aid, uc);
   let bd = (rr, ui, ch, sig_pk(skR), BODY_PKU(pkU)key2bs(uc), sigR) in
}}, {{
   let cdp = mkAtRest(wa_prf(credKey, PS), ui, nS1, key2bs(uc)) in
   let cdr = mkAtRest(rsec(ur, ui), ui, nS2, key2bs(uc)) in
   let bd = (rr, ui, ch, sig_pk(skR), BODY_PKU(pkU)cdp, cdr, sigR) in
}})
   event RegSigned(ui, ch, pkU, sig_pk(skR));
   out(tls, ((REGVER, bd, sig_sign(userCredKey(uc), mU(ui, POST, PATH_REGVER, ch, sha256(bd)), SCP, rU)), rc2));
m4_ifdef({{NOPRF}}, {{
   (* The browser does not read the u_c a no-PRF reply carries *)
m4_ifdef({{SCN_MALICIOUS}}, {{
   in(rc2, (sui: bitstring, sprf: bitstring, sdata: bitstring, ck: bitstring, cs: bitstring)) [precise];
}}, {{
   in(rc2, (sui: bitstring, sprf: bitstring, sdata: bitstring, ck: bitstring, cs: bitstring));
}})
   if sprf = PRF0 then
}}, {{
   (* newUser halts when the reply to a PRF registration says no-PRF
      (authenticator.service.ts:newUser). The model reads that field only under DUALMODE, where
      an honest server can send it; elsewhere, ignoring it only adds runs. *)
m4_ifdef({{SCN_MALICIOUS}}, {{
   in(rc2, (sui: bitstring, ck: bitstring, cs: bitstring)) [precise];
}}, {{
m4_ifdef({{DUALMODE}}, {{
   in(rc2, (sui: bitstring, sprf: bitstring, sdata: bitstring, ck: bitstring, cs: bitstring))PREC_STRIP;
   if sprf = PRF1 then
}}, {{
   in(rc2, (sui: bitstring, ck: bitstring, cs: bitstring));
}})
}})
}})
   (* newUser stops unless the reply carries the user id from reg/options. _loginUser then pins
      and signs in under it. This browser holds no pin before it registers, so _pinAccount's
      checks pass. *)
UICHECK({{REG}}, ui, sui)
   event Registered(aid, ui, sui);
   insert pins(aid, sui, ACCTMODE, pkU);
   insert registered(aid, ui, sui);
   (* The words are shown only in a signed-in session, so Alice has them only once registration
      completes (authenticator.service.ts:consumeRecoveryWords) *)
   insert words(aid, ui, ur, WORDSTAG(uc, ur, ui));
m4_ifdef({{STOLENWORDS}}, {{
   (* A superseded word set that the attacker has stolen. Alice made it from her u_c and kept
      it, and the server holds no cd_r for it: the server overwrote that when the set was
      replaced, or never received it when the replacement was not confirmed. A server that kept
      that cd_r learns u_c from the stolen set directly, so that case needs no tag. Nothing of
      this set reaches the server, and the attacker holds its u_r and tag. The set is made here
      rather than in a later session so that its u_c cannot be one the attacker chose, which
      would let forged values nest without bound. *)
   insert words(aid, ui, urS, WORDSTAG(uc, urS, ui));
   out(c, (urS, WORDSTAG(uc, urS, ui)));
}})
   out(c, ui);
   event SessionUser(ui, sui);
   StartSession(aid, aid, sui, uc, credId, ck, cs, kKS, nS3, tg, ACCTMODE).

m4_ifdef({{EXISTING}}, {{
(* An account that exists when the release deploys. It is data, not a protocol run: the
   server's records, Alice's untagged passkey and 24-word set, and the pin on the browser that
   registered the account. *)
let Existing(aid: bitstring) =
   new ui: bitstring; new ucA: key; new ur: bitstring; new credKey: key; new credId: bitstring;
   new nS1: bitstring; new nS2: bitstring;
   let pkU = sig_pk(userCredKey(ucA)) in
   let pkR = sig_pk(recoveryKey(ur, ui)) in
   let credPk = wa_pk(credKey) in
   event AliceUi(ui);
   event AliceCredCreated(ui, credId, credPk);
   insert users(ui, pkU);
m4_ifdef({{NOPRF}}, {{
   event AliceUc(aid, ucA);
   insert ucenc(ui, kms_enc(kmsNew, ui, ucA), kms_enc(kmsOld, ui, ucA));
   insert recov(ui, pkR, EMPTY);
   insert creds(ui, credId, credPk, EMPTY);
}}, {{
   insert recov(ui, pkR, mkAtRest(rsec(ur, ui), ui, nS2, key2bs(ucA)));
   insert creds(ui, credId, credPk, mkAtRest(wa_prf(credKey, PS), ui, nS1, key2bs(ucA)));
}})
   insert passkeys(aid, ui, NOTAG, credId, credKey);
   insert words(aid, ui, ur, NOTAG);
   insert registered(aid, ui, ui);
   insert pins(aid, ui, ACCTMODE, pkU);
   out(c, ui).

(* Once the attacker controls the server, it reads every server table and holds the server's
   keys. It needs no write access: it answers every request itself. *)
let DbDump() =
   (!get users(ui: bitstring, pkU: bitstring) in out(c, (ui, pkU)))
   | (!get recov(ui: bitstring, pkR: bitstring, cdr: bitstring) in out(c, (ui, pkR, cdr)))
   | (!get creds(ui: bitstring, credId: bitstring, credPk: bitstring, cdp: bitstring) in out(c, (ui, credId, credPk, cdp)))
m4_ifdef({{PRFUPGRADE}}, {{
   | (!get ucenc(ui: bitstring, enc: bitstring, encOld: bitstring) in event KmsDumped(ui); out(c, (ui, enc, encOld)))
}}, {{
   | (!get ucenc(ui: bitstring, enc: bitstring, encOld: bitstring) in out(c, (ui, enc, encOld)))
}})
   | (!get chal(pu: bitstring, ch: bitstring, cu: bitstring, bnd: bitstring) in out(c, (pu, ch, cu, bnd)))
   | out(c, (skJWT, kmsNew, kmsOld)).
}})

m4_ifdef({{TWOACCOUNTS}}, {{
(* A second PRF account that Alice registered earlier from the same browser and authenticator:
   her tagged passkey and words for it, its pin, and the records the malicious server received
   at that registration. A second run of Register, under replication, does not terminate. *)
let SecondAccount(aid: bitstring) =
   new ui: bitstring; new ucB: key; new ur: bitstring; new credKey: key; new credId: bitstring;
   new nS1: bitstring; new nS2: bitstring;
   let pkU = sig_pk(userCredKey(ucB)) in
   let credPk = wa_pk(credKey) in
   event AliceUi(ui);
   event AliceCredCreated(ui, credId, credPk);
   insert passkeys(aid, ui, uctag(ucB, ui), credId, credKey);
   out(c, uctag(ucB, ui));
   insert words(aid, ui, ur, WORDSTAG(ucB, ur, ui));
   insert registered(aid, ui, ui);
   insert pins(aid, ui, PRF1, pkU);
   out(c, (ui, pkU, sig_pk(recoveryKey(ur, ui)), credId, credPk,
           mkAtRest(wa_prf(credKey, PS), ui, nS1, key2bs(ucB)), mkAtRest(rsec(ur, ui), ui, nS2, key2bs(ucB)))).
}})

m4_ifdef({{REAUTH}}, {{
(* reauthenticate (authenticator.service.ts:reauthenticate): a browser with a session signs in
   again, as it does before operations such as replacing the recovery words. The code halts
   unless the passkey handle's user id is the session's, then requires the reply's user id to be
   the handle's. The model checks the reply's user id against the handle's and then against the
   session's, which accepts the same runs. *)
event Reauthenticated(bitstring, bitstring, key).

let Reauth(aid: bitstring) =
   !new rc1: channel; new rc2: channel; new kKS: key; new nS: bitstring;
   get sessions(=aid, bid: bitstring, sui0: bitstring, uc0: key, pkId0: bitstring, ck0: bitstring, cs0: bitstring{{}}SESSMODE({{smode0: bitstring}})) in
   get passkeys(=aid, ui: bitstring, tg: bitstring, credId: bitstring, credKey: key) in
   out(tls, ((AUTHOPT, sui0), rc1));
   in(rc1, ch: bitstring);
   event UserApproves(ui, credId, ch);
   let ad = adata(RPID, UV1) in
   let cd = cdj(WA_GET, ch, ORIGIN) in
   out(tls, ((AUTHVER, credId, ui, ad, cd, wa_sign(credKey, (ad, cd)), ch), rc2));
   in(rc2, (sui: bitstring, sprf: bitstring, spkId: bitstring, sdata: bitstring, ck: bitstring, cs: bitstring));
UICHECK({{LOGIN}}, ui, sui)
UICHECK({{REAUTH}}, sui0, sui)
   get pins(=bid, =sui, =PRF1, ppk: bitstring) suchthat sprf = PRF0 in 0 else
   let uc = (if sprf = PRF1 then openAtRest(wa_prf(credKey, PS), sui, sdata) else if sprf = PRF0 then bs2key(sdata)) in
TAGCHECK({{HANDLE}}, tg, uctag(uc, ui))
   get pins(=bid, =sui, pprf: bitstring, ppk: bitstring) suchthat ppk <> sig_pk(userCredKey(uc)) in 0 else
   insert pins(bid, sui, sprf, sig_pk(userCredKey(uc)));
m4_ifdef({{PRFUPGRADE}}, {{   event SignedInCred(bid, sui, credId, uc, sprf);}})
   event SessionUser(ui, sui);
   event SessionUser(sui0, sui);
   event Reauthenticated(bid, sui, uc);
   event ClientSignedIn(bid, sui, uc);
   StartSession(aid, bid, sui, uc, spkId, ck, cs, kKS, nS, tg, sprf).
}})

m4_ifdef({{SCN_MALICIOUS}}, {{
(* Restoring a session after a page load, or adopting the session another tab started
   (authenticator.service.ts:_restoreSession and _adoptPeerLogin): an authorized GET of
   /v1/session for a session the browser holds. The browser stops unless the reply carries the
   session's user id, then keeps the session under it with the reply's csrf token. The session
   takes the reply's pkId without the code's comparison, as at sign-in. With PRFUPGRADE the
   session also takes the reply's account mode, after the pin's mode check
   (authenticator.service.ts:_updateLoggedInUser), so a malicious server can move a no-PRF session
   to PRF. Otherwise the mode is left out, since the model's session does not hold one. In the
   code, a session moved to another user id or pkId also fails its next userCred read; the
   model's session holds u_c itself, so a moved session keeps working. *)
let RestoreSession(aid: bitstring) =
   !new nP: bitstring; new r: bitstring; new rc: channel;
   get sessions(=aid, bid: bitstring, ui: bitstring, uc: key, pkId: bitstring, ck: bitstring, cs: bitstring{{}}SESSMODE({{smode: bitstring}})) in
   event ClientSigned(ui, GET, PATH_SESSION, EMPTY, nP);
   out(tls, ((SESSION, ck, cs, nP, mkProof(uc, ui, GET, PATH_SESSION, EMPTY, nP, r)), rc));
m4_ifdef({{PRFUPGRADE}}, {{
   in(rc, (sui: bitstring, spkId: bitstring, scs: bitstring, sprf: bitstring));
UICHECK({{SESSION}}, ui, sui)
   if sprf = PRF0 || sprf = PRF1 then
   get pins(=bid, =sui, =PRF1, ppk: bitstring) suchthat sprf = PRF0 in 0 else
   event SessionUser(ui, sui);
   insert sessions(aid, bid, sui, uc, spkId, ck, scs, sprf).
}}, {{
   in(rc, (sui: bitstring, spkId: bitstring, scs: bitstring));
UICHECK({{SESSION}}, ui, sui)
   event SessionUser(ui, sui);
   insert sessions(aid, bid, sui, uc, spkId, ck, scs).
}})
}})

(* An unlocked device without the user: assertions without UV, and PRF output *)
let DeviceAccess(aid: bitstring) =
   !get passkeys(=aid, ui: bitstring, tg: bitstring, credId: bitstring, credKey: key) in
   in(c, dch: bitstring);
   out(c, (credId, wa_sign(credKey, (adata(RPID, UV0), cdj(WA_GET, dch, ORIGIN))), wa_prf(credKey, PS))).

m4_ifdef({{LEAK_DB}}, {{
(* A copy of the server's account tables. Replay nonces are not in it. LEAK_CHAL adds live reads
   of the challenge table, and LEAK_CHAL_RECOVER of only its recover/verify challenges.
   LEAK_KMS_NEW and LEAK_KMS_OLD add the use of a KMS key. The main key also decrypts the session
   secret (server.ts:setupJwtMaterial), so LEAK_KMS_NEW gives skJWT too, taking the attacker who can
   use that key to also hold the Lambda's EncMaterial value. *)
let DbLeak() =
   (!get users(ui: bitstring, pkU: bitstring) in out(c, (ui, pkU)))
   | (!get unverified(ui: bitstring, pkU: bitstring) in out(c, (ui, pkU)))
   | (!get recov(ui: bitstring, pkR: bitstring, cdr: bitstring) in out(c, (ui, pkR, cdr)))
   | (!get creds(ui: bitstring, credId: bitstring, credPk: bitstring, cdp: bitstring) in out(c, (ui, credId, credPk, cdp)))
   | (!get ucenc(ui: bitstring, enc: bitstring, encOld: bitstring) in out(c, (ui, enc, encOld)))
m4_ifdef({{LEAK_CHAL}}, {{   | (!get chal(pu: bitstring, ch: bitstring, cu: bitstring, bnd: bitstring) in out(c, (pu, ch, cu, bnd)))}})
m4_ifdef({{LEAK_CHAL_RECOVER}}, {{   | (!get chal(=PRECOVER, ch: bitstring, cu: bitstring, bnd: bitstring) in out(c, (ch, cu, bnd)))}})
m4_ifdef({{LEAK_KMS_NEW}}, {{   | out(c, kmsNew) | out(c, skJWT)}})
m4_ifdef({{LEAK_KMS_OLD}}, {{   | out(c, kmsOld)}})
   .
}})

(* What Alice does against a malicious server. NOADDPASSKEY leaves out adding passkeys: with a
   forgeable tag, a session holding a forged u_c adds a passkey tagged from it, and the forged
   values then nest without bound. *)
m4_define({{MALICIOUS_ACTIVITY}}, {{
    !LoginRegistered(aid)
m4_ifdef({{NOADDPASSKEY}}, {{}}, {{
    | AddPasskey(aid)
}})
    (* Sign-ins from browsers with no pin: a new device or profile, cleared storage, or the
       registering browser before registration completed *)
    | (!new bidF: bitstring; Login(aid, bidF))
    | RestoreSession(aid)
m4_ifdef({{EXISTING}}, {{
    | ReplaceWords(aid)
}})
m4_ifdef({{REAUTH}}, {{
    | Reauth(aid)
}})
m4_ifdef({{MAL_RECOVERY}}, {{
    (* Recovery from the registering browser, and from a browser with no pin, the usual case
       after losing every passkey *)
    | !RecoveryRegistered(aid)
    | (!new bidR: bitstring; Recovery(aid, bidR))
}})
m4_ifdef({{LINK}}, {{
    (* Recovery links the attacker sends, opened in the registering browser and in a browser
       with no pin *)
    | !LinkRecoveryRegistered(aid)
    | (!new bidL: bitstring; LinkRecovery(aid, bidL))
}})
}})

(* One Alice: she registers, then does everything the scenario covers, any number of times.
   With TWOACCOUNTS her browser also holds a second account. With EXISTING her account already
   exists. *)
let Alice() =
   new aid: bitstring;
   (
m4_ifdef({{EXISTING}}, {{
    Existing(aid)
}}, {{
    Register(aid)
m4_ifdef({{TWOACCOUNTS}}, {{
    | SecondAccount(aid)
}})
}})
m4_ifdef({{SCN_RECOVERY}}, {{
    | ReplaceWords(aid) | !Recovery(aid, aid)
m4_ifdef({{PRFUPGRADE}}, {{
    | PrfUpgrade(aid)
}})
}})
m4_ifdef({{SCN_LOGIN}}, {{
m4_ifdef({{STRIPLOGIN}}, {{
    | !Login(aid, aid)
}}, {{
    | !Login(aid, aid) | ApiRequests(aid) | AddPasskey(aid)
m4_ifdef({{PRFUPGRADE}}, {{
    | PrfUpgrade(aid)
}})
}})
}})
m4_ifdef({{SCN_MALICIOUS}}, {{
m4_ifdef({{PHASED}}, {{
    (* Phase 0, with the server honest: sign-ins from the registering browser and from browsers
       with no pin, and the passkeys and words Alice adds, tagged from the u_c the honest server
       returns *)
    | !LoginRegistered(aid) | (!new bidF0: bitstring; Login(aid, bidF0)) | AddPasskey(aid)
    | ReplaceWords(aid)
m4_ifdef({{PRFUPGRADE}}, {{
    (* The upgrade, from any of those sessions. It is not repeated in phase 1: a no-PRF session
       from before the switch cannot pass its re-authentication, and a session that an untagged
       credential starts holds the server's u_c, so its upgrade adds nothing to add passkey and
       replace words. *)
    | PrfUpgrade(aid)
}})
    (* Phase 1, with the attacker controlling the server *)
    | (phase 1; (MALICIOUS_ACTIVITY))
}}, {{
    | MALICIOUS_ACTIVITY
m4_ifdef({{PRFUPGRADE}}, {{
    | PrfUpgrade(aid)
}})
}})
}})
m4_ifdef({{LEAK_DEVICE}}, {{
    | DeviceAccess(aid)
}})
   ).

m4_ifdef({{SCN_LOGIN}}, {{
(* ======================================================================================== *)
(* A-L1, A-R1, A-Z1, A-K1, A-S1 *)

m4_ifdef({{REACH_ONLY}}, {{}}, {{
m4_ifdef({{STRIPLOGIN}}, {{
(* The rest of the stripped registration: Alice's own browser signs in with that passkey, the
   honest server's auth/verify answers her assertion with the account's u_c, and her browser
   accepts that reply. The cookie ties the two: only that server session can make it. *)
query b: bitstring, u: bitstring, id: bitstring, ch: bitstring, ck: bitstring, pk: bitstring, x: key;
   event(SignedInWith(b, u, id, ch, ck, x)) && event(ServerReplyUc(u, id, ch, ck, x))
   && event(ServerUc(u, id, pk, x)) && event(AliceCredCreated(u, id, pk)) && attacker(x).
}}, {{
m4_ifdef({{KEY_UI}}, {{
(* With TLS broken the attacker can copy Alice's pk_U into an account of its own, so Alice's
   accounts are the ones with the user id her browser received at registration *)

(* A-L1: the server signs Alice in only with a passkey she approved, for that challenge *)
query u: bitstring, id: bitstring, ch: bitstring, pkU: bitstring;
   event(ServerLogin(u, id, ch, pkU)) && event(AliceUi(u)) ==> event(UserApproves(u, id, ch)).

(* A-R1: every passkey the server binds to Alice's account is one she created *)
query u: bitstring, id: bitstring, pk: bitstring, pkU: bitstring;
   event(ServerCredAdded(u, id, pk, pkU)) && event(AliceUi(u)) ==> event(AliceCredCreated(u, id, pk)).

(* A-Z1: an authorized request on Alice's account is one her browser signed *)
query u: bitstring, m: bitstring, p: bitstring, b: bitstring, n: bitstring, pkU: bitstring;
   event(ServerAccept(u, m, p, b, n, pkU)) && event(AliceUi(u)) ==> event(ClientSigned(u, m, p, b, n)).
}}, {{
m4_ifdef({{NOPRF}}, {{
(* Alice's accounts are the ones whose pk_U is derived from the u_c the server drew when it
   registered her passkey *)

(* A-L1: the server signs Alice in only with a passkey she approved, for that challenge *)
query u: bitstring, id: bitstring, ch: bitstring, au: bitstring, aid: bitstring, apk: bitstring, x: key;
   event(ServerLogin(u, id, ch, sig_pk(kdf(ID1, kpU, x)))) && event(ServerUc(au, aid, apk, x)) && event(AliceCredCreated(au, aid, apk))
   ==> event(UserApproves(u, id, ch)).

(* A-R1: every passkey the server binds to Alice's account is one she created *)
query u: bitstring, id: bitstring, pk: bitstring, au: bitstring, aid: bitstring, apk: bitstring, x: key;
   event(ServerCredAdded(u, id, pk, sig_pk(kdf(ID1, kpU, x)))) && event(ServerUc(au, aid, apk, x)) && event(AliceCredCreated(au, aid, apk))
   ==> event(AliceCredCreated(u, id, pk)).

(* A-Z1: an authorized request on Alice's account is one her browser signed *)
query u: bitstring, m: bitstring, p: bitstring, b: bitstring, n: bitstring, au: bitstring, aid: bitstring, apk: bitstring, x: key;
   event(ServerAccept(u, m, p, b, n, sig_pk(kdf(ID1, kpU, x)))) && event(ServerUc(au, aid, apk, x)) && event(AliceCredCreated(au, aid, apk))
   ==> event(ClientSigned(u, m, p, b, n)).
}}, {{
(* Alice's accounts are the ones whose pk_U is derived from a u_c created by "new ucA" *)

(* A-L1: the server signs Alice in only with a passkey she approved, for that challenge *)
query u: bitstring, id: bitstring, ch: bitstring;
   event(ServerLogin(u, id, ch, sig_pk(kdf(ID1, kpU, new ucA)))) ==> event(UserApproves(u, id, ch)).

(* A-R1: every passkey the server binds to Alice's account is one she created *)
query u: bitstring, id: bitstring, pk: bitstring;
   event(ServerCredAdded(u, id, pk, sig_pk(kdf(ID1, kpU, new ucA)))) ==> event(AliceCredCreated(u, id, pk)).

(* A-Z1: an authorized request on Alice's account is one her browser signed *)
query u: bitstring, m: bitstring, p: bitstring, b: bitstring, n: bitstring;
   event(ServerAccept(u, m, p, b, n, sig_pk(kdf(ID1, kpU, new ucA)))) ==> event(ClientSigned(u, m, p, b, n)).
}})
}})

(* A-K2: the server stores Alice's pk_U or pk_R only from a reg/verify her browser signed, for
   that user id and challenge *)
query u: bitstring, ch: bitstring, pr: bitstring;
   event(ServerRegistered(u, ch, sig_pk(kdf(ID1, kpU, new ucA)), pr))
   ==> event(RegSigned(u, ch, sig_pk(kdf(ID1, kpU, new ucA)), pr)).
query u: bitstring, ch: bitstring, pu: bitstring, v: bitstring;
   event(ServerRegistered(u, ch, pu, sig_pk(kdf(ID1, kpR, rsec(new ur, v)))))
   ==> event(RegSigned(u, ch, pu, sig_pk(kdf(ID1, kpR, rsec(new ur, v))))).

(* A-S1, A-K1: u_c stays secret. In no-PRF mode it is the u_c the server registered with Alice's
   passkey, and the u_c her browser created. With TLS broken the attacker can register her
   passkey with a u_c of its own, so only the second is about her account. *)
m4_ifdef({{NOPRF}}, {{
query u: bitstring, id: bitstring, pk: bitstring, x: key;
   event(ServerUc(u, id, pk, x)) && event(AliceCredCreated(u, id, pk)) && attacker(x).
query a: bitstring, x: key; event(AliceUc(a, x)) && attacker(x).
}}, {{
query attacker(new ucA).
}})

m4_ifdef({{DUALMODE}}, {{
(* Alice registers in PRF mode, yet the honest server registers her user id and passkey as a
   no-PRF account whose u_c the attacker knows *)
query u: bitstring, id: bitstring, pk: bitstring, x: key;
   event(AliceUi(u)) && event(ServerUc(u, id, pk, x)) && event(AliceCredCreated(u, id, pk)) && attacker(x).
}})
}})
}})

m4_ifdef({{REACH_ONLY}}, {{
(* Reachability of Alice's own runs. Each server event is paired with an event that only Alice's
   browser or authenticator emits, so a run on an attacker's account does not satisfy the query.
   Without the uniqueness restrictions, trace reconstruction for these runs does not finish, so
   they are checked only in the REACH_ONLY variant. Restrictions only remove traces, and the other
   login variants only add attacker knowledge, relax server checks, change queries, or make TLS
   public. So each trace found here, less the Rcv events that RCV records, is also a trace of
   every other login variant. *)
query user: bitstring, credId: bitstring, chal: bitstring, pkU: bitstring;
   event(ServerLogin(user, credId, chal, pkU)) && event(UserApproves(user, credId, chal)).
query user: bitstring, method: bitstring, body: bitstring, nonce: bitstring, pkU: bitstring;
   event(ServerAccept(user, method, PATH_API, body, nonce, pkU))
   && event(ClientSigned(user, method, PATH_API, body, nonce)).
(* The added passkey is the one in Alice's signed passkeys/verify body, not her registration
   passkey *)
query user: bitstring, credId: bitstring, credPk: bitstring, pkU: bitstring, authData: bitstring,
      clientData: bitstring, chal: bitstring, cdp: bitstring, bodyUser: bitstring, nonce: bitstring;
   event(ServerCredAdded(user, credId, credPk, pkU))
   && event(ClientSigned(user, POST, PATH_PKVER, (regr(credId, credPk, authData, clientData), chal, cdp, bodyUser), nonce)).
(* Alice's browser signs in holding her own u_c. "!1 = alice" requires both names to come from
   the same Alice. *)
m4_ifdef({{NOPRF}}, {{
query user: bitstring, alice: sid, x: key;
   event(ClientSignedIn(new aid[!1 = alice], user, x)) && event(AliceUc(new aid[!1 = alice], x)).
}}, {{
query user: bitstring, alice: sid; event(ClientSignedIn(new aid[!1 = alice], user, new ucA[!1 = alice])).
}})
m4_ifdef({{PRFUPGRADE}}, {{
(* The upgrade completes in Alice's browser, and a later sign-in with the switch's passkey gets a
   PRF reply and adopts her own u_c *)
query user: bitstring, alice: sid, x: key;
   event(ClientUpgraded(new aid[!1 = alice], user, x)) && event(AliceUc(new aid[!1 = alice], x)).
query u: bitstring, id: bitstring, pr: bitstring, cd: bitstring, pk: bitstring, alice: sid, x: key;
   event(ServerPrfUpgraded(u, id, pr, cd, pk)) && event(SignedInCred(new aid[!1 = alice], u, id, x, PRF1))
   && event(AliceUc(new aid[!1 = alice], x)).
}})
}})

process
   Server() | !Alice()
m4_ifdef({{LEAK_DB}}, {{   | DbLeak()}})
}})

m4_ifdef({{SCN_RECOVERY}}, {{
(* ======================================================================================== *)
(* A-V1, A-V2, A-V3, A-R1, A-S1 for recovery and replacing recovery words *)

m4_ifdef({{REACH_ONLY}}, {{}}, {{
m4_ifdef({{KEY_UI}}, {{
(* Alice's accounts are the ones with the user id her browser received at registration *)

(* A-V1: recover3 accepts a proof on Alice's account only from a browser recovering it *)
query u: bitstring, n: bitstring, pkU: bitstring;
   event(ServerRecover3(u, n, pkU)) && event(AliceUi(u)) ==> event(ClientRecoverIntent(u, n)).

(* A-V2: recover/confirm on Alice's account is one her browser signed, for that challenge *)
query u: bitstring, ch: bitstring, pkU: bitstring;
   event(ServerConfirm(u, ch, pkU)) && event(AliceUi(u)) ==> event(ClientConfirm(u, ch)).

(* A-V3: new recovery words on Alice's account are ones her browser created *)
query u: bitstring, pk: bitstring, pkU: bitstring;
   event(ServerReplaced(u, pk, pkU)) && event(AliceUi(u)) ==> event(ClientReplace(u, pk)).

(* A-R1: every passkey bound to Alice's account, including by recovery, is one she created *)
query u: bitstring, id: bitstring, pk: bitstring, pkU: bitstring;
   event(ServerCredAdded(u, id, pk, pkU)) && event(AliceUi(u)) ==> event(AliceCredCreated(u, id, pk)).
}}, {{
m4_ifdef({{NOPRF}}, {{
(* Alice's accounts are the ones whose pk_U is derived from the u_c the server drew when it
   registered her passkey *)

(* A-V1: recover3 accepts a proof on Alice's account only from a browser recovering it *)
query u: bitstring, n: bitstring, au: bitstring, aid: bitstring, apk: bitstring, x: key;
   event(ServerRecover3(u, n, sig_pk(kdf(ID1, kpU, x)))) && event(ServerUc(au, aid, apk, x)) && event(AliceCredCreated(au, aid, apk))
   ==> event(ClientRecoverIntent(u, n)).

(* A-V2: recover/confirm on Alice's account is one her browser signed, for that challenge *)
query u: bitstring, ch: bitstring, au: bitstring, aid: bitstring, apk: bitstring, x: key;
   event(ServerConfirm(u, ch, sig_pk(kdf(ID1, kpU, x)))) && event(ServerUc(au, aid, apk, x)) && event(AliceCredCreated(au, aid, apk))
   ==> event(ClientConfirm(u, ch)).

(* A-V3: new recovery words on Alice's account are ones her browser created *)
query u: bitstring, pk: bitstring, au: bitstring, aid: bitstring, apk: bitstring, x: key;
   event(ServerReplaced(u, pk, sig_pk(kdf(ID1, kpU, x)))) && event(ServerUc(au, aid, apk, x)) && event(AliceCredCreated(au, aid, apk))
   ==> event(ClientReplace(u, pk)).

(* A-R1: every passkey bound to Alice's account, including by recovery, is one she created *)
query u: bitstring, id: bitstring, pk: bitstring, au: bitstring, aid: bitstring, apk: bitstring, x: key;
   event(ServerCredAdded(u, id, pk, sig_pk(kdf(ID1, kpU, x)))) && event(ServerUc(au, aid, apk, x)) && event(AliceCredCreated(au, aid, apk))
   ==> event(AliceCredCreated(u, id, pk)).
}}, {{
(* A-V1: recover3 accepts a proof on Alice's account only from a browser recovering it *)
query u: bitstring, n: bitstring;
   event(ServerRecover3(u, n, sig_pk(kdf(ID1, kpU, new ucA)))) ==> event(ClientRecoverIntent(u, n)).

(* A-V2: recover/confirm on Alice's account is one her browser signed, for that challenge *)
query u: bitstring, ch: bitstring;
   event(ServerConfirm(u, ch, sig_pk(kdf(ID1, kpU, new ucA)))) ==> event(ClientConfirm(u, ch)).

(* A-V3: new recovery words on Alice's account are ones her browser created *)
query u: bitstring, pk: bitstring;
   event(ServerReplaced(u, pk, sig_pk(kdf(ID1, kpU, new ucA)))) ==> event(ClientReplace(u, pk)).

(* A-R1: every passkey bound to Alice's account, including by recovery, is one she created *)
query u: bitstring, id: bitstring, pk: bitstring;
   event(ServerCredAdded(u, id, pk, sig_pk(kdf(ID1, kpU, new ucA)))) ==> event(AliceCredCreated(u, id, pk)).
}})
}})

(* A-S1: u_c and both sets of recovery words stay secret *)
m4_ifdef({{NOPRF}}, {{
query u: bitstring, id: bitstring, pk: bitstring, x: key;
   event(ServerUc(u, id, pk, x)) && event(AliceCredCreated(u, id, pk)) && attacker(x).
query a: bitstring, x: key; event(AliceUc(a, x)) && attacker(x).
}}, {{
query attacker(new ucA).
}})
query attacker(new ur).
query attacker(new ur2).

m4_ifdef({{PRFUPGRADE}}, {{
(* The words of the PRF upgrade stay secret too *)
query attacker(new urU).

m4_ifdef({{LEAK_COOKIE_UC}}, {{
(* A-G2 for the switch as a whole is left out here: a session with u_c can replace the words and
   then upgrade, as A-V3 shows, and ProVerif does not reconstruct that longer trace *)
}}, {{
(* A-G2: a switch on Alice's account is one her browser built, for that passkey, pk_R and
   challenge *)
m4_ifdef({{KEY_UI}}, {{
query u: bitstring, id: bitstring, pr: bitstring, cd: bitstring, pk: bitstring, b: bitstring, ch: bitstring;
   event(ServerPrfUpgraded(u, id, pr, cd, pk)) && event(AliceUi(u)) ==> event(ClientUpgrade(b, u, id, pr, ch)).
}}, {{
query u: bitstring, id: bitstring, pr: bitstring, cd: bitstring, b: bitstring, ch: bitstring, au: bitstring, aid: bitstring, apk: bitstring, x: key;
   event(ServerPrfUpgraded(u, id, pr, cd, sig_pk(kdf(ID1, kpU, x)))) && event(ServerUc(au, aid, apk, x)) && event(AliceCredCreated(au, aid, apk))
   ==> event(ClientUpgrade(b, u, id, pr, ch)).
}})
}})

(* A-G2 for each of Alice's word sets (registration, replaced, upgrade): a switch that stores cd_r
   under that set's pk_R is one her browser built with that set. The recovery proof covers
   neither the passkey nor the ciphertexts, so the conclusion leaves out cd_r. Both sides name the
   same instance of the words: ur2 and urU repeat within one Alice, on one account, so without the
   shared indices another run's words would satisfy the conclusion. *)
query u: bitstring, id: bitstring, cd: bitstring, pk: bitstring, v: bitstring, b: bitstring, ch: bitstring, ia: sid;
   event(ServerPrfUpgraded(u, id, sig_pk(kdf(ID1, kpR, rsec(new ur[!1 = ia], v))), cd, pk))
   ==> event(ClientUpgrade(b, u, id, sig_pk(kdf(ID1, kpR, rsec(new ur[!1 = ia], v))), ch)).
query u: bitstring, id: bitstring, cd: bitstring, pk: bitstring, v: bitstring, b: bitstring, ch: bitstring, ia: sid,
   ik: sid;
   event(ServerPrfUpgraded(u, id, sig_pk(kdf(ID1, kpR, rsec(new ur2[!1 = ia; !2 = ik], v))), cd, pk))
   ==> event(ClientUpgrade(b, u, id, sig_pk(kdf(ID1, kpR, rsec(new ur2[!1 = ia; !2 = ik], v))), ch)).
query u: bitstring, id: bitstring, cd: bitstring, pk: bitstring, v: bitstring, b: bitstring, ch: bitstring, ia: sid,
   ik: sid;
   event(ServerPrfUpgraded(u, id, sig_pk(kdf(ID1, kpR, rsec(new urU[!1 = ia; !2 = ik], v))), cd, pk))
   ==> event(ClientUpgrade(b, u, id, sig_pk(kdf(ID1, kpR, rsec(new urU[!1 = ia; !2 = ik], v))), ch)).
}})
}})

m4_ifdef({{REACH_ONLY}}, {{
(* Reachability of each step of Alice's own recovery, and of replacing her words. Each server
   event is paired with an event that only Alice's browser emits, and the passkey recover/verify
   binds must be one she created. Without the uniqueness restrictions, trace reconstruction for
   these runs does not finish, so they are checked only in the REACH_ONLY variants. Restrictions
   only remove traces, and the other recovery variants only add attacker knowledge, relax server
   checks, change queries, or make TLS public. So each trace found here, less the Rcv events that
   RCV records, is also a trace of every other recovery variant. *)
query user: bitstring, recoveryPk: bitstring, pkU: bitstring;
   event(ServerReplaced(user, recoveryPk, pkU)) && event(ClientReplace(user, recoveryPk)).
query user: bitstring, nonce: bitstring, pkU: bitstring;
   event(ServerRecover3(user, nonce, pkU)) && event(ClientRecoverIntent(user, nonce)).
query user: bitstring, chal: bitstring, pkU: bitstring;
   event(ServerConfirm(user, chal, pkU)) && event(ClientConfirm(user, chal)).
query user: bitstring, credId: bitstring, credPk: bitstring, pkU: bitstring;
   event(ServerRecovered(user, credId, pkU)) && event(AliceCredCreated(user, credId, credPk)).
m4_ifdef({{NOPRF}}, {{
query user: bitstring, alice: sid, x: key;
   event(ClientRecovered(new aid[!1 = alice], user, x)) && event(AliceUc(new aid[!1 = alice], x)).
}}, {{
query user: bitstring, alice: sid; event(ClientRecovered(new aid[!1 = alice], user, new ucA[!1 = alice])).
}})
m4_ifdef({{PRFUPGRADE}}, {{
(* Reachability of the upgrade, and of a recovery in PRF mode with the words whose cd_r the switch
   stored, each ending with Alice's own u_c. The upgrade also adopts u_c in PRF mode in the same
   browser, so the recovery's Adopted is the one with that word set's tag. *)
query user: bitstring, alice: sid, x: key;
   event(ClientUpgraded(new aid[!1 = alice], user, x)) && event(AliceUc(new aid[!1 = alice], x)).
query alice: sid, u: bitstring, id: bitstring, r: bitstring, cd: bitstring, pk: bitstring, x: key;
   event(ServerPrfUpgraded(u, id, sig_pk(kdf(ID1, kpR, rsec(r, u))), cd, pk)) && event(RecoveryWords(new aid[!1 = alice], r, x))
   && event(Adopted(new aid[!1 = alice], u, x, rctag(x, rsec(r, u)), PRF1)) && event(AliceUc(new aid[!1 = alice], x)).
}})
}})

process
   Server() | !Alice()
m4_ifdef({{LEAK_DB}}, {{   | DbLeak()}})
}})

m4_ifdef({{SCN_MALICIOUS}}, {{
(* ======================================================================================== *)
(* A-S2..A-S4: a malicious server answers every request Alice's browser makes. The browser and
   the static site that serves its code are honest. *)

m4_ifdef({{NOPRF}}, {{
(* In no-PRF mode the server holds u_c, so it knows the u_c Alice's browser holds *)
query a: bitstring, x: key; event(AliceUc(a, x)) && attacker(x).
m4_ifdef({{PRFUPGRADE}}, {{
m4_ifdef({{PHASED}}, {{
(* The PRF upgrade, for an account that switched in phase 0 while the server was honest
   (ServerPrfUpgraded): the phase-1 dump holds no KMS copy of its u_c. The passkey and words the
   switch stored are the ones that event contains. Alice's untagged passkey and 24-word set stay
   in her hands, and the server accepts any credential, so the queries ask about the credentials
   the switch stored, not about every credential of the account. *)
m4_ifdef({{REACH_ONLY}}, {{
(* Reachability: the upgrade from the registering browser and from a phase-0 browser with no pin;
   then in phase 1, a sign-in on a browser with no pin with the switch's passkey, and a recovery
   there with the switch's words, both in PRF mode. Each ends with Alice's own u_c. *)
query u: bitstring, x: key, alice: sid;
   event(ClientUpgraded(new aid[!1 = alice], u, x)) && event(AliceUc(new aid[!1 = alice], x)).
query u: bitstring, x: key, alice: sid;
   event(ClientUpgraded(new bidF0[!1 = alice], u, x)) && event(AliceUc(new aid[!1 = alice], x)).
query u: bitstring, id: bitstring, pr: bitstring, cd: bitstring, pk: bitstring, x: key, alice: sid;
   event(ServerPrfUpgraded(u, id, pr, cd, pk)) && event(SignedInCred(new bidF[!1 = alice], u, id, x, PRF1))
   && event(AliceUc(new aid[!1 = alice], x)).
query alice: sid, k: sid, u: bitstring, id: bitstring, r: bitstring, cd: bitstring, pk: bitstring, x: key, t: bitstring;
   event(ServerPrfUpgraded(u, id, sig_pk(kdf(ID1, kpR, rsec(r, u))), cd, pk)) && event(RecoveryWords(new bidR[!1 = alice; !2 = k], r, x))
   && event(Adopted(new bidR[!1 = alice; !2 = k], u, x, t, PRF1)) && event(AliceUc(new aid[!1 = alice], x)).
}}, {{
(* A-G1: the server never learns the u_c of an account that switched *)
query a: bitstring, u: bitstring, id: bitstring, pr: bitstring, cd: bitstring, x: key;
   event(ServerPrfUpgraded(u, id, pr, cd, sig_pk(kdf(ID1, kpU, x)))) && event(AliceUc(a, x)) && attacker(x).
m4_ifdef({{MUT_UPG_KEEPKMS}}, {{}}, {{
(* A-G1: no browser signs in with the switch's passkey and holds a u_c the server knows, and a
   browser with no pin never takes that passkey's account as no-PRF *)
query b: bitstring, u: bitstring, id: bitstring, pr: bitstring, cd: bitstring, pk: bitstring, x: key, m: bitstring;
   event(ServerPrfUpgraded(u, id, pr, cd, pk)) && event(SignedInCred(b, u, id, x, m)) && attacker(x).
query u: bitstring, id: bitstring, pr: bitstring, cd: bitstring, pk: bitstring, x: key;
   event(ServerPrfUpgraded(u, id, pr, cd, pk)) && event(SignedInCred(new bidF, u, id, x, PRF0)).

(* A-G1: the same for a recovery with the switch's words *)
query b: bitstring, u: bitstring, id: bitstring, r: bitstring, cd: bitstring, pk: bitstring, x: key, t: bitstring, m: bitstring;
   event(ServerPrfUpgraded(u, id, sig_pk(kdf(ID1, kpR, rsec(r, u))), cd, pk)) && event(RecoveryWords(b, r, x))
   && event(Adopted(b, u, x, t, m)) && attacker(x).
query a: sid, k: sid, u: bitstring, id: bitstring, r: bitstring, cd: bitstring, pk: bitstring, x: key, t: bitstring;
   event(ServerPrfUpgraded(u, id, sig_pk(kdf(ID1, kpR, rsec(r, u))), cd, pk)) && event(RecoveryWords(new bidR[!1 = a; !2 = k], r, x))
   && event(Adopted(new bidR[!1 = a; !2 = k], u, x, t, PRF0)).

(* A-E1 for the switched account: a credential tagged from its own u_c never lets a browser adopt a
   u_c the server knows *)
query b: bitstring, u: bitstring, id: bitstring, pr: bitstring, cd: bitstring, x: key, y: key, v: bitstring, m: bitstring;
   event(ServerPrfUpgraded(u, id, pr, cd, sig_pk(kdf(ID1, kpU, y)))) && event(Adopted(b, u, x, uctag(y, v), m)) && attacker(x).
query b: bitstring, u: bitstring, id: bitstring, pr: bitstring, cd: bitstring, x: key, y: key, s: key, m: bitstring;
   event(ServerPrfUpgraded(u, id, pr, cd, sig_pk(kdf(ID1, kpU, y)))) && event(Adopted(b, u, x, rctag(y, s), m)) && attacker(x).

(* A-S3 for the switched account: the registering browser never adopts a u_c the server knows. It
   stands for every browser that signed in before the switch: it keeps its no-PRF pin when the
   upgrade ran in another browser, and holds a PRF pin too when the upgrade ran there. *)
query u: bitstring, id: bitstring, pr: bitstring, cd: bitstring, pk: bitstring, x: key;
   event(ServerPrfUpgraded(u, id, pr, cd, pk)) && event(SessionStarted(new aid, u, x)) && attacker(x).

(* The accepted residual: a phase-1 browser with no pin adopts a u_c the server chose through the
   untagged passkey or 24-word set left from before the switch. A session started that way
   creates passkeys with handles tagged from that u_c, and by A-T1 a sign-in with one of them
   adopts it. A query for that second sign-in does not finish trace reconstruction. *)
query u: bitstring, id: bitstring, pr: bitstring, cd: bitstring, pk: bitstring, x: key, m: bitstring;
   event(ServerPrfUpgraded(u, id, pr, cd, pk)) && event(Adopted(new bidF, u, x, NOTAG, m)) && attacker(x).
query u: bitstring, id: bitstring, pr: bitstring, cd: bitstring, pk: bitstring, x: key, m: bitstring;
   event(ServerPrfUpgraded(u, id, pr, cd, pk)) && event(Adopted(new bidR, u, x, NOTAG, m)) && attacker(x).
query b: bitstring, u: bitstring, id: bitstring, pr: bitstring, cd: bitstring, pk: bitstring, x: key;
   event(ServerPrfUpgraded(u, id, pr, cd, pk)) && event(HandleTagged(b, u, x)) && attacker(x).
}})
}})
}}, {{
(* Reachability of the upgrade with the server dishonest from the start, where its user-id checks
   meet the attacker's replies *)
query b: bitstring, u: bitstring, x: key; event(ClientUpgraded(b, u, x)).
}})
}})
}}, {{
(* A-S2: in PRF mode the server never learns Alice's u_c *)
query attacker(new ucA).
m4_ifdef({{TWOACCOUNTS}}, {{
query attacker(new ucB).
}})
m4_ifdef({{REAUTH}}, {{
(* Reachability of reauthentication: on the registering browser for each account, and on a
   browser with no pin, each ending with that account's own u_c *)
query u: bitstring, alice: sid; event(Reauthenticated(new aid[!1 = alice], u, new ucA[!1 = alice])).
m4_ifdef({{TWOACCOUNTS}}, {{
query u: bitstring, alice: sid; event(Reauthenticated(new aid[!1 = alice], u, new ucB[!1 = alice])).
}})
query u: bitstring, alice: sid; event(Reauthenticated(new bidF[!1 = alice], u, new ucA[!1 = alice])).
}})

m4_ifdef({{LINK}}, {{
(* A link for any other account makes a browser adopt the u_c the attacker put in it, so the
   LINK variants check A-E1 only for credentials tagged from Alice's u_c, and A-S3 only for the
   user id registration pinned. A link opened in a browser with no pin also leaves a passkey
   tagged from the link's u_c, which a sign-in on another browser with no pin accepts, so A-S4
   is left out. *)

(* A-P1: the browser that registered never creates a passkey for Alice's account, the user id
   its registration pinned, with a handle tagged from a u_c the server knows. A recovery link
   hands the browser a u_c, which _finishRecovery checks against the pin before the passkey is
   created. *)
query alice: sid, ui: bitstring, x: key;
   event(HandleTagged(new aid[!1 = alice], ui, x)) && event(Registered(new aid[!1 = alice], ui, ui)) && attacker(x).

(* A-S3 for the pinned account: the browser that registered never starts a session under the
   user id its registration pinned with a u_c the server knows. This also covers a sign-in
   there with a passkey that a link created in another browser. *)
query alice: sid, ui: bitstring, x: key;
   event(SessionStarted(new aid[!1 = alice], ui, x)) && event(Registered(new aid[!1 = alice], ui, ui)) && attacker(x).

(* A-D1 and A-E1 for credentials tagged from Alice's own u_c. A link carries no such tag and
   cannot make one, so on any browser such a credential still yields only her u_c, in PRF mode. *)
query b: bitstring, u: bitstring, x: key, v: bitstring; event(Adopted(b, u, x, uctag(new ucA, v), PRF0)).
query b: bitstring, u: bitstring, x: key, v: bitstring, m: bitstring;
   event(Adopted(b, u, x, uctag(new ucA, v), m)) && attacker(x).
m4_ifdef({{MAL_RECOVERY}}, {{
query b: bitstring, u: bitstring, x: key, s: key; event(Adopted(b, u, x, rctag(new ucA, s), PRF0)).
query b: bitstring, u: bitstring, x: key, s: key, m: bitstring;
   event(Adopted(b, u, x, rctag(new ucA, s), m)) && attacker(x).
}})

(* Reachability of the honest runs those queries are about: sign-ins holding Alice's own u_c on
   the registering browser and on a browser with no pin, and with MAL_RECOVERY the same two
   recoveries *)
query user: bitstring, ui: bitstring, alice: sid;
   event(ClientSignedIn(new aid[!1 = alice], user, new ucA[!1 = alice])) && event(Registered(new aid[!1 = alice], ui, ui)).
query user: bitstring, alice: sid; event(ClientSignedIn(new bidF[!1 = alice], user, new ucA[!1 = alice])).
m4_ifdef({{MAL_RECOVERY}}, {{
query user: bitstring, ui: bitstring, alice: sid;
   event(ClientRecovered(new aid[!1 = alice], user, new ucA[!1 = alice])) && event(Registered(new aid[!1 = alice], ui, ui)).
query user: bitstring, alice: sid; event(ClientRecovered(new bidR[!1 = alice], user, new ucA[!1 = alice])).
}})

(* Why A-S4 is left out: a link opened in a browser with no pin creates a passkey for Alice's
   user id tagged from the link's u_c, and a sign-in with it on another browser with no pin
   adopts that u_c *)
query alice: sid, ui: bitstring, x: key;
   event(SessionStarted(new bidF[!1 = alice], ui, x)) && event(Registered(new aid[!1 = alice], ui, ui)) && attacker(x).

(* The accepted residual: a browser with no pin has nothing to check a link's u_c against, and
   adopts it *)
query u: bitstring, x: key; event(SessionStarted(new bidL, u, x)) && attacker(x).

(* Reachability: the registering browser completes a recovery from a link, for an account it
   holds no pin for, ending with the link's u_c *)
query u: bitstring, x: key; event(ClientRecovered(new aid, u, x)) && attacker(x).
}}, {{
m4_ifdef({{EXISTING}}, {{
(* A-E1 for an account that existed before the release. A credential tagged with Alice's own u_c,
   written while the server was honest, never lets a browser adopt a u_c the server knows. An
   untagged one does, on a browser with no pin: the gap until untagged credentials are
   migrated. *)
query b: bitstring, u: bitstring, x: key, v: bitstring, m: bitstring; event(Adopted(b, u, x, uctag(new ucA, v), m)) && attacker(x).
query b: bitstring, u: bitstring, x: key, s: key, m: bitstring; event(Adopted(b, u, x, rctag(new ucA, s), m)) && attacker(x).
query b: bitstring, u: bitstring, x: key, m: bitstring; event(Adopted(b, u, x, NOTAG, m)) && attacker(x).
m4_ifdef({{FIRSTUSE}}, {{
(* With the server dishonest from the start, a session that trusted it on first use writes tags
   from the server's u_c, and a later sign-in with such a credential accepts that u_c *)
query b: bitstring, u: bitstring, x: key, y: key, v: bitstring, m: bitstring; event(Adopted(b, u, x, uctag(y, v), m)) && attacker(x).
query b: bitstring, u: bitstring, x: key, y: key, s: key, m: bitstring; event(Adopted(b, u, x, rctag(y, s), m)) && attacker(x).
}})

(* A-S3 for the browser that registered the account: its pin and the user-id checks protect even
   the untagged credentials *)
query u: bitstring, x: key; event(SessionStarted(new aid, u, x)) && attacker(x).

m4_ifdef({{PHASED}}, {{
(* Reachability: in phase 0, with the server honest, a browser with no pin signs in with the
   untagged passkey and holds Alice's own u_c. In phase 1, a browser with no pin signs in with a
   tagged passkey and holds Alice's own u_c. *)
query u: bitstring, m: bitstring, alice: sid;
   event(Adopted(new bidF0[!1 = alice], u, new ucA[!1 = alice], NOTAG, m)).
query u: bitstring, v: bitstring, m: bitstring, alice: sid;
   event(Adopted(new bidF[!1 = alice], u, new ucA[!1 = alice], uctag(new ucA[!1 = alice], v), m)).

(* Reachability of recoveries, which run only in phase 1: on a browser with no pin, with tagged
   words and with the untagged words, and on the registering browser, each ending with Alice's
   own u_c *)
query u: bitstring, s: key, m: bitstring, alice: sid;
   event(Adopted(new bidR[!1 = alice], u, new ucA[!1 = alice], rctag(new ucA[!1 = alice], s), m)).
query u: bitstring, m: bitstring, alice: sid;
   event(Adopted(new bidR[!1 = alice], u, new ucA[!1 = alice], NOTAG, m)).
query u: bitstring, alice: sid; event(ClientRecovered(new aid[!1 = alice], u, new ucA[!1 = alice])).
}})
}}, {{
(* A-E1: every u_c any of Alice's browsers adopts stays secret from the server *)
query b: bitstring, u: bitstring, x: key, t: bitstring, m: bitstring; event(Adopted(b, u, x, t, m)) && attacker(x).

(* A-D1: a browser never treats Alice's PRF account as no-PRF when it uses a passkey or word set
   tagged with her u_c *)
query b: bitstring, u: bitstring, x: key, v: bitstring; event(Adopted(b, u, x, uctag(new ucA, v), PRF0)).
query b: bitstring, u: bitstring, x: key, s: key; event(Adopted(b, u, x, rctag(new ucA, s), PRF0)).

(* A-S3: once registration has completed in a browser, that browser never adopts a u_c the
   server knows, whether it signs in or, with MAL_RECOVERY, recovers *)
query u: bitstring, x: key; event(SessionStarted(new aid, u, x)) && attacker(x).

(* A-S4: a browser with no pin for the account never adopts a u_c the server knows *)
query u: bitstring, x: key; event(SessionStarted(new bidF, u, x)) && attacker(x).

(* Reachability of honest sign-ins: the registering browser, after a registration whose reply
   carried Alice's own user id, and a browser with no pin, each sign in holding Alice's own u_c.
   "!1 = alice" requires the browser and u_c to come from the same Alice. *)
query user: bitstring, ui: bitstring, alice: sid;
   event(ClientSignedIn(new aid[!1 = alice], user, new ucA[!1 = alice])) && event(Registered(new aid[!1 = alice], ui, ui)).
query user: bitstring, alice: sid; event(ClientSignedIn(new bidF[!1 = alice], user, new ucA[!1 = alice])).

m4_ifdef({{MAL_RECOVERY}}, {{
(* A-S4R: a browser with no pin that recovers never adopts a u_c the server knows *)
query user: bitstring, userCred: key; event(SessionStarted(new bidR, user, userCred)) && attacker(userCred).

(* A-S3R: recovery on the browser that registered never adopts a u_c the server knows. Without
   the registration user-id check, the reg/verify reply can carry another user id, the browser
   pins that one, and only the words' tag then protects recover3 under the words' user id. *)
query user: bitstring, userCred: key; event(ClientRecovered(new aid, user, userCred)) && attacker(userCred).

(* A-S3R, for a registration whose reg/verify reply carried Alice's own user id. At recover3 the
   browser then compares the u_c it receives with the pk_U it pinned at registration. *)
query alice: sid, ui: bitstring, user: bitstring, userCred: key;
   event(ClientRecovered(new aid[!1 = alice], user, userCred)) && event(Registered(new aid[!1 = alice], ui, ui))
   && attacker(userCred).

(* Reachability of honest recoveries, on the registering browser after a registration whose reply
   carried Alice's own user id, and on a browser with no pin, each ending with Alice's own u_c *)
query user: bitstring, ui: bitstring, alice: sid;
   event(ClientRecovered(new aid[!1 = alice], user, new ucA[!1 = alice])) && event(Registered(new aid[!1 = alice], ui, ui)).
query user: bitstring, alice: sid; event(ClientRecovered(new bidR[!1 = alice], user, new ucA[!1 = alice])).

m4_ifdef({{STOLENWORDS}}, {{
(* A-W1: after the attacker steals a superseded word set, a recovery with Alice's registration
   words never adopts a u_c the server knows *)
query b: bitstring, x: key, u: bitstring, t: bitstring, m: bitstring;
   event(RecoveryWords(b, new ur, x)) && event(Adopted(b, u, x, t, m)) && attacker(x).

(* The accepted residual: a recovery with the stolen set itself adopts a u_c the server chose *)
query b: bitstring, x: key, u: bitstring, t: bitstring, m: bitstring;
   event(RecoveryWords(b, new urS, x)) && event(Adopted(b, u, x, t, m)) && attacker(x).
}})
}})
}})
}})
}})

(* A-T1: a session started from a passkey holds the u_c the passkey's tag was made from. The
   handle tag has no equation, so this holds even where the attacker knows Alice's u_c, as in
   no-PRF mode. *)
m4_ifdef({{MUT_SHORTHANDLETAG}}, {{
(* ProVerif rejects a free u_c inside uctag once uctag has an equation, so this form refers to
   Alice's own u_c with new ucA *)
query b: bitstring, u: bitstring, x: key, v: bitstring, m: bitstring; event(Adopted(b, u, x, uctag(new ucA, v), m)) ==> x = new ucA.
}}, {{
query b: bitstring, u: bitstring, x: key, y: key, v: bitstring, m: bitstring; event(Adopted(b, u, x, uctag(y, v), m)) ==> x = y.
}})

(* A-U1: a browser accepts a server reply only with the user id it already holds for the flow *)
query expected: bitstring, actual: bitstring; event(SessionUser(expected, actual)) ==> expected = actual.

(* A passkey Alice creates carries the user id of the session she added it in, or of her
   recovery words *)
query u: bitstring, h: bitstring; event(PasskeyHandle(u, h)) ==> u = h.

process
   !Alice()
m4_ifdef({{PHASED}}, {{
   (* The honest server, until the attacker takes it over in phase 1 *)
   | Server() | (phase 1; out(c, tls); DbDump())
}})
m4_ifdef({{FIRSTUSE}}, {{
   | DbDump()
}})
}})

(* ======================================================================================== *)
(* Expected results, one block per variant. On a reachability query, "is false" means a run
   reaches the events; RESULTS.md says what each of those traces shows. Every other "is false" is
   an attack the variant exists to show, and ProVerif reconstructed a trace for each one. *)

m4_ifdef({{VARIANT_login_net}}, {{(* EXPECTPV
RESULT event(ServerLogin(u,id,ch_15,sig_pk(kdf(ID1,kpU,ucA[!1 = v_25])))) ==> event(UserApproves(u,id,ch_15)) is true.
RESULT event(ServerCredAdded(u,id,pk,sig_pk(kdf(ID1,kpU,ucA[!1 = v_25])))) ==> event(AliceCredCreated(u,id,pk)) is true.
RESULT event(ServerAccept(u,m,p,b,n_3,sig_pk(kdf(ID1,kpU,ucA[!1 = v_25])))) ==> event(ClientSigned(u,m,p,b,n_3)) is true.
RESULT event(ServerRegistered(u,ch_15,sig_pk(kdf(ID1,kpU,ucA[!1 = v_25])),pr)) ==> event(RegSigned(u,ch_15,sig_pk(kdf(ID1,kpU,ucA[!1 = v_26])),pr)) is true.
RESULT event(ServerRegistered(u,ch_15,pu,sig_pk(kdf(ID1,kpR,rsec(ur[!1 = v_25],v_26))))) ==> event(RegSigned(u,ch_15,pu,sig_pk(kdf(ID1,kpR,rsec(ur[!1 = v_27],v_26))))) is true.
RESULT not attacker(ucA[!1 = v_25]) is true.
END *)}})
m4_ifdef({{VARIANT_login_session}}, {{(* EXPECTPV
RESULT event(ServerLogin(u,id,ch_15,sig_pk(kdf(ID1,kpU,ucA[!1 = v_25])))) ==> event(UserApproves(u,id,ch_15)) is true.
RESULT event(ServerCredAdded(u,id,pk,sig_pk(kdf(ID1,kpU,ucA[!1 = v_25])))) ==> event(AliceCredCreated(u,id,pk)) is true.
RESULT event(ServerAccept(u,m,p,b,n_3,sig_pk(kdf(ID1,kpU,ucA[!1 = v_25])))) ==> event(ClientSigned(u,m,p,b,n_3)) is true.
RESULT event(ServerRegistered(u,ch_15,sig_pk(kdf(ID1,kpU,ucA[!1 = v_25])),pr)) ==> event(RegSigned(u,ch_15,sig_pk(kdf(ID1,kpU,ucA[!1 = v_26])),pr)) is true.
RESULT event(ServerRegistered(u,ch_15,pu,sig_pk(kdf(ID1,kpR,rsec(ur[!1 = v_25],v_26))))) ==> event(RegSigned(u,ch_15,pu,sig_pk(kdf(ID1,kpR,rsec(ur[!1 = v_27],v_26))))) is true.
RESULT not attacker(ucA[!1 = v_25]) is true.
END *)}})
m4_ifdef({{VARIANT_login_session_noproof}}, {{(* EXPECTPV
RESULT event(ServerLogin(u,id,ch_15,sig_pk(kdf(ID1,kpU,ucA[!1 = v_25])))) ==> event(UserApproves(u,id,ch_15)) is false.
RESULT event(ServerCredAdded(u,id,pk,sig_pk(kdf(ID1,kpU,ucA[!1 = v_25])))) ==> event(AliceCredCreated(u,id,pk)) is false.
RESULT event(ServerAccept(u,m,p,b,n_3,sig_pk(kdf(ID1,kpU,ucA[!1 = v_25])))) ==> event(ClientSigned(u,m,p,b,n_3)) is false.
RESULT event(ServerRegistered(u,ch_15,sig_pk(kdf(ID1,kpU,ucA[!1 = v_25])),pr)) ==> event(RegSigned(u,ch_15,sig_pk(kdf(ID1,kpU,ucA[!1 = v_26])),pr)) is true.
RESULT event(ServerRegistered(u,ch_15,pu,sig_pk(kdf(ID1,kpR,rsec(ur[!1 = v_25],v_26))))) ==> event(RegSigned(u,ch_15,pu,sig_pk(kdf(ID1,kpR,rsec(ur[!1 = v_27],v_26))))) is true.
RESULT not attacker(ucA[!1 = v_25]) is true.
END *)}})
m4_ifdef({{VARIANT_login_cookie}}, {{(* EXPECTPV
RESULT event(ServerLogin(u,id,ch_15,sig_pk(kdf(ID1,kpU,ucA[!1 = v_25])))) ==> event(UserApproves(u,id,ch_15)) is true.
RESULT event(ServerCredAdded(u,id,pk,sig_pk(kdf(ID1,kpU,ucA[!1 = v_25])))) ==> event(AliceCredCreated(u,id,pk)) is true.
RESULT event(ServerAccept(u,m,p,b,n_3,sig_pk(kdf(ID1,kpU,ucA[!1 = v_25])))) ==> event(ClientSigned(u,m,p,b,n_3)) is true.
RESULT event(ServerRegistered(u,ch_15,sig_pk(kdf(ID1,kpU,ucA[!1 = v_25])),pr)) ==> event(RegSigned(u,ch_15,sig_pk(kdf(ID1,kpU,ucA[!1 = v_26])),pr)) is true.
RESULT event(ServerRegistered(u,ch_15,pu,sig_pk(kdf(ID1,kpR,rsec(ur[!1 = v_25],v_26))))) ==> event(RegSigned(u,ch_15,pu,sig_pk(kdf(ID1,kpR,rsec(ur[!1 = v_27],v_26))))) is true.
RESULT not attacker(ucA[!1 = v_25]) is true.
END *)}})
m4_ifdef({{VARIANT_login_cookie_uc}}, {{(* EXPECTPV
RESULT event(ServerLogin(u,id,ch_15,pkU_13)) && event(AliceUi(u)) ==> event(UserApproves(u,id,ch_15)) is false.
RESULT event(ServerCredAdded(u,id,pk,pkU_13)) && event(AliceUi(u)) ==> event(AliceCredCreated(u,id,pk)) is false.
RESULT event(ServerAccept(u,m,p,b,n_3,pkU_13)) && event(AliceUi(u)) ==> event(ClientSigned(u,m,p,b,n_3)) is false.
RESULT event(ServerRegistered(u,ch_15,sig_pk(kdf(ID1,kpU,ucA[!1 = v_25])),pr)) ==> event(RegSigned(u,ch_15,sig_pk(kdf(ID1,kpU,ucA[!1 = v_26])),pr)) is false.
RESULT event(ServerRegistered(u,ch_15,pu,sig_pk(kdf(ID1,kpR,rsec(ur[!1 = v_25],v_26))))) ==> event(RegSigned(u,ch_15,pu,sig_pk(kdf(ID1,kpR,rsec(ur[!1 = v_27],v_26))))) is true.
RESULT not attacker(ucA[!1 = v_25]) is false.
END *)}})
m4_ifdef({{VARIANT_login_cdu}}, {{(* EXPECTPV
RESULT event(ServerLogin(u,id,ch_15,sig_pk(kdf(ID1,kpU,ucA[!1 = v_25])))) ==> event(UserApproves(u,id,ch_15)) is true.
RESULT event(ServerCredAdded(u,id,pk,sig_pk(kdf(ID1,kpU,ucA[!1 = v_25])))) ==> event(AliceCredCreated(u,id,pk)) is true.
RESULT event(ServerAccept(u,m,p,b,n_3,sig_pk(kdf(ID1,kpU,ucA[!1 = v_25])))) ==> event(ClientSigned(u,m,p,b,n_3)) is true.
RESULT event(ServerRegistered(u,ch_15,sig_pk(kdf(ID1,kpU,ucA[!1 = v_25])),pr)) ==> event(RegSigned(u,ch_15,sig_pk(kdf(ID1,kpU,ucA[!1 = v_26])),pr)) is true.
RESULT event(ServerRegistered(u,ch_15,pu,sig_pk(kdf(ID1,kpR,rsec(ur[!1 = v_25],v_26))))) ==> event(RegSigned(u,ch_15,pu,sig_pk(kdf(ID1,kpR,rsec(ur[!1 = v_27],v_26))))) is true.
RESULT not attacker(ucA[!1 = v_25]) is true.
END *)}})
m4_ifdef({{VARIANT_login_device}}, {{(* EXPECTPV
RESULT event(ServerLogin(u,id,ch_15,sig_pk(kdf(ID1,kpU,ucA[!1 = v_25])))) ==> event(UserApproves(u,id,ch_15)) is true.
RESULT event(ServerCredAdded(u,id,pk,sig_pk(kdf(ID1,kpU,ucA[!1 = v_25])))) ==> event(AliceCredCreated(u,id,pk)) is true.
RESULT event(ServerAccept(u,m,p,b,n_3,sig_pk(kdf(ID1,kpU,ucA[!1 = v_25])))) ==> event(ClientSigned(u,m,p,b,n_3)) is true.
RESULT event(ServerRegistered(u,ch_15,sig_pk(kdf(ID1,kpU,ucA[!1 = v_25])),pr)) ==> event(RegSigned(u,ch_15,sig_pk(kdf(ID1,kpU,ucA[!1 = v_26])),pr)) is true.
RESULT event(ServerRegistered(u,ch_15,pu,sig_pk(kdf(ID1,kpR,rsec(ur[!1 = v_25],v_26))))) ==> event(RegSigned(u,ch_15,pu,sig_pk(kdf(ID1,kpR,rsec(ur[!1 = v_27],v_26))))) is true.
RESULT not attacker(ucA[!1 = v_25]) is true.
END *)}})
m4_ifdef({{VARIANT_login_device_nouv}}, {{(* EXPECTPV
RESULT event(ServerLogin(u,id,ch_15,sig_pk(kdf(ID1,kpU,ucA[!1 = v_25])))) ==> event(UserApproves(u,id,ch_15)) is false.
RESULT event(ServerCredAdded(u,id,pk,sig_pk(kdf(ID1,kpU,ucA[!1 = v_25])))) ==> event(AliceCredCreated(u,id,pk)) is false.
RESULT event(ServerAccept(u,m,p,b,n_3,sig_pk(kdf(ID1,kpU,ucA[!1 = v_25])))) ==> event(ClientSigned(u,m,p,b,n_3)) is false.
RESULT event(ServerRegistered(u,ch_15,sig_pk(kdf(ID1,kpU,ucA[!1 = v_25])),pr)) ==> event(RegSigned(u,ch_15,sig_pk(kdf(ID1,kpU,ucA[!1 = v_26])),pr)) is false.
RESULT event(ServerRegistered(u,ch_15,pu,sig_pk(kdf(ID1,kpR,rsec(ur[!1 = v_25],v_26))))) ==> event(RegSigned(u,ch_15,pu,sig_pk(kdf(ID1,kpR,rsec(ur[!1 = v_27],v_26))))) is true.
RESULT not attacker(ucA[!1 = v_25]) is false.
END *)}})
m4_ifdef({{VARIANT_login_unbound}}, {{(* EXPECTPV
RESULT event(ServerLogin(u,id,ch_15,sig_pk(kdf(ID1,kpU,ucA[!1 = v_25])))) ==> event(UserApproves(u,id,ch_15)) cannot be proved.
RESULT event(ServerCredAdded(u,id,pk,sig_pk(kdf(ID1,kpU,ucA[!1 = v_25])))) ==> event(AliceCredCreated(u,id,pk)) cannot be proved.
RESULT event(ServerAccept(u,m,p,b,n_3,sig_pk(kdf(ID1,kpU,ucA[!1 = v_25])))) ==> event(ClientSigned(u,m,p,b,n_3)) is true.
RESULT event(ServerRegistered(u,ch_15,sig_pk(kdf(ID1,kpU,ucA[!1 = v_25])),pr)) ==> event(RegSigned(u,ch_15,sig_pk(kdf(ID1,kpU,ucA[!1 = v_26])),pr)) is true.
RESULT event(ServerRegistered(u,ch_15,pu_4,sig_pk(kdf(ID1,kpR,rsec(ur[!1 = v_25],v_26))))) ==> event(RegSigned(u,ch_15,pu_4,sig_pk(kdf(ID1,kpR,rsec(ur[!1 = v_27],v_26))))) is true.
RESULT not attacker(ucA[!1 = v_25]) is true.
END *)}})
m4_ifdef({{VARIANT_login_unbound_trace}}, {{(* EXPECTPV
RESULT event(ServerLogin(u,id,ch_15,sig_pk(kdf(ID1,kpU,ucA[!1 = v_25])))) ==> event(UserApproves(u,id,ch_15)) is false.
RESULT event(ServerCredAdded(u,id,pk,sig_pk(kdf(ID1,kpU,ucA[!1 = v_25])))) ==> event(AliceCredCreated(u,id,pk)) is false.
RESULT event(ServerAccept(u,m,p,b,n_3,sig_pk(kdf(ID1,kpU,ucA[!1 = v_25])))) ==> event(ClientSigned(u,m,p,b,n_3)) is true.
RESULT event(ServerRegistered(u,ch_15,sig_pk(kdf(ID1,kpU,ucA[!1 = v_25])),pr)) ==> event(RegSigned(u,ch_15,sig_pk(kdf(ID1,kpU,ucA[!1 = v_26])),pr)) is true.
RESULT event(ServerRegistered(u,ch_15,pu_4,sig_pk(kdf(ID1,kpR,rsec(ur[!1 = v_25],v_26))))) ==> event(RegSigned(u,ch_15,pu_4,sig_pk(kdf(ID1,kpR,rsec(ur[!1 = v_27],v_26))))) is true.
RESULT not attacker(ucA[!1 = v_25]) is true.
END *)}})
m4_ifdef({{VARIANT_login_tls}}, {{(* EXPECTPV
RESULT event(ServerLogin(u,id,ch_9,pkU_7)) && event(AliceUi(u)) ==> event(UserApproves(u,id,ch_9)) is false.
RESULT event(ServerCredAdded(u,id,pk,pkU_7)) && event(AliceUi(u)) ==> event(AliceCredCreated(u,id,pk)) is false.
RESULT event(ServerAccept(u,m,p,b,n_3,pkU_7)) && event(AliceUi(u)) ==> event(ClientSigned(u,m,p,b,n_3)) is false.
RESULT event(ServerRegistered(u,ch_9,sig_pk(kdf(ID1,kpU,ucA[!1 = v_13])),pr)) ==> event(RegSigned(u,ch_9,sig_pk(kdf(ID1,kpU,ucA[!1 = v_14])),pr)) is true.
RESULT event(ServerRegistered(u,ch_9,pu,sig_pk(kdf(ID1,kpR,rsec(ur[!1 = v_13],v_14))))) ==> event(RegSigned(u,ch_9,pu,sig_pk(kdf(ID1,kpR,rsec(ur[!1 = v_15],v_14))))) is true.
RESULT not attacker(ucA[!1 = v_13]) is true.
END *)}})
m4_ifdef({{VARIANT_login_tls_regsigr_nopku}}, {{(* EXPECTPV
RESULT event(ServerLogin(u,id,ch_9,pkU_7)) && event(AliceUi(u)) ==> event(UserApproves(u,id,ch_9)) is false.
RESULT event(ServerCredAdded(u,id,pk,pkU_7)) && event(AliceUi(u)) ==> event(AliceCredCreated(u,id,pk)) is false.
RESULT event(ServerAccept(u,m,p,b,n_3,pkU_7)) && event(AliceUi(u)) ==> event(ClientSigned(u,m,p,b,n_3)) is false.
RESULT event(ServerRegistered(u,ch_9,sig_pk(kdf(ID1,kpU,ucA[!1 = v_13])),pr)) ==> event(RegSigned(u,ch_9,sig_pk(kdf(ID1,kpU,ucA[!1 = v_14])),pr)) is true.
RESULT event(ServerRegistered(u,ch_9,pu,sig_pk(kdf(ID1,kpR,rsec(ur[!1 = v_13],v_14))))) ==> event(RegSigned(u,ch_9,pu,sig_pk(kdf(ID1,kpR,rsec(ur[!1 = v_15],v_14))))) is false.
RESULT not attacker(ucA[!1 = v_13]) is true.
END *)}})
m4_ifdef({{VARIANT_login_reach}}, {{(* EXPECTPV
RESULT not (event(ServerLogin(user,credId_9,chal_1,pkU_13)) && event(UserApproves(user,credId_9,chal_1))) is false.
RESULT not (event(ServerAccept(user,method,PATH_API,body,nonce,pkU_13)) && event(ClientSigned(user,method,PATH_API,body,nonce))) is false.
RESULT not (event(ServerCredAdded(user,credId_9,credPk_8,pkU_13)) && event(ClientSigned(user,POST,PATH_PKVER,(regr(credId_9,credPk_8,authData,clientData),chal_1,cdp_7,bodyUser),nonce))) is false.
RESULT not event(ClientSignedIn(aid[!1 = alice],user,ucA[!1 = alice])) is false.
END *)}})
m4_ifdef({{VARIANT_login_log}}, {{(* EXPECTPV
RESULT not (event(Accepted(c[],REGVER,ui_26)) && event(AliceUi(ui_26))) is true.
RESULT not (event(Accepted(c[],AUTHVER,ui_26)) && event(AliceUi(ui_26))) is true.
RESULT not (event(Accepted(c[],API,ui_26)) && event(AliceUi(ui_26))) is true.
RESULT not (event(Accepted(c[],PKVER,ui_26)) && event(AliceUi(ui_26))) is true.
RESULT event(ServerLogin(u,id,ch_15,pkU_13)) && event(AliceUi(u)) ==> event(UserApproves(u,id,ch_15)) is true.
RESULT event(ServerCredAdded(u,id,pk,pkU_13)) && event(AliceUi(u)) ==> event(AliceCredCreated(u,id,pk)) is true.
RESULT event(ServerAccept(u,m,p,b,n_3,pkU_13)) && event(AliceUi(u)) ==> event(ClientSigned(u,m,p,b,n_3)) is true.
RESULT event(ServerRegistered(u,ch_15,sig_pk(kdf(ID1,kpU,ucA[!1 = v_25])),pr)) ==> event(RegSigned(u,ch_15,sig_pk(kdf(ID1,kpU,ucA[!1 = v_26])),pr)) is true.
RESULT event(ServerRegistered(u,ch_15,pu,sig_pk(kdf(ID1,kpR,rsec(ur[!1 = v_25],v_26))))) ==> event(RegSigned(u,ch_15,pu,sig_pk(kdf(ID1,kpR,rsec(ur[!1 = v_27],v_26))))) is true.
RESULT not attacker(ucA[!1 = v_25]) is true.
END *)}})
m4_ifdef({{VARIANT_login_log_sharedctx}}, {{(* EXPECTPV
RESULT not (event(Accepted(c[],REGVER,ui_26)) && event(AliceUi(ui_26))) is true.
RESULT not (event(Accepted(c[],AUTHVER,ui_26)) && event(AliceUi(ui_26))) is true.
RESULT not (event(Accepted(c[],API,ui_26)) && event(AliceUi(ui_26))) is false.
RESULT not (event(Accepted(c[],PKVER,ui_26)) && event(AliceUi(ui_26))) is true.
RESULT event(ServerLogin(u,id,ch_15,pkU_13)) && event(AliceUi(u)) ==> event(UserApproves(u,id,ch_15)) is true.
RESULT event(ServerCredAdded(u,id,pk,pkU_13)) && event(AliceUi(u)) ==> event(AliceCredCreated(u,id,pk)) is true.
RESULT event(ServerAccept(u,m,p,b,n_3,pkU_13)) && event(AliceUi(u)) ==> event(ClientSigned(u,m,p,b,n_3)) is false.
RESULT event(ServerRegistered(u,ch_15,sig_pk(kdf(ID1,kpU,ucA[!1 = v_25])),pr)) ==> event(RegSigned(u,ch_15,sig_pk(kdf(ID1,kpU,ucA[!1 = v_26])),pr)) is true.
RESULT event(ServerRegistered(u,ch_15,pu,sig_pk(kdf(ID1,kpR,rsec(ur[!1 = v_25],v_26))))) ==> event(RegSigned(u,ch_15,pu,sig_pk(kdf(ID1,kpR,rsec(ur[!1 = v_27],v_26))))) is true.
RESULT not attacker(ucA[!1 = v_25]) is true.
END *)}})
m4_ifdef({{VARIANT_login_log_noapinonce}}, {{(* EXPECTPV
RESULT not (event(Accepted(c[],REGVER,ui_26)) && event(AliceUi(ui_26))) is true.
RESULT not (event(Accepted(c[],AUTHVER,ui_26)) && event(AliceUi(ui_26))) is true.
RESULT not (event(Accepted(c[],API,ui_26)) && event(AliceUi(ui_26))) is false.
RESULT not (event(Accepted(c[],PKVER,ui_26)) && event(AliceUi(ui_26))) is true.
RESULT event(ServerLogin(u,id,ch_15,pkU_13)) && event(AliceUi(u)) ==> event(UserApproves(u,id,ch_15)) is true.
RESULT event(ServerCredAdded(u,id,pk,pkU_13)) && event(AliceUi(u)) ==> event(AliceCredCreated(u,id,pk)) is true.
RESULT event(ServerAccept(u,m,p,b,n_3,pkU_13)) && event(AliceUi(u)) ==> event(ClientSigned(u,m,p,b,n_3)) is true.
RESULT event(ServerRegistered(u,ch_15,sig_pk(kdf(ID1,kpU,ucA[!1 = v_25])),pr)) ==> event(RegSigned(u,ch_15,sig_pk(kdf(ID1,kpU,ucA[!1 = v_26])),pr)) is true.
RESULT event(ServerRegistered(u,ch_15,pu,sig_pk(kdf(ID1,kpR,rsec(ur[!1 = v_25],v_26))))) ==> event(RegSigned(u,ch_15,pu,sig_pk(kdf(ID1,kpR,rsec(ur[!1 = v_27],v_26))))) is true.
RESULT not attacker(ucA[!1 = v_25]) is true.
END *)}})
m4_ifdef({{VARIANT_login_log_noauthchal}}, {{(* EXPECTPV
RESULT not (event(Accepted(c[],REGVER,ui_26)) && event(AliceUi(ui_26))) is true.
RESULT not (event(Accepted(c[],AUTHVER,ui_26)) && event(AliceUi(ui_26))) is false.
RESULT not (event(Accepted(c[],API,ui_26)) && event(AliceUi(ui_26))) is true.
RESULT not (event(Accepted(c[],PKVER,ui_26)) && event(AliceUi(ui_26))) is true.
RESULT event(ServerLogin(u,id,ch_15,pkU_13)) && event(AliceUi(u)) ==> event(UserApproves(u,id,ch_15)) is true.
RESULT event(ServerCredAdded(u,id,pk,pkU_13)) && event(AliceUi(u)) ==> event(AliceCredCreated(u,id,pk)) is true.
RESULT event(ServerAccept(u,m,p,b,n_3,pkU_13)) && event(AliceUi(u)) ==> event(ClientSigned(u,m,p,b,n_3)) is true.
RESULT event(ServerRegistered(u,ch_15,sig_pk(kdf(ID1,kpU,ucA[!1 = v_25])),pr)) ==> event(RegSigned(u,ch_15,sig_pk(kdf(ID1,kpU,ucA[!1 = v_26])),pr)) is true.
RESULT event(ServerRegistered(u,ch_15,pu,sig_pk(kdf(ID1,kpR,rsec(ur[!1 = v_25],v_26))))) ==> event(RegSigned(u,ch_15,pu,sig_pk(kdf(ID1,kpR,rsec(ur[!1 = v_27],v_26))))) is true.
RESULT not attacker(ucA[!1 = v_25]) is true.
END *)}})
m4_ifdef({{VARIANT_login_log_noaddchal}}, {{(* EXPECTPV
RESULT not (event(Accepted(c[],REGVER,ui_26)) && event(AliceUi(ui_26))) is true.
RESULT not (event(Accepted(c[],AUTHVER,ui_26)) && event(AliceUi(ui_26))) is true.
RESULT not (event(Accepted(c[],API,ui_26)) && event(AliceUi(ui_26))) is true.
RESULT not (event(Accepted(c[],PKVER,ui_26)) && event(AliceUi(ui_26))) is false.
RESULT event(ServerLogin(u,id,ch_15,pkU_13)) && event(AliceUi(u)) ==> event(UserApproves(u,id,ch_15)) is true.
RESULT event(ServerCredAdded(u,id,pk,pkU_13)) && event(AliceUi(u)) ==> event(AliceCredCreated(u,id,pk)) is true.
RESULT event(ServerAccept(u,m,p,b,n_3,pkU_13)) && event(AliceUi(u)) ==> event(ClientSigned(u,m,p,b,n_3)) is true.
RESULT event(ServerRegistered(u,ch_15,sig_pk(kdf(ID1,kpU,ucA[!1 = v_25])),pr)) ==> event(RegSigned(u,ch_15,sig_pk(kdf(ID1,kpU,ucA[!1 = v_26])),pr)) is true.
RESULT event(ServerRegistered(u,ch_15,pu,sig_pk(kdf(ID1,kpR,rsec(ur[!1 = v_25],v_26))))) ==> event(RegSigned(u,ch_15,pu,sig_pk(kdf(ID1,kpR,rsec(ur[!1 = v_27],v_26))))) is true.
RESULT not attacker(ucA[!1 = v_25]) is true.
END *)}})
m4_ifdef({{VARIANT_login_log_noapinonce_noaddchal}}, {{(* EXPECTPV
RESULT not (event(Accepted(c[],REGVER,ui_26)) && event(AliceUi(ui_26))) is true.
RESULT not (event(Accepted(c[],AUTHVER,ui_26)) && event(AliceUi(ui_26))) is true.
RESULT not (event(Accepted(c[],API,ui_26)) && event(AliceUi(ui_26))) is false.
RESULT not (event(Accepted(c[],PKVER,ui_26)) && event(AliceUi(ui_26))) is false.
RESULT event(ServerLogin(u,id,ch_15,pkU_13)) && event(AliceUi(u)) ==> event(UserApproves(u,id,ch_15)) is true.
RESULT event(ServerCredAdded(u,id,pk,pkU_13)) && event(AliceUi(u)) ==> event(AliceCredCreated(u,id,pk)) is true.
RESULT event(ServerAccept(u,m,p,b,n_3,pkU_13)) && event(AliceUi(u)) ==> event(ClientSigned(u,m,p,b,n_3)) is true.
RESULT event(ServerRegistered(u,ch_15,sig_pk(kdf(ID1,kpU,ucA[!1 = v_25])),pr)) ==> event(RegSigned(u,ch_15,sig_pk(kdf(ID1,kpU,ucA[!1 = v_26])),pr)) is true.
RESULT event(ServerRegistered(u,ch_15,pu,sig_pk(kdf(ID1,kpR,rsec(ur[!1 = v_25],v_26))))) ==> event(RegSigned(u,ch_15,pu,sig_pk(kdf(ID1,kpR,rsec(ur[!1 = v_27],v_26))))) is true.
RESULT not attacker(ucA[!1 = v_25]) is true.
END *)}})
m4_ifdef({{VARIANT_login_log_noregchal}}, {{(* EXPECTPV
RESULT not (event(Accepted(c[],REGVER,ui_26)) && event(AliceUi(ui_26))) is true.
RESULT not (event(Accepted(c[],AUTHVER,ui_26)) && event(AliceUi(ui_26))) is true.
RESULT not (event(Accepted(c[],API,ui_26)) && event(AliceUi(ui_26))) is true.
RESULT not (event(Accepted(c[],PKVER,ui_26)) && event(AliceUi(ui_26))) is true.
RESULT event(ServerLogin(u,id,ch_15,pkU_13)) && event(AliceUi(u)) ==> event(UserApproves(u,id,ch_15)) is true.
RESULT event(ServerCredAdded(u,id,pk,pkU_13)) && event(AliceUi(u)) ==> event(AliceCredCreated(u,id,pk)) is true.
RESULT event(ServerAccept(u,m,p,b,n_3,pkU_13)) && event(AliceUi(u)) ==> event(ClientSigned(u,m,p,b,n_3)) is true.
RESULT event(ServerRegistered(u,ch_15,sig_pk(kdf(ID1,kpU,ucA[!1 = v_25])),pr)) ==> event(RegSigned(u,ch_15,sig_pk(kdf(ID1,kpU,ucA[!1 = v_26])),pr)) is true.
RESULT event(ServerRegistered(u,ch_15,pu,sig_pk(kdf(ID1,kpR,rsec(ur[!1 = v_25],v_26))))) ==> event(RegSigned(u,ch_15,pu,sig_pk(kdf(ID1,kpR,rsec(ur[!1 = v_27],v_26))))) is true.
RESULT not attacker(ucA[!1 = v_25]) is true.
END *)}})
m4_ifdef({{VARIANT_recovery_net}}, {{(* EXPECTPV
RESULT event(ServerRecover3(u,n_3,sig_pk(kdf(ID1,kpU,ucA[!1 = v_10])))) ==> event(ClientRecoverIntent(u,n_3)) is true.
RESULT event(ServerConfirm(u,ch_10,sig_pk(kdf(ID1,kpU,ucA[!1 = v_10])))) ==> event(ClientConfirm(u,ch_10)) is true.
RESULT event(ServerReplaced(u,pk,sig_pk(kdf(ID1,kpU,ucA[!1 = v_10])))) ==> event(ClientReplace(u,pk)) is true.
RESULT event(ServerCredAdded(u,id,pk,sig_pk(kdf(ID1,kpU,ucA[!1 = v_10])))) ==> event(AliceCredCreated(u,id,pk)) is true.
RESULT not attacker(ucA[!1 = v_10]) is true.
RESULT not attacker(ur[!1 = v_10]) is true.
RESULT not attacker(ur2[!2 = v_10,!1 = v_11]) is true.
END *)}})
m4_ifdef({{VARIANT_recovery_session}}, {{(* EXPECTPV
RESULT event(ServerRecover3(u,n_3,sig_pk(kdf(ID1,kpU,ucA[!1 = v_10])))) ==> event(ClientRecoverIntent(u,n_3)) is true.
RESULT event(ServerConfirm(u,ch_10,sig_pk(kdf(ID1,kpU,ucA[!1 = v_10])))) ==> event(ClientConfirm(u,ch_10)) is true.
RESULT event(ServerReplaced(u,pk,sig_pk(kdf(ID1,kpU,ucA[!1 = v_10])))) ==> event(ClientReplace(u,pk)) is true.
RESULT event(ServerCredAdded(u,id,pk,sig_pk(kdf(ID1,kpU,ucA[!1 = v_10])))) ==> event(AliceCredCreated(u,id,pk)) is true.
RESULT not attacker(ucA[!1 = v_10]) is true.
RESULT not attacker(ur[!1 = v_10]) is true.
RESULT not attacker(ur2[!2 = v_10,!1 = v_11]) is true.
END *)}})
m4_ifdef({{VARIANT_recovery_words}}, {{(* EXPECTPV
RESULT event(ServerRecover3(u,n_3,sig_pk(kdf(ID1,kpU,ucA[!1 = v_10])))) ==> event(ClientRecoverIntent(u,n_3)) is false.
RESULT event(ServerConfirm(u,ch_10,sig_pk(kdf(ID1,kpU,ucA[!1 = v_10])))) ==> event(ClientConfirm(u,ch_10)) is false.
RESULT event(ServerReplaced(u,pk,sig_pk(kdf(ID1,kpU,ucA[!1 = v_10])))) ==> event(ClientReplace(u,pk)) is false.
RESULT event(ServerCredAdded(u,id,pk,sig_pk(kdf(ID1,kpU,ucA[!1 = v_10])))) ==> event(AliceCredCreated(u,id,pk)) is false.
RESULT not attacker(ucA[!1 = v_10]) is false.
RESULT not attacker(ur[!1 = v_10]) is false.
RESULT not attacker(ur2[!2 = v_10,!1 = v_11]) is true.
END *)}})
m4_ifdef({{VARIANT_recovery_tls}}, {{(* EXPECTPV
RESULT event(ServerRecover3(u,n_3,pkU_7)) && event(AliceUi(u)) ==> event(ClientRecoverIntent(u,n_3)) is false.
RESULT event(ServerConfirm(u,ch_6,pkU_7)) && event(AliceUi(u)) ==> event(ClientConfirm(u,ch_6)) is false.
RESULT event(ServerReplaced(u,pk,pkU_7)) && event(AliceUi(u)) ==> event(ClientReplace(u,pk)) is false.
RESULT event(ServerCredAdded(u,id,pk,pkU_7)) && event(AliceUi(u)) ==> event(AliceCredCreated(u,id,pk)) is false.
RESULT not attacker(ucA[!1 = v_6]) is true.
RESULT not attacker(ur[!1 = v_6]) is true.
RESULT not attacker(ur2[!2 = v_6,!1 = v_7]) is true.
END *)}})
m4_ifdef({{VARIANT_recovery_reach}}, {{(* EXPECTPV
RESULT not (event(ServerReplaced(user,recoveryPk,pkU_13)) && event(ClientReplace(user,recoveryPk))) is false.
RESULT not (event(ServerRecover3(user,nonce,pkU_13)) && event(ClientRecoverIntent(user,nonce))) is false.
RESULT not (event(ServerConfirm(user,chal_1,pkU_13)) && event(ClientConfirm(user,chal_1))) is false.
RESULT not (event(ServerRecovered(user,credId_7,pkU_13)) && event(AliceCredCreated(user,credId_7,credPk_6))) is false.
RESULT not event(ClientRecovered(aid[!1 = alice],user,ucA[!1 = alice])) is false.
END *)}})
m4_ifdef({{VARIANT_recovery_log}}, {{(* EXPECTPV
RESULT not (event(Accepted(c[],REGVER,ui_19)) && event(AliceUi(ui_19))) is true.
RESULT not (event(Accepted(c[],REPLACE,ui_19)) && event(AliceUi(ui_19))) is true.
RESULT not (event(Accepted(c[],REC3,ui_19)) && event(AliceUi(ui_19))) is true.
RESULT not (event(Accepted(c[],CONFIRM,ui_19)) && event(AliceUi(ui_19))) is true.
RESULT not (event(Accepted(c[],RECVER,ui_19)) && event(AliceUi(ui_19))) is true.
RESULT event(ServerRecover3(u,n_3,pkU_13)) && event(AliceUi(u)) ==> event(ClientRecoverIntent(u,n_3)) is true.
RESULT event(ServerConfirm(u,ch_10,pkU_13)) && event(AliceUi(u)) ==> event(ClientConfirm(u,ch_10)) is true.
RESULT event(ServerReplaced(u,pk,pkU_13)) && event(AliceUi(u)) ==> event(ClientReplace(u,pk)) is true.
RESULT event(ServerCredAdded(u,id,pk,pkU_13)) && event(AliceUi(u)) ==> event(AliceCredCreated(u,id,pk)) is true.
RESULT not attacker(ucA[!1 = v_10]) is true.
RESULT not attacker(ur[!1 = v_10]) is true.
RESULT not attacker(ur2[!2 = v_10,!1 = v_11]) is true.
END *)}})
m4_ifdef({{VARIANT_recovery_log_api}}, {{(* EXPECTPV
RESULT not (event(Accepted(c[],REGVER,ui_25)) && event(AliceUi(ui_25))) is true.
RESULT not (event(Accepted(c[],REPLACE,ui_25)) && event(AliceUi(ui_25))) is true.
RESULT not (event(Accepted(c[],REC3,ui_25)) && event(AliceUi(ui_25))) is true.
RESULT not (event(Accepted(c[],CONFIRM,ui_25)) && event(AliceUi(ui_25))) is true.
RESULT not (event(Accepted(c[],RECVER,ui_25)) && event(AliceUi(ui_25))) is true.
RESULT not (event(Accepted(c[],API,ui_25)) && event(AliceUi(ui_25))) is true.
RESULT event(ServerRecover3(u,n_3,pkU_15)) && event(AliceUi(u)) ==> event(ClientRecoverIntent(u,n_3)) is true.
RESULT event(ServerConfirm(u,ch_10,pkU_15)) && event(AliceUi(u)) ==> event(ClientConfirm(u,ch_10)) is true.
RESULT event(ServerReplaced(u,pk,pkU_15)) && event(AliceUi(u)) ==> event(ClientReplace(u,pk)) is true.
RESULT event(ServerCredAdded(u,id,pk,pkU_15)) && event(AliceUi(u)) ==> event(AliceCredCreated(u,id,pk)) is true.
RESULT not attacker(ucA[!1 = v_18]) is true.
RESULT not attacker(ur[!1 = v_18]) is true.
RESULT not attacker(ur2[!2 = v_18,!1 = v_19]) is true.
END *)}})
m4_ifdef({{VARIANT_recovery_log_api_sharedctx}}, {{(* EXPECTPV
RESULT not (event(Accepted(c[],REGVER,ui_25)) && event(AliceUi(ui_25))) is true.
RESULT not (event(Accepted(c[],REPLACE,ui_25)) && event(AliceUi(ui_25))) is true.
RESULT not (event(Accepted(c[],REC3,ui_25)) && event(AliceUi(ui_25))) is true.
RESULT not (event(Accepted(c[],CONFIRM,ui_25)) && event(AliceUi(ui_25))) is true.
RESULT not (event(Accepted(c[],RECVER,ui_25)) && event(AliceUi(ui_25))) is true.
RESULT not (event(Accepted(c[],API,ui_25)) && event(AliceUi(ui_25))) is false.
RESULT event(ServerRecover3(u,n_3,pkU_15)) && event(AliceUi(u)) ==> event(ClientRecoverIntent(u,n_3)) is true.
RESULT event(ServerConfirm(u,ch_10,pkU_15)) && event(AliceUi(u)) ==> event(ClientConfirm(u,ch_10)) is true.
RESULT event(ServerReplaced(u,pk,pkU_15)) && event(AliceUi(u)) ==> event(ClientReplace(u,pk)) is true.
RESULT event(ServerCredAdded(u,id,pk,pkU_15)) && event(AliceUi(u)) ==> event(AliceCredCreated(u,id,pk)) is true.
RESULT not attacker(ucA[!1 = v_18]) is true.
RESULT not attacker(ur[!1 = v_18]) is true.
RESULT not attacker(ur2[!2 = v_18,!1 = v_19]) is true.
END *)}})
m4_ifdef({{VARIANT_recovery_log_nowordsnonce}}, {{(* EXPECTPV
RESULT not (event(Accepted(c[],REGVER,ui_19)) && event(AliceUi(ui_19))) is true.
RESULT not (event(Accepted(c[],REPLACE,ui_19)) && event(AliceUi(ui_19))) is true.
RESULT not (event(Accepted(c[],REC3,ui_19)) && event(AliceUi(ui_19))) is false.
RESULT not (event(Accepted(c[],CONFIRM,ui_19)) && event(AliceUi(ui_19))) is true.
RESULT not (event(Accepted(c[],RECVER,ui_19)) && event(AliceUi(ui_19))) is true.
RESULT event(ServerRecover3(u,n_3,pkU_13)) && event(AliceUi(u)) ==> event(ClientRecoverIntent(u,n_3)) is true.
RESULT event(ServerConfirm(u,ch_10,pkU_13)) && event(AliceUi(u)) ==> event(ClientConfirm(u,ch_10)) is true.
RESULT event(ServerReplaced(u,pk,pkU_13)) && event(AliceUi(u)) ==> event(ClientReplace(u,pk)) is true.
RESULT event(ServerCredAdded(u,id,pk,pkU_13)) && event(AliceUi(u)) ==> event(AliceCredCreated(u,id,pk)) is true.
RESULT not attacker(ucA[!1 = v_10]) is true.
RESULT not attacker(ur[!1 = v_10]) is true.
RESULT not attacker(ur2[!2 = v_10,!1 = v_11]) is true.
END *)}})
m4_ifdef({{VARIANT_recovery_log_noconfirmchal}}, {{(* EXPECTPV
RESULT not (event(Accepted(c[],REGVER,ui_19)) && event(AliceUi(ui_19))) is true.
RESULT not (event(Accepted(c[],REPLACE,ui_19)) && event(AliceUi(ui_19))) is true.
RESULT not (event(Accepted(c[],REC3,ui_19)) && event(AliceUi(ui_19))) is true.
RESULT not (event(Accepted(c[],CONFIRM,ui_19)) && event(AliceUi(ui_19))) is true.
RESULT not (event(Accepted(c[],RECVER,ui_19)) && event(AliceUi(ui_19))) is true.
RESULT event(ServerRecover3(u,n_3,pkU_13)) && event(AliceUi(u)) ==> event(ClientRecoverIntent(u,n_3)) is true.
RESULT event(ServerConfirm(u,ch_10,pkU_13)) && event(AliceUi(u)) ==> event(ClientConfirm(u,ch_10)) is true.
RESULT event(ServerReplaced(u,pk,pkU_13)) && event(AliceUi(u)) ==> event(ClientReplace(u,pk)) is true.
RESULT event(ServerCredAdded(u,id,pk,pkU_13)) && event(AliceUi(u)) ==> event(AliceCredCreated(u,id,pk)) is true.
RESULT not attacker(ucA[!1 = v_10]) is true.
RESULT not attacker(ur[!1 = v_10]) is true.
RESULT not attacker(ur2[!2 = v_10,!1 = v_11]) is true.
END *)}})
m4_ifdef({{VARIANT_recovery_log_noconfirmchal_nobind}}, {{(* EXPECTPV
RESULT not (event(Accepted(c[],REGVER,ui_19)) && event(AliceUi(ui_19))) is true.
RESULT not (event(Accepted(c[],REPLACE,ui_19)) && event(AliceUi(ui_19))) is true.
RESULT not (event(Accepted(c[],REC3,ui_19)) && event(AliceUi(ui_19))) is true.
RESULT not (event(Accepted(c[],CONFIRM,ui_19)) && event(AliceUi(ui_19))) is false.
RESULT not (event(Accepted(c[],RECVER,ui_19)) && event(AliceUi(ui_19))) is true.
RESULT event(ServerRecover3(u,n_3,pkU_13)) && event(AliceUi(u)) ==> event(ClientRecoverIntent(u,n_3)) is true.
RESULT event(ServerConfirm(u,ch_10,pkU_13)) && event(AliceUi(u)) ==> event(ClientConfirm(u,ch_10)) is true.
RESULT event(ServerReplaced(u,pk,pkU_13)) && event(AliceUi(u)) ==> event(ClientReplace(u,pk)) is true.
RESULT event(ServerCredAdded(u,id,pk,pkU_13)) && event(AliceUi(u)) ==> event(AliceCredCreated(u,id,pk)) is true.
RESULT not attacker(ucA[!1 = v_10]) is true.
RESULT not attacker(ur[!1 = v_10]) is true.
RESULT not attacker(ur2[!2 = v_10,!1 = v_11]) is true.
END *)}})
m4_ifdef({{VARIANT_recovery_log_norecoverchal}}, {{(* EXPECTPV
RESULT not (event(Accepted(c[],REGVER,ui_19)) && event(AliceUi(ui_19))) is true.
RESULT not (event(Accepted(c[],REPLACE,ui_19)) && event(AliceUi(ui_19))) is true.
RESULT not (event(Accepted(c[],REC3,ui_19)) && event(AliceUi(ui_19))) is true.
RESULT not (event(Accepted(c[],CONFIRM,ui_19)) && event(AliceUi(ui_19))) is true.
RESULT not (event(Accepted(c[],RECVER,ui_19)) && event(AliceUi(ui_19))) is true.
RESULT event(ServerRecover3(u,n_3,pkU_13)) && event(AliceUi(u)) ==> event(ClientRecoverIntent(u,n_3)) is true.
RESULT event(ServerConfirm(u,ch_10,pkU_13)) && event(AliceUi(u)) ==> event(ClientConfirm(u,ch_10)) is true.
RESULT event(ServerReplaced(u,pk,pkU_13)) && event(AliceUi(u)) ==> event(ClientReplace(u,pk)) is true.
RESULT event(ServerCredAdded(u,id,pk,pkU_13)) && event(AliceUi(u)) ==> event(AliceCredCreated(u,id,pk)) is true.
RESULT not attacker(ucA[!1 = v_10]) is true.
RESULT not attacker(ur[!1 = v_10]) is true.
RESULT not attacker(ur2[!2 = v_10,!1 = v_11]) is true.
END *)}})
m4_ifdef({{VARIANT_recovery_log_norecoverchal_nobind}}, {{(* EXPECTPV
RESULT not (event(Accepted(c[],REGVER,ui_19)) && event(AliceUi(ui_19))) is true.
RESULT not (event(Accepted(c[],REPLACE,ui_19)) && event(AliceUi(ui_19))) is true.
RESULT not (event(Accepted(c[],REC3,ui_19)) && event(AliceUi(ui_19))) is true.
RESULT not (event(Accepted(c[],CONFIRM,ui_19)) && event(AliceUi(ui_19))) is true.
RESULT not (event(Accepted(c[],RECVER,ui_19)) && event(AliceUi(ui_19))) is false.
RESULT event(ServerRecover3(u,n_3,pkU_13)) && event(AliceUi(u)) ==> event(ClientRecoverIntent(u,n_3)) is true.
RESULT event(ServerConfirm(u,ch_10,pkU_13)) && event(AliceUi(u)) ==> event(ClientConfirm(u,ch_10)) is true.
RESULT event(ServerReplaced(u,pk,pkU_13)) && event(AliceUi(u)) ==> event(ClientReplace(u,pk)) is true.
RESULT event(ServerCredAdded(u,id,pk,pkU_13)) && event(AliceUi(u)) ==> event(AliceCredCreated(u,id,pk)) is true.
RESULT not attacker(ucA[!1 = v_10]) is true.
RESULT not attacker(ur[!1 = v_10]) is true.
RESULT not attacker(ur2[!2 = v_10,!1 = v_11]) is true.
END *)}})
m4_ifdef({{VARIANT_recovery_log_noapinonce}}, {{(* EXPECTPV
RESULT not (event(Accepted(c[],REGVER,ui_19)) && event(AliceUi(ui_19))) is true.
RESULT not (event(Accepted(c[],REPLACE,ui_19)) && event(AliceUi(ui_19))) is true.
RESULT not (event(Accepted(c[],REC3,ui_19)) && event(AliceUi(ui_19))) is true.
RESULT not (event(Accepted(c[],CONFIRM,ui_19)) && event(AliceUi(ui_19))) is true.
RESULT not (event(Accepted(c[],RECVER,ui_19)) && event(AliceUi(ui_19))) is true.
RESULT event(ServerRecover3(u,n_3,pkU_13)) && event(AliceUi(u)) ==> event(ClientRecoverIntent(u,n_3)) is true.
RESULT event(ServerConfirm(u,ch_10,pkU_13)) && event(AliceUi(u)) ==> event(ClientConfirm(u,ch_10)) is true.
RESULT event(ServerReplaced(u,pk,pkU_13)) && event(AliceUi(u)) ==> event(ClientReplace(u,pk)) is true.
RESULT event(ServerCredAdded(u,id,pk,pkU_13)) && event(AliceUi(u)) ==> event(AliceCredCreated(u,id,pk)) is true.
RESULT not attacker(ucA[!1 = v_10]) is true.
RESULT not attacker(ur[!1 = v_10]) is true.
RESULT not attacker(ur2[!2 = v_10,!1 = v_11]) is true.
END *)}})
m4_ifdef({{VARIANT_recovery_log_noreplnonce}}, {{(* EXPECTPV
RESULT not (event(Accepted(c[],REGVER,ui_19)) && event(AliceUi(ui_19))) is true.
RESULT not (event(Accepted(c[],REPLACE,ui_19)) && event(AliceUi(ui_19))) is true.
RESULT not (event(Accepted(c[],REC3,ui_19)) && event(AliceUi(ui_19))) is true.
RESULT not (event(Accepted(c[],CONFIRM,ui_19)) && event(AliceUi(ui_19))) is true.
RESULT not (event(Accepted(c[],RECVER,ui_19)) && event(AliceUi(ui_19))) is true.
RESULT event(ServerRecover3(u,n_3,pkU_13)) && event(AliceUi(u)) ==> event(ClientRecoverIntent(u,n_3)) is true.
RESULT event(ServerConfirm(u,ch_10,pkU_13)) && event(AliceUi(u)) ==> event(ClientConfirm(u,ch_10)) is true.
RESULT event(ServerReplaced(u,pk,pkU_13)) && event(AliceUi(u)) ==> event(ClientReplace(u,pk)) is true.
RESULT event(ServerCredAdded(u,id,pk,pkU_13)) && event(AliceUi(u)) ==> event(AliceCredCreated(u,id,pk)) is true.
RESULT not attacker(ucA[!1 = v_10]) is true.
RESULT not attacker(ur[!1 = v_10]) is true.
RESULT not attacker(ur2[!2 = v_10,!1 = v_11]) is true.
END *)}})
m4_ifdef({{VARIANT_recovery_log_noreplnonce_noapinonce}}, {{(* EXPECTPV
RESULT not (event(Accepted(c[],REGVER,ui_19)) && event(AliceUi(ui_19))) is true.
RESULT not (event(Accepted(c[],REPLACE,ui_19)) && event(AliceUi(ui_19))) is false.
RESULT not (event(Accepted(c[],REC3,ui_19)) && event(AliceUi(ui_19))) is true.
RESULT not (event(Accepted(c[],CONFIRM,ui_19)) && event(AliceUi(ui_19))) is true.
RESULT not (event(Accepted(c[],RECVER,ui_19)) && event(AliceUi(ui_19))) is true.
RESULT event(ServerRecover3(u,n_3,pkU_13)) && event(AliceUi(u)) ==> event(ClientRecoverIntent(u,n_3)) is true.
RESULT event(ServerConfirm(u,ch_10,pkU_13)) && event(AliceUi(u)) ==> event(ClientConfirm(u,ch_10)) is true.
RESULT event(ServerReplaced(u,pk,pkU_13)) && event(AliceUi(u)) ==> event(ClientReplace(u,pk)) is true.
RESULT event(ServerCredAdded(u,id,pk,pkU_13)) && event(AliceUi(u)) ==> event(AliceCredCreated(u,id,pk)) is true.
RESULT not attacker(ucA[!1 = v_10]) is true.
RESULT not attacker(ur[!1 = v_10]) is true.
RESULT not attacker(ur2[!2 = v_10,!1 = v_11]) is true.
END *)}})
m4_ifdef({{VARIANT_recovery_log_onectx}}, {{(* EXPECTPV
RESULT not (event(Accepted(c[],REGVER,ui_19)) && event(AliceUi(ui_19))) is true.
RESULT not (event(Accepted(c[],REPLACE,ui_19)) && event(AliceUi(ui_19))) is true.
RESULT not (event(Accepted(c[],REC3,ui_19)) && event(AliceUi(ui_19))) is true.
RESULT not (event(Accepted(c[],CONFIRM,ui_19)) && event(AliceUi(ui_19))) is true.
RESULT not (event(Accepted(c[],RECVER,ui_19)) && event(AliceUi(ui_19))) is true.
RESULT event(ServerRecover3(u,n_3,pkU_13)) && event(AliceUi(u)) ==> event(ClientRecoverIntent(u,n_3)) is true.
RESULT event(ServerConfirm(u,ch_10,pkU_13)) && event(AliceUi(u)) ==> event(ClientConfirm(u,ch_10)) is true.
RESULT event(ServerReplaced(u,pk,pkU_13)) && event(AliceUi(u)) ==> event(ClientReplace(u,pk)) is true.
RESULT event(ServerCredAdded(u,id,pk,pkU_13)) && event(AliceUi(u)) ==> event(AliceCredCreated(u,id,pk)) is true.
RESULT not attacker(ucA[!1 = v_10]) is true.
RESULT not attacker(ur[!1 = v_10]) is true.
RESULT not attacker(ur2[!2 = v_10,!1 = v_11]) is true.
END *)}})
m4_ifdef({{VARIANT_recovery_log_onectx_noreplnonce}}, {{(* EXPECTPV
RESULT not (event(Accepted(c[],REGVER,ui_19)) && event(AliceUi(ui_19))) is true.
RESULT not (event(Accepted(c[],REPLACE,ui_19)) && event(AliceUi(ui_19))) is true.
RESULT not (event(Accepted(c[],REC3,ui_19)) && event(AliceUi(ui_19))) is false.
RESULT not (event(Accepted(c[],CONFIRM,ui_19)) && event(AliceUi(ui_19))) is true.
RESULT not (event(Accepted(c[],RECVER,ui_19)) && event(AliceUi(ui_19))) is true.
RESULT event(ServerRecover3(u,n_3,pkU_13)) && event(AliceUi(u)) ==> event(ClientRecoverIntent(u,n_3)) is false.
RESULT event(ServerConfirm(u,ch_10,pkU_13)) && event(AliceUi(u)) ==> event(ClientConfirm(u,ch_10)) is true.
RESULT event(ServerReplaced(u,pk,pkU_13)) && event(AliceUi(u)) ==> event(ClientReplace(u,pk)) is true.
RESULT event(ServerCredAdded(u,id,pk,pkU_13)) && event(AliceUi(u)) ==> event(AliceCredCreated(u,id,pk)) is true.
RESULT not attacker(ucA[!1 = v_10]) is true.
RESULT not attacker(ur[!1 = v_10]) is true.
RESULT not attacker(ur2[!2 = v_10,!1 = v_11]) is true.
END *)}})
m4_ifdef({{VARIANT_malicious}}, {{(* EXPECTPV
RESULT not attacker(ucA[!1 = v_3]) is true.
RESULT not (event(Adopted(b,u,x,t,m)) && attacker(x)) is true.
RESULT not event(Adopted(b,u,x,uctag(ucA[!1 = v_3],v_4),PRF0)) is true.
RESULT not event(Adopted(b,u,x,rctag(ucA[!1 = v_3],s),PRF0)) is true.
RESULT not (event(SessionStarted(aid[!1 = v_3],u,x)) && attacker(x)) is true.
RESULT not (event(SessionStarted(bidF[!2 = v_3,!1 = v_4],u,x)) && attacker(x)) is true.
RESULT not (event(ClientSignedIn(aid[!1 = alice],user,ucA[!1 = alice])) && event(Registered(aid[!1 = alice],ui_5,ui_5))) is false.
RESULT not event(ClientSignedIn(bidF[!2 = v_3,!1 = alice],user,ucA[!1 = alice])) is false.
RESULT event(Adopted(b,u,x,uctag(y,v_3),m)) ==> x = y is true.
RESULT event(SessionUser(expected,actual)) ==> expected = actual is true.
RESULT event(PasskeyHandle(u,h)) ==> u = h is true.
END *)}})
m4_ifdef({{VARIANT_malicious_recovery}}, {{(* EXPECTPV
RESULT not attacker(ucA[!1 = v_8]) is true.
RESULT not (event(Adopted(b,u,x,t,m)) && attacker(x)) is true.
RESULT not event(Adopted(b,u,x,uctag(ucA[!1 = v_8],v_9),PRF0)) is true.
RESULT not event(Adopted(b,u,x,rctag(ucA[!1 = v_8],s),PRF0)) is true.
RESULT not (event(SessionStarted(aid[!1 = v_8],u,x)) && attacker(x)) is true.
RESULT not (event(SessionStarted(bidF[!2 = v_8,!1 = v_9],u,x)) && attacker(x)) is true.
RESULT not (event(ClientSignedIn(aid[!1 = alice],user,ucA[!1 = alice])) && event(Registered(aid[!1 = alice],ui_7,ui_7))) is false.
RESULT not event(ClientSignedIn(bidF[!2 = v_8,!1 = alice],user,ucA[!1 = alice])) is false.
RESULT not (event(SessionStarted(bidR[!2 = v_8,!1 = v_9],user,userCred)) && attacker(userCred)) is true.
RESULT not (event(ClientRecovered(aid[!1 = v_8],user,userCred)) && attacker(userCred)) is true.
RESULT not (event(ClientRecovered(aid[!1 = alice],user,userCred)) && event(Registered(aid[!1 = alice],ui_7,ui_7)) && attacker(userCred)) is true.
RESULT not (event(ClientRecovered(aid[!1 = alice],user,ucA[!1 = alice])) && event(Registered(aid[!1 = alice],ui_7,ui_7))) is false.
RESULT not event(ClientRecovered(bidR[!2 = v_8,!1 = alice],user,ucA[!1 = alice])) is false.
RESULT event(Adopted(b,u,x,uctag(y,v_8),m)) ==> x = y is true.
RESULT event(SessionUser(expected,actual)) ==> expected = actual is true.
RESULT event(PasskeyHandle(u,h)) ==> u = h is true.
END *)}})
m4_ifdef({{VARIANT_login_db}}, {{(* EXPECTPV
RESULT event(ServerLogin(u,id,ch_15,pkU_15)) && event(AliceUi(u)) ==> event(UserApproves(u,id,ch_15)) is true.
RESULT event(ServerCredAdded(u,id,pk,pkU_15)) && event(AliceUi(u)) ==> event(AliceCredCreated(u,id,pk)) is true.
RESULT event(ServerAccept(u,m,p,b,n_3,pkU_15)) && event(AliceUi(u)) ==> event(ClientSigned(u,m,p,b,n_3)) is true.
RESULT event(ServerRegistered(u,ch_15,sig_pk(kdf(ID1,kpU,ucA[!1 = v_25])),pr)) ==> event(RegSigned(u,ch_15,sig_pk(kdf(ID1,kpU,ucA[!1 = v_26])),pr)) is true.
RESULT event(ServerRegistered(u,ch_15,pu,sig_pk(kdf(ID1,kpR,rsec(ur[!1 = v_25],v_26))))) ==> event(RegSigned(u,ch_15,pu,sig_pk(kdf(ID1,kpR,rsec(ur[!1 = v_27],v_26))))) is true.
RESULT not attacker(ucA[!1 = v_25]) is true.
END *)}})
m4_ifdef({{VARIANT_recovery_db}}, {{(* EXPECTPV
RESULT event(ServerRecover3(u,n_3,pkU_15)) && event(AliceUi(u)) ==> event(ClientRecoverIntent(u,n_3)) is true.
RESULT event(ServerConfirm(u,ch_10,pkU_15)) && event(AliceUi(u)) ==> event(ClientConfirm(u,ch_10)) is true.
RESULT event(ServerReplaced(u,pk,pkU_15)) && event(AliceUi(u)) ==> event(ClientReplace(u,pk)) is true.
RESULT event(ServerCredAdded(u,id,pk,pkU_15)) && event(AliceUi(u)) ==> event(AliceCredCreated(u,id,pk)) is true.
RESULT not attacker(ucA[!1 = v_10]) is true.
RESULT not attacker(ur[!1 = v_10]) is true.
RESULT not attacker(ur2[!2 = v_10,!1 = v_11]) is true.
END *)}})
m4_ifdef({{VARIANT_login_noprf_net}}, {{(* EXPECTPV
RESULT event(ServerLogin(u,id,ch_15,sig_pk(kdf(ID1,kpU,x)))) && event(ServerUc(au,aid_5,apk,x)) && event(AliceCredCreated(au,aid_5,apk)) ==> event(UserApproves(u,id,ch_15)) is true.
RESULT event(ServerCredAdded(u,id,pk,sig_pk(kdf(ID1,kpU,x)))) && event(ServerUc(au,aid_5,apk,x)) && event(AliceCredCreated(au,aid_5,apk)) ==> event(AliceCredCreated(u,id,pk)) is true.
RESULT event(ServerAccept(u,m,p,b,n,sig_pk(kdf(ID1,kpU,x)))) && event(ServerUc(au,aid_5,apk,x)) && event(AliceCredCreated(au,aid_5,apk)) ==> event(ClientSigned(u,m,p,b,n)) is true.
RESULT event(ServerRegistered(u,ch_15,sig_pk(kdf(ID1,kpU,ucA[!1 = v_25])),pr)) ==> event(RegSigned(u,ch_15,sig_pk(kdf(ID1,kpU,ucA[!1 = v_26])),pr)) is true.
RESULT event(ServerRegistered(u,ch_15,pu,sig_pk(kdf(ID1,kpR,rsec(ur[!1 = v_25],v_26))))) ==> event(RegSigned(u,ch_15,pu,sig_pk(kdf(ID1,kpR,rsec(ur[!1 = v_27],v_26))))) is true.
RESULT not (event(ServerUc(u,id,pk,x)) && event(AliceCredCreated(u,id,pk)) && attacker(x)) is true.
RESULT not (event(AliceUc(a,x)) && attacker(x)) is true.
END *)}})
m4_ifdef({{VARIANT_login_noprf_session}}, {{(* EXPECTPV
RESULT event(ServerLogin(u,id,ch_15,sig_pk(kdf(ID1,kpU,x)))) && event(ServerUc(au,aid_5,apk,x)) && event(AliceCredCreated(au,aid_5,apk)) ==> event(UserApproves(u,id,ch_15)) is true.
RESULT event(ServerCredAdded(u,id,pk,sig_pk(kdf(ID1,kpU,x)))) && event(ServerUc(au,aid_5,apk,x)) && event(AliceCredCreated(au,aid_5,apk)) ==> event(AliceCredCreated(u,id,pk)) is true.
RESULT event(ServerAccept(u,m,p,b,n,sig_pk(kdf(ID1,kpU,x)))) && event(ServerUc(au,aid_5,apk,x)) && event(AliceCredCreated(au,aid_5,apk)) ==> event(ClientSigned(u,m,p,b,n)) is true.
RESULT event(ServerRegistered(u,ch_15,sig_pk(kdf(ID1,kpU,ucA[!1 = v_25])),pr)) ==> event(RegSigned(u,ch_15,sig_pk(kdf(ID1,kpU,ucA[!1 = v_26])),pr)) is true.
RESULT event(ServerRegistered(u,ch_15,pu,sig_pk(kdf(ID1,kpR,rsec(ur[!1 = v_25],v_26))))) ==> event(RegSigned(u,ch_15,pu,sig_pk(kdf(ID1,kpR,rsec(ur[!1 = v_27],v_26))))) is true.
RESULT not (event(ServerUc(u,id,pk,x)) && event(AliceCredCreated(u,id,pk)) && attacker(x)) is true.
RESULT not (event(AliceUc(a,x)) && attacker(x)) is true.
END *)}})
m4_ifdef({{VARIANT_login_noprf_session_noproof}}, {{(* EXPECTPV
RESULT event(ServerLogin(u,id,ch_15,sig_pk(kdf(ID1,kpU,x)))) && event(ServerUc(au,aid_5,apk,x)) && event(AliceCredCreated(au,aid_5,apk)) ==> event(UserApproves(u,id,ch_15)) is false.
RESULT event(ServerCredAdded(u,id,pk,sig_pk(kdf(ID1,kpU,x)))) && event(ServerUc(au,aid_5,apk,x)) && event(AliceCredCreated(au,aid_5,apk)) ==> event(AliceCredCreated(u,id,pk)) is false.
RESULT event(ServerAccept(u,m,p,b,n,sig_pk(kdf(ID1,kpU,x)))) && event(ServerUc(au,aid_5,apk,x)) && event(AliceCredCreated(au,aid_5,apk)) ==> event(ClientSigned(u,m,p,b,n)) is false.
RESULT event(ServerRegistered(u,ch_15,sig_pk(kdf(ID1,kpU,ucA[!1 = v_25])),pr)) ==> event(RegSigned(u,ch_15,sig_pk(kdf(ID1,kpU,ucA[!1 = v_26])),pr)) is false.
RESULT event(ServerRegistered(u,ch_15,pu,sig_pk(kdf(ID1,kpR,rsec(ur[!1 = v_25],v_26))))) ==> event(RegSigned(u,ch_15,pu,sig_pk(kdf(ID1,kpR,rsec(ur[!1 = v_27],v_26))))) is true.
RESULT not (event(ServerUc(u,id,pk,x)) && event(AliceCredCreated(u,id,pk)) && attacker(x)) is false.
RESULT not (event(AliceUc(a,x)) && attacker(x)) is false.
END *)}})
m4_ifdef({{VARIANT_login_noprf_cdu}}, {{(* EXPECTPV
RESULT event(ServerLogin(u,id,ch_15,sig_pk(kdf(ID1,kpU,x)))) && event(ServerUc(au,aid_5,apk,x)) && event(AliceCredCreated(au,aid_5,apk)) ==> event(UserApproves(u,id,ch_15)) is true.
RESULT event(ServerCredAdded(u,id,pk,sig_pk(kdf(ID1,kpU,x)))) && event(ServerUc(au,aid_5,apk,x)) && event(AliceCredCreated(au,aid_5,apk)) ==> event(AliceCredCreated(u,id,pk)) is true.
RESULT event(ServerAccept(u,m,p,b,n,sig_pk(kdf(ID1,kpU,x)))) && event(ServerUc(au,aid_5,apk,x)) && event(AliceCredCreated(au,aid_5,apk)) ==> event(ClientSigned(u,m,p,b,n)) is true.
RESULT event(ServerRegistered(u,ch_15,sig_pk(kdf(ID1,kpU,ucA[!1 = v_25])),pr)) ==> event(RegSigned(u,ch_15,sig_pk(kdf(ID1,kpU,ucA[!1 = v_26])),pr)) is true.
RESULT event(ServerRegistered(u,ch_15,pu,sig_pk(kdf(ID1,kpR,rsec(ur[!1 = v_25],v_26))))) ==> event(RegSigned(u,ch_15,pu,sig_pk(kdf(ID1,kpR,rsec(ur[!1 = v_27],v_26))))) is true.
RESULT not (event(ServerUc(u,id,pk,x)) && event(AliceCredCreated(u,id,pk)) && attacker(x)) is true.
RESULT not (event(AliceUc(a,x)) && attacker(x)) is true.
END *)}})
m4_ifdef({{VARIANT_login_noprf_device}}, {{(* EXPECTPV
RESULT event(ServerLogin(u,id,ch_15,sig_pk(kdf(ID1,kpU,x)))) && event(ServerUc(au,aid_6,apk,x)) && event(AliceCredCreated(au,aid_6,apk)) ==> event(UserApproves(u,id,ch_15)) is true.
RESULT event(ServerCredAdded(u,id,pk,sig_pk(kdf(ID1,kpU,x)))) && event(ServerUc(au,aid_6,apk,x)) && event(AliceCredCreated(au,aid_6,apk)) ==> event(AliceCredCreated(u,id,pk)) is true.
RESULT event(ServerAccept(u,m,p,b,n,sig_pk(kdf(ID1,kpU,x)))) && event(ServerUc(au,aid_6,apk,x)) && event(AliceCredCreated(au,aid_6,apk)) ==> event(ClientSigned(u,m,p,b,n)) is true.
RESULT event(ServerRegistered(u,ch_15,sig_pk(kdf(ID1,kpU,ucA[!1 = v_25])),pr)) ==> event(RegSigned(u,ch_15,sig_pk(kdf(ID1,kpU,ucA[!1 = v_26])),pr)) is true.
RESULT event(ServerRegistered(u,ch_15,pu,sig_pk(kdf(ID1,kpR,rsec(ur[!1 = v_25],v_26))))) ==> event(RegSigned(u,ch_15,pu,sig_pk(kdf(ID1,kpR,rsec(ur[!1 = v_27],v_26))))) is true.
RESULT not (event(ServerUc(u,id,pk,x)) && event(AliceCredCreated(u,id,pk)) && attacker(x)) is true.
RESULT not (event(AliceUc(a,x)) && attacker(x)) is true.
END *)}})
m4_ifdef({{VARIANT_login_noprf_device_nouv}}, {{(* EXPECTPV
RESULT event(ServerLogin(u,id,ch_15,sig_pk(kdf(ID1,kpU,x)))) && event(ServerUc(au,aid_6,apk,x)) && event(AliceCredCreated(au,aid_6,apk)) ==> event(UserApproves(u,id,ch_15)) is false.
RESULT event(ServerCredAdded(u,id,pk,sig_pk(kdf(ID1,kpU,x)))) && event(ServerUc(au,aid_6,apk,x)) && event(AliceCredCreated(au,aid_6,apk)) ==> event(AliceCredCreated(u,id,pk)) is false.
RESULT event(ServerAccept(u,m,p,b,n,sig_pk(kdf(ID1,kpU,x)))) && event(ServerUc(au,aid_6,apk,x)) && event(AliceCredCreated(au,aid_6,apk)) ==> event(ClientSigned(u,m,p,b,n)) is false.
RESULT event(ServerRegistered(u,ch_15,sig_pk(kdf(ID1,kpU,ucA[!1 = v_25])),pr)) ==> event(RegSigned(u,ch_15,sig_pk(kdf(ID1,kpU,ucA[!1 = v_26])),pr)) is false.
RESULT event(ServerRegistered(u,ch_15,pu,sig_pk(kdf(ID1,kpR,rsec(ur[!1 = v_25],v_26))))) ==> event(RegSigned(u,ch_15,pu,sig_pk(kdf(ID1,kpR,rsec(ur[!1 = v_27],v_26))))) is true.
RESULT not (event(ServerUc(u,id,pk,x)) && event(AliceCredCreated(u,id,pk)) && attacker(x)) is false.
RESULT not (event(AliceUc(a,x)) && attacker(x)) is false.
END *)}})
m4_ifdef({{VARIANT_login_noprf_unbound}}, {{(* EXPECTPV
RESULT event(ServerLogin(u,id,ch_15,sig_pk(kdf(ID1,kpU,x)))) && event(ServerUc(au,aid_5,apk,x)) && event(AliceCredCreated(au,aid_5,apk)) ==> event(UserApproves(u,id,ch_15)) is false.
RESULT event(ServerCredAdded(u,id,pk,sig_pk(kdf(ID1,kpU,x)))) && event(ServerUc(au,aid_5,apk,x)) && event(AliceCredCreated(au,aid_5,apk)) ==> event(AliceCredCreated(u,id,pk)) is false.
RESULT event(ServerAccept(u,m,p,b,n,sig_pk(kdf(ID1,kpU,x)))) && event(ServerUc(au,aid_5,apk,x)) && event(AliceCredCreated(au,aid_5,apk)) ==> event(ClientSigned(u,m,p,b,n)) is false.
RESULT event(ServerRegistered(u,ch_15,sig_pk(kdf(ID1,kpU,ucA[!1 = v_25])),pr)) ==> event(RegSigned(u,ch_15,sig_pk(kdf(ID1,kpU,ucA[!1 = v_26])),pr)) is false.
RESULT event(ServerRegistered(u,ch_15,pu_4,sig_pk(kdf(ID1,kpR,rsec(ur[!1 = v_25],v_26))))) ==> event(RegSigned(u,ch_15,pu_4,sig_pk(kdf(ID1,kpR,rsec(ur[!1 = v_27],v_26))))) is true.
RESULT not (event(ServerUc(u,id,pk,x)) && event(AliceCredCreated(u,id,pk)) && attacker(x)) is false.
RESULT not (event(AliceUc(a,x)) && attacker(x)) is false.
END *)}})
m4_ifdef({{VARIANT_login_noprf_tls}}, {{(* EXPECTPV
RESULT event(ServerLogin(u,id,ch_9,pkU_7)) && event(AliceUi(u)) ==> event(UserApproves(u,id,ch_9)) is false.
RESULT event(ServerCredAdded(u,id,pk,pkU_7)) && event(AliceUi(u)) ==> event(AliceCredCreated(u,id,pk)) is false.
RESULT event(ServerAccept(u,m,p,b,n,pkU_7)) && event(AliceUi(u)) ==> event(ClientSigned(u,m,p,b,n)) is false.
RESULT event(ServerRegistered(u,ch_9,sig_pk(kdf(ID1,kpU,ucA[!1 = v_13])),pr)) ==> event(RegSigned(u,ch_9,sig_pk(kdf(ID1,kpU,ucA[!1 = v_14])),pr)) is false.
RESULT event(ServerRegistered(u,ch_9,pu,sig_pk(kdf(ID1,kpR,rsec(ur[!1 = v_13],v_14))))) ==> event(RegSigned(u,ch_9,pu,sig_pk(kdf(ID1,kpR,rsec(ur[!1 = v_15],v_14))))) is true.
RESULT not (event(ServerUc(u,id,pk,x)) && event(AliceCredCreated(u,id,pk)) && attacker(x)) is false.
RESULT not (event(AliceUc(a,x)) && attacker(x)) is false.
END *)}})
m4_ifdef({{VARIANT_login_noprf_reach}}, {{(* EXPECTPV
RESULT not (event(ServerLogin(user,credId_9,chal_1,pkU_13)) && event(UserApproves(user,credId_9,chal_1))) is false.
RESULT not (event(ServerAccept(user,method,PATH_API,body,nonce,pkU_13)) && event(ClientSigned(user,method,PATH_API,body,nonce))) is false.
RESULT not (event(ServerCredAdded(user,credId_9,credPk_8,pkU_13)) && event(ClientSigned(user,POST,PATH_PKVER,(regr(credId_9,credPk_8,authData,clientData),chal_1,cdp_4,bodyUser),nonce))) is false.
RESULT not (event(ClientSignedIn(aid[!1 = alice],user,x)) && event(AliceUc(aid[!1 = alice],x))) is false.
END *)}})
m4_ifdef({{VARIANT_login_noprf_log}}, {{(* EXPECTPV
RESULT not (event(Accepted(c[],REGVER,ui_26)) && event(AliceUi(ui_26))) is true.
RESULT not (event(Accepted(c[],AUTHVER,ui_26)) && event(AliceUi(ui_26))) is false.
RESULT not (event(Accepted(c[],API,ui_26)) && event(AliceUi(ui_26))) is false.
RESULT not (event(Accepted(c[],PKVER,ui_26)) && event(AliceUi(ui_26))) is false.
RESULT event(ServerLogin(u,id,ch_15,pkU_13)) && event(AliceUi(u)) ==> event(UserApproves(u,id,ch_15)) is false.
RESULT event(ServerCredAdded(u,id,pk,pkU_13)) && event(AliceUi(u)) ==> event(AliceCredCreated(u,id,pk)) is false.
RESULT event(ServerAccept(u,m,p,b,n,pkU_13)) && event(AliceUi(u)) ==> event(ClientSigned(u,m,p,b,n)) is false.
RESULT event(ServerRegistered(u,ch_15,sig_pk(kdf(ID1,kpU,ucA[!1 = v_25])),pr)) ==> event(RegSigned(u,ch_15,sig_pk(kdf(ID1,kpU,ucA[!1 = v_26])),pr)) is false.
RESULT event(ServerRegistered(u,ch_15,pu,sig_pk(kdf(ID1,kpR,rsec(ur[!1 = v_25],v_26))))) ==> event(RegSigned(u,ch_15,pu,sig_pk(kdf(ID1,kpR,rsec(ur[!1 = v_27],v_26))))) is true.
RESULT not (event(ServerUc(u,id,pk,x)) && event(AliceCredCreated(u,id,pk)) && attacker(x)) is false.
RESULT not (event(AliceUc(a,x)) && attacker(x)) is false.
END *)}})
m4_ifdef({{VARIANT_login_noprf_log_noauthchal}}, {{(* EXPECTPV
RESULT not (event(Accepted(c[],REGVER,ui_26)) && event(AliceUi(ui_26))) is true.
RESULT not (event(Accepted(c[],AUTHVER,ui_26)) && event(AliceUi(ui_26))) is false.
RESULT not (event(Accepted(c[],API,ui_26)) && event(AliceUi(ui_26))) is false.
RESULT not (event(Accepted(c[],PKVER,ui_26)) && event(AliceUi(ui_26))) is false.
RESULT event(ServerLogin(u,id,ch_15,pkU_13)) && event(AliceUi(u)) ==> event(UserApproves(u,id,ch_15)) is false.
RESULT event(ServerCredAdded(u,id,pk,pkU_13)) && event(AliceUi(u)) ==> event(AliceCredCreated(u,id,pk)) is false.
RESULT event(ServerAccept(u,m,p,b,n,pkU_13)) && event(AliceUi(u)) ==> event(ClientSigned(u,m,p,b,n)) is false.
RESULT event(ServerRegistered(u,ch_15,sig_pk(kdf(ID1,kpU,ucA[!1 = v_25])),pr)) ==> event(RegSigned(u,ch_15,sig_pk(kdf(ID1,kpU,ucA[!1 = v_26])),pr)) is false.
RESULT event(ServerRegistered(u,ch_15,pu,sig_pk(kdf(ID1,kpR,rsec(ur[!1 = v_25],v_26))))) ==> event(RegSigned(u,ch_15,pu,sig_pk(kdf(ID1,kpR,rsec(ur[!1 = v_27],v_26))))) is true.
RESULT not (event(ServerUc(u,id,pk,x)) && event(AliceCredCreated(u,id,pk)) && attacker(x)) is false.
RESULT not (event(AliceUc(a,x)) && attacker(x)) is false.
END *)}})
m4_ifdef({{VARIANT_login_noprf_db}}, {{(* EXPECTPV
RESULT event(ServerLogin(u,id,ch_15,sig_pk(kdf(ID1,kpU,x)))) && event(ServerUc(au,aid_5,apk,x)) && event(AliceCredCreated(au,aid_5,apk)) ==> event(UserApproves(u,id,ch_15)) is true.
RESULT event(ServerCredAdded(u,id,pk,sig_pk(kdf(ID1,kpU,x)))) && event(ServerUc(au,aid_5,apk,x)) && event(AliceCredCreated(au,aid_5,apk)) ==> event(AliceCredCreated(u,id,pk)) is true.
RESULT event(ServerAccept(u,m,p,b,n,sig_pk(kdf(ID1,kpU,x)))) && event(ServerUc(au,aid_5,apk,x)) && event(AliceCredCreated(au,aid_5,apk)) ==> event(ClientSigned(u,m,p,b,n)) is true.
RESULT event(ServerRegistered(u,ch_15,sig_pk(kdf(ID1,kpU,ucA[!1 = v_25])),pr)) ==> event(RegSigned(u,ch_15,sig_pk(kdf(ID1,kpU,ucA[!1 = v_26])),pr)) is true.
RESULT event(ServerRegistered(u,ch_15,pu,sig_pk(kdf(ID1,kpR,rsec(ur[!1 = v_25],v_26))))) ==> event(RegSigned(u,ch_15,pu,sig_pk(kdf(ID1,kpR,rsec(ur[!1 = v_27],v_26))))) is true.
RESULT not (event(ServerUc(u,id,pk,x)) && event(AliceCredCreated(u,id,pk)) && attacker(x)) is true.
RESULT not (event(AliceUc(a,x)) && attacker(x)) is true.
END *)}})
m4_ifdef({{VARIANT_login_noprf_db_kms}}, {{(* EXPECTPV
RESULT event(ServerLogin(u,id,ch_15,pkU_15)) && event(AliceUi(u)) ==> event(UserApproves(u,id,ch_15)) is false.
RESULT event(ServerCredAdded(u,id,pk,pkU_15)) && event(AliceUi(u)) ==> event(AliceCredCreated(u,id,pk)) is false.
RESULT event(ServerAccept(u,m,p,b,n,pkU_15)) && event(AliceUi(u)) ==> event(ClientSigned(u,m,p,b,n)) is false.
RESULT event(ServerRegistered(u,ch_15,sig_pk(kdf(ID1,kpU,ucA[!1 = v_25])),pr)) ==> event(RegSigned(u,ch_15,sig_pk(kdf(ID1,kpU,ucA[!1 = v_26])),pr)) is false.
RESULT event(ServerRegistered(u,ch_15,pu,sig_pk(kdf(ID1,kpR,rsec(ur[!1 = v_25],v_26))))) ==> event(RegSigned(u,ch_15,pu,sig_pk(kdf(ID1,kpR,rsec(ur[!1 = v_27],v_26))))) is true.
RESULT not (event(ServerUc(u,id,pk,x)) && event(AliceCredCreated(u,id,pk)) && attacker(x)) is false.
RESULT not (event(AliceUc(a,x)) && attacker(x)) is false.
END *)}})
m4_ifdef({{VARIANT_login_noprf_db_kmsold}}, {{(* EXPECTPV
RESULT event(ServerLogin(u,id,ch_15,pkU_15)) && event(AliceUi(u)) ==> event(UserApproves(u,id,ch_15)) is true.
RESULT event(ServerCredAdded(u,id,pk,pkU_15)) && event(AliceUi(u)) ==> event(AliceCredCreated(u,id,pk)) is true.
RESULT event(ServerAccept(u,m,p,b,n,pkU_15)) && event(AliceUi(u)) ==> event(ClientSigned(u,m,p,b,n)) is true.
RESULT event(ServerRegistered(u,ch_15,sig_pk(kdf(ID1,kpU,ucA[!1 = v_25])),pr)) ==> event(RegSigned(u,ch_15,sig_pk(kdf(ID1,kpU,ucA[!1 = v_26])),pr)) is false.
RESULT event(ServerRegistered(u,ch_15,pu,sig_pk(kdf(ID1,kpR,rsec(ur[!1 = v_25],v_26))))) ==> event(RegSigned(u,ch_15,pu,sig_pk(kdf(ID1,kpR,rsec(ur[!1 = v_27],v_26))))) is true.
RESULT not (event(ServerUc(u,id,pk,x)) && event(AliceCredCreated(u,id,pk)) && attacker(x)) is false.
RESULT not (event(AliceUc(a,x)) && attacker(x)) is false.
END *)}})
m4_ifdef({{VARIANT_login_noprf_prfupgrade_net}}, {{(* EXPECTPV
RESULT event(ServerLogin(u,id,ch_20,sig_pk(kdf(ID1,kpU,x)))) && event(ServerUc(au,aid_6,apk,x)) && event(AliceCredCreated(au,aid_6,apk)) ==> event(UserApproves(u,id,ch_20)) is true.
RESULT event(ServerCredAdded(u,id,pk,sig_pk(kdf(ID1,kpU,x)))) && event(ServerUc(au,aid_6,apk,x)) && event(AliceCredCreated(au,aid_6,apk)) ==> event(AliceCredCreated(u,id,pk)) is true.
RESULT event(ServerAccept(u,m,p,b,n_3,sig_pk(kdf(ID1,kpU,x)))) && event(ServerUc(au,aid_6,apk,x)) && event(AliceCredCreated(au,aid_6,apk)) ==> event(ClientSigned(u,m,p,b,n_3)) is true.
RESULT event(ServerRegistered(u,ch_20,sig_pk(kdf(ID1,kpU,ucA[!1 = v_50])),pr)) ==> event(RegSigned(u,ch_20,sig_pk(kdf(ID1,kpU,ucA[!1 = v_51])),pr)) is true.
RESULT event(ServerRegistered(u,ch_20,pu,sig_pk(kdf(ID1,kpR,rsec(ur[!1 = v_50],v_51))))) ==> event(RegSigned(u,ch_20,pu,sig_pk(kdf(ID1,kpR,rsec(ur[!1 = v_52],v_51))))) is true.
RESULT not (event(ServerUc(u,id,pk,x)) && event(AliceCredCreated(u,id,pk)) && attacker(x)) is true.
RESULT not (event(AliceUc(a,x)) && attacker(x)) is true.
END *)}})
m4_ifdef({{VARIANT_login_noprf_prfupgrade_reach}}, {{(* EXPECTPV
RESULT not (event(ServerLogin(user,credId_12,chal_1,pkU_19)) && event(UserApproves(user,credId_12,chal_1))) is false.
RESULT not (event(ServerAccept(user,method,PATH_API,body,nonce,pkU_19)) && event(ClientSigned(user,method,PATH_API,body,nonce))) is false.
RESULT not (event(ServerCredAdded(user,credId_12,credPk_11,pkU_19)) && event(ClientSigned(user,POST,PATH_PKVER,(regr(credId_12,credPk_11,authData,clientData),chal_1,cdp_7,bodyUser),nonce))) is false.
RESULT not (event(ClientSignedIn(aid[!1 = alice],user,x)) && event(AliceUc(aid[!1 = alice],x))) is false.
RESULT not (event(ClientUpgraded(aid[!1 = alice],user,x)) && event(AliceUc(aid[!1 = alice],x))) is false.
RESULT not (event(ServerPrfUpgraded(u,id,pr,cd_3,pk)) && event(SignedInCred(aid[!1 = alice],u,id,x,PRF1)) && event(AliceUc(aid[!1 = alice],x))) is false.
END *)}})
m4_ifdef({{VARIANT_recovery_noprf_net}}, {{(* EXPECTPV
RESULT event(ServerRecover3(u,n,sig_pk(kdf(ID1,kpU,x)))) && event(ServerUc(au,aid_4,apk,x)) && event(AliceCredCreated(au,aid_4,apk)) ==> event(ClientRecoverIntent(u,n)) is true.
RESULT event(ServerConfirm(u,ch_10,sig_pk(kdf(ID1,kpU,x)))) && event(ServerUc(au,aid_4,apk,x)) && event(AliceCredCreated(au,aid_4,apk)) ==> event(ClientConfirm(u,ch_10)) is true.
RESULT event(ServerReplaced(u,pk,sig_pk(kdf(ID1,kpU,x)))) && event(ServerUc(au,aid_4,apk,x)) && event(AliceCredCreated(au,aid_4,apk)) ==> event(ClientReplace(u,pk)) is true.
RESULT event(ServerCredAdded(u,id,pk,sig_pk(kdf(ID1,kpU,x)))) && event(ServerUc(au,aid_4,apk,x)) && event(AliceCredCreated(au,aid_4,apk)) ==> event(AliceCredCreated(u,id,pk)) is true.
RESULT not (event(ServerUc(u,id,pk,x)) && event(AliceCredCreated(u,id,pk)) && attacker(x)) is true.
RESULT not (event(AliceUc(a,x)) && attacker(x)) is true.
RESULT not attacker(ur[!1 = v_10]) is true.
RESULT not attacker(ur2[!2 = v_10,!1 = v_11]) is true.
END *)}})
m4_ifdef({{VARIANT_recovery_noprf_session}}, {{(* EXPECTPV
RESULT event(ServerRecover3(u,n,sig_pk(kdf(ID1,kpU,x)))) && event(ServerUc(au,aid_4,apk,x)) && event(AliceCredCreated(au,aid_4,apk)) ==> event(ClientRecoverIntent(u,n)) is true.
RESULT event(ServerConfirm(u,ch_10,sig_pk(kdf(ID1,kpU,x)))) && event(ServerUc(au,aid_4,apk,x)) && event(AliceCredCreated(au,aid_4,apk)) ==> event(ClientConfirm(u,ch_10)) is true.
RESULT event(ServerReplaced(u,pk,sig_pk(kdf(ID1,kpU,x)))) && event(ServerUc(au,aid_4,apk,x)) && event(AliceCredCreated(au,aid_4,apk)) ==> event(ClientReplace(u,pk)) is true.
RESULT event(ServerCredAdded(u,id,pk,sig_pk(kdf(ID1,kpU,x)))) && event(ServerUc(au,aid_4,apk,x)) && event(AliceCredCreated(au,aid_4,apk)) ==> event(AliceCredCreated(u,id,pk)) is true.
RESULT not (event(ServerUc(u,id,pk,x)) && event(AliceCredCreated(u,id,pk)) && attacker(x)) is true.
RESULT not (event(AliceUc(a,x)) && attacker(x)) is true.
RESULT not attacker(ur[!1 = v_10]) is true.
RESULT not attacker(ur2[!2 = v_10,!1 = v_11]) is true.
END *)}})
m4_ifdef({{VARIANT_recovery_noprf_words}}, {{(* EXPECTPV
RESULT event(ServerRecover3(u,n,sig_pk(kdf(ID1,kpU,x)))) && event(ServerUc(au,aid_4,apk,x)) && event(AliceCredCreated(au,aid_4,apk)) ==> event(ClientRecoverIntent(u,n)) is false.
RESULT event(ServerConfirm(u,ch_10,sig_pk(kdf(ID1,kpU,x)))) && event(ServerUc(au,aid_4,apk,x)) && event(AliceCredCreated(au,aid_4,apk)) ==> event(ClientConfirm(u,ch_10)) is false.
RESULT event(ServerReplaced(u,pk,sig_pk(kdf(ID1,kpU,x)))) && event(ServerUc(au,aid_4,apk,x)) && event(AliceCredCreated(au,aid_4,apk)) ==> event(ClientReplace(u,pk)) is false.
RESULT event(ServerCredAdded(u,id,pk,sig_pk(kdf(ID1,kpU,x)))) && event(ServerUc(au,aid_4,apk,x)) && event(AliceCredCreated(au,aid_4,apk)) ==> event(AliceCredCreated(u,id,pk)) is false.
RESULT not (event(ServerUc(u,id,pk,x)) && event(AliceCredCreated(u,id,pk)) && attacker(x)) is false.
RESULT not (event(AliceUc(a,x)) && attacker(x)) is false.
RESULT not attacker(ur[!1 = v_10]) is false.
RESULT not attacker(ur2[!2 = v_10,!1 = v_11]) is true.
END *)}})
m4_ifdef({{VARIANT_recovery_noprf_tls}}, {{(* EXPECTPV
RESULT event(ServerRecover3(u,n,pkU_7)) && event(AliceUi(u)) ==> event(ClientRecoverIntent(u,n)) is false.
RESULT event(ServerConfirm(u,ch_6,pkU_7)) && event(AliceUi(u)) ==> event(ClientConfirm(u,ch_6)) is false.
RESULT event(ServerReplaced(u,pk,pkU_7)) && event(AliceUi(u)) ==> event(ClientReplace(u,pk)) is false.
RESULT event(ServerCredAdded(u,id,pk,pkU_7)) && event(AliceUi(u)) ==> event(AliceCredCreated(u,id,pk)) is false.
RESULT not (event(ServerUc(u,id,pk,x)) && event(AliceCredCreated(u,id,pk)) && attacker(x)) is false.
RESULT not (event(AliceUc(a,x)) && attacker(x)) is false.
RESULT not attacker(ur[!1 = v_6]) is true.
RESULT not attacker(ur2[!2 = v_6,!1 = v_7]) is true.
END *)}})
m4_ifdef({{VARIANT_recovery_noprf_reach}}, {{(* EXPECTPV
RESULT not (event(ServerReplaced(user,recoveryPk,pkU_13)) && event(ClientReplace(user,recoveryPk))) is false.
RESULT not (event(ServerRecover3(user,nonce,pkU_13)) && event(ClientRecoverIntent(user,nonce))) is false.
RESULT not (event(ServerConfirm(user,chal_1,pkU_13)) && event(ClientConfirm(user,chal_1))) is false.
RESULT not (event(ServerRecovered(user,credId_7,pkU_13)) && event(AliceCredCreated(user,credId_7,credPk_6))) is false.
RESULT not (event(ClientRecovered(aid[!1 = alice],user,x)) && event(AliceUc(aid[!1 = alice],x))) is false.
END *)}})
m4_ifdef({{VARIANT_recovery_noprf_log}}, {{(* EXPECTPV
RESULT not (event(Accepted(c[],REGVER,ui_19)) && event(AliceUi(ui_19))) is true.
RESULT not (event(Accepted(c[],REPLACE,ui_19)) && event(AliceUi(ui_19))) is true.
RESULT not (event(Accepted(c[],REC3,ui_19)) && event(AliceUi(ui_19))) is true.
RESULT not (event(Accepted(c[],CONFIRM,ui_19)) && event(AliceUi(ui_19))) is true.
RESULT not (event(Accepted(c[],RECVER,ui_19)) && event(AliceUi(ui_19))) is true.
RESULT event(ServerRecover3(u,n,pkU_13)) && event(AliceUi(u)) ==> event(ClientRecoverIntent(u,n)) is true.
RESULT event(ServerConfirm(u,ch_10,pkU_13)) && event(AliceUi(u)) ==> event(ClientConfirm(u,ch_10)) is true.
RESULT event(ServerReplaced(u,pk,pkU_13)) && event(AliceUi(u)) ==> event(ClientReplace(u,pk)) is true.
RESULT event(ServerCredAdded(u,id,pk,pkU_13)) && event(AliceUi(u)) ==> event(AliceCredCreated(u,id,pk)) is true.
RESULT not (event(ServerUc(u,id,pk,x)) && event(AliceCredCreated(u,id,pk)) && attacker(x)) is true.
RESULT not (event(AliceUc(a,x)) && attacker(x)) is true.
RESULT not attacker(ur[!1 = v_10]) is true.
RESULT not attacker(ur2[!2 = v_10,!1 = v_11]) is true.
END *)}})
m4_ifdef({{VARIANT_recovery_noprf_log_nowordsnonce}}, {{(* EXPECTPV
RESULT not (event(Accepted(c[],REGVER,ui_19)) && event(AliceUi(ui_19))) is true.
RESULT not (event(Accepted(c[],REPLACE,ui_19)) && event(AliceUi(ui_19))) is false.
RESULT not (event(Accepted(c[],REC3,ui_19)) && event(AliceUi(ui_19))) is false.
RESULT not (event(Accepted(c[],CONFIRM,ui_19)) && event(AliceUi(ui_19))) is false.
RESULT not (event(Accepted(c[],RECVER,ui_19)) && event(AliceUi(ui_19))) is false.
RESULT event(ServerRecover3(u,n,pkU_13)) && event(AliceUi(u)) ==> event(ClientRecoverIntent(u,n)) is false.
RESULT event(ServerConfirm(u,ch_10,pkU_13)) && event(AliceUi(u)) ==> event(ClientConfirm(u,ch_10)) is false.
RESULT event(ServerReplaced(u,pk,pkU_13)) && event(AliceUi(u)) ==> event(ClientReplace(u,pk)) is false.
RESULT event(ServerCredAdded(u,id,pk,pkU_13)) && event(AliceUi(u)) ==> event(AliceCredCreated(u,id,pk)) is false.
RESULT not (event(ServerUc(u,id,pk,x)) && event(AliceCredCreated(u,id,pk)) && attacker(x)) is false.
RESULT not (event(AliceUc(a,x)) && attacker(x)) is false.
RESULT not attacker(ur[!1 = v_10]) is true.
RESULT not attacker(ur2[!2 = v_10,!1 = v_11]) is true.
END *)}})
m4_ifdef({{VARIANT_recovery_noprf_log_noconfirmchal}}, {{(* EXPECTPV
RESULT not (event(Accepted(c[],REGVER,ui_19)) && event(AliceUi(ui_19))) is true.
RESULT not (event(Accepted(c[],REPLACE,ui_19)) && event(AliceUi(ui_19))) is true.
RESULT not (event(Accepted(c[],REC3,ui_19)) && event(AliceUi(ui_19))) is true.
RESULT not (event(Accepted(c[],CONFIRM,ui_19)) && event(AliceUi(ui_19))) is true.
RESULT not (event(Accepted(c[],RECVER,ui_19)) && event(AliceUi(ui_19))) is true.
RESULT event(ServerRecover3(u,n,pkU_13)) && event(AliceUi(u)) ==> event(ClientRecoverIntent(u,n)) is true.
RESULT event(ServerConfirm(u,ch_10,pkU_13)) && event(AliceUi(u)) ==> event(ClientConfirm(u,ch_10)) is true.
RESULT event(ServerReplaced(u,pk,pkU_13)) && event(AliceUi(u)) ==> event(ClientReplace(u,pk)) is true.
RESULT event(ServerCredAdded(u,id,pk,pkU_13)) && event(AliceUi(u)) ==> event(AliceCredCreated(u,id,pk)) is true.
RESULT not (event(ServerUc(u,id,pk,x)) && event(AliceCredCreated(u,id,pk)) && attacker(x)) is true.
RESULT not (event(AliceUc(a,x)) && attacker(x)) is true.
RESULT not attacker(ur[!1 = v_10]) is true.
RESULT not attacker(ur2[!2 = v_10,!1 = v_11]) is true.
END *)}})
m4_ifdef({{VARIANT_recovery_noprf_log_noconfirmchal_nobind}}, {{(* EXPECTPV
RESULT not (event(Accepted(c[],REGVER,ui_19)) && event(AliceUi(ui_19))) is true.
RESULT not (event(Accepted(c[],REPLACE,ui_19)) && event(AliceUi(ui_19))) is true.
RESULT not (event(Accepted(c[],REC3,ui_19)) && event(AliceUi(ui_19))) is true.
RESULT not (event(Accepted(c[],CONFIRM,ui_19)) && event(AliceUi(ui_19))) is false.
RESULT not (event(Accepted(c[],RECVER,ui_19)) && event(AliceUi(ui_19))) is true.
RESULT event(ServerRecover3(u,n,pkU_13)) && event(AliceUi(u)) ==> event(ClientRecoverIntent(u,n)) is true.
RESULT event(ServerConfirm(u,ch_10,pkU_13)) && event(AliceUi(u)) ==> event(ClientConfirm(u,ch_10)) is true.
RESULT event(ServerReplaced(u,pk,pkU_13)) && event(AliceUi(u)) ==> event(ClientReplace(u,pk)) is true.
RESULT event(ServerCredAdded(u,id,pk,pkU_13)) && event(AliceUi(u)) ==> event(AliceCredCreated(u,id,pk)) is true.
RESULT not (event(ServerUc(u,id,pk,x)) && event(AliceCredCreated(u,id,pk)) && attacker(x)) is true.
RESULT not (event(AliceUc(a,x)) && attacker(x)) is true.
RESULT not attacker(ur[!1 = v_10]) is true.
RESULT not attacker(ur2[!2 = v_10,!1 = v_11]) is true.
END *)}})
m4_ifdef({{VARIANT_recovery_noprf_log_onectx_noreplnonce}}, {{(* EXPECTPV
RESULT not (event(Accepted(c[],REGVER,ui_19)) && event(AliceUi(ui_19))) is true.
RESULT not (event(Accepted(c[],REPLACE,ui_19)) && event(AliceUi(ui_19))) is false.
RESULT not (event(Accepted(c[],REC3,ui_19)) && event(AliceUi(ui_19))) is false.
RESULT not (event(Accepted(c[],CONFIRM,ui_19)) && event(AliceUi(ui_19))) is false.
RESULT not (event(Accepted(c[],RECVER,ui_19)) && event(AliceUi(ui_19))) is false.
RESULT event(ServerRecover3(u,n,pkU_13)) && event(AliceUi(u)) ==> event(ClientRecoverIntent(u,n)) is false.
RESULT event(ServerConfirm(u,ch_10,pkU_13)) && event(AliceUi(u)) ==> event(ClientConfirm(u,ch_10)) is false.
RESULT event(ServerReplaced(u,pk,pkU_13)) && event(AliceUi(u)) ==> event(ClientReplace(u,pk)) is false.
RESULT event(ServerCredAdded(u,id,pk,pkU_13)) && event(AliceUi(u)) ==> event(AliceCredCreated(u,id,pk)) is false.
RESULT not (event(ServerUc(u,id,pk,x)) && event(AliceCredCreated(u,id,pk)) && attacker(x)) is false.
RESULT not (event(AliceUc(a,x)) && attacker(x)) is false.
RESULT not attacker(ur[!1 = v_10]) is true.
RESULT not attacker(ur2[!2 = v_10,!1 = v_11]) is true.
END *)}})
m4_ifdef({{VARIANT_malicious_noprf}}, {{(* EXPECTPV
RESULT not (event(AliceUc(a,x)) && attacker(x)) is false.
RESULT event(Adopted(b,u,x,uctag(y,v_3),m)) ==> x = y is true.
RESULT event(SessionUser(expected,actual)) ==> expected = actual is true.
RESULT event(PasskeyHandle(u,h)) ==> u = h is true.
END *)}})
m4_ifdef({{VARIANT_login_db_chal}}, {{(* EXPECTPV
RESULT event(ServerLogin(u,id,ch_16,pkU_15)) && event(AliceUi(u)) ==> event(UserApproves(u,id,ch_16)) is true.
RESULT event(ServerCredAdded(u,id,pk,pkU_15)) && event(AliceUi(u)) ==> event(AliceCredCreated(u,id,pk)) is true.
RESULT event(ServerAccept(u,m,p,b,n_3,pkU_15)) && event(AliceUi(u)) ==> event(ClientSigned(u,m,p,b,n_3)) is true.
RESULT event(ServerRegistered(u,ch_16,sig_pk(kdf(ID1,kpU,ucA[!1 = v_25])),pr)) ==> event(RegSigned(u,ch_16,sig_pk(kdf(ID1,kpU,ucA[!1 = v_26])),pr)) is true.
RESULT event(ServerRegistered(u,ch_16,pu_1,sig_pk(kdf(ID1,kpR,rsec(ur[!1 = v_25],v_26))))) ==> event(RegSigned(u,ch_16,pu_1,sig_pk(kdf(ID1,kpR,rsec(ur[!1 = v_27],v_26))))) is true.
RESULT not attacker(ucA[!1 = v_25]) is true.
END *)}})
m4_ifdef({{VARIANT_recovery_db_chal}}, {{(* EXPECTPV
RESULT event(ServerRecover3(u,n_3,pkU_15)) && event(AliceUi(u)) ==> event(ClientRecoverIntent(u,n_3)) is true.
RESULT event(ServerConfirm(u,ch_11,pkU_15)) && event(AliceUi(u)) ==> event(ClientConfirm(u,ch_11)) is true.
RESULT event(ServerReplaced(u,pk,pkU_15)) && event(AliceUi(u)) ==> event(ClientReplace(u,pk)) is true.
RESULT event(ServerCredAdded(u,id,pk,pkU_15)) && event(AliceUi(u)) ==> event(AliceCredCreated(u,id,pk)) is true.
RESULT not attacker(ucA[!1 = v_10]) is true.
RESULT not attacker(ur[!1 = v_10]) is true.
RESULT not attacker(ur2[!2 = v_10,!1 = v_11]) is true.
END *)}})
m4_ifdef({{VARIANT_login_tls_dualmode}}, {{(* EXPECTPV
RESULT event(ServerLogin(u,id,ch_10,pkU_8)) && event(AliceUi(u)) ==> event(UserApproves(u,id,ch_10)) is false.
RESULT event(ServerCredAdded(u,id,pk,pkU_8)) && event(AliceUi(u)) ==> event(AliceCredCreated(u,id,pk)) is false.
RESULT event(ServerAccept(u,m,p,b,n_3,pkU_8)) && event(AliceUi(u)) ==> event(ClientSigned(u,m,p,b,n_3)) is false.
RESULT event(ServerRegistered(u,ch_10,sig_pk(kdf(ID1,kpU,ucA[!1 = v_13])),pr)) ==> event(RegSigned(u,ch_10,sig_pk(kdf(ID1,kpU,ucA[!1 = v_14])),pr)) is true.
RESULT event(ServerRegistered(u,ch_10,pu,sig_pk(kdf(ID1,kpR,rsec(ur[!1 = v_13],v_14))))) ==> event(RegSigned(u,ch_10,pu,sig_pk(kdf(ID1,kpR,rsec(ur[!1 = v_15],v_14))))) is true.
RESULT not attacker(ucA[!1 = v_13]) is true.
RESULT not (event(AliceUi(u)) && event(ServerUc(u,id,pk,x)) && event(AliceCredCreated(u,id,pk)) && attacker(x)) is false.
END *)}})
m4_ifdef({{VARIANT_login_tls_stripped}}, {{(* EXPECTPV
RESULT not (event(SignedInWith(b,u,id,ch_7,ck_2,x)) && event(ServerReplyUc(u,id,ch_7,ck_2,x)) && event(ServerUc(u,id,pk,x)) && event(AliceCredCreated(u,id,pk)) && attacker(x)) is true.
END *)}})
m4_ifdef({{VARIANT_login_tls_stripped_nohandletag}}, {{(* EXPECTPV
RESULT not (event(SignedInWith(b,u,id,ch_7,ck_2,x)) && event(ServerReplyUc(u,id,ch_7,ck_2,x)) && event(ServerUc(u,id,pk,x)) && event(AliceCredCreated(u,id,pk)) && attacker(x)) is false.
END *)}})
m4_ifdef({{VARIANT_recovery_db_chalrec}}, {{(* EXPECTPV
RESULT event(ServerRecover3(u,n_3,pkU_15)) && event(AliceUi(u)) ==> event(ClientRecoverIntent(u,n_3)) is true.
RESULT event(ServerConfirm(u,ch_11,pkU_15)) && event(AliceUi(u)) ==> event(ClientConfirm(u,ch_11)) is true.
RESULT event(ServerReplaced(u,pk,pkU_15)) && event(AliceUi(u)) ==> event(ClientReplace(u,pk)) is true.
RESULT event(ServerCredAdded(u,id,pk,pkU_15)) && event(AliceUi(u)) ==> event(AliceCredCreated(u,id,pk)) is true.
RESULT not attacker(ucA[!1 = v_10]) is true.
RESULT not attacker(ur[!1 = v_10]) is true.
RESULT not attacker(ur2[!2 = v_10,!1 = v_11]) is true.
END *)}})
m4_ifdef({{VARIANT_login_noprf_log_noregver}}, {{(* EXPECTPV
RESULT not (event(Accepted(c[],REGVER,ui_26)) && event(AliceUi(ui_26))) is true.
RESULT not (event(Accepted(c[],AUTHVER,ui_26)) && event(AliceUi(ui_26))) is true.
RESULT not (event(Accepted(c[],API,ui_26)) && event(AliceUi(ui_26))) is true.
RESULT not (event(Accepted(c[],PKVER,ui_26)) && event(AliceUi(ui_26))) is true.
RESULT event(ServerLogin(u,id,ch_15,pkU_13)) && event(AliceUi(u)) ==> event(UserApproves(u,id,ch_15)) is true.
RESULT event(ServerCredAdded(u,id,pk,pkU_13)) && event(AliceUi(u)) ==> event(AliceCredCreated(u,id,pk)) is true.
RESULT event(ServerAccept(u,m,p,b,n,pkU_13)) && event(AliceUi(u)) ==> event(ClientSigned(u,m,p,b,n)) is true.
RESULT event(ServerRegistered(u,ch_15,sig_pk(kdf(ID1,kpU,ucA[!1 = v_25])),pr)) ==> event(RegSigned(u,ch_15,sig_pk(kdf(ID1,kpU,ucA[!1 = v_26])),pr)) is true.
RESULT event(ServerRegistered(u,ch_15,pu,sig_pk(kdf(ID1,kpR,rsec(ur[!1 = v_25],v_26))))) ==> event(RegSigned(u,ch_15,pu,sig_pk(kdf(ID1,kpR,rsec(ur[!1 = v_27],v_26))))) is true.
RESULT not (event(ServerUc(u,id,pk,x)) && event(AliceCredCreated(u,id,pk)) && attacker(x)) is true.
RESULT not (event(AliceUc(a,x)) && attacker(x)) is true.
END *)}})
m4_ifdef({{VARIANT_recovery_log_noconfirmchal_nobind_noproof}}, {{(* EXPECTPV
RESULT not (event(Accepted(c[],REGVER,ui_19)) && event(AliceUi(ui_19))) is true.
RESULT not (event(Accepted(c[],REPLACE,ui_19)) && event(AliceUi(ui_19))) is true.
RESULT not (event(Accepted(c[],REC3,ui_19)) && event(AliceUi(ui_19))) is true.
RESULT not (event(Accepted(c[],CONFIRM,ui_19)) && event(AliceUi(ui_19))) is false.
RESULT not (event(Accepted(c[],RECVER,ui_19)) && event(AliceUi(ui_19))) is false.
RESULT event(ServerRecover3(u,n_3,pkU_13)) && event(AliceUi(u)) ==> event(ClientRecoverIntent(u,n_3)) is true.
RESULT event(ServerConfirm(u,ch_10,pkU_13)) && event(AliceUi(u)) ==> event(ClientConfirm(u,ch_10)) is true.
RESULT event(ServerReplaced(u,pk,pkU_13)) && event(AliceUi(u)) ==> event(ClientReplace(u,pk)) is true.
RESULT event(ServerCredAdded(u,id,pk,pkU_13)) && event(AliceUi(u)) ==> event(AliceCredCreated(u,id,pk)) is false.
RESULT not attacker(ucA[!1 = v_10]) is true.
RESULT not attacker(ur[!1 = v_10]) is true.
RESULT not attacker(ur2[!2 = v_10,!1 = v_11]) is true.
END *)}})
m4_ifdef({{VARIANT_recovery_log_norecoverchal_nobind_noproof}}, {{(* EXPECTPV
RESULT not (event(Accepted(c[],REGVER,ui_19)) && event(AliceUi(ui_19))) is true.
RESULT not (event(Accepted(c[],REPLACE,ui_19)) && event(AliceUi(ui_19))) is true.
RESULT not (event(Accepted(c[],REC3,ui_19)) && event(AliceUi(ui_19))) is true.
RESULT not (event(Accepted(c[],CONFIRM,ui_19)) && event(AliceUi(ui_19))) is true.
RESULT not (event(Accepted(c[],RECVER,ui_19)) && event(AliceUi(ui_19))) is false.
RESULT event(ServerRecover3(u,n_3,pkU_13)) && event(AliceUi(u)) ==> event(ClientRecoverIntent(u,n_3)) is true.
RESULT event(ServerConfirm(u,ch_10,pkU_13)) && event(AliceUi(u)) ==> event(ClientConfirm(u,ch_10)) is true.
RESULT event(ServerReplaced(u,pk,pkU_13)) && event(AliceUi(u)) ==> event(ClientReplace(u,pk)) is true.
RESULT event(ServerCredAdded(u,id,pk,pkU_13)) && event(AliceUi(u)) ==> event(AliceCredCreated(u,id,pk)) is false.
RESULT not attacker(ucA[!1 = v_10]) is true.
RESULT not attacker(ur[!1 = v_10]) is true.
RESULT not attacker(ur2[!2 = v_10,!1 = v_11]) is true.
END *)}})
m4_ifdef({{VARIANT_recovery_noprf_log_noconfirmchal_nobind_noproof}}, {{(* EXPECTPV
RESULT not (event(Accepted(c[],REGVER,ui_19)) && event(AliceUi(ui_19))) is true.
RESULT not (event(Accepted(c[],REPLACE,ui_19)) && event(AliceUi(ui_19))) is false.
RESULT not (event(Accepted(c[],REC3,ui_19)) && event(AliceUi(ui_19))) is false.
RESULT not (event(Accepted(c[],CONFIRM,ui_19)) && event(AliceUi(ui_19))) is false.
RESULT not (event(Accepted(c[],RECVER,ui_19)) && event(AliceUi(ui_19))) is false.
RESULT event(ServerRecover3(u,n,pkU_13)) && event(AliceUi(u)) ==> event(ClientRecoverIntent(u,n)) is false.
RESULT event(ServerConfirm(u,ch_10,pkU_13)) && event(AliceUi(u)) ==> event(ClientConfirm(u,ch_10)) is false.
RESULT event(ServerReplaced(u,pk,pkU_13)) && event(AliceUi(u)) ==> event(ClientReplace(u,pk)) is false.
RESULT event(ServerCredAdded(u,id,pk,pkU_13)) && event(AliceUi(u)) ==> event(AliceCredCreated(u,id,pk)) is false.
RESULT not (event(ServerUc(u,id,pk,x)) && event(AliceCredCreated(u,id,pk)) && attacker(x)) is false.
RESULT not (event(AliceUc(a,x)) && attacker(x)) is false.
RESULT not attacker(ur[!1 = v_10]) is true.
RESULT not attacker(ur2[!2 = v_10,!1 = v_11]) is true.
END *)}})
m4_ifdef({{VARIANT_login_db_chal_noregbind}}, {{(* EXPECTPV
RESULT event(ServerLogin(u,id,ch_16,pkU_15)) && event(AliceUi(u)) ==> event(UserApproves(u,id,ch_16)) is false.
RESULT event(ServerCredAdded(u,id,pk,pkU_15)) && event(AliceUi(u)) ==> event(AliceCredCreated(u,id,pk)) is false.
RESULT event(ServerAccept(u,m,p,b,n_3,pkU_15)) && event(AliceUi(u)) ==> event(ClientSigned(u,m,p,b,n_3)) is false.
RESULT event(ServerRegistered(u,ch_16,sig_pk(kdf(ID1,kpU,ucA[!1 = v_25])),pr)) ==> event(RegSigned(u,ch_16,sig_pk(kdf(ID1,kpU,ucA[!1 = v_26])),pr)) is true.
RESULT event(ServerRegistered(u,ch_16,pu_1,sig_pk(kdf(ID1,kpR,rsec(ur[!1 = v_25],v_26))))) ==> event(RegSigned(u,ch_16,pu_1,sig_pk(kdf(ID1,kpR,rsec(ur[!1 = v_27],v_26))))) is true.
RESULT not attacker(ucA[!1 = v_25]) is true.
END *)}})
m4_ifdef({{VARIANT_login_db_chal_noregsigu}}, {{(* EXPECTPV
RESULT event(ServerLogin(u,id,ch_16,pkU_15)) && event(AliceUi(u)) ==> event(UserApproves(u,id,ch_16)) is false.
RESULT event(ServerCredAdded(u,id,pk,pkU_15)) && event(AliceUi(u)) ==> event(AliceCredCreated(u,id,pk)) is false.
RESULT event(ServerAccept(u,m,p,b,n_3,pkU_15)) && event(AliceUi(u)) ==> event(ClientSigned(u,m,p,b,n_3)) is true.
RESULT event(ServerRegistered(u,ch_16,sig_pk(kdf(ID1,kpU,ucA[!1 = v_25])),pr)) ==> event(RegSigned(u,ch_16,sig_pk(kdf(ID1,kpU,ucA[!1 = v_26])),pr)) is false.
RESULT event(ServerRegistered(u,ch_16,pu_1,sig_pk(kdf(ID1,kpR,rsec(ur[!1 = v_25],v_26))))) ==> event(RegSigned(u,ch_16,pu_1,sig_pk(kdf(ID1,kpR,rsec(ur[!1 = v_27],v_26))))) is true.
RESULT not attacker(ucA[!1 = v_25]) is true.
END *)}})
m4_ifdef({{VARIANT_login_db_noregsigr}}, {{(* EXPECTPV
RESULT event(ServerLogin(u,id,ch_15,pkU_15)) && event(AliceUi(u)) ==> event(UserApproves(u,id,ch_15)) is true.
RESULT event(ServerCredAdded(u,id,pk,pkU_15)) && event(AliceUi(u)) ==> event(AliceCredCreated(u,id,pk)) is true.
RESULT event(ServerAccept(u,m,p,b,n_3,pkU_15)) && event(AliceUi(u)) ==> event(ClientSigned(u,m,p,b,n_3)) is true.
RESULT event(ServerRegistered(u,ch_15,sig_pk(kdf(ID1,kpU,ucA[!1 = v_25])),pr)) ==> event(RegSigned(u,ch_15,sig_pk(kdf(ID1,kpU,ucA[!1 = v_26])),pr)) is true.
RESULT event(ServerRegistered(u,ch_15,pu,sig_pk(kdf(ID1,kpR,rsec(ur[!1 = v_25],v_26))))) ==> event(RegSigned(u,ch_15,pu,sig_pk(kdf(ID1,kpR,rsec(ur[!1 = v_27],v_26))))) is false.
RESULT not attacker(ucA[!1 = v_25]) is true.
END *)}})
m4_ifdef({{VARIANT_recovery_db_chalrec_norecverifyproof}}, {{(* EXPECTPV
RESULT event(ServerRecover3(u,n_3,pkU_15)) && event(AliceUi(u)) ==> event(ClientRecoverIntent(u,n_3)) is true.
RESULT event(ServerConfirm(u,ch_11,pkU_15)) && event(AliceUi(u)) ==> event(ClientConfirm(u,ch_11)) is true.
RESULT event(ServerReplaced(u,pk,pkU_15)) && event(AliceUi(u)) ==> event(ClientReplace(u,pk)) is true.
RESULT event(ServerCredAdded(u,id,pk,pkU_15)) && event(AliceUi(u)) ==> event(AliceCredCreated(u,id,pk)) is false.
RESULT not attacker(ucA[!1 = v_10]) is true.
RESULT not attacker(ur[!1 = v_10]) is true.
RESULT not attacker(ur2[!2 = v_10,!1 = v_11]) is true.
END *)}})
m4_ifdef({{VARIANT_recovery_noprf_db_chalrec}}, {{(* EXPECTPV
RESULT event(ServerRecover3(u,n,pkU_15)) && event(AliceUi(u)) ==> event(ClientRecoverIntent(u,n)) is true.
RESULT event(ServerConfirm(u,ch_11,pkU_15)) && event(AliceUi(u)) ==> event(ClientConfirm(u,ch_11)) is true.
RESULT event(ServerReplaced(u,pk,pkU_15)) && event(AliceUi(u)) ==> event(ClientReplace(u,pk)) is true.
RESULT event(ServerCredAdded(u,id,pk,pkU_15)) && event(AliceUi(u)) ==> event(AliceCredCreated(u,id,pk)) is true.
RESULT not (event(ServerUc(u,id,pk,x)) && event(AliceCredCreated(u,id,pk)) && attacker(x)) is true.
RESULT not (event(AliceUc(a,x)) && attacker(x)) is true.
RESULT not attacker(ur[!1 = v_10]) is true.
RESULT not attacker(ur2[!2 = v_10,!1 = v_11]) is true.
END *)}})
m4_ifdef({{VARIANT_recovery_noprf_db_chalrec_norecverifyproof}}, {{(* EXPECTPV
RESULT event(ServerRecover3(u,n,pkU_15)) && event(AliceUi(u)) ==> event(ClientRecoverIntent(u,n)) is false.
RESULT event(ServerConfirm(u,ch_11,pkU_15)) && event(AliceUi(u)) ==> event(ClientConfirm(u,ch_11)) is false.
RESULT event(ServerReplaced(u,pk,pkU_15)) && event(AliceUi(u)) ==> event(ClientReplace(u,pk)) is false.
RESULT event(ServerCredAdded(u,id,pk,pkU_15)) && event(AliceUi(u)) ==> event(AliceCredCreated(u,id,pk)) is false.
RESULT not (event(ServerUc(u,id,pk,x)) && event(AliceCredCreated(u,id,pk)) && attacker(x)) is false.
RESULT not (event(AliceUc(a,x)) && attacker(x)) is false.
RESULT not attacker(ur[!1 = v_10]) is true.
RESULT not attacker(ur2[!2 = v_10,!1 = v_11]) is true.
END *)}})
m4_ifdef({{VARIANT_malicious_nohandletag}}, {{(* EXPECTPV
RESULT not attacker(ucA[!1 = v_3]) is true.
RESULT not (event(Adopted(b,u,x,t,m)) && attacker(x)) is false.
RESULT not event(Adopted(b,u,x,uctag(ucA[!1 = v_3],v_4),PRF0)) is false.
RESULT not event(Adopted(b,u,x,rctag(ucA[!1 = v_3],s),PRF0)) is true.
RESULT not (event(SessionStarted(aid[!1 = v_3],u,x)) && attacker(x)) is true.
RESULT not (event(SessionStarted(bidF[!2 = v_3,!1 = v_4],u,x)) && attacker(x)) is false.
RESULT not (event(ClientSignedIn(aid[!1 = alice],user,ucA[!1 = alice])) && event(Registered(aid[!1 = alice],ui_5,ui_5))) is false.
RESULT not event(ClientSignedIn(bidF[!2 = v_3,!1 = alice],user,ucA[!1 = alice])) is false.
RESULT event(Adopted(b,u,x,uctag(y,v_3),m)) ==> x = y is false.
RESULT event(SessionUser(expected,actual)) ==> expected = actual is true.
RESULT event(PasskeyHandle(u,h)) ==> u = h is true.
END *)}})
m4_ifdef({{VARIANT_malicious_noprf_nohandletag}}, {{(* EXPECTPV
RESULT not (event(AliceUc(a,x)) && attacker(x)) is false.
RESULT event(Adopted(b,u,x,uctag(y,v_3),m)) ==> x = y is false.
RESULT event(SessionUser(expected,actual)) ==> expected = actual is true.
RESULT event(PasskeyHandle(u,h)) ==> u = h is true.
END *)}})
m4_ifdef({{VARIANT_malicious_recovery_nowordstag}}, {{(* EXPECTPV
RESULT not attacker(ucA[!1 = v_8]) is true.
RESULT not (event(Adopted(b,u,x,t,m)) && attacker(x)) is false.
RESULT not event(Adopted(b,u,x,uctag(ucA[!1 = v_8],v_9),PRF0)) is true.
RESULT not event(Adopted(b,u,x,rctag(ucA[!1 = v_8],s),PRF0)) is false.
RESULT not (event(SessionStarted(aid[!1 = v_8],u,x)) && attacker(x)) is true.
RESULT not (event(SessionStarted(bidF[!2 = v_8,!1 = v_9],u,x)) && attacker(x)) is false.
RESULT not (event(ClientSignedIn(aid[!1 = alice],user,ucA[!1 = alice])) && event(Registered(aid[!1 = alice],ui_7,ui_7))) is false.
RESULT not event(ClientSignedIn(bidF[!2 = v_8,!1 = alice],user,ucA[!1 = alice])) is false.
RESULT not (event(SessionStarted(bidR[!2 = v_8,!1 = v_9],user,userCred)) && attacker(userCred)) is false.
RESULT not (event(ClientRecovered(aid[!1 = v_8],user,userCred)) && attacker(userCred)) is true.
RESULT not (event(ClientRecovered(aid[!1 = alice],user,userCred)) && event(Registered(aid[!1 = alice],ui_7,ui_7)) && attacker(userCred)) is true.
RESULT not (event(ClientRecovered(aid[!1 = alice],user,ucA[!1 = alice])) && event(Registered(aid[!1 = alice],ui_7,ui_7))) is false.
RESULT not event(ClientRecovered(bidR[!2 = v_8,!1 = alice],user,ucA[!1 = alice])) is false.
RESULT event(Adopted(b,u,x,uctag(y,v_8),m)) ==> x = y is true.
RESULT event(SessionUser(expected,actual)) ==> expected = actual is true.
RESULT event(PasskeyHandle(u,h)) ==> u = h is true.
END *)}})
m4_ifdef({{VARIANT_malicious_recovery_serverhandle}}, {{(* EXPECTPV
RESULT not attacker(ucA[!1 = v_8]) is true.
RESULT not (event(Adopted(b,u,x,t,m)) && attacker(x)) is true.
RESULT not event(Adopted(b,u,x,uctag(ucA[!1 = v_8],v_9),PRF0)) is true.
RESULT not event(Adopted(b,u,x,rctag(ucA[!1 = v_8],s),PRF0)) is true.
RESULT not (event(SessionStarted(aid[!1 = v_8],u,x)) && attacker(x)) is true.
RESULT not (event(SessionStarted(bidF[!2 = v_8,!1 = v_9],u,x)) && attacker(x)) is true.
RESULT not (event(ClientSignedIn(aid[!1 = alice],user,ucA[!1 = alice])) && event(Registered(aid[!1 = alice],ui_7,ui_7))) is false.
RESULT not event(ClientSignedIn(bidF[!2 = v_8,!1 = alice],user,ucA[!1 = alice])) is false.
RESULT not (event(SessionStarted(bidR[!2 = v_8,!1 = v_9],user,userCred)) && attacker(userCred)) is true.
RESULT not (event(ClientRecovered(aid[!1 = v_8],user,userCred)) && attacker(userCred)) is true.
RESULT not (event(ClientRecovered(aid[!1 = alice],user,userCred)) && event(Registered(aid[!1 = alice],ui_7,ui_7)) && attacker(userCred)) is true.
RESULT not (event(ClientRecovered(aid[!1 = alice],user,ucA[!1 = alice])) && event(Registered(aid[!1 = alice],ui_7,ui_7))) is false.
RESULT not event(ClientRecovered(bidR[!2 = v_8,!1 = alice],user,ucA[!1 = alice])) is false.
RESULT event(Adopted(b,u,x,uctag(y,v_8),m)) ==> x = y is true.
RESULT event(SessionUser(expected,actual)) ==> expected = actual is true.
RESULT event(PasskeyHandle(u,h)) ==> u = h is false.
END *)}})
m4_ifdef({{VARIANT_malicious_noadd}}, {{(* EXPECTPV
RESULT not attacker(ucA[!1 = v_3]) is true.
RESULT not (event(Adopted(b,u,x,t,m)) && attacker(x)) is true.
RESULT not event(Adopted(b,u,x,uctag(ucA[!1 = v_3],v_4),PRF0)) is true.
RESULT not event(Adopted(b,u,x,rctag(ucA[!1 = v_3],s),PRF0)) is true.
RESULT not (event(SessionStarted(aid[!1 = v_3],u,x)) && attacker(x)) is true.
RESULT not (event(SessionStarted(bidF[!2 = v_3,!1 = v_4],u,x)) && attacker(x)) is true.
RESULT not (event(ClientSignedIn(aid[!1 = alice],user,ucA[!1 = alice])) && event(Registered(aid[!1 = alice],ui_4,ui_4))) is false.
RESULT not event(ClientSignedIn(bidF[!2 = v_3,!1 = alice],user,ucA[!1 = alice])) is false.
RESULT event(Adopted(b,u,x,uctag(y,v_3),m)) ==> x = y is true.
RESULT event(SessionUser(expected,actual)) ==> expected = actual is true.
RESULT event(PasskeyHandle(u,h)) ==> u = h is true.
END *)}})
m4_ifdef({{VARIANT_malicious_noadd_shorthandletag}}, {{(* EXPECTPV
RESULT not attacker(ucA[!1 = v_3]) is true.
RESULT not (event(Adopted(b,u,x,t,m)) && attacker(x)) is false.
RESULT not event(Adopted(b,u,x,uctag(ucA[!1 = v_3],v_4),PRF0)) is false.
RESULT not event(Adopted(b,u,x,rctag(ucA[!1 = v_3],s),PRF0)) is true.
RESULT not (event(SessionStarted(aid[!1 = v_3],u,x)) && attacker(x)) is true.
RESULT not (event(SessionStarted(bidF[!2 = v_3,!1 = v_4],u,x)) && attacker(x)) is false.
RESULT not (event(ClientSignedIn(aid[!1 = alice],user,ucA[!1 = alice])) && event(Registered(aid[!1 = alice],ui_4,ui_4))) is false.
RESULT not event(ClientSignedIn(bidF[!2 = v_3,!1 = alice],user,ucA[!1 = alice])) is false.
RESULT event(Adopted(b,u,x,uctag(ucA[!1 = v_3],v_4),m)) ==> x = ucA[!1 = v_5] is false.
RESULT event(SessionUser(expected,actual)) ==> expected = actual is true.
RESULT event(PasskeyHandle(u,h)) ==> u = h is true.
END *)}})
m4_ifdef({{VARIANT_malicious_recovery_stolenwords}}, {{(* EXPECTPV
RESULT not attacker(ucA[!1 = v_8]) is true.
RESULT not (event(Adopted(b,u,x,t,m)) && attacker(x)) is false.
RESULT not event(Adopted(b,u,x,uctag(ucA[!1 = v_8],v_9),PRF0)) is true.
RESULT not event(Adopted(b,u,x,rctag(ucA[!1 = v_8],s),PRF0)) is false.
RESULT not (event(SessionStarted(aid[!1 = v_8],u,x)) && attacker(x)) is true.
RESULT not (event(SessionStarted(bidF[!2 = v_8,!1 = v_9],u,x)) && attacker(x)) is false.
RESULT not (event(ClientSignedIn(aid[!1 = alice],user,ucA[!1 = alice])) && event(Registered(aid[!1 = alice],ui_7,ui_7))) is false.
RESULT not event(ClientSignedIn(bidF[!2 = v_8,!1 = alice],user,ucA[!1 = alice])) is false.
RESULT not (event(SessionStarted(bidR[!2 = v_8,!1 = v_9],user,userCred)) && attacker(userCred)) is false.
RESULT not (event(ClientRecovered(aid[!1 = v_8],user,userCred)) && attacker(userCred)) is true.
RESULT not (event(ClientRecovered(aid[!1 = alice],user,userCred)) && event(Registered(aid[!1 = alice],ui_7,ui_7)) && attacker(userCred)) is true.
RESULT not (event(ClientRecovered(aid[!1 = alice],user,ucA[!1 = alice])) && event(Registered(aid[!1 = alice],ui_7,ui_7))) is false.
RESULT not event(ClientRecovered(bidR[!2 = v_8,!1 = alice],user,ucA[!1 = alice])) is false.
RESULT not (event(RecoveryWords(b,ur[!1 = v_8],x)) && event(Adopted(b,u,x,t,m)) && attacker(x)) is true.
RESULT not (event(RecoveryWords(b,urS[!1 = v_8],x)) && event(Adopted(b,u,x,t,m)) && attacker(x)) is false.
RESULT event(Adopted(b,u,x,uctag(y,v_8),m)) ==> x = y is true.
RESULT event(SessionUser(expected,actual)) ==> expected = actual is true.
RESULT event(PasskeyHandle(u,h)) ==> u = h is true.
END *)}})
m4_ifdef({{VARIANT_malicious_recovery_stolenwords_unsaltedwordstag}}, {{(* EXPECTPV
RESULT not attacker(ucA[!1 = v_8]) is true.
RESULT not (event(Adopted(b,u,x,t,m)) && attacker(x)) is false.
RESULT not event(Adopted(b,u,x,uctag(ucA[!1 = v_8],v_9),PRF0)) is true.
RESULT not event(Adopted(b,u,x,rctag(ucA[!1 = v_8],s),PRF0)) is false.
RESULT not (event(SessionStarted(aid[!1 = v_8],u,x)) && attacker(x)) is true.
RESULT not (event(SessionStarted(bidF[!2 = v_8,!1 = v_9],u,x)) && attacker(x)) is false.
RESULT not (event(ClientSignedIn(aid[!1 = alice],user,ucA[!1 = alice])) && event(Registered(aid[!1 = alice],ui_7,ui_7))) is false.
RESULT not event(ClientSignedIn(bidF[!2 = v_8,!1 = alice],user,ucA[!1 = alice])) is false.
RESULT not (event(SessionStarted(bidR[!2 = v_8,!1 = v_9],user,userCred)) && attacker(userCred)) is false.
RESULT not (event(ClientRecovered(aid[!1 = v_8],user,userCred)) && attacker(userCred)) is true.
RESULT not (event(ClientRecovered(aid[!1 = alice],user,userCred)) && event(Registered(aid[!1 = alice],ui_7,ui_7)) && attacker(userCred)) is true.
RESULT not (event(ClientRecovered(aid[!1 = alice],user,ucA[!1 = alice])) && event(Registered(aid[!1 = alice],ui_7,ui_7))) is false.
RESULT not event(ClientRecovered(bidR[!2 = v_8,!1 = alice],user,ucA[!1 = alice])) is false.
RESULT not (event(RecoveryWords(b,ur[!1 = v_8],x)) && event(Adopted(b,u,x,t,m)) && attacker(x)) is false.
RESULT not (event(RecoveryWords(b,urS[!1 = v_8],x)) && event(Adopted(b,u,x,t,m)) && attacker(x)) is false.
RESULT event(Adopted(b,u,x,uctag(y,v_8),m)) ==> x = y is true.
RESULT event(SessionUser(expected,actual)) ==> expected = actual is true.
RESULT event(PasskeyHandle(u,h)) ==> u = h is true.
END *)}})
m4_ifdef({{VARIANT_malicious_nouicheck_login}}, {{(* EXPECTPV
RESULT not attacker(ucA[!1 = v_3]) is true.
RESULT not (event(Adopted(b,u,x,t,m)) && attacker(x)) is true.
RESULT not event(Adopted(b,u,x,uctag(ucA[!1 = v_3],v_4),PRF0)) is true.
RESULT not event(Adopted(b,u,x,rctag(ucA[!1 = v_3],s),PRF0)) is true.
RESULT not (event(SessionStarted(aid[!1 = v_3],u,x)) && attacker(x)) is true.
RESULT not (event(SessionStarted(bidF[!2 = v_3,!1 = v_4],u,x)) && attacker(x)) is true.
RESULT not (event(ClientSignedIn(aid[!1 = alice],user,ucA[!1 = alice])) && event(Registered(aid[!1 = alice],ui_5,ui_5))) is false.
RESULT not event(ClientSignedIn(bidF[!2 = v_3,!1 = alice],user,ucA[!1 = alice])) is false.
RESULT event(Adopted(b,u,x,uctag(y,v_3),m)) ==> x = y is true.
RESULT event(SessionUser(expected,actual)) ==> expected = actual is true.
RESULT event(PasskeyHandle(u,h)) ==> u = h is true.
END *)}})
m4_ifdef({{VARIANT_malicious_recovery_nouicheck_reg}}, {{(* EXPECTPV
RESULT not attacker(ucA[!1 = v_8]) is true.
RESULT not (event(Adopted(b,u,x,t,m)) && attacker(x)) is true.
RESULT not event(Adopted(b,u,x,uctag(ucA[!1 = v_8],v_9),PRF0)) is true.
RESULT not event(Adopted(b,u,x,rctag(ucA[!1 = v_8],s),PRF0)) is true.
RESULT not (event(SessionStarted(aid[!1 = v_8],u,x)) && attacker(x)) is true.
RESULT not (event(SessionStarted(bidF[!2 = v_8,!1 = v_9],u,x)) && attacker(x)) is true.
RESULT not (event(ClientSignedIn(aid[!1 = alice],user,ucA[!1 = alice])) && event(Registered(aid[!1 = alice],ui_7,ui_7))) is false.
RESULT not event(ClientSignedIn(bidF[!2 = v_8,!1 = alice],user,ucA[!1 = alice])) is false.
RESULT not (event(SessionStarted(bidR[!2 = v_8,!1 = v_9],user,userCred)) && attacker(userCred)) is true.
RESULT not (event(ClientRecovered(aid[!1 = v_8],user,userCred)) && attacker(userCred)) is true.
RESULT not (event(ClientRecovered(aid[!1 = alice],user,userCred)) && event(Registered(aid[!1 = alice],ui_7,ui_7)) && attacker(userCred)) is true.
RESULT not (event(ClientRecovered(aid[!1 = alice],user,ucA[!1 = alice])) && event(Registered(aid[!1 = alice],ui_7,ui_7))) is false.
RESULT not event(ClientRecovered(bidR[!2 = v_8,!1 = alice],user,ucA[!1 = alice])) is false.
RESULT event(Adopted(b,u,x,uctag(y,v_8),m)) ==> x = y is true.
RESULT event(SessionUser(expected,actual)) ==> expected = actual is false.
RESULT event(PasskeyHandle(u,h)) ==> u = h is true.
END *)}})
m4_ifdef({{VARIANT_malicious_recovery_nouicheck_recoververify}}, {{(* EXPECTPV
RESULT not attacker(ucA[!1 = v_8]) is true.
RESULT not (event(Adopted(b,u,x,t,m)) && attacker(x)) is true.
RESULT not event(Adopted(b,u,x,uctag(ucA[!1 = v_8],v_9),PRF0)) is true.
RESULT not event(Adopted(b,u,x,rctag(ucA[!1 = v_8],s),PRF0)) is true.
RESULT not (event(SessionStarted(aid[!1 = v_8],u,x)) && attacker(x)) is true.
RESULT not (event(SessionStarted(bidF[!2 = v_8,!1 = v_9],u,x)) && attacker(x)) is true.
RESULT not (event(ClientSignedIn(aid[!1 = alice],user,ucA[!1 = alice])) && event(Registered(aid[!1 = alice],ui_7,ui_7))) is false.
RESULT not event(ClientSignedIn(bidF[!2 = v_8,!1 = alice],user,ucA[!1 = alice])) is false.
RESULT not (event(SessionStarted(bidR[!2 = v_8,!1 = v_9],user,userCred)) && attacker(userCred)) is true.
RESULT not (event(ClientRecovered(aid[!1 = v_8],user,userCred)) && attacker(userCred)) is true.
RESULT not (event(ClientRecovered(aid[!1 = alice],user,userCred)) && event(Registered(aid[!1 = alice],ui_7,ui_7)) && attacker(userCred)) is true.
RESULT not (event(ClientRecovered(aid[!1 = alice],user,ucA[!1 = alice])) && event(Registered(aid[!1 = alice],ui_7,ui_7))) is false.
RESULT not event(ClientRecovered(bidR[!2 = v_8,!1 = alice],user,ucA[!1 = alice])) is false.
RESULT event(Adopted(b,u,x,uctag(y,v_8),m)) ==> x = y is true.
RESULT event(SessionUser(expected,actual)) ==> expected = actual is false.
RESULT event(PasskeyHandle(u,h)) ==> u = h is true.
END *)}})
m4_ifdef({{VARIANT_malicious_twoaccounts}}, {{(* EXPECTPV
RESULT not attacker(ucA[!1 = v_4]) is true.
RESULT not attacker(ucB[!1 = v_4]) is true.
RESULT not event(Reauthenticated(aid[!1 = alice],u,ucA[!1 = alice])) is false.
RESULT not event(Reauthenticated(aid[!1 = alice],u,ucB[!1 = alice])) is false.
RESULT not event(Reauthenticated(bidF[!2 = v_4,!1 = alice],u,ucA[!1 = alice])) is false.
RESULT not (event(Adopted(b,u,x,t,m_2)) && attacker(x)) is true.
RESULT not event(Adopted(b,u,x,uctag(ucA[!1 = v_4],v_5),PRF0)) is true.
RESULT not event(Adopted(b,u,x,rctag(ucA[!1 = v_4],s),PRF0)) is true.
RESULT not (event(SessionStarted(aid[!1 = v_4],u,x)) && attacker(x)) is true.
RESULT not (event(SessionStarted(bidF[!2 = v_4,!1 = v_5],u,x)) && attacker(x)) is true.
RESULT not (event(ClientSignedIn(aid[!1 = alice],user,ucA[!1 = alice])) && event(Registered(aid[!1 = alice],ui_8,ui_8))) is false.
RESULT not event(ClientSignedIn(bidF[!2 = v_4,!1 = alice],user,ucA[!1 = alice])) is false.
RESULT event(Adopted(b,u,x,uctag(y,v_4),m_2)) ==> x = y is true.
RESULT event(SessionUser(expected,actual)) ==> expected = actual is true.
RESULT event(PasskeyHandle(u,h)) ==> u = h is true.
END *)}})
m4_ifdef({{VARIANT_malicious_twoaccounts_nouicheck_reauth}}, {{(* EXPECTPV
RESULT not attacker(ucA[!1 = v_4]) is true.
RESULT not attacker(ucB[!1 = v_4]) is true.
RESULT not event(Reauthenticated(aid[!1 = alice],u,ucA[!1 = alice])) is false.
RESULT not event(Reauthenticated(aid[!1 = alice],u,ucB[!1 = alice])) is false.
RESULT not event(Reauthenticated(bidF[!2 = v_4,!1 = alice],u,ucA[!1 = alice])) is false.
RESULT not (event(Adopted(b,u,x,t,m_2)) && attacker(x)) is true.
RESULT not event(Adopted(b,u,x,uctag(ucA[!1 = v_4],v_5),PRF0)) is true.
RESULT not event(Adopted(b,u,x,rctag(ucA[!1 = v_4],s),PRF0)) is true.
RESULT not (event(SessionStarted(aid[!1 = v_4],u,x)) && attacker(x)) is true.
RESULT not (event(SessionStarted(bidF[!2 = v_4,!1 = v_5],u,x)) && attacker(x)) is true.
RESULT not (event(ClientSignedIn(aid[!1 = alice],user,ucA[!1 = alice])) && event(Registered(aid[!1 = alice],ui_8,ui_8))) is false.
RESULT not event(ClientSignedIn(bidF[!2 = v_4,!1 = alice],user,ucA[!1 = alice])) is false.
RESULT event(Adopted(b,u,x,uctag(y,v_4),m_2)) ==> x = y is true.
RESULT event(SessionUser(expected,actual)) ==> expected = actual is false.
RESULT event(PasskeyHandle(u,h)) ==> u = h is true.
END *)}})
m4_ifdef({{VARIANT_malicious_existing}}, {{(* EXPECTPV
RESULT not attacker_p1(ucA[!1 = v_35]) is true.
RESULT not (event(Adopted(b,u,x,uctag(ucA[!1 = v_35],v_36),m_2)) && attacker_p1(x)) is true.
RESULT not (event(Adopted(b,u,x,rctag(ucA[!1 = v_35],s),m_2)) && attacker_p1(x)) is true.
RESULT not (event(Adopted(b,u,x,NOTAG,m_2)) && attacker_p1(x)) is false.
RESULT not (event(SessionStarted(aid[!1 = v_35],u,x)) && attacker_p1(x)) is true.
RESULT not event(Adopted(bidF0[!2 = v_35,!1 = alice],u,ucA[!1 = alice],NOTAG,m_2)) is false.
RESULT not event(Adopted(bidF[!2 = v_35,!1 = alice],u,ucA[!1 = alice],uctag(ucA[!1 = alice],v_36),m_2)) is false.
RESULT not event(Adopted(bidR[!2 = v_35,!1 = alice],u,ucA[!1 = alice],rctag(ucA[!1 = alice],s),m_2)) is false.
RESULT not event(Adopted(bidR[!2 = v_35,!1 = alice],u,ucA[!1 = alice],NOTAG,m_2)) is false.
RESULT not event(ClientRecovered(aid[!1 = alice],u,ucA[!1 = alice])) is false.
RESULT event(Adopted(b,u,x,uctag(y,v_35),m_2)) ==> x = y is true.
RESULT event(SessionUser(expected,actual)) ==> expected = actual is true.
RESULT event(PasskeyHandle(u,h)) ==> u = h is true.
END *)}})
m4_ifdef({{VARIANT_malicious_existing_nohandletag}}, {{(* EXPECTPV
RESULT not attacker_p1(ucA[!1 = v_35]) is true.
RESULT not (event(Adopted(b,u,x,uctag(ucA[!1 = v_35],v_36),m_2)) && attacker_p1(x)) is false.
RESULT not (event(Adopted(b,u,x,rctag(ucA[!1 = v_35],s),m_2)) && attacker_p1(x)) is true.
RESULT not (event(Adopted(b,u,x,NOTAG,m_2)) && attacker_p1(x)) is false.
RESULT not (event(SessionStarted(aid[!1 = v_35],u,x)) && attacker_p1(x)) is true.
RESULT not event(Adopted(bidF0[!2 = v_35,!1 = alice],u,ucA[!1 = alice],NOTAG,m_2)) is false.
RESULT not event(Adopted(bidF[!2 = v_35,!1 = alice],u,ucA[!1 = alice],uctag(ucA[!1 = alice],v_36),m_2)) is false.
RESULT not event(Adopted(bidR[!2 = v_35,!1 = alice],u,ucA[!1 = alice],rctag(ucA[!1 = alice],s),m_2)) is false.
RESULT not event(Adopted(bidR[!2 = v_35,!1 = alice],u,ucA[!1 = alice],NOTAG,m_2)) is false.
RESULT not event(ClientRecovered(aid[!1 = alice],u,ucA[!1 = alice])) is false.
RESULT event(Adopted(b,u,x,uctag(y,v_35),m_2)) ==> x = y is false.
RESULT event(SessionUser(expected,actual)) ==> expected = actual is true.
RESULT event(PasskeyHandle(u,h)) ==> u = h is true.
END *)}})
m4_ifdef({{VARIANT_malicious_existing_nowordstag}}, {{(* EXPECTPV
RESULT not attacker_p1(ucA[!1 = v_35]) is true.
RESULT not (event(Adopted(b,u,x,uctag(ucA[!1 = v_35],v_36),m_2)) && attacker_p1(x)) is true.
RESULT not (event(Adopted(b,u,x,rctag(ucA[!1 = v_35],s),m_2)) && attacker_p1(x)) is false.
RESULT not (event(Adopted(b,u,x,NOTAG,m_2)) && attacker_p1(x)) is false.
RESULT not (event(SessionStarted(aid[!1 = v_35],u,x)) && attacker_p1(x)) is true.
RESULT not event(Adopted(bidF0[!2 = v_35,!1 = alice],u,ucA[!1 = alice],NOTAG,m_2)) is false.
RESULT not event(Adopted(bidF[!2 = v_35,!1 = alice],u,ucA[!1 = alice],uctag(ucA[!1 = alice],v_36),m_2)) is false.
RESULT not event(Adopted(bidR[!2 = v_35,!1 = alice],u,ucA[!1 = alice],rctag(ucA[!1 = alice],s),m_2)) is false.
RESULT not event(Adopted(bidR[!2 = v_35,!1 = alice],u,ucA[!1 = alice],NOTAG,m_2)) is false.
RESULT not event(ClientRecovered(aid[!1 = alice],u,ucA[!1 = alice])) is false.
RESULT event(Adopted(b,u,x,uctag(y,v_35),m_2)) ==> x = y is true.
RESULT event(SessionUser(expected,actual)) ==> expected = actual is true.
RESULT event(PasskeyHandle(u,h)) ==> u = h is true.
END *)}})
m4_ifdef({{VARIANT_malicious_existing_noprf}}, {{(* EXPECTPV
RESULT not (event(AliceUc(a,x)) && attacker_p1(x)) is false.
RESULT event(Adopted(b,u,x,uctag(y,v_35),m)) ==> x = y is true.
RESULT event(SessionUser(expected,actual)) ==> expected = actual is true.
RESULT event(PasskeyHandle(u,h)) ==> u = h is true.
END *)}})
m4_ifdef({{VARIANT_malicious_existing_firstuse}}, {{(* EXPECTPV
RESULT not attacker(ucA[!1 = v_8]) is true.
RESULT not (event(Adopted(b,u,x,uctag(ucA[!1 = v_8],v_9),m_2)) && attacker(x)) is true.
RESULT not (event(Adopted(b,u,x,rctag(ucA[!1 = v_8],s),m_2)) && attacker(x)) is true.
RESULT not (event(Adopted(b,u,x,NOTAG,m_2)) && attacker(x)) is false.
RESULT not (event(Adopted(b,u,x,uctag(y,v_8),m_2)) && attacker(x)) is false.
RESULT not (event(Adopted(b,u,x,rctag(y,s),m_2)) && attacker(x)) is false.
RESULT not (event(SessionStarted(aid[!1 = v_8],u,x)) && attacker(x)) is true.
RESULT event(Adopted(b,u,x,uctag(y,v_8),m_2)) ==> x = y is true.
RESULT event(SessionUser(expected,actual)) ==> expected = actual is true.
RESULT event(PasskeyHandle(u,h)) ==> u = h is true.
END *)}})
m4_ifdef({{VARIANT_malicious_existing_firstuse_nouicheck_login}}, {{(* EXPECTPV
RESULT not attacker(ucA[!1 = v_3]) is true.
RESULT not (event(Adopted(b,u,x,uctag(ucA[!1 = v_3],v_4),m_2)) && attacker(x)) is true.
RESULT not (event(Adopted(b,u,x,rctag(ucA[!1 = v_3],s),m_2)) && attacker(x)) is true.
RESULT not (event(Adopted(b,u,x,NOTAG,m_2)) && attacker(x)) is false.
RESULT not (event(Adopted(b,u,x,uctag(y,v_3),m_2)) && attacker(x)) is false.
RESULT not (event(Adopted(b,u,x,rctag(y,s),m_2)) && attacker(x)) is true.
RESULT not (event(SessionStarted(aid[!1 = v_3],u,x)) && attacker(x)) is false.
RESULT event(Adopted(b,u,x,uctag(y,v_3),m_2)) ==> x = y is true.
RESULT event(SessionUser(expected,actual)) ==> expected = actual is false.
RESULT event(PasskeyHandle(u,h)) ==> u = h is true.
END *)}})

m4_ifdef({{VARIANT_malicious_nouicheck_session}}, {{(* EXPECTPV
RESULT not attacker(ucA[!1 = v_3]) is true.
RESULT not (event(Adopted(b,u,x,t,m)) && attacker(x)) is true.
RESULT not event(Adopted(b,u,x,uctag(ucA[!1 = v_3],v_4),PRF0)) is true.
RESULT not event(Adopted(b,u,x,rctag(ucA[!1 = v_3],s),PRF0)) is true.
RESULT not (event(SessionStarted(aid[!1 = v_3],u,x)) && attacker(x)) is true.
RESULT not (event(SessionStarted(bidF[!2 = v_3,!1 = v_4],u,x)) && attacker(x)) is true.
RESULT not (event(ClientSignedIn(aid[!1 = alice],user,ucA[!1 = alice])) && event(Registered(aid[!1 = alice],ui_5,ui_5))) is false.
RESULT not event(ClientSignedIn(bidF[!2 = v_3,!1 = alice],user,ucA[!1 = alice])) is false.
RESULT event(Adopted(b,u,x,uctag(y,v_3),m)) ==> x = y is true.
RESULT event(SessionUser(expected,actual)) ==> expected = actual is false.
RESULT event(PasskeyHandle(u,h)) ==> u = h is true.
END *)}})

m4_ifdef({{VARIANT_malicious_link}}, {{(* EXPECTPV
RESULT not attacker(ucA[!1 = v_6]) is true.
RESULT not (event(HandleTagged(aid[!1 = alice],ui_7,x)) && event(Registered(aid[!1 = alice],ui_7,ui_7)) && attacker(x)) is true.
RESULT not (event(SessionStarted(aid[!1 = alice],ui_7,x)) && event(Registered(aid[!1 = alice],ui_7,ui_7)) && attacker(x)) is true.
RESULT not event(Adopted(b,u,x,uctag(ucA[!1 = v_6],v_7),PRF0)) is true.
RESULT not (event(Adopted(b,u,x,uctag(ucA[!1 = v_6],v_7),m)) && attacker(x)) is true.
RESULT not (event(ClientSignedIn(aid[!1 = alice],user,ucA[!1 = alice])) && event(Registered(aid[!1 = alice],ui_7,ui_7))) is false.
RESULT not event(ClientSignedIn(bidF[!2 = v_6,!1 = alice],user,ucA[!1 = alice])) is false.
RESULT not (event(SessionStarted(bidF[!2 = v_6,!1 = alice],ui_7,x)) && event(Registered(aid[!1 = alice],ui_7,ui_7)) && attacker(x)) is false.
RESULT not (event(SessionStarted(bidL[!2 = v_6,!1 = v_7],u,x)) && attacker(x)) is false.
RESULT not (event(ClientRecovered(aid[!1 = v_6],u,x)) && attacker(x)) is false.
RESULT event(Adopted(b,u,x,uctag(y,v_6),m)) ==> x = y is true.
RESULT event(SessionUser(expected,actual)) ==> expected = actual is true.
RESULT event(PasskeyHandle(u,h)) ==> u = h is true.
END *)}})

m4_ifdef({{VARIANT_malicious_link_recovery}}, {{(* EXPECTPV
RESULT not attacker(ucA[!1 = v_11]) is true.
RESULT not (event(HandleTagged(aid[!1 = alice],ui_9,x)) && event(Registered(aid[!1 = alice],ui_9,ui_9)) && attacker(x)) is true.
RESULT not (event(SessionStarted(aid[!1 = alice],ui_9,x)) && event(Registered(aid[!1 = alice],ui_9,ui_9)) && attacker(x)) is true.
RESULT not event(Adopted(b,u,x,uctag(ucA[!1 = v_11],v_12),PRF0)) is true.
RESULT not (event(Adopted(b,u,x,uctag(ucA[!1 = v_11],v_12),m)) && attacker(x)) is true.
RESULT not event(Adopted(b,u,x,rctag(ucA[!1 = v_11],s),PRF0)) is true.
RESULT not (event(Adopted(b,u,x,rctag(ucA[!1 = v_11],s),m)) && attacker(x)) is true.
RESULT not (event(ClientSignedIn(aid[!1 = alice],user,ucA[!1 = alice])) && event(Registered(aid[!1 = alice],ui_9,ui_9))) is false.
RESULT not event(ClientSignedIn(bidF[!2 = v_11,!1 = alice],user,ucA[!1 = alice])) is false.
RESULT not (event(ClientRecovered(aid[!1 = alice],user,ucA[!1 = alice])) && event(Registered(aid[!1 = alice],ui_9,ui_9))) is false.
RESULT not event(ClientRecovered(bidR[!2 = v_11,!1 = alice],user,ucA[!1 = alice])) is false.
RESULT not (event(SessionStarted(bidF[!2 = v_11,!1 = alice],ui_9,x)) && event(Registered(aid[!1 = alice],ui_9,ui_9)) && attacker(x)) is false.
RESULT not (event(SessionStarted(bidL[!2 = v_11,!1 = v_12],u,x)) && attacker(x)) is false.
RESULT not (event(ClientRecovered(aid[!1 = v_11],u,x)) && attacker(x)) is false.
RESULT event(Adopted(b,u,x,uctag(y,v_11),m)) ==> x = y is true.
RESULT event(SessionUser(expected,actual)) ==> expected = actual is true.
RESULT event(PasskeyHandle(u,h)) ==> u = h is true.
END *)}})

m4_ifdef({{VARIANT_malicious_link_latepin}}, {{(* EXPECTPV
RESULT not attacker(ucA[!1 = v_6]) is true.
RESULT not (event(HandleTagged(aid[!1 = alice],ui_7,x)) && event(Registered(aid[!1 = alice],ui_7,ui_7)) && attacker(x)) is false.
RESULT not (event(SessionStarted(aid[!1 = alice],ui_7,x)) && event(Registered(aid[!1 = alice],ui_7,ui_7)) && attacker(x)) cannot be proved.
RESULT not event(Adopted(b,u,x,uctag(ucA[!1 = v_6],v_7),PRF0)) is true.
RESULT not (event(Adopted(b,u,x,uctag(ucA[!1 = v_6],v_7),m)) && attacker(x)) is true.
RESULT not (event(ClientSignedIn(aid[!1 = alice],user,ucA[!1 = alice])) && event(Registered(aid[!1 = alice],ui_7,ui_7))) is false.
RESULT not event(ClientSignedIn(bidF[!2 = v_6,!1 = alice],user,ucA[!1 = alice])) is false.
RESULT not (event(SessionStarted(bidF[!2 = v_6,!1 = alice],ui_7,x)) && event(Registered(aid[!1 = alice],ui_7,ui_7)) && attacker(x)) is false.
RESULT not (event(SessionStarted(bidL[!2 = v_6,!1 = v_7],u,x)) && attacker(x)) is false.
RESULT not (event(ClientRecovered(aid[!1 = v_6],u,x)) && attacker(x)) is false.
RESULT event(Adopted(b,u,x,uctag(y,v_6),m)) ==> x = y is true.
RESULT event(SessionUser(expected,actual)) ==> expected = actual is true.
RESULT event(PasskeyHandle(u,h)) ==> u = h is true.
END *)}})

m4_ifdef({{VARIANT_malicious_recovery_nomodecheck}}, {{(* EXPECTPV
RESULT not attacker(ucA[!1 = v_8]) is true.
RESULT not (event(Adopted(b,u,x,t,m)) && attacker(x)) is true.
RESULT not event(Adopted(b,u,x,uctag(ucA[!1 = v_8],v_9),PRF0)) is true.
RESULT not event(Adopted(b,u,x,rctag(ucA[!1 = v_8],s),PRF0)) is false.
RESULT not (event(SessionStarted(aid[!1 = v_8],u,x)) && attacker(x)) is true.
RESULT not (event(SessionStarted(bidF[!2 = v_8,!1 = v_9],u,x)) && attacker(x)) is true.
RESULT not (event(ClientSignedIn(aid[!1 = alice],user,ucA[!1 = alice])) && event(Registered(aid[!1 = alice],ui_7,ui_7))) is false.
RESULT not event(ClientSignedIn(bidF[!2 = v_8,!1 = alice],user,ucA[!1 = alice])) is false.
RESULT not (event(SessionStarted(bidR[!2 = v_8,!1 = v_9],user,userCred)) && attacker(userCred)) is true.
RESULT not (event(ClientRecovered(aid[!1 = v_8],user,userCred)) && attacker(userCred)) is true.
RESULT not (event(ClientRecovered(aid[!1 = alice],user,userCred)) && event(Registered(aid[!1 = alice],ui_7,ui_7)) && attacker(userCred)) is true.
RESULT not (event(ClientRecovered(aid[!1 = alice],user,ucA[!1 = alice])) && event(Registered(aid[!1 = alice],ui_7,ui_7))) is false.
RESULT not event(ClientRecovered(bidR[!2 = v_8,!1 = alice],user,ucA[!1 = alice])) is false.
RESULT event(Adopted(b,u,x,uctag(y,v_8),m)) ==> x = y is true.
RESULT event(SessionUser(expected,actual)) ==> expected = actual is true.
RESULT event(PasskeyHandle(u,h)) ==> u = h is true.
END *)}})

m4_ifdef({{VARIANT_malicious_prfupgrade}}, {{(* EXPECTPV
RESULT not (event(AliceUc(a,x)) && attacker_p1(x)) is false.
RESULT not (event(ServerPrfUpgraded(u,id,pr,cd_6,sig_pk(kdf(ID1,kpU,x)))) && event(AliceUc(a,x)) && attacker_p1(x)) is true.
RESULT not (event(ServerPrfUpgraded(u,id,pr,cd_6,pk)) && event(SignedInCred(b,u,id,x,m)) && attacker_p1(x)) is true.
RESULT not (event(ServerPrfUpgraded(u,id,pr,cd_6,pk)) && event(SignedInCred(bidF[!2 = v_55,!1 = v_56],u,id,x,PRF0))) is true.
RESULT not (event(ServerPrfUpgraded(u,id,sig_pk(kdf(ID1,kpR,rsec(r_11,u))),cd_6,pk)) && event(RecoveryWords(b,r_11,x)) && event(Adopted(b,u,x,t,m)) && attacker_p1(x)) is true.
RESULT not (event(ServerPrfUpgraded(u,id,sig_pk(kdf(ID1,kpR,rsec(r_11,u))),cd_6,pk)) && event(RecoveryWords(bidR[!2 = k_27,!1 = a],r_11,x)) && event(Adopted(bidR[!2 = k_27,!1 = a],u,x,t,PRF0))) is true.
RESULT not (event(ServerPrfUpgraded(u,id,pr,cd_6,sig_pk(kdf(ID1,kpU,y)))) && event(Adopted(b,u,x,uctag(y,v_55),m)) && attacker_p1(x)) is true.
RESULT not (event(ServerPrfUpgraded(u,id,pr,cd_6,sig_pk(kdf(ID1,kpU,y)))) && event(Adopted(b,u,x,rctag(y,s),m)) && attacker_p1(x)) is true.
RESULT not (event(ServerPrfUpgraded(u,id,pr,cd_6,pk)) && event(SessionStarted(aid[!1 = v_55],u,x)) && attacker_p1(x)) is true.
RESULT not (event(ServerPrfUpgraded(u,id,pr,cd_6,pk)) && event(Adopted(bidF[!2 = v_55,!1 = v_56],u,x,NOTAG,m)) && attacker_p1(x)) is false.
RESULT not (event(ServerPrfUpgraded(u,id,pr,cd_6,pk)) && event(Adopted(bidR[!2 = v_55,!1 = v_56],u,x,NOTAG,m)) && attacker_p1(x)) is false.
RESULT not (event(ServerPrfUpgraded(u,id,pr,cd_6,pk)) && event(HandleTagged(b,u,x)) && attacker_p1(x)) is false.
RESULT event(Adopted(b,u,x,uctag(y,v_55),m)) ==> x = y is true.
RESULT event(SessionUser(expected,actual)) ==> expected = actual is true.
RESULT event(PasskeyHandle(u,h)) ==> u = h is true.
END *)}})

m4_ifdef({{VARIANT_malicious_prfupgrade_reach}}, {{(* EXPECTPV
RESULT not (event(AliceUc(a,x)) && attacker_p1(x)) is false.
RESULT not (event(ClientUpgraded(aid[!1 = alice],u,x)) && event(AliceUc(aid[!1 = alice],x))) is false.
RESULT not (event(ClientUpgraded(bidF0[!2 = v_55,!1 = alice],u,x)) && event(AliceUc(aid[!1 = alice],x))) is false.
RESULT not (event(ServerPrfUpgraded(u,id,pr,cd_6,pk)) && event(SignedInCred(bidF[!2 = v_55,!1 = alice],u,id,x,PRF1)) && event(AliceUc(aid[!1 = alice],x))) is false.
RESULT not (event(ServerPrfUpgraded(u,id,sig_pk(kdf(ID1,kpR,rsec(r_11,u))),cd_6,pk)) && event(RecoveryWords(bidR[!2 = k_27,!1 = alice],r_11,x)) && event(Adopted(bidR[!2 = k_27,!1 = alice],u,x,t,PRF1)) && event(AliceUc(aid[!1 = alice],x))) is false.
RESULT event(Adopted(b,u,x,uctag(y,v_55),m)) ==> x = y is true.
RESULT event(SessionUser(expected,actual)) ==> expected = actual is true.
RESULT event(PasskeyHandle(u,h)) ==> u = h is true.
END *)}})

m4_ifdef({{VARIANT_malicious_prfupgrade_keeppasskey}}, {{(* EXPECTPV
RESULT not (event(AliceUc(a,x)) && attacker_p1(x)) is false.
RESULT not (event(ServerPrfUpgraded(u,id,pr,cd_6,sig_pk(kdf(ID1,kpU,x)))) && event(AliceUc(a,x)) && attacker_p1(x)) is true.
RESULT not (event(ServerPrfUpgraded(u,id,pr,cd_6,pk)) && event(SignedInCred(b,u,id,x,m)) && attacker_p1(x)) is false.
RESULT not (event(ServerPrfUpgraded(u,id,pr,cd_6,pk)) && event(SignedInCred(bidF[!2 = v_55,!1 = v_56],u,id,x,PRF0))) is false.
RESULT not (event(ServerPrfUpgraded(u,id,sig_pk(kdf(ID1,kpR,rsec(r_11,u))),cd_6,pk)) && event(RecoveryWords(b,r_11,x)) && event(Adopted(b,u,x,t,m)) && attacker_p1(x)) is true.
RESULT not (event(ServerPrfUpgraded(u,id,sig_pk(kdf(ID1,kpR,rsec(r_11,u))),cd_6,pk)) && event(RecoveryWords(bidR[!2 = k_27,!1 = a],r_11,x)) && event(Adopted(bidR[!2 = k_27,!1 = a],u,x,t,PRF0))) is true.
RESULT not (event(ServerPrfUpgraded(u,id,pr,cd_6,sig_pk(kdf(ID1,kpU,y)))) && event(Adopted(b,u,x,uctag(y,v_55),m)) && attacker_p1(x)) is true.
RESULT not (event(ServerPrfUpgraded(u,id,pr,cd_6,sig_pk(kdf(ID1,kpU,y)))) && event(Adopted(b,u,x,rctag(y,s),m)) && attacker_p1(x)) is true.
RESULT not (event(ServerPrfUpgraded(u,id,pr,cd_6,pk)) && event(SessionStarted(aid[!1 = v_55],u,x)) && attacker_p1(x)) is true.
RESULT not (event(ServerPrfUpgraded(u,id,pr,cd_6,pk)) && event(Adopted(bidF[!2 = v_55,!1 = v_56],u,x,NOTAG,m)) && attacker_p1(x)) is false.
RESULT not (event(ServerPrfUpgraded(u,id,pr,cd_6,pk)) && event(Adopted(bidR[!2 = v_55,!1 = v_56],u,x,NOTAG,m)) && attacker_p1(x)) is false.
RESULT not (event(ServerPrfUpgraded(u,id,pr,cd_6,pk)) && event(HandleTagged(b,u,x)) && attacker_p1(x)) cannot be proved.
RESULT event(Adopted(b,u,x,uctag(y,v_55),m)) ==> x = y is true.
RESULT event(SessionUser(expected,actual)) ==> expected = actual is true.
RESULT event(PasskeyHandle(u,h)) ==> u = h is true.
END *)}})

m4_ifdef({{VARIANT_malicious_prfupgrade_keepwords}}, {{(* EXPECTPV
RESULT not (event(AliceUc(a,x)) && attacker_p1(x)) is false.
RESULT not (event(ServerPrfUpgraded(u,id,pr,cd_6,sig_pk(kdf(ID1,kpU,x)))) && event(AliceUc(a,x)) && attacker_p1(x)) is true.
RESULT not (event(ServerPrfUpgraded(u,id,pr,cd_6,pk)) && event(SignedInCred(b,u,id,x,m)) && attacker_p1(x)) is true.
RESULT not (event(ServerPrfUpgraded(u,id,pr,cd_6,pk)) && event(SignedInCred(bidF[!2 = v_55,!1 = v_56],u,id,x,PRF0))) is true.
RESULT not (event(ServerPrfUpgraded(u,id,sig_pk(kdf(ID1,kpR,rsec(r_10,u))),cd_6,pk)) && event(RecoveryWords(b,r_10,x)) && event(Adopted(b,u,x,t,m)) && attacker_p1(x)) is false.
RESULT not (event(ServerPrfUpgraded(u,id,sig_pk(kdf(ID1,kpR,rsec(r_10,u))),cd_6,pk)) && event(RecoveryWords(bidR[!2 = k_27,!1 = a],r_10,x)) && event(Adopted(bidR[!2 = k_27,!1 = a],u,x,t,PRF0))) is false.
RESULT not (event(ServerPrfUpgraded(u,id,pr,cd_6,sig_pk(kdf(ID1,kpU,y)))) && event(Adopted(b,u,x,uctag(y,v_55),m)) && attacker_p1(x)) is true.
RESULT not (event(ServerPrfUpgraded(u,id,pr,cd_6,sig_pk(kdf(ID1,kpU,y)))) && event(Adopted(b,u,x,rctag(y,s),m)) && attacker_p1(x)) is true.
RESULT not (event(ServerPrfUpgraded(u,id,pr,cd_6,pk)) && event(SessionStarted(aid[!1 = v_55],u,x)) && attacker_p1(x)) is true.
RESULT not (event(ServerPrfUpgraded(u,id,pr,cd_6,pk)) && event(Adopted(bidF[!2 = v_55,!1 = v_56],u,x,NOTAG,m)) && attacker_p1(x)) is false.
RESULT not (event(ServerPrfUpgraded(u,id,pr,cd_6,pk)) && event(Adopted(bidR[!2 = v_55,!1 = v_56],u,x,NOTAG,m)) && attacker_p1(x)) is false.
RESULT not (event(ServerPrfUpgraded(u,id,pr,cd_6,pk)) && event(HandleTagged(b,u,x)) && attacker_p1(x)) is false.
RESULT event(Adopted(b,u,x,uctag(y,v_55),m)) ==> x = y is true.
RESULT event(SessionUser(expected,actual)) ==> expected = actual is true.
RESULT event(PasskeyHandle(u,h)) ==> u = h is true.
END *)}})

m4_ifdef({{VARIANT_malicious_prfupgrade_keepkms}}, {{(* EXPECTPV
RESULT not (event(AliceUc(a,x)) && attacker_p1(x)) is false.
RESULT not (event(ServerPrfUpgraded(u,id,pr,cd_6,sig_pk(kdf(ID1,kpU,x)))) && event(AliceUc(a,x)) && attacker_p1(x)) is false.
RESULT event(Adopted(b,u,x,uctag(y,v_55),m)) ==> x = y is true.
RESULT event(SessionUser(expected,actual)) ==> expected = actual is true.
RESULT event(PasskeyHandle(u,h)) ==> u = h is true.
END *)}})

m4_ifdef({{VARIANT_malicious_prfupgrade_nomodecheck}}, {{(* EXPECTPV
RESULT not (event(AliceUc(a,x)) && attacker_p1(x)) is false.
RESULT not (event(ServerPrfUpgraded(u,id,pr,cd_6,sig_pk(kdf(ID1,kpU,x)))) && event(AliceUc(a,x)) && attacker_p1(x)) is true.
RESULT not (event(ServerPrfUpgraded(u,id,pr,cd_6,pk)) && event(SignedInCred(b,u,id,x,m)) && attacker_p1(x)) is true.
RESULT not (event(ServerPrfUpgraded(u,id,pr,cd_6,pk)) && event(SignedInCred(bidF[!2 = v_55,!1 = v_56],u,id,x,PRF0))) is true.
RESULT not (event(ServerPrfUpgraded(u,id,sig_pk(kdf(ID1,kpR,rsec(r_11,u))),cd_6,pk)) && event(RecoveryWords(b,r_11,x)) && event(Adopted(b,u,x,t,m)) && attacker_p1(x)) is true.
RESULT not (event(ServerPrfUpgraded(u,id,sig_pk(kdf(ID1,kpR,rsec(r_11,u))),cd_6,pk)) && event(RecoveryWords(bidR[!2 = k_27,!1 = a],r_11,x)) && event(Adopted(bidR[!2 = k_27,!1 = a],u,x,t,PRF0))) is false.
RESULT not (event(ServerPrfUpgraded(u,id,pr,cd_6,sig_pk(kdf(ID1,kpU,y)))) && event(Adopted(b,u,x,uctag(y,v_55),m)) && attacker_p1(x)) is true.
RESULT not (event(ServerPrfUpgraded(u,id,pr,cd_6,sig_pk(kdf(ID1,kpU,y)))) && event(Adopted(b,u,x,rctag(y,s),m)) && attacker_p1(x)) is true.
RESULT not (event(ServerPrfUpgraded(u,id,pr,cd_6,pk)) && event(SessionStarted(aid[!1 = v_55],u,x)) && attacker_p1(x)) is true.
RESULT not (event(ServerPrfUpgraded(u,id,pr,cd_6,pk)) && event(Adopted(bidF[!2 = v_55,!1 = v_56],u,x,NOTAG,m)) && attacker_p1(x)) is false.
RESULT not (event(ServerPrfUpgraded(u,id,pr,cd_6,pk)) && event(Adopted(bidR[!2 = v_55,!1 = v_56],u,x,NOTAG,m)) && attacker_p1(x)) is false.
RESULT not (event(ServerPrfUpgraded(u,id,pr,cd_6,pk)) && event(HandleTagged(b,u,x)) && attacker_p1(x)) is false.
RESULT event(Adopted(b,u,x,uctag(y,v_55),m)) ==> x = y is true.
RESULT event(SessionUser(expected,actual)) ==> expected = actual is true.
RESULT event(PasskeyHandle(u,h)) ==> u = h is true.
END *)}})

m4_ifdef({{VARIANT_malicious_prfupgrade_firstuse}}, {{(* EXPECTPV
RESULT not (event(AliceUc(a,x)) && attacker(x)) is false.
RESULT not event(ClientUpgraded(b,u,x)) is false.
RESULT event(Adopted(b,u,x,uctag(y,v_5),m)) ==> x = y is true.
RESULT event(SessionUser(expected,actual)) ==> expected = actual is true.
RESULT event(PasskeyHandle(u,h)) ==> u = h is true.
END *)}})

m4_ifdef({{VARIANT_malicious_prfupgrade_firstuse_nouicheck}}, {{(* EXPECTPV
RESULT not (event(AliceUc(a,x)) && attacker(x)) is false.
RESULT not event(ClientUpgraded(b,u,x)) is false.
RESULT event(Adopted(b,u,x,uctag(y,v_5),m)) ==> x = y is true.
RESULT event(SessionUser(expected,actual)) ==> expected = actual is false.
RESULT event(PasskeyHandle(u,h)) ==> u = h is true.
END *)}})

m4_ifdef({{VARIANT_recovery_noprf_prfupgrade_net}}, {{(* EXPECTPV
RESULT event(ServerRecover3(u,n_3,sig_pk(kdf(ID1,kpU,x)))) && event(ServerUc(au,aid_5,apk,x)) && event(AliceCredCreated(au,aid_5,apk)) ==> event(ClientRecoverIntent(u,n_3)) is true.
RESULT event(ServerConfirm(u,ch_15,sig_pk(kdf(ID1,kpU,x)))) && event(ServerUc(au,aid_5,apk,x)) && event(AliceCredCreated(au,aid_5,apk)) ==> event(ClientConfirm(u,ch_15)) is true.
RESULT event(ServerReplaced(u,pk,sig_pk(kdf(ID1,kpU,x)))) && event(ServerUc(au,aid_5,apk,x)) && event(AliceCredCreated(au,aid_5,apk)) ==> event(ClientReplace(u,pk)) is true.
RESULT event(ServerCredAdded(u,id,pk,sig_pk(kdf(ID1,kpU,x)))) && event(ServerUc(au,aid_5,apk,x)) && event(AliceCredCreated(au,aid_5,apk)) ==> event(AliceCredCreated(u,id,pk)) is true.
RESULT not (event(ServerUc(u,id,pk,x)) && event(AliceCredCreated(u,id,pk)) && attacker(x)) is true.
RESULT not (event(AliceUc(a,x)) && attacker(x)) is true.
RESULT not attacker(ur[!1 = v_27]) is true.
RESULT not attacker(ur2[!2 = v_27,!1 = v_28]) is true.
RESULT not attacker(urU[!2 = v_27,!1 = v_28]) is true.
RESULT event(ServerPrfUpgraded(u,id,pr,cd,sig_pk(kdf(ID1,kpU,x)))) && event(ServerUc(au,aid_5,apk,x)) && event(AliceCredCreated(au,aid_5,apk)) ==> event(ClientUpgrade(b,u,id,pr,ch_15)) is true.
RESULT event(ServerPrfUpgraded(u,id,sig_pk(kdf(ID1,kpR,rsec(ur[!1 = ia],v_27))),cd,pk)) ==> event(ClientUpgrade(b,u,id,sig_pk(kdf(ID1,kpR,rsec(ur[!1 = ia],v_27))),ch_15)) is true.
RESULT event(ServerPrfUpgraded(u,id,sig_pk(kdf(ID1,kpR,rsec(ur2[!2 = ik,!1 = ia],v_27))),cd,pk)) ==> event(ClientUpgrade(b,u,id,sig_pk(kdf(ID1,kpR,rsec(ur2[!2 = ik,!1 = ia],v_27))),ch_15)) is true.
RESULT event(ServerPrfUpgraded(u,id,sig_pk(kdf(ID1,kpR,rsec(urU[!2 = ik,!1 = ia],v_27))),cd,pk)) ==> event(ClientUpgrade(b,u,id,sig_pk(kdf(ID1,kpR,rsec(urU[!2 = ik,!1 = ia],v_27))),ch_15)) is true.
END *)}})

m4_ifdef({{VARIANT_recovery_noprf_prfupgrade_session}}, {{(* EXPECTPV
RESULT event(ServerRecover3(u,n_3,sig_pk(kdf(ID1,kpU,x)))) && event(ServerUc(au,aid_5,apk,x)) && event(AliceCredCreated(au,aid_5,apk)) ==> event(ClientRecoverIntent(u,n_3)) is true.
RESULT event(ServerConfirm(u,ch_15,sig_pk(kdf(ID1,kpU,x)))) && event(ServerUc(au,aid_5,apk,x)) && event(AliceCredCreated(au,aid_5,apk)) ==> event(ClientConfirm(u,ch_15)) is true.
RESULT event(ServerReplaced(u,pk,sig_pk(kdf(ID1,kpU,x)))) && event(ServerUc(au,aid_5,apk,x)) && event(AliceCredCreated(au,aid_5,apk)) ==> event(ClientReplace(u,pk)) is true.
RESULT event(ServerCredAdded(u,id,pk,sig_pk(kdf(ID1,kpU,x)))) && event(ServerUc(au,aid_5,apk,x)) && event(AliceCredCreated(au,aid_5,apk)) ==> event(AliceCredCreated(u,id,pk)) is true.
RESULT not (event(ServerUc(u,id,pk,x)) && event(AliceCredCreated(u,id,pk)) && attacker(x)) is true.
RESULT not (event(AliceUc(a,x)) && attacker(x)) is true.
RESULT not attacker(ur[!1 = v_27]) is true.
RESULT not attacker(ur2[!2 = v_27,!1 = v_28]) is true.
RESULT not attacker(urU[!2 = v_27,!1 = v_28]) is true.
RESULT event(ServerPrfUpgraded(u,id,pr,cd,sig_pk(kdf(ID1,kpU,x)))) && event(ServerUc(au,aid_5,apk,x)) && event(AliceCredCreated(au,aid_5,apk)) ==> event(ClientUpgrade(b,u,id,pr,ch_15)) is true.
RESULT event(ServerPrfUpgraded(u,id,sig_pk(kdf(ID1,kpR,rsec(ur[!1 = ia],v_27))),cd,pk)) ==> event(ClientUpgrade(b,u,id,sig_pk(kdf(ID1,kpR,rsec(ur[!1 = ia],v_27))),ch_15)) is true.
RESULT event(ServerPrfUpgraded(u,id,sig_pk(kdf(ID1,kpR,rsec(ur2[!2 = ik,!1 = ia],v_27))),cd,pk)) ==> event(ClientUpgrade(b,u,id,sig_pk(kdf(ID1,kpR,rsec(ur2[!2 = ik,!1 = ia],v_27))),ch_15)) is true.
RESULT event(ServerPrfUpgraded(u,id,sig_pk(kdf(ID1,kpR,rsec(urU[!2 = ik,!1 = ia],v_27))),cd,pk)) ==> event(ClientUpgrade(b,u,id,sig_pk(kdf(ID1,kpR,rsec(urU[!2 = ik,!1 = ia],v_27))),ch_15)) is true.
END *)}})

m4_ifdef({{VARIANT_recovery_noprf_prfupgrade_reach}}, {{(* EXPECTPV
RESULT not (event(ServerReplaced(user,recoveryPk,pkU_17)) && event(ClientReplace(user,recoveryPk))) is false.
RESULT not (event(ServerRecover3(user,nonce,pkU_17)) && event(ClientRecoverIntent(user,nonce))) is false.
RESULT not (event(ServerConfirm(user,chal_1,pkU_17)) && event(ClientConfirm(user,chal_1))) is false.
RESULT not (event(ServerRecovered(user,credId_10,pkU_17)) && event(AliceCredCreated(user,credId_10,credPk_9))) is false.
RESULT not (event(ClientRecovered(aid[!1 = alice],user,x)) && event(AliceUc(aid[!1 = alice],x))) is false.
RESULT not (event(ClientUpgraded(aid[!1 = alice],user,x)) && event(AliceUc(aid[!1 = alice],x))) is false.
RESULT not (event(ServerPrfUpgraded(u,id,sig_pk(kdf(ID1,kpR,rsec(r_5,u))),cd,pk)) && event(RecoveryWords(aid[!1 = alice],r_5,x)) && event(Adopted(aid[!1 = alice],u,x,rctag(x,rsec(r_5,u)),PRF1)) && event(AliceUc(aid[!1 = alice],x))) is false.
END *)}})

m4_ifdef({{VARIANT_recovery_noprf_prfupgrade_cookieuc}}, {{(* EXPECTPV
RESULT event(ServerRecover3(u,n_3,pkU_17)) && event(AliceUi(u)) ==> event(ClientRecoverIntent(u,n_3)) is false.
RESULT event(ServerConfirm(u,ch_15,pkU_17)) && event(AliceUi(u)) ==> event(ClientConfirm(u,ch_15)) is false.
RESULT event(ServerReplaced(u,pk,pkU_17)) && event(AliceUi(u)) ==> event(ClientReplace(u,pk)) is false.
RESULT event(ServerCredAdded(u,id,pk,pkU_17)) && event(AliceUi(u)) ==> event(AliceCredCreated(u,id,pk)) is false.
RESULT not (event(ServerUc(u,id,pk,x)) && event(AliceCredCreated(u,id,pk)) && attacker(x)) is false.
RESULT not (event(AliceUc(a,x)) && attacker(x)) is false.
RESULT not attacker(ur[!1 = v_27]) is true.
RESULT not attacker(ur2[!2 = v_27,!1 = v_28]) is true.
RESULT not attacker(urU[!2 = v_27,!1 = v_28]) is true.
RESULT event(ServerPrfUpgraded(u,id,sig_pk(kdf(ID1,kpR,rsec(ur[!1 = ia],v_27))),cd,pk)) ==> event(ClientUpgrade(b,u,id,sig_pk(kdf(ID1,kpR,rsec(ur[!1 = ia],v_27))),ch_15)) is true.
RESULT event(ServerPrfUpgraded(u,id,sig_pk(kdf(ID1,kpR,rsec(ur2[!2 = ik,!1 = ia],v_27))),cd,pk)) ==> event(ClientUpgrade(b,u,id,sig_pk(kdf(ID1,kpR,rsec(ur2[!2 = ik,!1 = ia],v_27))),ch_15)) is true.
RESULT event(ServerPrfUpgraded(u,id,sig_pk(kdf(ID1,kpR,rsec(urU[!2 = ik,!1 = ia],v_27))),cd,pk)) ==> event(ClientUpgrade(b,u,id,sig_pk(kdf(ID1,kpR,rsec(urU[!2 = ik,!1 = ia],v_27))),ch_15)) is true.
END *)}})

m4_ifdef({{VARIANT_recovery_noprf_prfupgrade_cookieuc_norecproof}}, {{(* EXPECTPV
RESULT event(ServerRecover3(u,n_3,pkU_17)) && event(AliceUi(u)) ==> event(ClientRecoverIntent(u,n_3)) is false.
RESULT event(ServerConfirm(u,ch_15,pkU_17)) && event(AliceUi(u)) ==> event(ClientConfirm(u,ch_15)) is false.
RESULT event(ServerReplaced(u,pk,pkU_17)) && event(AliceUi(u)) ==> event(ClientReplace(u,pk)) is false.
RESULT event(ServerCredAdded(u,id,pk,pkU_17)) && event(AliceUi(u)) ==> event(AliceCredCreated(u,id,pk)) is false.
RESULT not (event(ServerUc(u,id,pk,x)) && event(AliceCredCreated(u,id,pk)) && attacker(x)) is false.
RESULT not (event(AliceUc(a,x)) && attacker(x)) is false.
RESULT not attacker(ur[!1 = v_27]) is true.
RESULT not attacker(ur2[!2 = v_27,!1 = v_28]) is true.
RESULT not attacker(urU[!2 = v_27,!1 = v_28]) is true.
RESULT event(ServerPrfUpgraded(u,id,sig_pk(kdf(ID1,kpR,rsec(ur[!1 = ia],v_27))),cd,pk)) ==> event(ClientUpgrade(b,u,id,sig_pk(kdf(ID1,kpR,rsec(ur[!1 = ia],v_27))),ch_15)) is false.
RESULT event(ServerPrfUpgraded(u,id,sig_pk(kdf(ID1,kpR,rsec(ur2[!2 = ik,!1 = ia],v_27))),cd,pk)) ==> event(ClientUpgrade(b,u,id,sig_pk(kdf(ID1,kpR,rsec(ur2[!2 = ik,!1 = ia],v_27))),ch_15)) cannot be proved.
RESULT event(ServerPrfUpgraded(u,id,sig_pk(kdf(ID1,kpR,rsec(urU[!2 = ik,!1 = ia],v_27))),cd,pk)) ==> event(ClientUpgrade(b,u,id,sig_pk(kdf(ID1,kpR,rsec(urU[!2 = ik,!1 = ia],v_27))),ch_15)) cannot be proved.
END *)}})

m4_ifdef({{VARIANT_recovery_noprf_prfupgrade_log}}, {{(* EXPECTPV
RESULT not (event(Accepted(c[],REGVER,ui_32)) && event(AliceUi(ui_32))) is true.
RESULT not (event(Accepted(c[],REPLACE,ui_32)) && event(AliceUi(ui_32))) is true.
RESULT not (event(Accepted(c[],REC3,ui_32)) && event(AliceUi(ui_32))) is true.
RESULT not (event(Accepted(c[],CONFIRM,ui_32)) && event(AliceUi(ui_32))) is true.
RESULT not (event(Accepted(c[],RECVER,ui_32)) && event(AliceUi(ui_32))) is true.
RESULT not (event(Accepted(c[],UPGVER,ui_32)) && event(AliceUi(ui_32))) is true.
RESULT event(ServerRecover3(u,n_3,pkU_17)) && event(AliceUi(u)) ==> event(ClientRecoverIntent(u,n_3)) is true.
RESULT event(ServerConfirm(u,ch_15,pkU_17)) && event(AliceUi(u)) ==> event(ClientConfirm(u,ch_15)) is true.
RESULT event(ServerReplaced(u,pk,pkU_17)) && event(AliceUi(u)) ==> event(ClientReplace(u,pk)) is true.
RESULT event(ServerCredAdded(u,id,pk,pkU_17)) && event(AliceUi(u)) ==> event(AliceCredCreated(u,id,pk)) is true.
RESULT not (event(ServerUc(u,id,pk,x)) && event(AliceCredCreated(u,id,pk)) && attacker(x)) is true.
RESULT not (event(AliceUc(a,x)) && attacker(x)) is true.
RESULT not attacker(ur[!1 = v_27]) is true.
RESULT not attacker(ur2[!2 = v_27,!1 = v_28]) is true.
RESULT not attacker(urU[!2 = v_27,!1 = v_28]) is true.
RESULT event(ServerPrfUpgraded(u,id,pr,cd,pk)) && event(AliceUi(u)) ==> event(ClientUpgrade(b,u,id,pr,ch_15)) is true.
RESULT event(ServerPrfUpgraded(u,id,sig_pk(kdf(ID1,kpR,rsec(ur[!1 = ia],v_27))),cd,pk)) ==> event(ClientUpgrade(b,u,id,sig_pk(kdf(ID1,kpR,rsec(ur[!1 = ia],v_27))),ch_15)) is true.
RESULT event(ServerPrfUpgraded(u,id,sig_pk(kdf(ID1,kpR,rsec(ur2[!2 = ik,!1 = ia],v_27))),cd,pk)) ==> event(ClientUpgrade(b,u,id,sig_pk(kdf(ID1,kpR,rsec(ur2[!2 = ik,!1 = ia],v_27))),ch_15)) is true.
RESULT event(ServerPrfUpgraded(u,id,sig_pk(kdf(ID1,kpR,rsec(urU[!2 = ik,!1 = ia],v_27))),cd,pk)) ==> event(ClientUpgrade(b,u,id,sig_pk(kdf(ID1,kpR,rsec(urU[!2 = ik,!1 = ia],v_27))),ch_15)) is true.
END *)}})

m4_ifdef({{VARIANT_recovery_noprf_prfupgrade_log_noupgchal}}, {{(* EXPECTPV
RESULT not (event(Accepted(c[],REGVER,ui_32)) && event(AliceUi(ui_32))) is true.
RESULT not (event(Accepted(c[],REPLACE,ui_32)) && event(AliceUi(ui_32))) is true.
RESULT not (event(Accepted(c[],REC3,ui_32)) && event(AliceUi(ui_32))) is true.
RESULT not (event(Accepted(c[],CONFIRM,ui_32)) && event(AliceUi(ui_32))) is true.
RESULT not (event(Accepted(c[],RECVER,ui_32)) && event(AliceUi(ui_32))) is true.
RESULT not (event(Accepted(c[],UPGVER,ui_32)) && event(AliceUi(ui_32))) is false.
RESULT event(ServerRecover3(u,n_3,pkU_17)) && event(AliceUi(u)) ==> event(ClientRecoverIntent(u,n_3)) is true.
RESULT event(ServerConfirm(u,ch_15,pkU_17)) && event(AliceUi(u)) ==> event(ClientConfirm(u,ch_15)) is true.
RESULT event(ServerReplaced(u,pk,pkU_17)) && event(AliceUi(u)) ==> event(ClientReplace(u,pk)) is true.
RESULT event(ServerCredAdded(u,id,pk,pkU_17)) && event(AliceUi(u)) ==> event(AliceCredCreated(u,id,pk)) is true.
RESULT not (event(ServerUc(u,id,pk,x)) && event(AliceCredCreated(u,id,pk)) && attacker(x)) is true.
RESULT not (event(AliceUc(a,x)) && attacker(x)) is true.
RESULT not attacker(ur[!1 = v_27]) is true.
RESULT not attacker(ur2[!2 = v_27,!1 = v_28]) is true.
RESULT not attacker(urU[!2 = v_27,!1 = v_28]) is true.
RESULT event(ServerPrfUpgraded(u,id,pr,cd,pk)) && event(AliceUi(u)) ==> event(ClientUpgrade(b,u,id,pr,ch_15)) is true.
RESULT event(ServerPrfUpgraded(u,id,sig_pk(kdf(ID1,kpR,rsec(ur[!1 = ia],v_27))),cd,pk)) ==> event(ClientUpgrade(b,u,id,sig_pk(kdf(ID1,kpR,rsec(ur[!1 = ia],v_27))),ch_15)) is true.
RESULT event(ServerPrfUpgraded(u,id,sig_pk(kdf(ID1,kpR,rsec(ur2[!2 = ik,!1 = ia],v_27))),cd,pk)) ==> event(ClientUpgrade(b,u,id,sig_pk(kdf(ID1,kpR,rsec(ur2[!2 = ik,!1 = ia],v_27))),ch_15)) is true.
RESULT event(ServerPrfUpgraded(u,id,sig_pk(kdf(ID1,kpR,rsec(urU[!2 = ik,!1 = ia],v_27))),cd,pk)) ==> event(ClientUpgrade(b,u,id,sig_pk(kdf(ID1,kpR,rsec(urU[!2 = ik,!1 = ia],v_27))),ch_15)) is true.
END *)}})
