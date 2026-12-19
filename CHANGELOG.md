# CHANGELOG.md

## 8.0.9 (TBD)

#### Changes

#### Security

- ensure cached values are cleared after specific errors [thanks to NovaCraft Studio (@z121245017-ai)]
- browser memory scrubbing after failed loop decryption [thanks to NovaCraft Studio (@z121245017-ai)]
- updated packages

## 8.0.8 (2026-12-14)

#### Changes

- prevent bypass of the 5 passkey limit with oversized passkeys
- ensure the web app and server agree on whether a deleted passkey is the last one (which deletes the account)
- work around a [chromium bug](https://issues.chromium.org/issues/574627778) that can prematurely garbage-collect file streams

#### Security

- closed narrow server race where an in-flight account recovery could complete after recovery words were replaced or another recovery ran [thanks to The one (@startebessa12000-blip)]
- added a check in the web app that pinned values do not exist for new account creation [thanks to NovaCraft Studio (@z121245017-ai)]
- closed other narrow server race conditions [found by Claude Code (@claude)]
- clear more secrets from browser memory sooner [thanks to NovaCraft Studio (@z121245017-ai)]
- removed pre-8.0.0 recovery proof fallback, enforcing domain separation between account recovery and word-replacement proofs
- updated packages

## 8.0.7 (2026-12-02)

#### Changes

- removed duplicate decoding of url params causing some text to be mangled [thanks to Aakash (@aaka3h)]

#### Security

- closed narrow server race conditions that could leave an extra passkey or incorrect recovery words (found by Claude Code (@claude) TLA+ models)
- filled gaps in client-side checks of pinned and expected account values [thanks to NovaCraft Studio (@z121245017-ai)]
- cleared browser memory of lingering passwords after multi-loop decryption [thanks to Aakash (@aaka3h)]
- updated packages

## 8.0.6 (2026-11-24)

#### Changes

- new recovery word patterns have 27 words to connect them to a user credential

#### Security

- new passkeys and recovery words now carry a check value so a dishonest server cannot send an alternative user credential
- browsers now confirm the user id and passkey id the server returns at sign-in, registration, and recovery
- added TLA+ formal models of server state
- updated packages

## 8.0.5 (2026-11-06)

#### Changes

- expanded protocol documentation with proof variables and request authorization stanzas
- decryption errors now distinguish wrong password, modified data, and forged data
- added a clear indication of user name mismatch to the delete passkey dialog

#### Security

- added ProVerif formal models of the account and encryption protocols
- bound passkey registration, add, and recovery challenges to the account's keys
- browsers now prove possession of every key they register
- detect added outer encryption loops even with a stolen user credential
- closed a race allowing session creation during passkey deletion [thanks to Leonardo Oliveira (@L30N4RDO-D)]
- updated packages

## 8.0.4 (2026-10-24)

#### Changes

- limited maximum number of passkeys to 5
- improved libsodium and libcrux build isolation and repeatability
- navigate old recovery link users to recovery words creation page

#### Security

- extended secrets web app clearing to wasm heap and stack memory
- fixed password dialog and file download data lingering in memory after use
- dummy auth/options now returns >1 credential ~5% of the time [thanks to Rajat Shukla (@rajat4722)]
- updated packages

## 8.0.3 (2026-10-05)

#### Changes

- improved usability of in-place edit control
- updated to modern angular patterns (signals, onpush, zoneless, router input binding)
- removed zone.js, making the initial download ~5% smaller
- recovery words pasted with extra spaces, line breaks, or caps are now accepted
- no longer accept encryption settings from url params [thanks to Rajat Shukla (@rajat4722)]

#### Security

- detect recovery key changes partway through account recovery [thanks to Blake Prins (@prins1bap-ui)]
- fixed password scoring race conditions in strength meter
- updated packages

## 8.0.2 (2026-09-27)

#### Changes

- improved accessibility of the main page
- passkeys abandoned during creation are now signaled as unknown to help password managers clean up
- failed password breach checks now display a message [thanks to Rajat Shukla (@rajat4722)]
- moved webauthn signal api calls to avoid possible race conditions and incorrect passkey updates [thanks to Blake Prins (@prins1bap-ui)]
- corrected userId encoding for webauthn signal api calls [thanks to @pierreneuville]
- changed server authentication to use consistent reads to fix rare sign-in failures

#### Security

- made the post-quantum libcrux wasm module build reproducible and verifiable against its source [thanks to Rajat Shukla (@rajat4722) and Claude Code (@claude)]
- updated packages

## 8.0.1 (2026-09-15)

#### Changes

- upgraded key libraries: angular 22, typescript 6, nx 23, zxcvbn-ts 4, simplewebauthn 14
- added passkey synchronization via the webauthn signal api (which many password managers do not yet implement)
- added EdDSA and post-quantum ML-DSA algorithm support for passkeys

## 8.0.0 (2026-09-12)

#### Changes

- sign-in dialog now reports when the previous sign out failed [thanks to Blake Prins (@prins1bap-ui)]
- changed initial focus on the credentials panel to prevent accidental passkey creation
- improved test coverage for master key provider, proofs, and nonce uniqueness

#### Security

- [protocol version 8 released](https://quickcrypt.org/help/protocol8)
  - key commitment added to AD and verified before decryption to achieve full key commitment across all cipher modes [thanks to Rajat Shukla (@rajat4722)]
  - length prefixes added to key derivation inputs to enforce unambiguous encoding
  - improved domain isolation by adding context-specific inputs to block key derivation
  - password hints padded to a 16-byte modulus before encryption to obscure hint length
  - added domain separation between "replace" and "recover" recovery proof signatures
- added adversarial key commitment test using a GF(2^128) solver [thanks to Claude Code (@claude)]
- added detection and error reporting of stripped encryption loops
- added detection and error reporting of data appended after an empty final block [thanks to Ben (@benthepythondev00)]
- disabled browser text assistance features on sensitive input fields [thanks to Prashikshit Saini (@PrashikshitSaini) and Damir (@Evelynkaz)]
- enforced output file permissions during cli --force overwrite [thanks to @EpochLiu]
- cli --force overwrite no longer follows symlinks [thanks to Claude Code (@claude)]
- various small cli improvements including better cleanup after an error or interruption
- updated packages

## 7.5.2 (2026-09-10)

#### Security

- send only approved webauthn fields to the server, excluding PRF and other extensions [thanks to David (@pythonyx135793)]
- updated packages

## 7.5.1 (2026-09-01)

#### Changes

- even more graceful handling of server errors during recovery words change [thanks to Rajat Shukla (@rajat4722)]
- extended string sanitization to strip invisible codepoints [thanks to Rajat Shukla (@rajat4722)]

#### Security

- added allowlist to prevent cli debug output from showing sensitive data [thanks to Rajat Shukla (@rajat4722)]
- updated packages

## 7.5.0 (2026-08-20)

#### Features

- added recovery word pattern validation page
- allow re-printing of emergency recovery sheet from pattern validation page

#### Changes

- more graceful handling of server errors during recovery words pattern change
- confirm all recovery word pattern changes with recovery key hash (recoveryKeyId)
- check for pwned passwords at completion rather than as typed, when enabled
- known breached passwords are rejected, when check is enabled
- fixed cli incorrectly detecting piped binary input and empty piped input
- added permalinks to faqs

#### Security

- locked down github action dependencies
- added notice to migrate from v4 encrypted multi-block data to current protocol version
- removed superseded /recover2 server API
- cli security improvements [thanks to Rajat Shukla (@rajat4722)]
- cli --outfile no longer overwrites without --force
- updated packages

## 7.4.0 (2026-08-13)

#### Features

- added a printable emergency recovery sheet when recovery words are created

#### Changes

- recovery confirms the caller has the correct user credential before removing passkeys, preventing account lockout
- replacing recovery words require a signature proving possession of the new recovery secret
- removing the last passkey (and the user identity) requires reauthentication
- enforced a maximum size for PRF encrypted user credentials to prevent DoS
- updated protocol notation for recovery flow and recovery word change
- fixed silent truncation of large decrypt output in the cli

#### Security

- refuse to run known PRF accounts as no-PRF from web client for known accounts
- confirm decrypted user credentials from web client for known accounts
- prevent unauthenticated callers from erasing a tracked replay-nonce
- fixed various smaller security and robustness issues found by Claude Code
- updated packages

## 7.3.0 (2026-07-23)

#### Features

- added passkey PRF support and UI to encourage its use (migration coming next release)
- with PRF passkeys, user credentials are created and encrypted locally, establishing zero-knowledge with servers

#### Changes

- extended upstream [nid-webauthn-emulator](https://github.com/Nikkei/nid-webauthn-emulator) to support PRF
- switched internal e2e and unit passkey tests from `Chrome CDP` to `nid-webauthn-emulator`

#### Security

- enabled enforcement of "proof of userCred" now that clients have updated
- added more adversarial server tests
- several minor security improvements found by Claude Code
- updated packages

## 7.2.0 (2026-06-26)

#### Changes

- added nonce to prevent "proof of userCred" replay for state changing API calls
- changed account recovery to client-side ML-DSA based proof rather than a shared secret

#### Security

- updated packages

## 7.1.0 (2026-06-08)

#### Changes

- added [libcrux](https://github.com/cryspen/libcrux) for post-quantum algorithms
- added a new "proof of userCred" check based on ML-DSA for authenticated API calls
- GET session endpoint no longer returns userCred now that tabs relay encrypted credentials

#### Security

- stricter SVG filtering before protocol docs injection

## 7.0.0 (2026-05-30)

#### Features

- user information refreshed across browser tabs and windows in the same profile
- session state refreshed across browser tabs and windows in the same profile
- [interactive cipher flow diagrams](https://quickcrypt.org/help/flow)

#### Changes

- improved unit test coverage and e2e playwright coverage in several areas
- more performance optimizations for web app load time and first render
- automatically generated test vectors (internal, but so helpful)

#### Security

- [protocol version 7 released](https://quickcrypt.org/help/protocol7)
  - improved domain isolation by adding context-specific input to key derivations
  - initialization vector no longer shared between hint and block0
  - new non-password based key derivation for encrypting data at rest
- browser app keeps userCred in memory only during cryptographic operations
- browser sessionstore used to persist encrypted userCred
- versioned cross tab relay of encrypted userCred to prevent excess re-authentication
- server binds and verifies requesting origin in jwt cookies
- server no longer returns userCred from GET /v1/session for updated clients
- updated packages

## 6.1.7 (2026-04-21)

#### Changes

- added source map to web production deployment for improved auditing
- show a warning icon when clear or cipher text is copied from url [thanks to CapsenR]
- performance optimizations for web app load time and first render

#### Security

- server-side authentication hardening fixes found using Claude Code
- switched to node crypto.timingSafeEqual for constant time comparisons [thanks to CapsenR]
- fix for local session remaining valid after PK deletion [thanks to Rajat Shukla (@rajat4722)]
- updated packages

## 6.1.6 (2026-04-11)

#### Changes

- load sign-in dialog rather than welcome page when when valid user is known

#### Security

- moved auth/options userId into request body [thanks to Rajat Shukla (@rajat4722)]
- clear potentially sensitive persisted settings upon forgetting current user
- updated packages

## 6.1.5 (2026-03-19)

#### Changes

- fixed loss of authentication after retrieving recovery words and command-line usercred
- many improvements to command-line tool, piping works much better
- rounded various controls to fit web UI theme better
- source code moved to a monorepo structure using nx and pnpm for web, server, cli, and libs

#### Security

- updated packages, fixing dependabot detected vulnerabilities

## 6.1.4 (2026-03-08)

#### Changes

- fixed cli password prompt error [thanks to Rajat Shukla (@rajat4722)]

#### Security

- changed recover2 to post values in request body and return generic errors [thanks to Rajat Shukla (@rajat4722)]
- updated packages, fixing dependabot detected vulnerabilities

## 6.1.3 (2026-02-21)

#### Changes

- better looking welcome page with help from claude code

#### Security

- updated packages, fixing dependabot detected CVEs

## 6.1.2 (2026-02-08)

#### Security

- updated packages, fixing dependabot detected CVE

## 6.1.1 (2025-12-20)

#### Changes

- ignore case when checking hint and password Levenshtein distance
- fixed rare incorrect error when unpacking additional data

## 6.1.0 (2025-12-04)

#### Security

- updated packages, fixing Angular template compiler CVE

#### Changes

- added password quality checks using Levenshtein distance to detect and warn against:
  - password reuse between loops
  - hints that are similar to passwords
- reduced max loops to six
- adopted simplified server API

## 6.0.0 (2025-11-13)

#### Security

- [protocol version 6 released] (https://quickcrypt.org/help/protocol6)
  - replaced WebCrypto HKDF-SHA512 with libsodium BLAKE2b-512 KDF
  - use KDF to generate block number specific encryption keys for all blocks after the first
  - moved block flags from header to additional data to be incluced in AEAD ciphers
- store optional client-side password and hint cache as TypedArray to allow overwrite
- purge more sensitive variables from JavaScript memory sooner
- [Quick Crypt bug bounty program](https://www.openbugbounty.org/bugbounty/schickb/) is live and offering rewards
- added MTA-STS and WKD OpenPGP support for domain email (thanks to: [Vaibhav jain](https://www.linkedin.com/in/vaibhav-jain-aa5680254/))

#### Changes

- fixed read buffer size bug causing read stalls and missing term blocks (functional only issue)
- improved site docs to stress the importance of keeping recovery words private
- added more testing of block order manipulation detection
- package updates

## 5.2.3 (2025-10-31)

#### Security

- updated packages, fixing Angular SSR and node-tar CVEs
- added csrf tokens at the suggestion of vibe buddy Jules (atop existing SameSite=Strict cookies)

#### Changes

-fixed text coloring of password strengths

- switch to refactored server API
- added more testing, in particular of the server API, including fuzzing
- made unit tests headless using playwright over karma
- significant trial-and-error updates to AGENTS.md to enable AI coding agents

## 5.2.2 (2025-09-27)

#### Security

- replaced outdated angular-password-strength-meter with custom component

#### Features

- minimum password strength can now be adjusted on the password entry dialog

#### Changes

- password entry dialog layout improvements
- removed password strength meter on decryption password dialog
- updated to angular@20

## 5.2.1 (2025-09-14)

#### Changes

- updated API calls to match server changes
- more playwright e2e tests
- package updates

## 5.2.0 (2025-09-02)

#### Security

- earlier and more explicit overwriting of variables containing sensitive data

#### Changes

- added playwright e2e testing (and addressed minor issues discovered during testing)
- added versioning to server API path
- improved handling of identity changes across browser tabs

## 5.1.1 (2025-08-02)

#### Changes

- fixed reminder toggle state management

## 5.1.0 (2025-08-01)

#### Security

- switched to bip39 word patterns for account recovery (removing the need to store user credentials)
- switched to httponly JWT cookies for sessions (reducing transport of user credentials)
- require reauthentication to retrieve sensitive information like recovery words
- sign out affects all open Quick Crypt browser tabs and windows

#### Changes

- sessions now work across browser tabs and windows
- reduced inactivity logout to 1.5 hours and max elapsed time logout to 3 hours
- improved default input focus on a few pages

## 5.0.1 (2025-07-29)

#### Changes

- compatibility changes to prepare for 5.1.0 release

## 5.0.0 (2025-06-22)

#### Security

- prevent block reordering or deletion in large clear text encryption
- replaced WebCrypto getRandomValues function with libsodium randombytes_buf
- increased min PBKDF2-HMAC-SHA512 iterations to 420,000 (max remains 4,294,000,000)
- removed option to retrieve random data from https://random.org

#### Changes

- [protocol version 5 released] (https://quickcrypt.org/help/protocol5)
- various other doc updates
- improved enchiper and decipher state tracking
- added a template for inspecting cipherdata files using [Hex Fiend](https://hexfiend.com/) on macOS
- package updates

## 4.2.2 (2025-06-10)

#### Changes

- decrypt links now work through login redirects
- improved layout of encryption options
- small corrections to protocol description
- other small doc updates
- package updates

## 4.2.1 (2025-01-12)

#### Security

- automatically close password dialog when inactive

#### Changes

- fixed top nav button highlight problem
- fixed some bubble help positioning issues (still not great)
- improved password dialog resizing on small screens
- various small material 3 layout fixes
- minor doc updates
- package updates

## 4.2.0 (2024-12-31)

#### Changes

- updated to angular 19 and material 3
- changed styling to align with material 3
- updated other packages

## 4.1.0 (2024-11-24)

#### Features

- added the ability to set a different cipher mode for each encryption loop
- added a stand-alone command-line tool that can decrypt, encrypt, and show info

#### Changes

- updated simplewebauthn to v11 in web app (and server)
- various documentation improvements

## 4.0.0 (2024-11-10)

#### Features

- added support for encryption and decrytion of files (even big files)
- [protocol version 4 released] (https://quickcrypt.org/help/protocol4)

#### Changes

- improved display and content of error messages
- added documentation on cipher date binary structure
- internally changed to [Streams API](https://developer.mozilla.org/en-US/docs/Web/API/Streams_API) to improve perf and simplify logic
- updated various javascript packages
- added test cases

#### Security

- moved loop encryption parameters into cipherdata so they cannot be manipulated post encryption
- replaced SubtleCrypto HMAC algorithm with BLAKE2b keyed hash from libsodium

## 1.1.0 (2024-10-05)

#### Changes

- hide option to encrypt in loops in preperation for version 4

## 1.0.0 (2024-01-28)

#### Features

- initial release
