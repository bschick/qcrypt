# API Documentation v1

This document provides documentation for the passkey-based authentication server API v1.

## Registration Endpoints

### POST /v1/reg/options

- **Method:** `POST`
- **Path:** `/v1/reg/options`
- **Headers:** 'x-amz-content-sha256': SHA-256 Hex string digest of request body
- **Authorization:** Not required
- **Description:** Start registration of a new user and returns registration options for creating a passkey.
- **Request Body:** A JSON object with `userName` and `userCredPubKey` keys. Example: `{"userName": "New User", "userCredPubKey": "base64key"}`. User name must be greater than 5 and less than 32 characters and may not contain HTML tags. `userCredPubKey` is the ML-DSA-65 public key derived from the user credential the client generated for the new account. `/v1/reg/verify` must carry a proof made with that user credential.
- **Read consistency:** Not applicable. Options are built for the user this call creates.
- **Responses:**
  - `200 OK`: A SimpleWebAuthn/server [`PublicKeyCredentialCreationOptionsJSON`](#publickeycredentialcreationoptionsjson) JSON object.
  - `400 Bad Request`: The body is not valid JSON.
  - `401 Unauthorized`: Returned for every other failure.

### POST /v1/reg/verify

- **Method:** `POST`
- **Path:** `/v1/reg/verify`
- **Headers:** 'x-amz-content-sha256': SHA-256 Hex string digest of request body, and 'x-challenge-proof': a [user credential proof](#proofs) in challenge form, made with the user credential whose public key was sent to `/v1/reg/options`
- **Authorization:** Not required
- **Description:** Verifies a registration response from a client, creating a new user and passkey. Response contains a `csrf` token that must be sent in the `x-csrf-token` header for authorized requests.
- **Request Body:** A [`RegVerify`](#regverify) object created by the client from the previous POST to `/v1/reg/options`: the SimpleWebAuthn/client `RegistrationResponseJSON` response, `userId`, `challenge`, `recoveryPubKey`, `recoveryTimestamp`, `recoverySignature`, and either the plaintext `userCred` or the client-encrypted credential fields `passkeyUserCredEnc` and `recoveryUserCredEnc`.
- **Read consistency:** Consistent.
- **Responses:**
  - `200 OK`: A [`LoginUserInfo`](#loginuserinfo) JSON object including `csrf` and session cookie.
  - `400 Bad Request`: The body is not valid JSON.
  - `401 Unauthorized`: Returned for every other failure.

## Authentication Endpoints

### POST /v1/auth/options

- **Method:** `POST`
- **Path:** `/v1/auth/options`
- **Authorization:** Not required
- **Description:** Retrieves authentication options for a user. If a `userId` is sent in the request body, the response will include a list of allowed credentials for that user only.
- **Request Body:** (optional) A JSON object with the `userId` of a user whose allowed credentials should be returned. Example: `{"userId": "base64id"}`.
- **Read consistency:** Eventually consistent. `allowCredentials` may omit a passkey added moments earlier or list one just deleted.
- **Responses:**
  - `200 OK`: A SimpleWebAuthn/server [`PublicKeyCredentialRequestOptionsJSON`](#publickeycredentialrequestoptionsjson) JSON object.
  - `400 Bad Request`: The body is not valid JSON.
  - `401 Unauthorized`: Returned for every other failure.

### POST /v1/auth/verify

- **Method:** `POST`
- **Path:** `/v1/auth/verify`
- **Headers:** 'x-amz-content-sha256': SHA-256 Hex string digest of request body
- **Authorization:** Not required
- **Description:** Verifies an authentication response from a client and establishes a new user session. Response contains a `csrf` token that must be sent in a `x-csrf-token` header for authorized requests.
- **Request Body:** The SimpleWebAuthn/client `AuthenticationResponseJSON` JSON object response & `challenge` created by client from previous POST to `/v1/auth/options`.
- **Read consistency:** Consistent.
- **Responses:**
  - `200 OK`: A [`LoginUserInfo`](#loginuserinfo) JSON object including `csrf` and session cookie.
  - `400 Bad Request`: The body is not valid JSON.
  - `401 Unauthorized`: Returned for every other failure.

## Passkey Endpoints

### GET /v1/passkeys/options

- **Method:** `GET`
- **Path:** `/v1/passkeys/options`
- **Authorization:** Required (cookie, x-csrf-token, and x-nonce-proof)
- **Description:** Returns registration options for adding a new passkey to the currently authenticated user.
- **Read consistency:** `excludeCredentials` is consistent. The `user` fields are eventually consistent.
- **Responses:**
  - `200 OK`: A SimpleWebAuthn/server [`PublicKeyCredentialCreationOptionsJSON`](#publickeycredentialcreationoptionsjson) JSON object.
  - `400 Bad Request`: The user already has the maximum allowed passkeys (currently 5).
  - `401 Unauthorized`: The request is not authorized.

### POST /v1/passkeys/verify

- **Method:** `POST`
- **Path:** `/v1/passkeys/verify`
- **Headers:** 'x-amz-content-sha256': SHA-256 Hex string digest of request body
- **Authorization:** Required (cookie, x-csrf-token, and x-challenge-proof, a [user credential proof](#proofs) in challenge form over the challenge from `/v1/passkeys/options`)
- **Description:** Verifies a registration response from a client and adds a new passkey to the currently authenticated user.
- **Request Body:** An [`AddVerify`](#addverify) object created by the client from the previous GET to `/v1/passkeys/options`: the SimpleWebAuthn/client `RegistrationResponseJSON` response, `challenge`, and the client-encrypted credential field `passkeyUserCredEnc`.
- **Read consistency:** `authenticators` is consistent and includes the new passkey. The other `UserInfo` fields are eventually consistent.
- **Responses:**
  - `200 OK`: A [`LoginUserInfo`](#loginuserinfo) JSON object.
  - `400 Bad Request`: The request body or challenge is invalid, or the user already has the maximum allowed passkeys (currently 5).
  - `401 Unauthorized`: The registration response failed verification, or the challenge expired.
  - `409 Conflict`: Another request locked the account record. Retry from `GET /v1/passkeys/options`.

### PATCH /v1/passkeys/{credid}

- **Method:** `PATCH`
- **Path:** `/v1/passkeys/{credid}`
- **Headers:** 'x-amz-content-sha256': SHA-256 Hex string digest of request body
- **Authorization:** Required (cookie, x-csrf-token, and x-nonce-proof)
- **Description:** Updates the description of the passkey specified by `credid` for the currently authenticated user.
- **Request Body:** A JSON object with a `description` key. Example: `{"description": "My Yubikey"}`. Passkey description must be greater than 5 and less than 43 characters and may not contain HTML tags.
- **Read consistency:** `authenticators` is consistent and includes the new description. The other `UserInfo` fields are eventually consistent.
- **Responses:**
  - `200 OK`: A [`UserInfo`](#userinfo) JSON object.
  - `400 Bad Request`: The request was malformed or the description is invalid.
  - `401 Unauthorized`: The request is not authorized.
  - `409 Conflict`: Another request locked the passkey record. Retry the request.

### DELETE /v1/passkeys/{credid}

- **Method:** `DELETE`
- **Path:** `/v1/passkeys/{credid}`
- **Authorization:** Required (cookie, x-csrf-token, and x-nonce-proof)
- **Description:** Deletes the passkey specified by `credid` for the currently authenticated user. When a user's last passkey is deleted, the entire user account is permanently deleted and cannot be recovered.
- **Read consistency:** `authenticators` is consistent and omits the deleted passkey. The other `UserInfo` fields are eventually consistent.
- **Responses:**
  - `200 OK`: A [`UserInfo`](#userinfo) JSON object. If this was the last passkey, the entire user account will be deleted and the response will indicate the user is not verified.
  - `400 Bad Request`: The credential ID is not valid.
  - `401 Unauthorized`: The request is not authorized.
  - `409 Conflict`: Another request locked the account record. Retry the request.

## User Endpoints

### GET /v1/user

- **Method:** `GET`
- **Path:** `/v1/user`
- **Authorization:** Required (cookie, x-csrf-token, and x-nonce-proof)
- **Description:** Retrieves information about the currently authenticated user.
- **Read consistency:** Eventually consistent.
- **Responses:**
  - `200 OK`: A [`UserInfo`](#userinfo) JSON object.
  - `400 Bad Request`: The request was malformed.
  - `401 Unauthorized`: The request is not authorized.

### PATCH /v1/user

- **Method:** `PATCH`
- **Path:** `/v1/user`
- **Headers:** 'x-amz-content-sha256': SHA-256 Hex string digest of request body
- **Authorization:** Required (cookie, x-csrf-token, and x-nonce-proof)
- **Description:** Updates the username of the currently authenticated user.
- **Request Body:** A JSON object with a `userName` key. Example: `{"userName": "Some Name"}`. User name must be greater than 5 and less than 32 characters and may not contain HTML tags.
- **Read consistency:** `userName` reflects this change. The other `UserInfo` fields, including `authenticators`, are eventually consistent.
- **Responses:**
  - `200 OK`: A [`UserInfo`](#userinfo) JSON object.
  - `400 Bad Request`: The request was malformed or the request body is invalid.
  - `401 Unauthorized`: The request is not authorized.
  - `409 Conflict`: Another request locked the account record. Retry the request.

## Recovery Endpoints

Recovery takes three calls. `/v1/recover3` verifies the account's recovery secret and returns the
user credential, `/v1/recover/confirm` verifies that a client has that credential and deletes the
account's passkeys, and `/v1/recover/verify` registers the replacement passkey and starts a
session. The first two calls end an existing session. Interleaved recover3 flows are not allowed.

### POST /v1/recover3

- **Method:** `POST`
- **Path:** `/v1/recover3`
- **Headers:** 'x-amz-content-sha256': SHA-256 Hex string digest of request body
- **Authorization:** Not required
- **Description:** Starts account recovery by verifying a signature created by the client, using a key derived from the account's recovery secret, over `userId` and a timestamp and nonce the client chooses. Returns the user credential previously encrypted under that secret, or the user credential itself for no-PRF accounts, along with the challenge for `/v1/recover/confirm`.
- **Request Body:** A [`Recover3`](#recover3) object.
- **Read consistency:** Consistent.
- **Responses:**
  - `200 OK`: A [`RecoverStart`](#recoverstart) JSON object.
  - `400 Bad Request`: The body is not valid JSON.
  - `401 Unauthorized`: Returned for every other failure.

### POST /v1/recover/confirm

- **Method:** `POST`
- **Path:** `/v1/recover/confirm`
- **Headers:** 'x-amz-content-sha256': SHA-256 Hex string digest of request body, and 'x-challenge-proof': a [user credential proof](#proofs) in challenge form over the challenge returned by `/v1/recover3`, made with the account's user credential
- **Authorization:** Not required
- **Description:** Confirms that a client has the expected user credential. On success the server deletes all existing passkeys for the account and returns registration options to create a new passkey.
- **Request Body:** A [`RecoverConfirm`](#recoverconfirm) object.
- **Read consistency:** Consistent.
- **Responses:**
  - `200 OK`: A SimpleWebAuthn/server [`PublicKeyCredentialCreationOptionsJSON`](#publickeycredentialcreationoptionsjson) JSON object.
  - `400 Bad Request`: The body is not valid JSON.
  - `401 Unauthorized`: Returned for every other failure.

### POST /v1/recover/verify

- **Method:** `POST`
- **Path:** `/v1/recover/verify`
- **Headers:** 'x-amz-content-sha256': SHA-256 Hex string digest of request body, and 'x-challenge-proof': a [user credential proof](#proofs) in challenge form, made with the account's user credential
- **Authorization:** Not required
- **Description:** Completes account recovery by verifying the registration of the new passkey created from the registration options returned by `/v1/recover/confirm`, and establishes a new session.
- **Request Body:** A [`RecoverVerify`](#recoververify) object: the SimpleWebAuthn/client `RegistrationResponseJSON` response, `userId`, `challenge`, and the client-encrypted credential field `passkeyUserCredEnc`.
- **Read consistency:** Consistent.
- **Responses:**
  - `200 OK`: A [`LoginUserInfo`](#loginuserinfo) JSON object including `csrf` and session cookie.
  - `400 Bad Request`: The body is not valid JSON.
  - `401 Unauthorized`: Returned for every other failure.

### PUT /v1/recover3/key

- **Method:** `PUT`
- **Path:** `/v1/recover3/key`
- **Headers:** 'x-amz-content-sha256': SHA-256 Hex string digest of request body
- **Authorization:** Required (cookie, x-csrf-token, and x-nonce-proof)
- **Description:** Replaces the account's recovery key with a new public key derived by the client app from new recovery words. The caller must also include a signature, created with the new keypair, over the authenticated `userId` and a timestamp and nonce it chooses. For PRF accounts, the user credential re-encrypted under the new recovery secret must also be supplied.
- **Request Body:** A [`Recover3Key`](#recover3key) object.
- **Read consistency:** `recoveryKeyId` reflects this change. The other `UserInfo` fields, including `authenticators`, are eventually consistent.
- **Responses:**
  - `200 OK`: A [`UserInfo`](#userinfo) JSON object.
  - `400 Bad Request`: The request body or recovery signature is invalid.
  - `401 Unauthorized`: The request is not authorized.
  - `409 Conflict`: Another request locked the account record. Retry the request.

### POST /v1/recover

- **Method:** `POST`
- **Path:** `/v1/recover`
- **Headers:** 'x-amz-content-sha256': SHA-256 Hex string digest of request body
- **Authorization:** Not required
- **Description:** DEPRECATED. Upgrade account and use `/v1/recover3` instead. Initiates the account recovery process for the user Id and user credential sent in the request body. This will delete all existing passkeys for the user and return registration options to create a new passkey. Accounts that have moved to recovery words are refused.
- **Request Body:** A JSON object with `userId` and `userCred` keys.
- **Read consistency:** `excludeCredentials` is consistent. The `user` fields are eventually consistent.
- **Responses:**
  - `200 OK`: A SimpleWebAuthn/server [`PublicKeyCredentialCreationOptionsJSON`](#publickeycredentialcreationoptionsjson) JSON object.
  - `400 Bad Request`: The body is not valid JSON.
  - `401 Unauthorized`: Returned for every other failure.

## Session Endpoints

### GET /v1/session

- **Method:** `GET`
- **Path:** `/v1/session`
- **Authorization:** Required (cookie and x-nonce-proof)
- **Description:** If a session exists and is valid, returns information for the currently authenticated user which includes a `csrf` token that must be sent in a `x-csrf-token` header for all other authorized requests.
- **Read consistency:** Eventually consistent.
- **Responses:**
  - `200 OK`: A [`LoginUserInfo`](#loginuserinfo) JSON object including `csrf` but not `userCred` or `passkeyUserCredEnc`.
  - `400 Bad Request`: The request was malformed.
  - `401 Unauthorized`: The request is not authorized.

### DELETE /v1/session

- **Method:** `DELETE`
- **Path:** `/v1/session`
- **Authorization:** Required (cookie, x-csrf-token, and x-nonce-proof)
- **Description:** Ends the current session and invalidates the session cookie and csrf token. Sessions will expire automatically, this endpoint is only needed to force early termination.
- **Read consistency:** Not applicable.
- **Responses:**
  - `200 OK`: A JSON object with a `message` key and a value of "done", along with an expired session cookie.
  - `400 Bad Request`: The request was malformed.
  - `401 Unauthorized`: The request is not authorized.
  - `409 Conflict`: Another request locked the account record. Retry the request.

## Request Data Models

These are the objects sent by the client in request bodies. Each `*Verify` object is a SimpleWebAuthn/client `RegistrationResponseJSON` object with the additional fields below. The client-encrypted credential fields hold a user credential the client generated and encrypted itself.

### RegVerify

Sent to `POST /v1/reg/verify` to create a new user and passkey.

- `userId` (string): The unique identifier for the user.
- `challenge` (string): A string that must be sent back to the server for verification.
- `recoveryPubKey` (string): The ML-DSA-65 public key derived from the client's recovery secret.
- `recoveryTimestamp` (string): Milliseconds since the epoch, as a decimal string, when `recoverySignature` was made.
- `recoverySignature` (string): A [recovery proof](#proofs) in challenge form, over `userId`, `recoveryTimestamp`, `challenge`, and the `userCredPubKey` sent to `/v1/reg/options`.
- `userCred` (string): The plaintext user credential. Sent for no-PRF accounts, and must derive the `userCredPubKey` sent to `/v1/reg/options`.
- `passkeyUserCredEnc` (string): The user credential encrypted under the new passkey's key. Sent for PRF accounts.
- `recoveryUserCredEnc` (string): The user credential encrypted under the recovery secret. Sent for PRF accounts.

A request carries either `userCred` or both encrypted fields, never both.

### RecoverVerify

Sent to `POST /v1/recover/verify` to complete account recovery.

- `userId` (string): The unique identifier for the user.
- `challenge` (string): A string that must be sent back to the server for verification.
- `passkeyUserCredEnc` (string): The user credential re-encrypted under the new passkey's key. Required for PRF accounts, rejected otherwise.

### AddVerify

Sent to `POST /v1/passkeys/verify` to add a passkey to the authenticated user.

- `challenge` (string): A string that must be sent back to the server for verification.
- `passkeyUserCredEnc` (string): The user credential re-encrypted under the new passkey's key. Required for PRF accounts, rejected otherwise.

### Recover3

Sent to `POST /v1/recover3` to start account recovery.

- `userId` (string): The unique identifier for the user.
- `timestamp` (string): Milliseconds since the epoch, as a decimal string, when the signature was made.
- `nonce` (string): A caller-chosen single-use value.
- `signature` (string): A [recovery proof](#proofs) in nonce form, over `userId`, `timestamp`, and `nonce`, made with the account's recovery secret.

### RecoverConfirm

Sent to `POST /v1/recover/confirm` to show the caller has the user credential.

- `userId` (string): The unique identifier for the user.
- `challenge` (string): The challenge returned by `/v1/recover3`.

### Recover3Key

Sent to `PUT /v1/recover3/key` to replace the account's recovery key.

- `recoveryPubKey` (string): The ML-DSA-65 public key derived from the new recovery secret.
- `timestamp` (string): Milliseconds since the epoch, as a decimal string, when the signature was made.
- `nonce` (string): A caller-chosen single-use value.
- `signature` (string): A [recovery proof](#proofs) in nonce form, over the authenticated `userId`, `timestamp`, and `nonce`, made with the new recovery secret.
- `userCredEnc` (string): The user credential encrypted under the new recovery secret. Required for PRF accounts, rejected otherwise.

## Response Data Models

These are the objects that are returned to the client in API responses.

### UserInfo

The `UserInfo` object contains public information about a user.

- `verified` (boolean): Whether the user has been verified.

The remaining fields are present when `verified` is true. A response with `verified` false carries
that field alone, which is what `DELETE /v1/passkeys/{credid}` returns once the last passkey is
removed and the account with it.

- `userId` (string): The unique identifier for the user.
- `userName` (string): The user's chosen name.
- `recoveryKeyId` (string, optional): A hash of the stored recovery public key, absent for an account still on the original recovery link. Client can use `recoveryKeyId` to confirm a match with the server held recovery key.
- `prf` (boolean): Whether the account generated and encrypts the user credential locally.
- `authenticators` (array of [`AuthenticatorInfo`](#authenticatorinfo) objects): A list of the user's authenticators.

### LoginUserInfo

The `LoginUserInfo` object extends the [`UserInfo`](#userinfo) object with additional information that is only returned after a successful login or registration verification.

- All fields from [`UserInfo`](#userinfo).
- `pkId` (string, optional): The ID of the public key credential used for the last login.
- `userCred` (string, optional): The plaintext user credential, returned only for no-PRF accounts.
- `passkeyUserCredEnc` (string, optional): The user credential encrypted under the last passkey, returned for PRF accounts.
- `csrf` (string, optional): A Cross-Site Request Forgery (CSRF) token that must be sent in a `x-csrf-token` header for authorized requests.

### RecoverStart

The `RecoverStart` object carries the account's user credential and the challenge for `/v1/recover/confirm`.

- `prf` (boolean): Whether the account generated and encrypts the user credential locally.
- `challenge` (string): A single-use value to be signed for `/v1/recover/confirm`.
- `userCredEnc` (string): The user credential encrypted under the recovery secret. Present for PRF accounts.
- `userCred` (string): The plaintext user credential. Present for no-PRF accounts.

### AuthenticatorInfo

The `AuthenticatorInfo` object contains public information about a user's authenticator.

- `credentialId` (string): The unique identifier for the credential.
- `description` (string): A user-provided description for the authenticator.
- `lightIcon` (string): A URL to a light theme icon for the authenticator.
- `darkIcon` (string): A URL to a dark theme icon for the authenticator.
- `name` (string): The name of the authenticator model.

### PublicKeyCredentialCreationOptionsJSON

The SimpleWebAuthn/server `PublicKeyCredentialCreationOptionsJSON` object contains the options needed to create a new passkey.

- `rp`: An object containing information about the Relying Party (your website).
- `user`: An object containing information about the user.
- `challenge`: A string that must be sent back to the server for verification.
- `pubKeyCredParams`: An array specifying the types of public key credentials to create.
- `timeout`: The time in milliseconds that the operation has to complete.
- `attestation`: The type of attestation to perform.
- `excludeCredentials`: An array of existing credentials to prevent re-registration.
- `authenticatorSelection`: An object specifying requirements for the authenticator.

### PublicKeyCredentialRequestOptionsJSON

The SimpleWebAuthn/server `PublicKeyCredentialRequestOptionsJSON` object contains the options needed to authenticate with a passkey.

- `challenge`: A string that must be sent back to the server for verification.
- `timeout`: The time in milliseconds that the operation has to complete.
- `rpId`: The ID of the Relying Party (your website).
- `allowCredentials`: An array of credentials that are allowed to be used for authentication.
- `userVerification`: The user verification requirement.

## Caching

Every response carries `Cache-Control: no-store` and `Pragma: no-cache`, so a client, proxy, or
browser back/forward navigation always reaches the server rather than a stored copy.

## Read Consistency

Each endpoint notes whether the data it returns comes from consistent or eventually consistent
database reads. A consistent read reflects every write that completed before it. An eventually
consistent read may miss a recent write, usually one from within the last second.

## Authorization

Endpoints that require authorization expect a `__Host-JWT` cookie, a `x-csrf-token` header, and a proof header to be sent with the request. The cookie and `csrf` token are issued by the `POST /v1/auth/verify` and `POST /v1/reg/verify` endpoints upon successful authentication. Once a session cookie is obtained, the `csrf` token is also returned by the `GET /v1/session` endpoint. The cookie contains a JSON Web Token (JWT) for authorization. The JWT is valid for a limited time or until `DELETE /v1/session` is called which returns a `__Host-JWT` cookie without a JWT, ending a session and invalidating the `csrf` token immediately. An existing session also ends with a new sign in or recovery.

Most authorized endpoints require a `x-nonce-proof` header, which carries a [user credential proof](#proofs) in nonce form, except `POST /v1/passkeys/verify`, which requires a `x-challenge-proof` header, which carries a [user credential proof](#proofs) in challenge form.

## Proofs

A proof is an ML-DSA-65 signature that shows the client holds the private key for a public key the server stores. Each kind of proof is signed under its own context string. Every timestamp is milliseconds since the epoch, as a decimal string, and must be within 2 minutes of the server's clock.

- **User credential proofs:** Made with the key derived from the user credential. The signature covers `userId`, the HTTP method, path, `timestamp`, a nonce or challenge, the SHA-256 digest of the request body, and the query string. There are two forms:
  - _Nonce form:_ Sent in the `x-nonce-proof` header as a comma-separated `signature,timestamp,nonce` value. The client chooses a new random `nonce` for each request. On requests that change state, a nonce is accepted only once within the timestamp window.
  - _Challenge form:_ Sent in the `x-challenge-proof` header as a comma-separated `signature,timestamp` value. In place of a nonce, it signs the `challenge` in the request body, which the server returned from the preceding call:
    - `POST /v1/reg/verify`: the challenge from `POST /v1/reg/options`
    - `POST /v1/recover/confirm`: the challenge from `POST /v1/recover3`
    - `POST /v1/recover/verify`: the challenge from `POST /v1/recover/confirm`
    - `POST /v1/passkeys/verify`: the challenge from `GET /v1/passkeys/options`

    It signs the `userId` in the request body, or for `POST /v1/passkeys/verify` the authenticated user's `userId`.

- **Recovery proofs:** Made with the key derived from the recovery secret, and sent in the request body. There are two forms:
  - _Nonce form:_ `POST /v1/recover3` and `PUT /v1/recover3/key` sign `userId`, `timestamp`, and a client-chosen `nonce`. A nonce is accepted only once within the timestamp window.
  - _Challenge form:_ `POST /v1/reg/verify` signs `userId`, a timestamp, the challenge returned by `POST /v1/reg/options`, and the `userCredPubKey` sent to `POST /v1/reg/options`, sending the timestamp in its `recoveryTimestamp` field and the signature in its `recoverySignature` field.

A request carries at most one proof header, of the form its endpoint requires. A request with any other proof header is rejected, with `400 Bad Request` from an authenticated endpoint and `401 Unauthorized` from the others.

For details, see the `apps/web/src/app/services/authenticator.service.ts` and `libs/api/src/lib/proof.ts` source files.
