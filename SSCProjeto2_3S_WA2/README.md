# 3S+ – Secure Streaming Solution, Part II (Work Assignment 2)

Authentication Server + Secure Proxy + Secure Stream Server for MP4 streaming. Java 17+ (tested on 21).
Extends Work Assignment 1: the streaming channel is kept (ECDHE + HKDF + AEAD blocks with sequence numbers) and an
**Authentication Server (AS)** is added, whose signed token the Proxy will present to the Stream Server.

```
                      MGMT API (admin)            AUTH API (proxy)
AdminClient ──────────────► AuthServer ◄────────────────┐
                                                        │ token (JWT, ES256)
browser ──HTTP──► ProxySocketServer ──[3S channel: ECDHE + TLS 1.3 suites]──► StreamServer ──► media/*.mp4
```

Authentication model: inspired by **Kerberos v5 + PKINIT** (the AS issues a ticket = signed JWT for the Stream Server,
in a two-message exchange; requests and answers are signed with ECDSA).

## Status
| step | | state |
|---|---|---|
| 1 | ECDSA P-256 identity, TLS 1.3 cipher suites negotiated by list, HKDF with the suite hash | done |
| 2 | AS: persistent user registry (Argon2id) + MGMT API (register / modify / delete) + AdminClient | done |
| 3 | Authentication protocol Proxy ↔ AS (Claiming Credential → JWT token or error) | in progress |
| 4–5 | Proxy obtains the token; token + proxy signature in the streaming handshake | to do |
| 6 | X.509 certificate chains | to do |
| 7 | DoS limits, attack tests, measurements | to do |

## Dependencies (all in `lib/`, picked up by `-cp "out;lib/*"`)
| jar | what it is used for |
|---|---|
| `bcprov-jdk18on-1.86.jar` (BouncyCastle) | **Argon2id** password hashing in the AS (the JDK has no Argon2) |
| `nimbus-jose-jwt-10.9.jar` (Nimbus JOSE+JWT) | creating / parsing / verifying the **JWT tokens** (ES256) issued by the AS |
| `jcip-annotations-1.0-1.jar` | annotations (`@ThreadSafe`, `@Immutable`) referenced by Nimbus; only needed to compile without warnings |

Everything else (ECDSA, ECDH/X25519, AES-GCM, ChaCha20-Poly1305, HKDF, ECIES) uses only the JDK.

## Files
| file | what it does |
|---|---|
| `streamserver/StreamServer.java` | Secure Stream Server: handshake (chooses the suite), then sends the file in encrypted blocks (Range supported) |
| `streamproxy/ProxySocketServer.java` | Secure Proxy: HTTP for the browser, handshake (proposes its suites), decrypts blocks, prints the statistics |
| `streamproxy/HttpUtil.java` | the original HTTP line reader |
| `authserver/AuthServer.java` | Authentication Server: MGMT API (and, from step 3, the authentication protocol) |
| `authserver/AuthConfig.java` | reads `config/authserver.properties` (port, users file, AS keys, admin public key) |
| `authserver/UserRecord.java`, `UserStore.java` | one user record / the persistent registry `users.db` (atomic rewrite) |
| `authserver/PasswordHash.java` | Argon2id password verifiers (salt + parameters stored per user) |
| `common/Config.java` | reads the XML configs of proxy/server (TLS 1.3 suites, key agreement, server key) |
| `common/Crypto.java` | encrypts/decrypts ONE message with the negotiated AEAD suite |
| `common/Msg.java` | message format: header (version:release, type, size) + payload; all message types |
| `common/Utils.java` | `toHex` (labs), sha256, hmac, HKDF, length-prefixed fields |
| `common/Ecies.java` | ECIES: ephemeral ECDH P-256 + HKDF-SHA256 + AES-256-GCM (passwords sent to the AS) |
| `common/NonceCache.java` | anti-replay cache of nonces |
| `common/MgmtRequest.java`, `MgmtResult.java` | MGMT API messages (signed by the admin / signed by the AS) |
| `common/Jwt.java` | thin wrapper over Nimbus: ES256 only, token size limit |
| `tools/AdminClient.java` | administrator client of the MGMT API |
| `tools/GenKeys.java` | generates an EC P-256 key pair (Base64) |
| `tools/AttackProxy.java` | active man-in-the-middle for the security tests |

## Build and run
The classpath separator is `;` on Windows and `:` on Linux/macOS.
```powershell
# Windows (PowerShell), from this folder
powershell -ExecutionPolicy Bypass -File scripts\build.ps1

# 1. Authentication Server (port 8090)
java -cp "out;lib/*" AuthServer config/authserver.properties

# 2. register a user (asks for the password, min. 8 chars; writes the user's private key to keys/<email>.key)
java -cp "out;lib/*" AdminClient register alice@nova.pt alice "dob=2001-03-04|tel=912345678"
java -cp "out;lib/*" AdminClient modify alice@nova.pt maxFails=3            # or: status=ACTIVE|BLOCKED, password, newkey, attrs=..
java -cp "out;lib/*" AdminClient delete alice@nova.pt

# 3. streaming
java -cp "out;lib/*" StreamServer 8081 media config/sservercrypto.config              # [port] [mediaDir] [config]
java -cp "out;lib/*" ProxySocketServer 8080 localhost 8081 config/proxycrypto.config  # [port] [serverHost] [serverPort] [config]
```
```sh
# Linux / macOS / WSL
scripts/build.sh
java -cp "out:lib/*" AuthServer config/authserver.properties   # etc., same commands with ':'
```
In PowerShell the attributes must be quoted (`|` is a pipe). Open `http://localhost:8080/`
(any MP4 in `media/`: `http://localhost:8080/video/<file>.mp4`).
After every session the proxy prints: encrypted blocks received, decrypted+forwarded blocks, media bytes vs original
size requested, bytes received from the server (overhead), handshake time and throughput.

## Configuration
| file | contents |
|---|---|
| `config/proxycrypto.config` | suites the proxy proposes (by preference), key agreement, server's ECDSA **public** key |
| `config/sservercrypto.config` | suites the server accepts (by preference), key agreement, block size, server's ECDSA **private** key |
| `config/proxy-variants/*.config` | one suite each (`aes128-gcm`, `aes256-gcm`, `chacha20-poly1305`); `bad-unknown` must be refused |
| `config/sservercrypto-gcm256-only.config` / `-impostor.config` | test servers: only AES-256 / a key the proxy does not trust |
| `config/authserver.properties` | AS port, threads, users file, AS signing key, AS ECIES key, admin **public** key |
| `config/admin.properties` | AS address, admin **private** key, AS signing and ECIES **public** keys, folder for users' keys |

Cipher suites (TLS 1.3 names, AEAD only; the name fixes cipher, key size and the HKDF hash, as in RFC 8446):

| suite | cipher | key | HKDF |
|---|---|---|---|
| `TLS_AES_128_GCM_SHA256` | AES-GCM | 128 | HMAC-SHA256 |
| `TLS_AES_256_GCM_SHA384` | AES-GCM | 256 | HMAC-SHA384 |
| `TLS_CHACHA20_POLY1305_SHA256` | ChaCha20-Poly1305 | 256 | HMAC-SHA256 |

The configs choose **which** suites are allowed and in which order; the name → algorithms mapping follows the standard.
No session key is stored anywhere: they are derived per session (ECDHE + HKDF). New EC P-256 key pairs: `java -cp "out;lib/*" GenKeys`.
**All keys in `config/` are demo keys for the assignment** (a real deployment never keeps private keys in a repository;
step 6 moves them to password-protected PKCS#12 keystores).

## Protocols
### MGMT API (admin ↔ AS) – types 20–23
Request = `"3S-MGMT-v1" | type | timestamp | nonce(16) | email | username | attrs | maxFails | status | userPublicKey
| ECIES(AS enc key, password, aad = nonce)` + **ECDSA signature of the admin**.
The AS checks, in this order: timestamp (±60 s) → admin signature → nonce not seen before (cache of 2×60 s), then executes.
The answer `MGMT_RESULT` = `"3S-MGMT-RESULT-v1" | nonce | ok | message` + **ECDSA signature of the AS** (the admin checks both).
The user's ECDSA key pair is generated by `AdminClient`; only the public key is sent to the AS.
Security failures get a generic answer ("request rejected"); the reason is only logged by the AS.

### Authentication protocol (Proxy ↔ AS) – types 10–12 (step 3, in progress)
1. **Claiming Credential**: email, username, attributes, nonce, ECIES(password), validity (30–150 s), user public key,
   ECDSA signature of the user → the AS checks the registry, signature, Argon2id password, nonce, validity; failures count
   towards the account's threshold (then BLOCKED).
2. **Authentication-Proof Credential**: JWT signed by the AS (ES256) with `iss`, `sub`, `aud` = Stream Server, `nbf`, `exp`,
   `jti`, `nonce` = SHA256(Nc), `cnf` = user public key; or a signed error.

### Streaming channel (Proxy ↔ Stream Server) – header = 1:1 | type | payload size, always plaintext
1. **HELLO (1)** proxy→server: `SEQX | NP | n | n × suite | ECDHE(proxy)` (X25519)
2. **ACCEPT (2)** server→proxy: `SEQX+1 | SRV | chosen suite | ECDHE(server) | ECDSA P-256 signature` over
   `"3S server signature" | SHA256(HELLO) | fields` – checked by the proxy with the server's public key: no man-in-the-middle,
   no downgrade (the signed hash covers the proposed list), no replay of an old ACCEPT. No common suite → ALERT.
3. **REQUEST (3)** proxy→server, encrypted: `SEQX+2 | SHA256(SRV) | media | range` (key confirmation)
4. **DATA (4)** / **END (5)** server→proxy: `seq | IV | AEAD(block)`, AAD = header + seq. Any violation → **ALERT (255)**.

Keys: HKDF with the suite's hash (ECDHE secret, salt = SHA256(HELLO‖ACCEPT)), one key per direction (`enc c2s`, `enc s2c`);
ephemeral ECDHE keys → forward secrecy. (Steps 4–5 add the AS token and the proxy's signature to HELLO.)

## Tests
```sh
scripts/test-all.sh [media/1.mp4]       # needs bash, curl, sha256sum (WSL / Git Bash on Windows)
```
35 checks: every suite (file identical) and negotiation by server preference, Range/416/404/path traversal,
8 parallel sessions, unknown suite / no common suite / impostor server rejected, active attacks on the server→proxy
direction (flip, drop, duplicate, swap, truncate, replay) for the 3 suites, and on the proxy→server direction
(modified HELLO, suite downgrade, forged unknown suite, modified REQUEST).
MGMT API (manual): register / modify / delete; a request signed with a key that is not the admin's
(`AdminClient -c <config with another adminPrivateKey> ...`) is rejected. `java -cp "out;lib/*" TestJwt`: token valid / other key / modified payload / `alg:none` / garbage.

## Docker
`docker compose up --build` → http://localhost:8080/ (configs and media are mounted, not inside the image).
The AS is not in `docker-compose.yml` yet (step 8).
