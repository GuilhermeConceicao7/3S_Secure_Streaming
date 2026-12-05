# 3S+ – Secure Streaming Solution, Part II (WA2)

Guilherme (77310) · Tomás Piñeiro (77406)

MP4 streaming through a **Secure Proxy** and a **Secure Stream Server**, with an **Authentication Server (AS)**:
the Proxy authenticates the user at the AS, gets a signed token (JWT) and presents it in every handshake with the
Stream Server. Java 21, no frameworks.

```
AdminClient ──MGMT API──► AuthServer ◄──AUTH (password + key + certificate)──┐
                                                                              │ token (JWT, ES256)
browser ──HTTP──► ProxySocketServer ──[3S channel: ECDHE X25519 + TLS 1.3 AEAD suite]──► StreamServer ──► media/*.mp4
```

## Requirements
- JDK 21 (`java`, `javac`, `keytool`)
- the jars in `lib/` (already included): BouncyCastle (Argon2id), Nimbus JOSE+JWT (JWT), jcip-annotations
- for the tests: bash, curl, sha256sum (Linux, WSL or Git Bash)

## Build
```bash
scripts/build.sh                                        # Linux / WSL
powershell -ExecutionPolicy Bypass -File scripts/build.ps1   # Windows
```
The classpath is `out:lib/*` on Linux/WSL and `out;lib/*` on Windows (the examples below use `:`).

## Run (3 terminals, in this order, from the project root)
```bash
java -cp "out:lib/*" AuthServer config/authserver.properties
java -cp "out:lib/*" StreamServer 8081 media config/sservercrypto.config
java -cp "out:lib/*" ProxySocketServer 8080 localhost 8081 config/proxycrypto.config config/proxyauth.properties
```
The Proxy asks for alice's password (demo: `12345678`), then open **http://localhost:8080/**.

Demo user already registered (`authserver/users.db`): `alice@nova.pt`, username `alice`, attribute `dob=2001-03-04`,
key and certificate in `pki/alice.p12`.

## Tests and measurements
```bash
ALICE_PW='12345678' bash scripts/test-all.sh        # 53 automatic tests (suites, ranges, concurrency, attacks)
ALICE_PW='12345678' bash scripts/measure.sh media/2.mp4 11   # auth, handshake, throughput and overhead per suite
```

## Administration (MGMT API)
```bash
java -cp "out:lib/*" AdminClient register bob@nova.pt bob dob=2000-01-01     # asks for the password, creates keys/bob@nova.pt.key
java -cp "out:lib/*" AdminClient modify alice@nova.pt status=BLOCKED          # or ACTIVE, maxFails=N, password, newkey, cert=file.crt
java -cp "out:lib/*" AdminClient delete bob@nova.pt
```

## Configuration
| file | used by | what is in it |
|---|---|---|
| `config/authserver.properties` | AS | port, users file, AS keystore, ECIES key, admin public key, issuer, audiences, rate limit |
| `config/proxyauth.properties` | Proxy | AS address, AS ECIES public key, CA, user (email, username, attributes), user keystore, token validity |
| `config/proxycrypto.config` | Proxy | suites it proposes (by preference), key agreement, CA, expected server name |
| `config/sservercrypto.config` | Stream Server | suites it accepts (by preference), server keystore, server name, CA, trusted AS certificate |
| `config/admin.properties` | AdminClient | AS address, admin private key, AS certificate, CA, AS ECIES public key |
| `config/proxy-variants/*`, `config/sservercrypto-*.config` | tests | one suite only, unknown suite, server with no common suite, impostor server |

Changing the cipher suite = changing the config file (no recompilation). Supported suites:
`TLS_AES_128_GCM_SHA256`, `TLS_AES_256_GCM_SHA384`, `TLS_CHACHA20_POLY1305_SHA256`.

## PKI (demo)
`pki/` has a root CA and ECDSA P-256 certificates for `3S-AS`, `3S-StreamServer` and `alice@nova.pt`
(PKCS#12 keystores, password `changeit`; can be overridden with `SS_KEYSTORE_PW` / `USER_KEYSTORE_PW`).
To create a new PKI: `powershell -ExecutionPolicy Bypass -File scripts/gen-pki.ps1`, then update alice's key in the
AS with `AdminClient modify alice@nova.pt cert=pki/alice.crt`.

All keys, passwords and the CA's private key in this repository are **demo values only**.

## Code
| folder | contents |
|---|---|
| `authserver/` | AS: MGMT API, authentication protocol, user registry (Argon2id), rate limiter |
| `streamserver/` | Stream Server: handshake (token check, suite choice, ECDHE), encrypted blocks |
| `streamproxy/` | Proxy: HTTP side, handshake, decryption; `AuthClient` gets and renews the token |
| `common/` | messages, configs, AEAD channel, HKDF, ECIES, JWT, X.509 helpers, nonce cache |
| `tools/` | AdminClient, AuthTest and AttackProxy (attack tests), GenKeys |
| `scripts/` | build, PKI generation, tests, measurements |

The protocol design, the threat model and the measurements are described in the report.
