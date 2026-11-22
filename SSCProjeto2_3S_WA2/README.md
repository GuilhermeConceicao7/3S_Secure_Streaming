# 3S – Secure Streaming Solution (Work Assignment 1)

Secure Proxy + Secure Stream Server for MP4 streaming. Java 17+ (tested on 21). One dependency: BouncyCastle (`lib/bcprov-jdk18on-1.86.jar`, Argon2id and ECIES).
Built on the provided code: `StreamServer`, `ProxySocketServer`, `HttpUtil` (media streaming base) and `Utils`
(labs), with `Cipher.getInstance(ciphersuite)` as in the encryption labs.

```
browser --HTTP--> ProxySocketServer --[3S secure channel over TCP]--> StreamServer --> media/*.mp4
```

## Files
| file | what it does |
|---|---|
| `streamserver/StreamServer.java` | Secure Stream Server: handshake, then sends the file in encrypted blocks (Range supported) |
| `streamproxy/ProxySocketServer.java` | Secure Proxy: HTTP for the browser, handshake, decrypts blocks, prints the statistics |
| `streamproxy/HttpUtil.java` | the original HTTP line reader |
| `common/Config.java` | reads the XML config files (suites, key agreement, keys) |
| `common/Crypto.java` | encrypts/decrypts ONE message with the negotiated suite (AEAD or encrypt-then-MAC) |
| `common/Msg.java` | message format: header (version:release, type, size) + payload |
| `common/Utils.java` | `toHex` (labs) + sha256, hmac, key derivation (HKDF) |
| `tools/AttackProxy.java`, `tools/GenKeys.java` | man-in-the-middle for the security tests; server key generator |

## Build and run
The classpath separator is `;` on Windows and `:` on Linux/macOS.
```powershell
# Windows (PowerShell)
powershell -ExecutionPolicy Bypass -File scripts\build.ps1
java -cp "out;lib/*" StreamServer 8081 media config/sservercrypto.config                  # [port] [mediaDir] [config]
java -cp "out;lib/*" ProxySocketServer 8080 localhost 8081 config/proxycrypto.config      # [port] [serverHost] [serverPort] [config]
```
```sh
# Linux / macOS / WSL
scripts/build.sh
java -cp "out:lib/*" StreamServer 8081 media config/sservercrypto.config
java -cp "out:lib/*" ProxySocketServer 8080 <machine-A> 8081 config/proxycrypto.config
```
Open `http://localhost:8080/` (any MP4 in `media/`: `http://localhost:8080/video/<file>.mp4`).
After every session the proxy prints: encrypted blocks received, decrypted+forwarded blocks, media bytes vs original
size requested, bytes received from the server (overhead), handshake time and throughput
(throughput = media bytes / time between the first and the last block of the session, loopback excluded handshake).

## Configuration (nothing cryptographic is hard-coded)
`config/proxycrypto.config`: the ONE suite the proxy proposes + the server's public key (`<TrustedServer>`).
`config/sservercrypto.config`: the list of accepted suites + the server's private key (`<ServerIdentity>`) + `<BlockSize>`.
The files follow the format of the assignment (section 2.2.2): `<SymCipherSuite>` (`Algorithm`, `Mode`, `InitializationVector`
with `IV`/`IVSize`, `Padding`), `<MACsuite>` and `<ConfiguredKeys>` (`Keysize`, `MacKeySize`), plus our additions
(`KeyAgreement`, `TrustedServer`/`ServerIdentity`, `BlockSize`). Use `NULL` where a field does not apply.
Only the **sizes** are read from the file: the IV is never taken from it (a fresh random IV is generated for every message and
sent in front of the ciphertext, because reusing an IV breaks GCM, CTR and ChaCha20) and the keys come from the ECDHE exchange.

Supported suites (the server accepts every suite listed in its file; the proxy proposes the one in its file):

| config (`config/proxy-variants/`) | cipher / mode | padding | MAC | kind |
|---|---|---|---|---|
| `aes256-gcm` (default) | AES-256 / GCM | – | – | AEAD |
| `aes128-gcm` | AES-128 / GCM | – | – | AEAD (key-size variant) |
| `chacha20-poly1305` | ChaCha20-Poly1305 | – | – | AEAD, stream cipher |
| `aes256-cbc-hmac256` | AES-256 / CBC | PKCS5Padding | HMAC-SHA256 | cipher + separate MAC (encrypt-then-MAC) |
| `aes256-ctr-hmac512` | AES-256 / CTR | – | HMAC-SHA512 | block cipher as stream cipher + MAC |
| `chacha20-hmac256` | ChaCha20 (mode `NULL`) | – | HMAC-SHA256 | plain stream cipher + MAC |

Change suite by pointing the proxy to another file – no recompilation. `bad-aes-ecb` must be refused (the proxy refuses to load it,
and a server also answers a forged ECB proposal with an alert). New server key: `java -cp "out;lib/*" GenKeys` and paste the two snippets
(the keys in `config/` are demo keys for the assignment).
Suite string sent in the handshake: `ALG/MODE/PADDING/KEYBITS/MAC`, e.g. `AES/GCM/NoPadding/256/NULL`.

## Protocol (header = 1:1 | type | payload size, always plaintext)
1. **HELLO (1)** proxy→server: `SEQX | NP | suite | ECDHE(proxy)`
2. **ACCEPT (2)** server→proxy: `SEQX+1 | SRV | suite | ECDHE(server) | Ed25519 signature` – the signature covers H(HELLO) and the
   fields before it. The proxy checks it with the pinned server public key before using ECDHE(server): a man-in-the-middle
   cannot replace the ECDHE value, and an old ACCEPT cannot be replayed (the hash of our fresh HELLO is signed).
3. **REQUEST (3)** proxy→server, encrypted: `SEQX+2 | SHA256(SRV) | media | range`
4. **DATA (4)** server→proxy: `seq | Enc(block)` – first DATA = status/size/range, then the media blocks (seq +1 each)
5. **END (5)**: `seq | Enc(seq | "END" | random string)`. Any violation → **ALERT (255)**.

Keys: HKDF(ECDHE secret, salt = SHA256(HELLO‖ACCEPT)), one key set per direction. ECDHE keys are ephemeral → forward secrecy.
Header and sequence number are authenticated (AAD / MAC input) → tampering, replay, drop, reorder, truncation are detected.
Limits of Part I: only the server is authenticated (the user/proxy authentication is the Authentication Server of WA2);
ACCEPT is signed, not encrypted (it carries the ECDHE value); `range` is an extension so browsers can seek.

## Tests
```sh
scripts/test-all.sh [media/1.mp4]
```
48 checks: every suite (file identical), Range/416/404/path traversal, 8 parallel sessions, ECB config / unaccepted suite /
impostor server rejected, active attacks on the server→proxy direction (flip, drop, duplicate, swap, truncate, replay) with AES-GCM,
AES-CBC+HMAC, ChaCha20-Poly1305 and ChaCha20+HMAC, and on the proxy→server direction (modified HELLO, suite downgrade, forged ECB
proposal, modified REQUEST).

## Docker 
`docker compose up --build` → http://localhost:8080/ (configs and media are mounted, not inside the image).
