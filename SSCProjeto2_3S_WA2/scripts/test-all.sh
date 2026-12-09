#!/bin/bash
# Automated validation: every cipher suite, suite negotiation, Range/seek, concurrency, rejected configs,
# active attacks on the streaming channel and attacks on the Authentication Server (replay, wrong key, lockout).
# Needs: bash, java, curl, sha256sum. Run from the project root after scripts/build.sh.   usage: scripts/test-all.sh [media-file]
cd "$(dirname "$0")/.."
MEDIA=${1:-media/1.mp4}; NAME=$(basename "$MEDIA"); MDIR=$(dirname "$MEDIA")
REF=$(sha256sum "$MEDIA" | cut -d' ' -f1); SIZE=$(stat -c %s "$MEDIA")
SRV=8081; PRX=8080; MITM=9081; AS=8090
PW=${ALICE_PW:?"set ALICE_PW with alice's password: ALICE_PW=... scripts/test-all.sh"}
PASS=0; FAIL=0
ok()  { echo "  PASS  $1"; PASS=$((PASS+1)); }
bad() { echo "  FAIL  $1"; FAIL=$((FAIL+1)); }
wait_port() { for i in $(seq 60); do (echo > /dev/tcp/localhost/$1) 2>/dev/null && return 0; sleep 0.1; done; return 1; }
wait_free() { for i in $(seq 60); do (echo > /dev/tcp/localhost/$1) 2>/dev/null || return 0; sleep 0.1; done; }
start_server() { java -cp "out:lib/*" StreamServer $SRV "$MDIR" "${1:-config/sservercrypto.config}" > /tmp/3s-server.log 2>&1 & wait_port $SRV; }
start_proxy()  { echo "$PW" | java -cp "out:lib/*" ProxySocketServer $PRX localhost "${2:-$SRV}" "$1" config/proxyauth.properties > /tmp/3s-proxy.log 2>&1 & wait_port $PRX; }
start_as()     { java -cp "out:lib/*" AuthServer config/authserver.properties > /tmp/3s-as.log 2>&1 & wait_port $AS; }
stop_proxy()   { pkill -f '[P]roxySocketServer'; wait_free $PRX; }
stop_server()  { pkill -f '[S]treamServer'; wait_free $SRV; }
stop_mitm()    { pkill -f '[A]ttackProxy'; wait_free $MITM; }
stop_as()      { pkill -f '[A]uthServer'; wait_free $AS; }
trap 'stop_proxy; stop_server; stop_mitm; stop_as' EXIT
start_as
get() { curl -s -m ${T:-20} "$@" | sha256sum | cut -d' ' -f1; }

echo "== 1. Every cipher suite (only the config file changes, no recompilation)"
start_server
for f in config/proxy-variants/*.config; do
  n=$(basename $f .config); [ $n = bad-unknown ] && continue
  start_proxy $f
  [ "$(get localhost:$PRX/video/$NAME)" = "$REF" ] && ok "$n: full file identical" || bad "$n"
  stop_proxy
done

# negotiation: the proxy proposes the 3 suites, the server picks the first one of ITS list (TLS_AES_256_GCM_SHA384)
start_proxy config/proxycrypto.config
[ "$(get localhost:$PRX/video/$NAME)" = "$REF" ] && grep -q "TLS_AES_256_GCM_SHA384" /tmp/3s-server.log \
  && ok "negotiation: 3 suites proposed, server chose its preferred one (TLS_AES_256_GCM_SHA384)" || bad "negotiation by server preference"

echo "== 2. HTTP Range requests (seeking) and error statuses"
[ "$(get -r 1000-5999 localhost:$PRX/video/$NAME)" = "$(tail -c +1001 $MEDIA | head -c 5000 | sha256sum | cut -d' ' -f1)" ] && ok "bytes=1000-5999" || bad "bytes=1000-5999"
[ "$(get -r -777 localhost:$PRX/video/$NAME)" = "$(tail -c 777 $MEDIA | sha256sum | cut -d' ' -f1)" ] && ok "suffix range bytes=-777" || bad "suffix range"
c=$(curl -s -m 10 -o /dev/null -w '%{http_code}' -r $((SIZE+10))- localhost:$PRX/video/$NAME); [ "$c" = 416 ] && ok "unsatisfiable range -> 416" || bad "416 (got $c)"
c=$(curl -s -m 10 -o /dev/null -w '%{http_code}' localhost:$PRX/video/nope.mp4); [ "$c" = 404 ] && ok "unknown media -> 404" || bad "404 (got $c)"
c=$(curl -s -m 10 -o /dev/null -w '%{http_code}' --path-as-is 'localhost:'$PRX'/video/..%2F..%2Fetc%2Fpasswd'); [ "$c" = 404 ] && ok "path traversal blocked" || bad "traversal (got $c)"

echo "== 3. Concurrent sessions"
rm -f /tmp/3s-conc-*; pids=""
for i in 1 2 3 4 5 6 7 8; do (get localhost:$PRX/video/$NAME > /tmp/3s-conc-$i) & pids="$pids $!"; done; wait $pids
n=$(cat /tmp/3s-conc-* | grep -c "^$REF$"); [ "$n" = 8 ] && ok "8 parallel sessions all identical" || bad "concurrency ($n/8)"
stop_proxy

echo "== 4. Negotiation and authentication failures"
java -cp "out:lib/*" ProxySocketServer $PRX localhost $SRV config/proxy-variants/bad-unknown.config > /tmp/3s-proxy.log 2>&1
grep -q "unsupported cipher suite" /tmp/3s-proxy.log && ok "unknown / insecure suite name (TLS_AES_128_ECB_SHA256) refused when the config is loaded" || bad "unknown suite not refused"
stop_proxy; stop_server
start_server config/sservercrypto-gcm256-only.config
start_proxy config/proxy-variants/chacha20-poly1305.config
c=$(curl -s -m 10 -o /dev/null -w '%{http_code}' localhost:$PRX/video/$NAME)
[ "$c" = 502 ] && grep -q "no common cipher suite" /tmp/3s-server.log && ok "no common suite -> alert (type 255), no stream" || bad "no common suite ($c)"
stop_proxy; stop_server
start_server config/sservercrypto-impostor.config
start_proxy config/proxycrypto.config
c=$(curl -s -m 10 -o /dev/null -w '%{http_code}' localhost:$PRX/video/$NAME); sleep 0.4
[ "$c" = 502 ] && grep -q "server certificate rejected" /tmp/3s-proxy.log && ok "impostor server (self-signed certificate, not from our CA) -> rejected by proxy" || bad "impostor server ($c)"
stop_proxy; 
stop_server
start_server

echo "== 5. Active attacker between proxy and server: corrupted data must never be played"
for cfg in config/proxy-variants/aes256-gcm.config config/proxy-variants/aes128-gcm.config config/proxy-variants/chacha20-poly1305.config; do
  for atk in "flip-data 5" "flip-accept 1" "drop 5" "dup 5" "swap 5" "truncate 5" "replay-old 5"; do
    set -- $atk
    java -cp "out:lib/*" AttackProxy $MITM localhost $SRV $1 $2 > /tmp/3s-attack.log 2>&1 & wait_port $MITM
    start_proxy $cfg $MITM
    curl -s -m 10 -o /tmp/3s-att.out localhost:$PRX/video/$NAME; sleep 0.4
    got=$(sha256sum /tmp/3s-att.out | cut -d' ' -f1)
    why=$(grep 'FAILED' /tmp/3s-proxy.log | sed 's/.* | //' | head -1)
    if [ "$got" != "$REF" ] && [ -n "$why" ]; then ok "$(basename $cfg .config) / $1 $2 -> $why"; else bad "$(basename $cfg .config) / $1 $2 NOT detected"; fi
    stop_proxy; stop_mitm
  done
done

echo "== 6. Active attacker, proxy -> server direction (handshake messages)"
for atk in "flip-hello 1 signature" "downgrade 1 signature" "ecb-hello 1 cipher suite" "flip-request 1 authentication" \
           "flip-token 1 token rejected" "stolen-token 1 bad proxy signature"; do
  set -- $atk                                                # $2 = which message, rest = text the failure reason must contain
  expect="${*:3}"
  java -cp "out:lib/*" AttackProxy $MITM localhost $SRV $1 $2 > /tmp/3s-attack.log 2>&1 & wait_port $MITM
  start_proxy config/proxycrypto.config $MITM
  curl -s -m 10 -o /tmp/3s-att.out localhost:$PRX/video/$NAME; sleep 0.4
  got=$(sha256sum /tmp/3s-att.out | cut -d' ' -f1)
  why=$(grep 'FAILED' /tmp/3s-proxy.log | sed 's/.* | //' | head -1)
  if [ "$got" != "$REF" ] && [[ "$why" == *"$expect"* ]]; then ok "$1 -> $why"; else bad "$1 NOT detected as expected (reason: '$why')"; fi
  stop_proxy; stop_mitm
done
echo "== 7. Attacks on the Authentication Server (AuthTest acts as the attacker)"
# auth_expect <name> <password> <mode> <text that must appear in AuthTest's output>
auth_expect() {
  local out
  out=$(printf '%s\n' "$2" | java -cp "out:lib/*" AuthTest config/proxyauth.properties "$3" 2>&1)
  if grep -q "$4" <<<"$out"; then ok "$1"; else bad "$1"; echo "$out" | tail -3; fi
}
admin() { java -cp "out:lib/*" AdminClient "$@" >> /tmp/3s-admin.log 2>&1; }
: > /tmp/3s-admin.log
admin modify alice@nova.pt maxFails=10                   # the attacks below count as failures: don't lock alice yet
auth_expect "AS: normal login -> token"                         "$PW" ok                  "TOKEN OK"
auth_expect "AS: replayed request -> refused (nonce seen)"      "$PW" replay              "AUTH_ERR"
auth_expect "AS: signed with another key -> refused"            "$PW" wrongkey            "AUTH_ERR"
auth_expect "AS: validity too long (600 s) -> refused"          "$PW" validity=600        "AUTH_ERR"
auth_expect "AS: wrong attribute -> refused"                    "$PW" attr=dob=1999-01-01 "AUTH_ERR"

# replay of a captured HELLO: the real session works, the copy is refused
java -cp "out:lib/*" AttackProxy $MITM localhost $SRV replay-hello 1 > /tmp/3s-attack.log 2>&1 & wait_port $MITM
start_proxy config/proxycrypto.config $MITM
got=$(get localhost:$PRX/video/$NAME); sleep 1
[ "$got" = "$REF" ] && grep -q "handshake rejected: replayed HELLO" /tmp/3s-server.log \
  && ok "replay-hello -> original session OK, replayed copy refused" || bad "replay-hello NOT detected"
stop_proxy; stop_mitm

# huge HELLO (100 000 bytes): refused by the 64 KiB limit without reading the body
java -cp "out:lib/*" AttackProxy $MITM localhost $SRV big-hello 1 > /tmp/3s-attack.log 2>&1 & wait_port $MITM
start_proxy config/proxycrypto.config $MITM
curl -s -m 10 -o /tmp/3s-att.out localhost:$PRX/video/$NAME; sleep 0.4
[ "$(sha256sum /tmp/3s-att.out | cut -d' ' -f1)" != "$REF" ] && grep -q "invalid payload size 100000" /tmp/3s-server.log \
  && ok "big-hello -> refused by MAX_HANDSHAKE" || bad "big-hello NOT refused"
stop_proxy; stop_mitm

# expired token: the proxy asks for a 30 s token; the attacker keeps a copy of the HELLO and sends it
# again 40 s later (30 s + the server's 5 s tolerance): the server must refuse the expired token
sed 's/^validity=.*/validity=30/' config/proxyauth.properties > /tmp/3s-proxyauth-30.properties
java -cp "out:lib/*" AttackProxy $MITM localhost $SRV expired-hello 1 > /tmp/3s-attack.log 2>&1 & wait_port $MITM
echo "$PW" | java -cp "out:lib/*" ProxySocketServer $PRX localhost $MITM config/proxycrypto.config /tmp/3s-proxyauth-30.properties > /tmp/3s-proxy.log 2>&1 & wait_port $PRX
got=$(get localhost:$PRX/video/$NAME)
echo "        (waiting 42 s for the token to expire)"; sleep 42
[ "$got" = "$REF" ] && grep -q "token rejected: expired" /tmp/3s-server.log \
  && ok "expired-token -> original session OK, same HELLO 40 s later refused (token expired)" || bad "expired-token NOT refused"
stop_proxy; stop_mitm

echo "== 8. Password guessing: lockout and unlock by the admin"
auth_expect "AS: login after the attacks (resets the failure counter)" "$PW" ok "TOKEN OK"
admin modify alice@nova.pt maxFails=3
for i in 1 2 3; do
  auth_expect "AS: wrong password $i -> refused"                "wrong-pw-$i" ok "AUTH_ERR"
done
auth_expect "AS: account locked -> even the right password fails" "$PW" ok           "AUTH_ERR"
admin modify alice@nova.pt status=ACTIVE
auth_expect "AS: unlocked by the admin -> token again"          "$PW" ok                  "TOKEN OK"
admin modify alice@nova.pt maxFails=5                    # back to the normal value (put yours here)

echo; echo "RESULT: $PASS passed, $FAIL failed"
[ $FAIL = 0 ]