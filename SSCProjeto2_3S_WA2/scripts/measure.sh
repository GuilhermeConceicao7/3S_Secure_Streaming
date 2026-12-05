#!/bin/bash
# Performance of each cipher suite: authentication time (1st session, includes Argon2 at the AS),
# handshake time, throughput and overhead (average of the sessions after the 1st, which warms up the JVM).
# Needs: bash, java, curl. Run from the project root after scripts/build.sh.
# usage: ALICE_PW=... scripts/measure.sh [media-file=media/1.mp4] [sessions=6]
cd "$(dirname "$0")/.."
MEDIA=${1:-media/1.mp4}; N=${2:-6}; NAME=$(basename "$MEDIA"); MDIR=$(dirname "$MEDIA")
SRV=8081; PRX=8080; AS=8090
PW=${ALICE_PW:?"set ALICE_PW with alice's password: ALICE_PW=... scripts/measure.sh"}
wait_port() { for i in $(seq 60); do (echo > /dev/tcp/localhost/$1) 2>/dev/null && return 0; sleep 0.1; done; return 1; }
wait_free() { for i in $(seq 60); do (echo > /dev/tcp/localhost/$1) 2>/dev/null || return 0; sleep 0.1; done; }
stop_all() { pkill -f '[P]roxySocketServer'; pkill -f '[S]treamServer'; pkill -f '[A]uthServer'; wait_free $PRX; wait_free $SRV; wait_free $AS; }
trap stop_all EXIT

java -cp "out:lib/*" AuthServer config/authserver.properties > /tmp/3s-as.log 2>&1 & wait_port $AS
java -cp "out:lib/*" StreamServer $SRV "$MDIR" config/sservercrypto.config > /tmp/3s-server.log 2>&1 & wait_port $SRV

echo "media: $NAME ($(stat -c %s "$MEDIA") bytes), $N sessions per suite (1st = warm-up + authentication)"
printf "%-20s %10s %14s %16s %11s\n" "suite" "auth (ms)" "handshake (ms)" "throughput (MB/s)" "overhead"
for f in config/proxy-variants/aes128-gcm.config config/proxy-variants/aes256-gcm.config config/proxy-variants/chacha20-poly1305.config; do
  echo "$PW" | java -cp "out:lib/*" ProxySocketServer $PRX localhost $SRV "$f" config/proxyauth.properties > /tmp/3s-proxy.log 2>&1 & wait_port $PRX
  for i in $(seq $N); do curl -s -m 60 -o /dev/null localhost:$PRX/video/$NAME; done
  sleep 0.3
  pkill -f '[P]roxySocketServer'; wait_free $PRX
   auth=$(grep -o 'token obtained in [0-9.]*' /tmp/3s-proxy.log | awk '{print $4}')
  grep '^\[session\] OK' /tmp/3s-proxy.log \
    | sed -E 's/.*\(\+([0-9.]+)%\).*auth=([0-9.]+) ms, handshake=([0-9.]+) ms.*throughput=([0-9.]+) MB\/s.*/\1 \2 \3 \4/' \
    | awk -v n="$(basename $f .config)" -v auth="$auth" 'NR==1{next} {o+=$1; h+=$3; t+=$4; c++}
        END{ if (c == 0) { printf "%-20s no sessions measured (see /tmp/3s-proxy.log)\n", n; exit }
             printf "%-20s %10.1f %14.1f %16.2f %10.2f%%\n", n, auth, h/c, t/c, o/c }'
done