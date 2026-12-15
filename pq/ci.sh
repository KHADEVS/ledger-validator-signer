#!/bin/bash
# pq/ in the emulator, as CI runs it: XMSS Bench built with the SDK at $BOLOS_SDK, then with the host
# tool at $XMSS_HOST, the bench (each way of signing, the checks, leanVRF), and a restart: the emulator
# stopped while it signs, started again on the flash it saved, and the record checked.
set -euo pipefail
cd "$(dirname "$0")"
PQ=$PWD
make -C xmss-bench BOLOS_SDK="$BOLOS_SDK" > /dev/null
sha256sum xmss-bench/bin/app.hex
W=$(mktemp -d)
cd "$W"
export XMSS_SEED_FILE=$W/seed.hex XMSS_LOG=$W/steps.txt

wait_port() {
    python3 - <<'EOF'
import socket, time
for _ in range(60):
    try:
        socket.create_connection(("127.0.0.1", 9999), timeout=1).close()
        break
    except OSError:
        time.sleep(1)
else:
    raise SystemExit("the emulator did not open its port")
EOF
}
emulator() {
    speculos --model nanosp --display headless --apdu-port 9999 --api-port 5000 "$@" \
        "$PQ/xmss-bench/bin/app.elf" >> "$W/speculos.log" 2>&1 &
    P=$!
    wait_port
}

emulator --save-nvram
python3 "$PQ/xmss_bench.py" tcp 9999 3
python3 "$PQ/xmss_restart.py" tcp 9999 sign 200 > "$W/sign.txt" 2>&1 &
S=$!
sleep 4
# TERM: the emulator saves its flash as it stops, as a device keeps what it wrote before the power went.
kill -TERM "$P"
wait "$P" || true
wait "$S" || true
tail -n 3 "$W/sign.txt"
emulator --load-nvram --save-nvram
python3 "$PQ/xmss_restart.py" tcp 9999 check
kill -TERM "$P"
wait "$P" || true
