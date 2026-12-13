#!/bin/sh
# Builds the app's release as a published one is built, and prints its hashes. Run on the same
# commit, it gives the same bin/app.hex byte for byte, so anyone can check a release with it.
#
# It needs Ubuntu 24.04 with these packages at these versions, which the release workflow
# installs in the image ubuntu:24.04:
#   clang-18, lld-18 and llvm-18 1:18.1.3-1ubuntu1 (and clang, lld, llvm 1:18.0-59~exp2),
#   gcc-arm-none-eabi 15:13.2.rel1-2, binutils-arm-none-eabi 2.42-1ubuntu1+23,
#   libnewlib-arm-none-eabi 4.4.0.20231231-2,
# and the Python packages of tools/build-requirements.txt, which the SDK's build calls. It
# fetches ledger-secure-sdk at the commit of its tag v27.4.1, API level 27, for the OS 1.7.0 of
# the Nano S Plus.
#
#   sh tools/release.sh
set -eu
SDK_COMMIT=fea5cb38a682720d23b226dcb7781310f62ea85f
cd "$(dirname "$0")/.."

need() {
    have=$(dpkg-query -W -f '${Version}' "$1" 2>/dev/null || true)
    if [ "$have" != "$2" ]; then
        echo "$1 $2 is needed, found '$have'" >&2
        exit 1
    fi
}
need clang 1:18.0-59~exp2
need clang-18 1:18.1.3-1ubuntu1
need lld 1:18.0-59~exp2
need lld-18 1:18.1.3-1ubuntu1
need llvm 1:18.0-59~exp2
need llvm-18 1:18.1.3-1ubuntu1
need gcc-arm-none-eabi 15:13.2.rel1-2
need binutils-arm-none-eabi 2.42-1ubuntu1+23
need libnewlib-arm-none-eabi 4.4.0.20231231-2
python3 - <<'EOF'
import importlib.metadata as m
for name, version in (("pillow", "13.0.0"), ("ledgerblue", "0.1.58")):
    if m.version(name) != version:
        raise SystemExit(f"{name} {version} is needed, found {m.version(name)}")
EOF

# The SDK at its commit, fetched alone into release-sdk/.
SDK=$PWD/release-sdk
if [ ! -d "$SDK/.git" ]; then
    git init --quiet "$SDK"
    git -C "$SDK" fetch --quiet --depth 1 https://github.com/LedgerHQ/ledger-secure-sdk "$SDK_COMMIT"
    git -C "$SDK" -c advice.detachedHead=false checkout --quiet FETCH_HEAD
fi
if [ "$(git -C "$SDK" rev-parse HEAD)" != "$SDK_COMMIT" ] || [ -n "$(git -C "$SDK" status --porcelain)" ]; then
    echo "release-sdk/ is not ledger-secure-sdk at $SDK_COMMIT, unchanged" >&2
    exit 1
fi

# A release build for the Nano S Plus (nanos2 to the SDK): without TEST_BUILD, the test commands
# are left out.
# The compiler's output goes to a log, shown if the build fails.
LOG=${TMPDIR:-/tmp}/release-build.log
env -u TEST_BUILD make BOLOS_SDK="$SDK" TARGET=nanos2 clean >"$LOG" 2>&1
if ! env -u TEST_BUILD make BOLOS_SDK="$SDK" TARGET=nanos2 >>"$LOG" 2>&1; then
    tail -n 40 "$LOG" >&2
    exit 1
fi
sha256sum bin/app.hex bin/app.elf
echo "the hash ledgerblue.loadApp shows when it loads the app: $(cat bin/app.sha256)"
