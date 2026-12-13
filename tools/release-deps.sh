#!/bin/sh
# Installs, on Ubuntu 24.04 and as root, what tools/release.sh needs: the compilers at the
# versions it checks, git, make and Python. The release workflow runs it in the image
# ubuntu:24.04; the Python packages come from tools/build-requirements.txt.
set -eu
apt-get update
DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends --allow-downgrades \
    ca-certificates git make python3 python3-venv \
    clang=1:18.0-59~exp2 clang-18=1:18.1.3-1ubuntu1 \
    lld=1:18.0-59~exp2 lld-18=1:18.1.3-1ubuntu1 \
    llvm=1:18.0-59~exp2 llvm-18=1:18.1.3-1ubuntu1 \
    gcc-arm-none-eabi=15:13.2.rel1-2 binutils-arm-none-eabi=2.42-1ubuntu1+23 \
    libnewlib-arm-none-eabi=4.4.0.20231231-2
