#!/bin/sh
# Build a private Linux copy of MsQuic for a Nucleus server.
set -eu
if [ "$(uname -s)" != Linux ] || [ "$(uname -m)" != x86_64 ] || [ "$#" -ne 1 ]; then
    echo "Usage on Linux x86_64: sh build.sh NEW_OUTPUT_DIRECTORY" >&2
    exit 2
fi
here=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
output=$1
if [ -e "$output" ] || [ -L "$output" ]; then
    echo "Choose a new directory. Refusing to replace $output." >&2
    exit 2
fi
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
src=$work/msquic
git -c core.autocrlf=false clone --branch v2.5.14 --depth 1 https://github.com/microsoft/msquic.git "$src"
if [ "$(git -C "$src" rev-parse HEAD)" != b37e390d60634f7f0a967334f1c8ad1b4ae19b38 ]; then
    echo "Unexpected MsQuic revision." >&2
    exit 1
fi
git -C "$src" -c core.autocrlf=false submodule update --init --depth 1 submodules/quictls
git -C "$src" apply --check "$here/msquic-bind.patch"
git -C "$src" apply "$here/msquic-bind.patch"
cmake -S "$src" -B "$work/build" -DCMAKE_BUILD_TYPE=Release -DQUIC_EMBED_GIT_HASH=OFF -DQUIC_ENABLE_LOGGING=OFF
cmake --build "$work/build" --parallel 4
mkdir -- "$output"
install -m 755 "$work/build/bin/Release/libmsquic.so" "$output/libmsquic.so"
install -m 644 "$src/LICENSE" "$output/LICENSE-msquic"
install -m 644 "$src/submodules/quictls/LICENSE.txt" "$output/LICENSE-quictls"
(cd "$output" && sha256sum libmsquic.so > SHA256SUMS)
echo "Private Linux build written to $output"
