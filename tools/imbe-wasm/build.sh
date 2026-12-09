#!/bin/sh
# Builds frontend/public/imbe.wasm, the web client's IMBE codec, from
# imbe_wasm.c and dvmvocoder (https://github.com/DVMProject/dvmvocoder).
#
# usage: DVMVOCODER_DIR=/path/to/dvmvocoder tools/imbe-wasm/build.sh
# Pin dvmvocoder to the commit the imbe-vocoder package builds (e7ab96e).
# Needs zig (https://ziglang.org), e.g. `mise exec zig@latest -- tools/imbe-wasm/build.sh`.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
: "${DVMVOCODER_DIR:?set DVMVOCODER_DIR to a dvmvocoder checkout}"
out=${OUT:-$here/../../frontend/public/imbe.wasm}
v=$DVMVOCODER_DIR/vocoder

# A WASI reactor: no main, only the exported functions. The few WASI
# imports libc pulls in are stubbed by frontend/src/services/imbeCodec.js.
zig c++ -target wasm32-wasi -mexec-model=reactor -O2 -fno-exceptions \
	-Wl,--no-entry -Wl,--strip-all \
	-I"$v" -I"$v/imbe" \
	-o "$out" \
	-x c "$here/imbe_wasm.c" -x none \
	"$v"/imbe/*.cpp "$v"/*.cpp "$v"/*.c
ls -l "$out"
