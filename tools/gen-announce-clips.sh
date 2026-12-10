#!/usr/bin/env bash
# Regenerates internal/comms/announce/clips/tg_NN.imbe.
#
# Preferred engine: Piper neural TTS with a permissively licensed voice.
#   PIPER_VOICE points at the .onnx model; default en_US-libritts_r-medium
#   (CC BY 4.0 — keep the NOTICE file next to the clips in sync).
# Fallback engine: espeak-ng (development only; regenerate with Piper
#   before release).
#
# Pipeline per clip: synth -> trim leading/trailing silence -> pad 60 ms
# head / 100 ms tail -> peak-limit to -3 dBFS (alimiter) -> 8 kHz mono
# s16le -> pad to whole 20 ms frames -> imbe-vocoder encode (P25 IMBE,
# 11 bytes per frame). IMBE_VOCODER points at the helper binary built from
# the packages feed (multimedia/imbe-vocoder); default: imbe-vocoder on PATH.
# The helper reads native-endian samples, so run this on a little-endian host.
set -euo pipefail

cd "$(dirname "$0")/.."
OUT=internal/comms/announce/clips
mkdir -p "$OUT"

WORDS=(one two three four five)
PIPER_VOICE="${PIPER_VOICE:-$HOME/.local/share/piper/en_US-libritts_r-medium.onnx}"
IMBE_VOCODER="${IMBE_VOCODER:-imbe-vocoder}"
FRAME_BYTES=320 # 160 samples x 2 bytes = 20 ms at 8 kHz

synth() { # $1 = text, $2 = raw wav out
  if command -v piper >/dev/null && [ -f "$PIPER_VOICE" ]; then
    echo "$1" | piper --model "$PIPER_VOICE" --output_file "$2"
    echo "engine: piper ($PIPER_VOICE)" >&2
  else
    espeak-ng -v en-us -s 150 -w "$2" "$1"
    echo "engine: espeak-ng (DEV FALLBACK — regenerate with piper before release)" >&2
  fi
}

for i in "${!WORDS[@]}"; do
  n=$((i + 1))
  raw=$(mktemp --suffix=.wav) pcm=$(mktemp --suffix=.pcm)
  synth "talk group ${WORDS[$i]}" "$raw"
  ffmpeg -y -loglevel error -i "$raw" \
    -af "silenceremove=start_periods=1:start_threshold=-45dB,areverse,silenceremove=start_periods=1:start_threshold=-45dB,areverse,adelay=60,apad=pad_dur=0.1,alimiter=limit=0.707" \
    -ac 1 -ar 8000 -f s16le -acodec pcm_s16le "$pcm"
  size=$(stat -c %s "$pcm")
  head -c $(((FRAME_BYTES - size % FRAME_BYTES) % FRAME_BYTES)) /dev/zero >>"$pcm"
  "$IMBE_VOCODER" encode <"$pcm" >"$OUT/$(printf 'tg_%02d.imbe' "$n")"
  rm -f "$raw" "$pcm"
done

ls -la "$OUT"
