// SPDX-License-Identifier: GPL-2.0-only
/*
 * P25 88-bit IMBE codec for the openmanetd web client, built to
 * WebAssembly by build.sh from dvmvocoder (GPL-2.0-only). It is served to
 * the browser as a separate file, the same way the node runs the
 * imbe-vocoder helper as a separate program.
 *
 * Frames are 960 int16 samples at 48 kHz on the JavaScript side; this file
 * resamples to and from IMBE's 160 samples at 8 kHz with the same Q15 FIR
 * filter as openmanetd's internal/comms/codec/resample.go.
 */
#include <math.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#define EXPORT(name) __attribute__((export_name(name)))

#define FACTOR 6
#define TAPS 72
#define PHASE_TAPS (TAPS / FACTOR)
#define N48 960
#define N8 160
#define CW_BYTES 11

typedef struct MBEEncoder MBEEncoder;
typedef struct MBEDecoder MBEDecoder;
MBEEncoder *MBEEncoder_Create(int mode);
void MBEEncoder_Encode(MBEEncoder *enc, int16_t *samples, uint8_t *codeword);
MBEDecoder *MBEDecoder_Create(int mode);
int32_t MBEDecoder_Decode(MBEDecoder *dec, uint8_t *codeword, int16_t *samples);

static int32_t taps[TAPS];

static void init_taps(void)
{
	double t[TAPS], sum = 0, center = (TAPS - 1) / 2.0, fc = 3600.0 / 48000.0;

	if (taps[TAPS / 2] != 0)
		return;
	for (int i = 0; i < TAPS; i++) {
		double x = i - center;
		double sinc = x == 0 ? 2 * fc : sin(2 * M_PI * fc * x) / (M_PI * x);

		t[i] = sinc * (0.54 - 0.46 * cos(2 * M_PI * i / (TAPS - 1)));
		sum += t[i];
	}
	for (int i = 0; i < TAPS; i++)
		taps[i] = (int32_t)lround(t[i] / sum * 32768.0);
}

static int16_t sat16(int64_t v)
{
	return v > 32767 ? 32767 : v < -32768 ? -32768 : (int16_t)v;
}

typedef struct {
	MBEEncoder *enc;
	int16_t hist[TAPS - 1 + N48];
	int16_t pcm8[N8];
} encoder;

typedef struct {
	MBEDecoder *dec;
	int16_t hist[PHASE_TAPS - 1 + N8];
	uint8_t cw[CW_BYTES];
} decoder;

EXPORT("imbe_alloc") void *imbe_alloc(size_t n)
{
	return calloc(1, n);
}

EXPORT("imbe_enc_new") encoder *imbe_enc_new(void)
{
	encoder *e = calloc(1, sizeof(*e));

	init_taps();
	if (e != NULL && (e->enc = MBEEncoder_Create(1 /* ENCODE_88BIT_IMBE */)) == NULL) {
		free(e);
		return NULL;
	}

	return e;
}

/* imbe_enc_frame encodes 960 samples at 48 kHz into an 11-byte codeword. */
EXPORT("imbe_enc_frame") void imbe_enc_frame(encoder *e, const int16_t *in, uint8_t *cw)
{
	memcpy(e->hist + TAPS - 1, in, N48 * sizeof(int16_t));
	for (int k = 0; k < N8; k++) {
		int newest = TAPS - 1 + FACTOR * k + FACTOR - 1;
		int64_t acc = 0;

		for (int j = 0; j < TAPS; j++)
			acc += (int64_t)taps[j] * e->hist[newest - j];
		e->pcm8[k] = sat16(acc >> 15);
	}
	memmove(e->hist, e->hist + N48, (TAPS - 1) * sizeof(int16_t));

	memset(cw, 0, CW_BYTES);
	MBEEncoder_Encode(e->enc, e->pcm8, cw);
}

EXPORT("imbe_dec_new") decoder *imbe_dec_new(void)
{
	decoder *d = calloc(1, sizeof(*d));

	init_taps();
	if (d != NULL && (d->dec = MBEDecoder_Create(1 /* DECODE_88BIT_IMBE */)) == NULL) {
		free(d);
		return NULL;
	}

	return d;
}

/* imbe_dec_frame decodes an 11-byte codeword into 960 samples at 48 kHz. */
EXPORT("imbe_dec_frame") void imbe_dec_frame(decoder *d, const uint8_t *cw, int16_t *out)
{
	int16_t *pcm8 = d->hist + PHASE_TAPS - 1;

	memcpy(d->cw, cw, CW_BYTES);
	memset(pcm8, 0, N8 * sizeof(int16_t));
	MBEDecoder_Decode(d->dec, d->cw, pcm8);

	for (int n = 0; n < N8; n++) {
		for (int phase = 0; phase < FACTOR; phase++) {
			int64_t acc = 0;

			for (int i = 0; i < PHASE_TAPS; i++)
				acc += (int64_t)taps[phase + FACTOR * i] * d->hist[PHASE_TAPS - 1 + n - i];
			/* Zero-stuffing drops the level by the factor; scale it back. */
			out[FACTOR * n + phase] = sat16(acc * FACTOR >> 15);
		}
	}
	memmove(d->hist, d->hist + N8, (PHASE_TAPS - 1) * sizeof(int16_t));
}
