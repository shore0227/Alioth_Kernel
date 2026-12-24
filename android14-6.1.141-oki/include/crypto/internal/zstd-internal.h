/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Private compression contexts for the built-in memory-compression backend.
 * Allocators may sleep and return a context or ERR_PTR() on failure. Free
 * only successfully allocated contexts with the matching encoder/decoder
 * function. A context must not be used concurrently. Compression and
 * decompression return zero on success or a negative errno; *dlen supplies
 * destination capacity and receives the number of bytes written on success.
 */
#ifndef _CRYPTO_INTERNAL_ZSTD_INTERNAL_H
#define _CRYPTO_INTERNAL_ZSTD_INTERNAL_H

struct zstd_ctx;

#if IS_BUILTIN(CONFIG_CRYPTO_ZSTD) && defined(CONFIG_MEMCOMP)
struct zstd_ctx *zstd_encoder_alloc(void);
void zstd_encoder_free(struct zstd_ctx *ctx);
int zstd_encoder_compress(struct zstd_ctx *ctx, const u8 *src,
			  unsigned int slen, u8 *dst, unsigned int *dlen);

struct zstd_ctx *zstd_decoder_alloc(void);
void zstd_decoder_free(struct zstd_ctx *ctx);
int zstd_decoder_decompress(struct zstd_ctx *ctx, const u8 *src,
			    unsigned int slen, u8 *dst, unsigned int *dlen);
#endif

#endif
