// SPDX-License-Identifier: GPL-2.0
/*
 * Copyright (C) 2020-2026 wolfSSL Inc. <info@wolfssl.com>
 */

#ifndef WOLFCRYPTO_SHIM_H
#define WOLFCRYPTO_SHIM_H

#include <wolfssl/options.h>
#include <wolfssl/wolfcrypt/types.h>

#if !defined(HAVE_AESGCM) || (!defined(HAVE_AESGCM_DECRYPT) && defined(NO_AES_DECRYPT))
    #error libwolfssl missing AES-GCM
#endif
#if defined(NO_SHA256)
    #error libwolfssl missing SHA256
#endif
#if defined(NO_HMAC)
    #error libwolfssl missing HMAC
#endif
#if !defined(HAVE_ECC)
    #error libwolfssl missing ECC
#endif

#include <wolfssl/wolfcrypt/hash.h>
#include <wolfssl/wolfcrypt/sha256.h>
#include <wolfssl/wolfcrypt/aes.h>
#include <wolfssl/wolfcrypt/hmac.h>
#include <wolfssl/wolfcrypt/ecc.h>
#include <wolfssl/wolfcrypt/random.h>
#if __has_include(<wolfssl/wolfcrypt/rng_bank.h>)
    #include <wolfssl/wolfcrypt/rng_bank.h>
#endif

#ifndef WOLFSSL_LINUXKM
    #error libwolfssl configured without --enable-linuxkm
#endif

/* internal file misc.c at commit d9f7629296 has inline CopyString() that calls
 * XMALLOC().
 */

#include <linux/mm.h>
#include <linux/kconfig.h>
#include <linux/kernel.h>
#include <linux/scatterlist.h>

#include <wolfssl/wolfcrypt/wc_port.h>
#include <wolfssl/wolfcrypt/error-crypt.h>

#define PRNT_NZ(...)                                                    \
    ({                                                                  \
        int _ret = (__VA_ARGS__);                                       \
        if (_ret) {                                                     \
            printk(KERN_NOTICE "%s@%d: %d\n", __FILE__, __LINE__, _ret); \
        }                                                               \
        _ret;                                                           \
    })

#ifdef DEBUG
#define DBG_PRNT_NZ(...) PRNT_NZ(__VA_ARGS__)
#else
#define DBG_PRNT_NZ(...) (__VA_ARGS__)
#endif

#if defined(DEBUG) || defined(WOLFCRYPT_GLUE_DEBUG)

#define WC_DEBUG_PR_IF_NEG(x) do { typeof(x) _ret = (x); if (_ret < 0) { pr_notice("value is %ld at %s %s L %d\n", (long int)_ret, __FILE__, __FUNCTION__, __LINE__); dump_stack(); } } while (0)
#define WC_DEBUG_PR_NEG_RET(x) do { typeof(x) _ret = (x); if (_ret < 0) { pr_notice("returning %ld from %s %s L %d\n", (long int)_ret, __FILE__, __FUNCTION__, __LINE__); dump_stack(); } return _ret; } while (0)
#define WC_DEBUG_PR_FALSE_RET(x) do { typeof(x) _ret = (x); if (! _ret) { pr_notice("returning false from %s %s L %d\n", __FILE__, __FUNCTION__, __LINE__); dump_stack(); } return _ret; } while (0)
#define WC_DEBUG_PR_NULL_RET(x) do { typeof(x) _ret = (x); if (! _ret) { pr_notice("value is NULL at %s %s L %d\n", __FILE__, __FUNCTION__, __LINE__); dump_stack(); } return _ret; } while (0)
#define WC_DEBUG_PR_VOID_RET do { pr_notice("return at %s %s L %d\n", __FILE__, __FUNCTION__, __LINE__); dump_stack(); return; } while (0)
#define WC_DEBUG_PR_CODEPOINT() pr_notice("codepoint at %s %s L %d\n", __FILE__, __FUNCTION__, __LINE__)
#define WC_DEBUG_PR_CODEPOINT_VAL(val) pr_notice("codepoint at %s %s L %d, val %d\n", __FILE__, __FUNCTION__, __LINE__, val)
#define WC_DEBUG_PR(fmt, ...) pr_notice("%s %s L %d: " fmt, __FILE__, __FUNCTION__, __LINE__, ## __VA_ARGS__)

#else

#define WC_DEBUG_PR_IF_NEG(x) WC_DO_NOTHING
#define WC_DEBUG_PR_NEG_RET(x) return(x)
#define WC_DEBUG_PR_FALSE_RET(x) return(x)
#define WC_DEBUG_PR_NULL_RET(x) return(x)
#define WC_DEBUG_PR_VOID_RET return
#define WC_DEBUG_PR_CODEPOINT() WC_DO_NOTHING
#define WC_DEBUG_PR_CODEPOINT_VAL(val) WC_DO_NOTHING
#define WC_DEBUG_PR(fmt, ...) WC_DO_NOTHING

#endif

static inline int ConstantCompare(const byte* a, const byte* b,
                                             int length)
{
    int i;
    int compareSum = 0;

    for (i = 0; i < length; i++) {
        compareSum |= a[i] ^ b[i];
    }

    return compareSum;
}

extern int wc_hmac_oneshot_prealloc(struct Hmac *wc_hmac, const int type, byte *out, const size_t out_space, const byte *message,
                                    const size_t message_len, const byte *key, const size_t key_len);

extern int wc_hmac_oneshot(int type, byte *out, const size_t out_space, const byte *message,
		    const size_t message_len, const byte *key, const size_t key_len);

/* Hash with the algorithm named by type, rather than SHA-256 by construction.
 * wc_HashInit/Update/Final take the same enum wc_HashType that
 * wc_hmac_oneshot already takes, so one suite value drives both.
 *
 * The wc_sha256_oneshot* helpers below are kept, and still hardcode SHA-256,
 * for wc_u64_keyed_hash: that keys a hashtable rather than the protocol, so it
 * must NOT follow the suite. Generalising it for symmetry would make peer
 * lookup depend on the negotiated suite, which is wrong.
 */
static inline int wc_hash_oneshot(int type, byte *out, const byte *message,
				  const size_t message_len)
{
	wc_HashAlg h;
	int ret;

	if (message_len > UINT_MAX)
		return -EINVAL;

	ret = wc_HashInit(&h, (enum wc_HashType)type);
	if (ret == 0)
		ret = wc_HashUpdate(&h, (enum wc_HashType)type, message,
				    (word32)message_len);
	if (ret == 0)
		ret = wc_HashFinal(&h, (enum wc_HashType)type, out);

	(void)wc_HashFree(&h, (enum wc_HashType)type);

	return ret;
}

static inline int wc_hash_oneshot2(int type, byte *out,
				   const byte *message1, const size_t message1_len,
				   const byte *message2, const size_t message2_len)
{
	wc_HashAlg h;
	int ret;

	if ((message1_len > UINT_MAX) || (message2_len > UINT_MAX))
		return -EINVAL;

	ret = wc_HashInit(&h, (enum wc_HashType)type);
	if (ret == 0)
		ret = wc_HashUpdate(&h, (enum wc_HashType)type, message1,
				    (word32)message1_len);
	if (ret == 0)
		ret = wc_HashUpdate(&h, (enum wc_HashType)type, message2,
				    (word32)message2_len);
	if (ret == 0)
		ret = wc_HashFinal(&h, (enum wc_HashType)type, out);

	(void)wc_HashFree(&h, (enum wc_HashType)type);

	return ret;
}

static inline int wc_sha256_oneshot(byte *out, const byte *message, const size_t message_len)
{
	int ret;
	wc_Sha256 sha;

	if (message_len > UINT_MAX)
		return -EINVAL;

	ret = wc_InitSha256(&sha);
	if (ret == 0)
		ret = wc_Sha256Update(&sha, message, (word32)message_len);
	if (ret == 0)
		ret = wc_Sha256Final(&sha, out);

        wc_Sha256Free(&sha);

	return ret;
}

static inline int wc_sha256_oneshot2(byte *out, const byte *message1, const size_t message1_len, const byte *message2, const size_t message2_len)
{
	int ret;
	wc_Sha256 sha;

	if ((message1_len > UINT_MAX) || (message2_len > UINT_MAX))
		return -EINVAL;

	ret = wc_InitSha256(&sha);
	if (ret == 0)
		ret = wc_Sha256Update(&sha, message1, (word32)message1_len);
	if (ret == 0)
		ret = wc_Sha256Update(&sha, message2, (word32)message2_len);
	if (ret == 0)
		ret = wc_Sha256Final(&sha, out);

        wc_Sha256Free(&sha);

	return ret;
}

static inline u64 wc_u64_keyed_hash(const byte *key, const size_t key_len, const byte *message, const size_t message_len) {
    u64 ret[WC_SHA256_DIGEST_SIZE / sizeof(u64)];
    if (wc_sha256_oneshot2((byte *)ret, key, key_len, message, message_len) < 0)
        return ~0UL;
    else
        return ret[0];
}

static inline u32 wc_u32_keyed_hash(const byte *key, const size_t key_len, const byte *message, const size_t message_len) {
    u32 ret[WC_SHA256_DIGEST_SIZE / sizeof(u32)];
    if (wc_sha256_oneshot2((byte *)ret, key, key_len, message, message_len) < 0)
        return ~0U;
    else
        return ret[0];
}

static inline u32 wc_2u32_keyed_hash(const byte *key, const size_t key_len, u32 u1, u32 u2) {
    struct __attribute__((packed)) {
        u32 u1;
        u32 u2;
    } ubuf = { .u1 = u1, .u2 = u2 };
    return wc_u32_keyed_hash(key, key_len, (byte *)&ubuf, sizeof(ubuf));
}

static inline u32 wc_2u64_keyed_hash(const byte *key, const size_t key_len, u64 u1, u64 u2) {
    struct __attribute__((packed)) {
        u64 u1;
        u64 u2;
    } ubuf = { .u1 = u1, .u2 = u2 };
    return wc_u32_keyed_hash(key, key_len, (byte *)&ubuf, sizeof(ubuf));
}

static inline u32 wc_3u32_keyed_hash(const byte *key, const size_t key_len, u32 u1, u32 u2, u32 u3) {
    struct __attribute__((packed)) {
        u32 u1;
        u32 u2;
        u32 u3;
    } ubuf = { .u1 = u1, .u2 = u2, .u3 = u3 };
    return wc_u32_keyed_hash(key, key_len, (byte *)&ubuf, sizeof(ubuf));
}

extern int wc_AesGcm_oneshot_encrypt(byte* out, size_t out_space, const byte* key, size_t keySz, const byte* in, size_t inSz,
                   const byte* iv, size_t ivSz,
                   const byte* authIn, size_t authInSz, size_t authTagSz);

extern int wc_AesGcm_oneshot_decrypt(byte* out, size_t out_space, const byte* key, size_t keySz, const byte* in, size_t inSz,
                   const byte* iv, size_t ivSz,
                   const byte* authIn, size_t authInSz, size_t authTagSz);

extern bool wc_AesGcm_encrypt_sg_inplace(struct scatterlist *src, size_t src_len,
                                         const u8 *ad, const size_t ad_len,
                                         const u64 nonce,
                                         const u8 *key,
                                         const size_t key_len);

extern bool wc_AesGcm_decrypt_sg_inplace(struct scatterlist *src, size_t src_len,
                                         const u8 *ad, const size_t ad_len,
                                         const u64 nonce,
                                         const u8 *key,
                                         const size_t key_len);

#ifdef WC_DRBG_BANKREF

extern struct wc_rng_bank *wc_wg_drbg;
int wc_linuxkm_drbg_init_ctx(struct wc_rng_bank **ctx);
void wc_linuxkm_drbg_ctx_clear(struct wc_rng_bank **ctx);
int wc_linuxkm_drbg_generate(struct wc_rng_bank **ctx,
                             const u8 *src, unsigned int slen,
                             u8 *dst, unsigned int dlen,
                             int nofail_p);

#else /* !WC_DRBG_BANKREF */

/* snarfed from wolfssl/linuxkm/lkcapi_sha_glue.c */
struct wc_linuxkm_drbg_ctx {
    size_t n_rngs;
    struct wc_rng_inst {
        wolfSSL_Atomic_Int lock;
        WC_RNG rng;
        byte rnd_pool[1024];
        word32 rnd_pool_offset;
        int disabled_vec_ops;
    } *rngs; /* one per CPU ID */
};
extern struct wc_linuxkm_drbg_ctx wc_wg_drbg;
int wc_linuxkm_drbg_generate(struct wc_linuxkm_drbg_ctx *ctx,
                             const u8 *src, unsigned int slen,
                             u8 *dst, unsigned int dlen,
                             int nofail_p);
int wc_linuxkm_drbg_init_ctx(struct wc_linuxkm_drbg_ctx *ctx);
void wc_linuxkm_drbg_ctx_clear(struct wc_linuxkm_drbg_ctx * ctx);

#endif /* !WC_DRBG_BANKREF */

int wc_ecc_make_keypair_exim(u8 *private, const size_t private_len,
                             u8 *public, const size_t public_len,
                             const int curve_id, int compressed);

int wc_ecc_private_to_public_exim(const u8 *private, const size_t private_len,
                                  u8 *public, const size_t public_len,
                                  const int curve_id, int compressed);

int wc_ecc_shared_secret_exim(u8 *secret, size_t secret_len,
                              const u8 *private, size_t private_len,
                              const u8 *public, size_t public_len,
                              int curve_id);

/* with wc_get_random_bytes(), retval of 0 confirms wolfCrypt DRBG succeeded in
 * fulfilling the call, else failure.
 */
static inline WARN_UNUSED_RESULT int wc_get_random_bytes(u8 *dst, unsigned int dlen) {
    return wc_linuxkm_drbg_generate(&wc_wg_drbg, NULL, 0, dst, dlen, 0);
}

/* with wc_get_random_bytes_nofail(), non-wolfCrypt PRNG is used as fallback to
 * assure call is unconditionally fulfilled.
 */
static inline void wc_get_random_bytes_nofail(u8 *dst, unsigned int dlen) {
    (void)wc_linuxkm_drbg_generate(&wc_wg_drbg, NULL, 0, dst, dlen, 1);
}

/* Note these wrappers fall back to native get_random_bytes() if
 * wc_linuxkm_drbg_generate() fails for any reason.  The values returned by
 * wc_get_random_u*() are used only for internal purposes, never in
 * security-critical contexts, and are expected to succeed unconditionally.  Our
 * wc_linuxkm_drbg_generate() cannot succeed unconditionally, but native
 * get_random_bytes() does.
 */
#define IMPLEMENT_RANDOM_WORD_GENERATOR(type)                           \
    static inline type wc_get_random_ ## type (void) {                  \
        type ret;                                                       \
        wc_linuxkm_drbg_generate(&wc_wg_drbg, NULL, 0, (u8 *)&ret, (word32)sizeof(ret), 1); \
        return ret;                                                     \
    }                                                                   \
    struct swallow_the_semicolon

IMPLEMENT_RANDOM_WORD_GENERATOR(u8);
IMPLEMENT_RANDOM_WORD_GENERATOR(u16);
IMPLEMENT_RANDOM_WORD_GENERATOR(u32);
IMPLEMENT_RANDOM_WORD_GENERATOR(u64);

/* adapted from __get_random_u32_below() in drivers/char/random.c and
 * get_random_u32_below() in include/linux/random.h.
 */
static inline word32 wc_get_random_u32_below(u32 ceil) {
    BUILD_BUG_ON_MSG(!ceil, "wc_get_random_u32_below() must take ceil > 0");
    if (ceil <= 1)
        return 0;

    if (__builtin_constant_p(ceil)) {
        for (;;) {
                if (ceil <= 1U << 8) {
                        u32 mult = ceil * wc_get_random_u8();
                        if (likely(is_power_of_2(ceil) || (u8)mult >= (1U << 8) % ceil))
                                return mult >> 8;
                } else if (ceil <= 1U << 16) {
                        u32 mult = ceil * wc_get_random_u16();
                        if (likely(is_power_of_2(ceil) || (u16)mult >= (1U << 16) % ceil))
                                return mult >> 16;
                } else {
                        u64 mult = (u64)ceil * wc_get_random_u32();
                        if (likely(is_power_of_2(ceil) || (u32)mult >= -ceil % ceil))
                                return mult >> 32;
                }
        }
    }
    else {
        u64 mult = (u64)ceil * wc_get_random_u32();

        if (unlikely((u32)mult < ceil)) {
            u32 bound = -ceil % ceil;
            while (unlikely((u32)mult < bound))
                mult = (u64)ceil * wc_get_random_u32();
        }

        return mult >> 32;
    }
}

/* ---- stock WireGuard's primitives ---------------------------------------
 *
 * X25519, ChaCha20-Poly1305, XChaCha20-Poly1305, BLAKE2s and HMAC-BLAKE2s:
 * the five wolfCrypt can do that the deployed suites do not use. None of them
 * is FIPS approved, so this whole block is conditional and a validated build
 * simply does not contain it, which is the kernel's form of the build-time
 * containment the Go tree spells -tags stockinterop and the Rust tree spells
 * --features stock-interop.
 *
 * The configure line needs --enable-blake2s --enable-curve25519
 * --enable-chacha --enable-poly1305 --enable-xchacha. None is on by default and
 * --enable-wolfguard pulls in none of them, so an unflagged build lands here
 * with WG_HAVE_STOCK_PRIMITIVES undefined and no stock suite to register.
 */
#if defined(HAVE_CURVE25519) && defined(HAVE_CHACHA) && \
    defined(HAVE_POLY1305) && defined(HAVE_XCHACHA) && defined(HAVE_BLAKE2S)

#define WG_HAVE_STOCK_PRIMITIVES 1

#include <wolfssl/wolfcrypt/curve25519.h>
#include <wolfssl/wolfcrypt/chacha20_poly1305.h>
#include <wolfssl/wolfcrypt/blake2.h>

/* X25519, with raw 32-byte little-endian keys, which is what WireGuard puts on
 * the wire. EVERY call here passes EC25519_LITTLE_ENDIAN explicitly: the
 * non-_ex wrappers default to big endian, and using them produces a shared
 * secret that does not even agree with itself, because wc_curve25519_make_pub
 * takes raw bytes and so is already right while the imports are not. That cost
 * three defects in the Rust tree before it was understood.
 */
int wc_curve25519_keypair_exim(u8 *private, const size_t private_len,
                               u8 *public, const size_t public_len);
int wc_curve25519_private_to_public_exim(const u8 *private,
                                         const size_t private_len,
                                         u8 *public, const size_t public_len);
int wc_curve25519_shared_secret_exim(u8 *secret, size_t secret_len,
                                     const u8 *private, size_t private_len,
                                     const u8 *public, size_t public_len);

/* BLAKE2s-256, two inputs, which is every hashing shape the transcript needs.
 */
int wc_blake2s_hash2(byte *out, const size_t out_len,
                     const byte *message1, const size_t message1_len,
                     const byte *message2, const size_t message2_len);

/* Keyed BLAKE2s of a chosen output width, which is what mac1 and mac2 are:
 * keyed BLAKE2s-128, a 16-byte output, NOT a truncated 32-byte digest and NOT
 * an HMAC. The key is 1 to 32 bytes; mac1's is a 32-byte digest and mac2's is
 * the 16-byte cookie, and both have to work.
 */
int wc_blake2s_mac(byte *out, const size_t out_len,
                   const byte *key, const size_t key_len,
                   const byte *message, const size_t message_len);

/* HMAC-BLAKE2s, the key derivation's PRF, into a caller-provided context so
 * one allocation serves a whole derivation. Distinct from wc_blake2s_mac: same
 * hash, different construction, and interchanging them computes a perfectly
 * correct MAC that no peer agrees with.
 */
int wc_blake2s_hmac_prealloc(Blake2s *b2s, byte *out, const size_t out_len,
                             const byte *message, const size_t message_len,
                             const byte *key, const size_t key_len);
/* The context the above needs, for callers that size an allocation. */
#define WG_BLAKE2S_HMAC_CTX_SIZE (sizeof(Blake2s))

/* ChaCha20-Poly1305 with the tag appended to the ciphertext, under an all-zero
 * nonce, for the handshake transcript's fields.
 */
int wc_ChaChaPoly_oneshot_encrypt(byte *out, size_t out_space,
                                  const byte *key,
                                  const byte *in, size_t in_len,
                                  const byte *ad, size_t ad_len);
int wc_ChaChaPoly_oneshot_decrypt(byte *out, size_t out_space,
                                  const byte *key,
                                  const byte *in, size_t in_len,
                                  const byte *ad, size_t ad_len);

/* The data plane, in place over a scatterlist, nonce from a 64-bit counter,
 * exactly as the AES-GCM pair above: four zero bytes then the counter little
 * endian. Decrypt is called with src_len INCLUDING the tag, as its AES
 * counterpart is.
 */
bool wc_ChaChaPoly_encrypt_sg_inplace(struct scatterlist *src, size_t src_len,
                                      const u8 *ad, const size_t ad_len,
                                      const u64 nonce,
                                      const u8 *key, const size_t key_len);
bool wc_ChaChaPoly_decrypt_sg_inplace(struct scatterlist *src, size_t src_len,
                                      const u8 *ad, const size_t ad_len,
                                      const u64 nonce,
                                      const u8 *key, const size_t key_len);

/* XChaCha20-Poly1305, for the cookie reply and nothing else. Its 24-byte nonce
 * is why stock can use a random nonce there at all: the cookie key never
 * changes, so a counter would repeat across reboots.
 */
int wc_XChaChaPoly_oneshot_encrypt(byte *out, size_t out_space,
                                   const byte *key,
                                   const byte *nonce, size_t nonce_len,
                                   const byte *in, size_t in_len,
                                   const byte *ad, size_t ad_len);
int wc_XChaChaPoly_oneshot_decrypt(byte *out, size_t out_space,
                                   const byte *key,
                                   const byte *nonce, size_t nonce_len,
                                   const byte *in, size_t in_len,
                                   const byte *ad, size_t ad_len);

#endif /* the stock primitives are all available */

#endif /* WOLFCRYPTO_SHIM_H */
