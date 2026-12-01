/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Portions Copyright (C) 2020-2026 wolfSSL Inc. <info@wolfssl.com>
 *
 * The primitives a suite names, behind function pointers.
 *
 * Until this header, a suite was an id, a name and a set of lengths, and every
 * primitive was a literal call: wc_ecc_*_exim for all three DH operations,
 * wc_AesGcm_* for both AEADs and the data plane, wc_hmac_oneshot for the MACs
 * and the key derivation, and wc_Hash* for the transcript. A suite could choose
 * its lengths and its hash ALGORITHM, through an int the layout carried, and
 * nothing else.
 *
 * The int is why this exists. WOLFGUARD-AGILITY-6ytx.27 threaded a wc_HashType
 * through every hashing site, which is enough for SHA-256 and SHA-384 and
 * stops dead at BLAKE2s: wc_Hash_ex and its relatives return HASH_TYPE_E for
 * WC_HASH_TYPE_BLAKE2S because the wc_Hashes union has no blake2 member, and
 * hmac.c does not mention blake2 at all. An algorithm wolfCrypt implements but
 * does not dispatch cannot be reached by an enum, only by its own function, so
 * the suite has to carry functions.
 *
 * Nothing here is wolfCrypt-specific in its interface, and nothing here
 * allocates on behalf of a caller except where a context size says so. The
 * implementations in suite_ops.c are thin wrappers over wolfcrypt_glue.h,
 * which is where the wolfCrypt types stay.
 *
 * WHY NOT A TRAIT OR A KERNEL crypto_alg: a suite is chosen at runtime, from
 * configuration or from the name an inbound initiation carries, so a type
 * parameter cannot express it; and the kernel crypto API's generic dispatch has
 * the same gap for BLAKE2s that wolfCrypt's does, besides being the wrong place
 * to reach a validated module from.
 */

#ifndef _WG_SUITE_OPS_H
#define _WG_SUITE_OPS_H

#include <linux/types.h>

/* For WG_HAVE_STOCK_PRIMITIVES, which decides whether the stock tables below
 * exist at all. Included here rather than relied on from a caller so this
 * header is self-contained however it is reached.
 */
#include "wolfcrypt_glue.h"

struct scatterlist;
struct wg_suite;

/* A suite's key exchange.
 *
 * All three Noise_IKpsk2 DH operations involve the static key, so this is also
 * the one part of a suite a device cannot change without changing its identity.
 * DESIGN-2026-runtime-multisuite.md calls that the single boundary of agility:
 * a device is a P-256 device or an X25519 device, never both at once, and what
 * these ops buy is that the curve is a property of the SUITE rather than of the
 * build.
 *
 * The *_space arguments are the caller's buffer capacity and are checked, not
 * assumed. Handshake state is sized by the maxima over suites and used to the
 * suite's lengths, so a caller that passes sizeof instead of a suite length is
 * the specific mistake worth catching here.
 */
struct wg_dh_ops {
	/* Wire length of a public key: 65 for P-256 X9.63, 32 for X25519. */
	u16 public_key_len;
	u16 private_key_len;
	/* Length of the shared secret, which is 32 for both curves served. */
	u16 shared_secret_len;

	/* Generates a key pair, drawing from wolfCrypt's own DRBG.
	 *
	 * Takes no entropy argument on purpose: a validated module seeds
	 * itself, so handing one in would be wrong rather than merely unused.
	 */
	int (*keypair)(u8 *private, size_t private_space,
		       u8 *public, size_t public_space);

	/* Derives the public key of an existing private key. */
	int (*derive_public)(const u8 *private, size_t private_len,
			     u8 *public, size_t public_space);

	/* The shared secret of a private key and a peer's wire-encoded public
	 * key. A peer key this curve cannot parse must be refused rather than
	 * reinterpreted, since the two curves' encodings differ in length and a
	 * cross-curve key is the symptom of a misrouted handshake.
	 */
	int (*shared)(u8 *secret, size_t secret_space,
		      const u8 *private, size_t private_len,
		      const u8 *public, size_t public_len);
};

/* A suite's AEAD, for the handshake transcript and for the data plane.
 *
 * Both use the same algorithm and the same key length; they differ in how the
 * nonce is formed, which is why they are two pairs of functions rather than
 * one. The transcript's nonce is all zeros, which Noise_IK permits because the
 * key itself is unique per message. The data plane's is a 64-bit counter.
 *
 * The cookie reply is NOT here. Its AEAD can be a different algorithm with a
 * different nonce width, which is exactly what stock WireGuard does by sealing
 * its cookie with XChaCha20-Poly1305 while its transcript uses
 * ChaCha20-Poly1305, so it gets its own ops below.
 */
struct wg_aead_ops {
	/* The key length the AEAD takes, which is a property of the AEAD and
	 * not of the hash that happens to have derived the key. The cookie
	 * encryption key is a DIGEST, so under a suite whose hash is wider than
	 * its AEAD's key those two numbers differ and only this one is right.
	 */
	u16 key_len;
	u16 tag_len;

	/* One-shot over a transcript field, under an all-zero nonce. out_space
	 * is the caller's capacity and must hold in_len + tag_len.
	 */
	int (*seal)(u8 *out, size_t out_space, const u8 *key,
		    const u8 *in, size_t in_len,
		    const u8 *ad, size_t ad_len);
	int (*open)(u8 *out, size_t out_space, const u8 *key,
		    const u8 *in, size_t in_len,
		    const u8 *ad, size_t ad_len);

	/* Data plane, in place over a scatterlist, nonce from the counter.
	 * These return bool rather than an error code because the data path has
	 * one response to any failure, which is to drop the packet.
	 */
	bool (*seal_sg)(struct scatterlist *sg, size_t len,
			const u8 *ad, size_t ad_len,
			u64 counter, const u8 *key);
	bool (*open_sg)(struct scatterlist *sg, size_t len,
			const u8 *ad, size_t ad_len,
			u64 counter, const u8 *key);
};

/* The AEAD that seals a cookie reply.
 *
 * Its own type because its nonce is random and explicit rather than derived: it
 * is the only nonce on the wire, and the key is derived from the responder's
 * static public key and so is the same for every reply that device ever sends,
 * which is what makes a per-message random nonce necessary.
 */
struct wg_cookie_aead_ops {
	u16 key_len;
	u16 tag_len;
	/* Width of the nonce this AEAD takes, and so of the nonce field in a
	 * cookie reply: 16 for AES-GCM here, 24 for XChaCha20-Poly1305. The
	 * wire layout carries the same number because it sizes the message;
	 * wg_suite_ops_check refuses a suite where the two disagree.
	 */
	u16 nonce_len;

	int (*seal)(u8 *out, size_t out_space, const u8 *key,
		    const u8 *nonce, const u8 *in, size_t in_len,
		    const u8 *ad, size_t ad_len);
	int (*open)(u8 *out, size_t out_space, const u8 *key,
		    const u8 *nonce, const u8 *in, size_t in_len,
		    const u8 *ad, size_t ad_len);
};

/* A suite's hash family: the transcript hash, the key derivation's PRF, and the
 * field MAC. One struct because a suite names one family and all three move
 * together, and three function pointers because in stock WireGuard they are
 * three different constructions over one hash: BLAKE2s-256 for the transcript,
 * HMAC-BLAKE2s for the derivation, and keyed BLAKE2s-128 for mac1 and mac2.
 *
 * Treating the derivation and the field MAC as the same function is the mistake
 * this split exists to prevent. Under SHA-256 both are HMAC, so the two are
 * interchangeable and nothing notices; under BLAKE2s they are not, and the only
 * symptom is a peer rejecting mac1, which looks exactly like a wrong key.
 */
struct wg_hash_ops {
	u16 digest_len;
	/* The longest MAC this family can produce, which bounds a suite's
	 * mac_len and cookie_len. Not necessarily the digest length: BLAKE2s
	 * produces a 32-byte digest and WireGuard keys mac1 with a 16-byte
	 * keyed BLAKE2s.
	 */
	u16 mac_max_len;
	/* Bytes the caller must provide as hmac's ctx. The context cannot live
	 * on the stack: struct Hmac is 832 bytes when SHA-3 is enabled and
	 * Kbuild sets -Wframe-larger-than=2048, so the derivation allocates one
	 * for its whole run and passes it to each expansion.
	 */
	size_t hmac_ctx_size;
	/* The wolfCrypt hash enum, for implementations that go through generic
	 * dispatch, or WC_HASH_TYPE_NONE for one that cannot. BLAKE2s is the
	 * second kind and is the reason these ops exist.
	 */
	int wc_hash_type;

	/* out = H(a || b). b may be NULL with b_len 0.
	 *
	 * out MAY alias a, which mixing into a transcript relies on: the hash
	 * state has already consumed a by the time the digest is written.
	 */
	int (*hash2)(const struct wg_hash_ops *h, u8 *out,
		     const u8 *a, size_t a_len,
		     const u8 *b, size_t b_len);

	/* The key derivation's PRF, writing digest_len bytes. ctx is
	 * hmac_ctx_size bytes of caller-provided scratch, reusable across
	 * calls and holding nothing the caller may read.
	 */
	int (*hmac)(const struct wg_hash_ops *h, void *ctx,
		    u8 *out, size_t out_space,
		    const u8 *key, size_t key_len,
		    const u8 *msg, size_t msg_len);

	/* The field MAC, writing exactly out_len bytes, which may be shorter
	 * than a digest. A truncated HMAC under SHA-256 and SHA-384; a keyed
	 * BLAKE2s of that output width under stock.
	 */
	int (*mac)(const struct wg_hash_ops *h, u8 *out, size_t out_len,
		   const u8 *key, size_t key_len,
		   const u8 *msg, size_t msg_len);
};

/* The deployed primitives. One instance per algorithm rather than per suite,
 * because the two deployed suites differ only in their hash.
 */
extern const struct wg_dh_ops wg_dh_p256;
extern const struct wg_aead_ops wg_aead_aes256gcm;
extern const struct wg_cookie_aead_ops wg_cookie_aead_aes256gcm;
extern const struct wg_hash_ops wg_hash_sha256;
extern const struct wg_hash_ops wg_hash_sha384;

#ifdef WG_HAVE_STOCK_PRIMITIVES
/* Stock WireGuard's primitives. Present only in a build whose wolfSSL carries
 * all five of them, which a validated build does not: see
 * WG_HAVE_STOCK_PRIMITIVES in wolfcrypt_glue.h. A suite naming these is
 * therefore absent from a FIPS artifact rather than merely unused by it.
 */
extern const struct wg_dh_ops wg_dh_x25519;
extern const struct wg_aead_ops wg_aead_chacha20poly1305;
extern const struct wg_cookie_aead_ops wg_cookie_aead_xchacha20poly1305;
extern const struct wg_hash_ops wg_hash_blake2s;
#endif

/* Does this suite's layout agree with the primitives it names?
 *
 * Returns 0, or -EINVAL after logging which quantity disagrees.
 *
 * The lengths exist in two places on purpose: the layout owns them because they
 * size the messages on the wire, and the ops own them because they are
 * properties of the algorithms. That is one definition too many, and this is
 * what keeps it from being a divergence. A suite assembled with, say, a 24-byte
 * XChaCha nonce and a layout still claiming 16 would otherwise frame a short
 * cookie reply and fail only under load, which is the one condition no test
 * induces.
 *
 * Called from module init over every known suite, so a mis-assembled suite
 * refuses to load rather than failing on a wire.
 */
int wg_suite_ops_check(const struct wg_suite *s);

#ifdef DEBUG
/* The stock primitives against known answers from outside this module. Reports
 * a pass it did not perform for no reason: a build without those primitives
 * says it skipped them.
 */
bool wg_suite_ops_selftest(void);
#endif

#endif /* _WG_SUITE_OPS_H */
