// SPDX-License-Identifier: GPL-2.0
/*
 * Portions Copyright (C) 2020-2026 wolfSSL Inc. <info@wolfssl.com>
 *
 * The deployed suites' primitives, as ops tables over wolfcrypt_glue.h.
 *
 * Every function here is a wrapper whose body is the call the suite used to
 * make literally. That is deliberate: this file introduces no new behaviour, so
 * the two deployed suites can be shown to be bit-identical across the change,
 * and whatever a later suite gets wrong is in that suite's own file rather than
 * tangled with the refactor that made room for it.
 *
 * Two exceptions, both of which the literal calls got wrong for a suite nothing
 * has exercised yet, and both of which are the reason an ops table beats an
 * enum:
 *
 * 1. The AEAD key length is the AEAD's, not the hash's. The cookie encryption
 *    key is a digest of the cookie label and a static public key, and the old
 *    call passed hash_len as the key length. That is 32 under SHA-256, which
 *    AES-256 accepts, and 48 under SHA-384, which wc_AesGcmSetKey refuses with
 *    BAD_FUNC_ARG. See WOLFGUARD-AGILITY-3wbj.
 *
 * 2. A field MAC writes its own width, which can be shorter than a digest.
 *    wc_hmac_oneshot refuses an output buffer smaller than the digest, so a
 *    genuinely truncated MAC could not go through it; mac() below computes the
 *    digest and copies the suite's width out.
 */

#include "suite_ops.h"
#include "wire.h"
#include "messages.h"
#include "wolfcrypt_glue.h"

/* ---- P-256 ------------------------------------------------------------- */

/* The curve and the point encoding are properties of THIS exchange, so they are
 * literals in its implementation rather than fields other implementations would
 * have to carry and ignore.
 */
static int p256_keypair(u8 *private, size_t private_space,
			u8 *public, size_t public_space)
{
	return wc_ecc_make_keypair_exim(private, private_space,
					public, public_space,
					WG_CURVE_ID, WG_PUBLIC_KEY_COMPRESSED);
}

static int p256_derive_public(const u8 *private, size_t private_len,
			      u8 *public, size_t public_space)
{
	return wc_ecc_private_to_public_exim(private, private_len,
					     public, public_space,
					     WG_CURVE_ID,
					     WG_PUBLIC_KEY_COMPRESSED);
}

static int p256_shared(u8 *secret, size_t secret_space,
		       const u8 *private, size_t private_len,
		       const u8 *public, size_t public_len)
{
	return wc_ecc_shared_secret_exim(secret, secret_space,
					 private, private_len,
					 public, public_len,
					 WG_CURVE_ID);
}

const struct wg_dh_ops wg_dh_p256 = {
	.public_key_len = WG_PUBLIC_KEY_LEN,
	.private_key_len = WG_PRIVATE_KEY_LEN,
	/* The x coordinate of the shared point, which for P-256 is the field
	 * element width and happens to equal the private key width.
	 */
	.shared_secret_len = WG_PRIVATE_KEY_LEN,
	.keypair = p256_keypair,
	.derive_public = p256_derive_public,
	.shared = p256_shared,
};

/* ---- AES-256-GCM ------------------------------------------------------- */

static int aesgcm_seal(u8 *out, size_t out_space, const u8 *key,
		       const u8 *in, size_t in_len,
		       const u8 *ad, size_t ad_len)
{
	/* NULL iv of length 0 is an all-zero nonce, which Noise_IK permits
	 * because every transcript key is used once: uniqueness of the
	 * { key, iv } tuple comes from the key, through the ephemeral keypair
	 * and the three DH mixes.
	 */
	return wc_AesGcm_oneshot_encrypt(out, out_space,
					 key, WG_SYMMETRIC_KEY_LEN,
					 in, in_len, NULL, 0,
					 ad, ad_len, NOISE_AUTHTAG_LEN);
}

static int aesgcm_open(u8 *out, size_t out_space, const u8 *key,
		       const u8 *in, size_t in_len,
		       const u8 *ad, size_t ad_len)
{
	return wc_AesGcm_oneshot_decrypt(out, out_space,
					 key, WG_SYMMETRIC_KEY_LEN,
					 in, in_len, NULL, 0,
					 ad, ad_len, NOISE_AUTHTAG_LEN);
}

static bool aesgcm_seal_sg(struct scatterlist *sg, size_t len,
			   const u8 *ad, size_t ad_len,
			   u64 counter, const u8 *key)
{
	return wc_AesGcm_encrypt_sg_inplace(sg, len, ad, ad_len, counter,
					    key, WG_SYMMETRIC_KEY_LEN);
}

static bool aesgcm_open_sg(struct scatterlist *sg, size_t len,
			   const u8 *ad, size_t ad_len,
			   u64 counter, const u8 *key)
{
	return wc_AesGcm_decrypt_sg_inplace(sg, len, ad, ad_len, counter,
					    key, WG_SYMMETRIC_KEY_LEN);
}

const struct wg_aead_ops wg_aead_aes256gcm = {
	.key_len = WG_SYMMETRIC_KEY_LEN,
	.tag_len = NOISE_AUTHTAG_LEN,
	.seal = aesgcm_seal,
	.open = aesgcm_open,
	.seal_sg = aesgcm_seal_sg,
	.open_sg = aesgcm_open_sg,
};

static int aesgcm_cookie_seal(u8 *out, size_t out_space, const u8 *key,
			      const u8 *nonce, const u8 *in, size_t in_len,
			      const u8 *ad, size_t ad_len)
{
	/* WG_SYMMETRIC_KEY_LEN, not the length of the digest the key came from.
	 * See the second note at the top of this file.
	 */
	return wc_AesGcm_oneshot_encrypt(out, out_space,
					 key, WG_SYMMETRIC_KEY_LEN,
					 in, in_len,
					 nonce, COOKIE_NONCE_LEN,
					 ad, ad_len, NOISE_AUTHTAG_LEN);
}

static int aesgcm_cookie_open(u8 *out, size_t out_space, const u8 *key,
			      const u8 *nonce, const u8 *in, size_t in_len,
			      const u8 *ad, size_t ad_len)
{
	return wc_AesGcm_oneshot_decrypt(out, out_space,
					 key, WG_SYMMETRIC_KEY_LEN,
					 in, in_len,
					 nonce, COOKIE_NONCE_LEN,
					 ad, ad_len, NOISE_AUTHTAG_LEN);
}

const struct wg_cookie_aead_ops wg_cookie_aead_aes256gcm = {
	.key_len = WG_SYMMETRIC_KEY_LEN,
	.tag_len = NOISE_AUTHTAG_LEN,
	.nonce_len = COOKIE_NONCE_LEN,
	.seal = aesgcm_cookie_seal,
	.open = aesgcm_cookie_open,
};

/* ---- SHA-256 and SHA-384 ----------------------------------------------- */

/* Both go through wolfCrypt's generic hash and HMAC dispatch, so one set of
 * functions serves both and reads the algorithm out of the ops it was called
 * through. BLAKE2s is in neither dispatch and so cannot reuse any of this,
 * which is the whole reason these are function pointers.
 */
static int wc_generic_hash2(const struct wg_hash_ops *h, u8 *out,
			    const u8 *a, size_t a_len,
			    const u8 *b, size_t b_len)
{
	if (!b || !b_len)
		return wc_hash_oneshot(h->wc_hash_type, out, a, a_len);
	return wc_hash_oneshot2(h->wc_hash_type, out, a, a_len, b, b_len);
}

static int wc_generic_hmac(const struct wg_hash_ops *h, void *ctx,
			   u8 *out, size_t out_space,
			   const u8 *key, size_t key_len,
			   const u8 *msg, size_t msg_len)
{
	return wc_hmac_oneshot_prealloc((struct Hmac *)ctx, h->wc_hash_type,
					out, out_space, msg, msg_len,
					key, key_len);
}

static int wc_generic_mac(const struct wg_hash_ops *h, u8 *out, size_t out_len,
			  const u8 *key, size_t key_len,
			  const u8 *msg, size_t msg_len)
{
	u8 digest[WC_MAX_DIGEST_SIZE];
	int ret;

	if (out_len > h->digest_len)
		return -EINVAL;

	/* Through the digest rather than straight into out, because
	 * wc_hmac_oneshot refuses a buffer shorter than the digest and a field
	 * MAC is allowed to be shorter. It is not shorter for either deployed
	 * suite, where mac_len equals the digest length, so this costs one copy
	 * of 32 or 48 bytes on a path that is already doing an HMAC.
	 */
	ret = wc_hmac_oneshot(h->wc_hash_type, digest, sizeof(digest),
			      msg, msg_len, key, key_len);
	if (ret == 0)
		memcpy(out, digest, out_len);
	memzero_explicit(digest, sizeof(digest));
	return ret;
}

const struct wg_hash_ops wg_hash_sha256 = {
	.digest_len = WC_SHA256_DIGEST_SIZE,
	.mac_max_len = WC_SHA256_DIGEST_SIZE,
	.hmac_ctx_size = sizeof(struct Hmac),
	.wc_hash_type = WC_SHA256,
	.hash2 = wc_generic_hash2,
	.hmac = wc_generic_hmac,
	.mac = wc_generic_mac,
};

const struct wg_hash_ops wg_hash_sha384 = {
	.digest_len = WC_SHA384_DIGEST_SIZE,
	.mac_max_len = WC_SHA384_DIGEST_SIZE,
	.hmac_ctx_size = sizeof(struct Hmac),
	.wc_hash_type = WC_SHA384,
	.hash2 = wc_generic_hash2,
	.hmac = wc_generic_hmac,
	.mac = wc_generic_mac,
};

/* ---- consistency ------------------------------------------------------- */

/* One macro so a failure names the quantity and both numbers rather than a line
 * number. A suite that fails this does not load, and the message is what tells
 * whoever assembled it which of the two definitions to correct.
 */
#define WG_OPS_WANT(cond, what, a, b)                                        \
	do {                                                                 \
		if (!(cond)) {                                               \
			pr_err("suite %s: %s disagrees, layout %u ops %u\n", \
			       s->name, (what), (unsigned int)(a),               \
			       (unsigned int)(b));                               \
			return -EINVAL;                                      \
		}                                                            \
	} while (0)

int wg_suite_ops_check(const struct wg_suite *s)
{
	const struct wg_wire_layout *l;

	if (!s || !s->layout || !s->dh || !s->aead || !s->cookie_aead ||
	    !s->hash || !s->identifier) {
		pr_err("suite %s is missing a primitive table\n",
		       s && s->name ? s->name : "(unnamed)");
		return -EINVAL;
	}
	if (!s->dh->keypair || !s->dh->derive_public || !s->dh->shared ||
	    !s->aead->seal || !s->aead->open ||
	    !s->aead->seal_sg || !s->aead->open_sg ||
	    !s->cookie_aead->seal || !s->cookie_aead->open ||
	    !s->hash->hash2 || !s->hash->hmac || !s->hash->mac) {
		pr_err("suite %s has an incomplete primitive table\n", s->name);
		return -EINVAL;
	}

	l = s->layout;
	WG_OPS_WANT(l->public_key_len == s->dh->public_key_len,
		    "public key length", l->public_key_len,
		    s->dh->public_key_len);
	WG_OPS_WANT(l->private_key_len == s->dh->private_key_len,
		    "private key length", l->private_key_len,
		    s->dh->private_key_len);
	WG_OPS_WANT(l->hash_len == s->hash->digest_len,
		    "hash length", l->hash_len, s->hash->digest_len);
	WG_OPS_WANT(l->authtag_len == s->aead->tag_len,
		    "auth tag length", l->authtag_len, s->aead->tag_len);
	WG_OPS_WANT(l->authtag_len == s->cookie_aead->tag_len,
		    "cookie auth tag length", l->authtag_len,
		    s->cookie_aead->tag_len);
	WG_OPS_WANT(l->cookie_nonce_len == s->cookie_aead->nonce_len,
		    "cookie nonce length", l->cookie_nonce_len,
		    s->cookie_aead->nonce_len);

	/* A MAC may be shorter than its family's widest output but never
	 * longer, and a cookie IS a MAC output: the responder computes it as a
	 * keyed MAC of the source address, and mac2 is then keyed by it. That
	 * is why cookie_len is bounded by the MAC rather than by the hash, and
	 * it is the rule that predicts stock WireGuard's 16-byte cookie instead
	 * of being fitted to it.
	 */
	WG_OPS_WANT(l->mac_len && l->mac_len <= s->hash->mac_max_len,
		    "mac length", l->mac_len, s->hash->mac_max_len);
	WG_OPS_WANT(l->cookie_len && l->cookie_len <= s->hash->mac_max_len,
		    "cookie length", l->cookie_len, s->hash->mac_max_len);

	/* The cookie plaintext is keyed material for mac2, and the key the
	 * cookie is sealed under is a digest. Neither can exceed what the
	 * buffers sized by the maxima can hold, and a digest shorter than the
	 * AEAD's key cannot be truncated into one.
	 */
	WG_OPS_WANT(s->hash->digest_len >= s->cookie_aead->key_len,
		    "digest against cookie key length", s->hash->digest_len,
		    s->cookie_aead->key_len);
	WG_OPS_WANT(l->hash_len <= WG_MAX_HASH_LEN,
		    "hash length against the maximum", l->hash_len,
		    WG_MAX_HASH_LEN);
	WG_OPS_WANT(l->public_key_len <= WG_MAX_PUBLIC_KEY_LEN,
		    "public key length against the maximum", l->public_key_len,
		    WG_MAX_PUBLIC_KEY_LEN);
	WG_OPS_WANT(l->private_key_len <= WG_MAX_PRIVATE_KEY_LEN,
		    "private key length against the maximum",
		    l->private_key_len, WG_MAX_PRIVATE_KEY_LEN);
	WG_OPS_WANT(s->dh->shared_secret_len <= WG_MAX_PRIVATE_KEY_LEN,
		    "shared secret length against the maximum",
		    s->dh->shared_secret_len, WG_MAX_PRIVATE_KEY_LEN);

	return 0;
}

#undef WG_OPS_WANT

/* ---- stock WireGuard's primitives --------------------------------------- */

#ifdef WG_HAVE_STOCK_PRIMITIVES

/* X25519. One static key pair per device means a device is an X25519 device or
 * a P-256 device and never both, which wg_suite_index_add enforces; what these
 * ops buy is that the curve is the suite's rather than the build's.
 */
static int x25519_keypair(u8 *private, size_t private_space,
			  u8 *public, size_t public_space)
{
	return wc_curve25519_keypair_exim(private, private_space,
					  public, public_space);
}

static int x25519_derive_public(const u8 *private, size_t private_len,
				u8 *public, size_t public_space)
{
	return wc_curve25519_private_to_public_exim(private, private_len,
						    public, public_space);
}

static int x25519_shared(u8 *secret, size_t secret_space,
			 const u8 *private, size_t private_len,
			 const u8 *public, size_t public_len)
{
	return wc_curve25519_shared_secret_exim(secret, secret_space,
						private, private_len,
						public, public_len);
}

const struct wg_dh_ops wg_dh_x25519 = {
	.public_key_len = CURVE25519_KEYSIZE,
	.private_key_len = CURVE25519_KEYSIZE,
	.shared_secret_len = CURVE25519_KEYSIZE,
	.keypair = x25519_keypair,
	.derive_public = x25519_derive_public,
	.shared = x25519_shared,
};

static int chachapoly_seal(u8 *out, size_t out_space, const u8 *key,
			   const u8 *in, size_t in_len,
			   const u8 *ad, size_t ad_len)
{
	return wc_ChaChaPoly_oneshot_encrypt(out, out_space, key, in, in_len,
					     ad, ad_len);
}

static int chachapoly_open(u8 *out, size_t out_space, const u8 *key,
			   const u8 *in, size_t in_len,
			   const u8 *ad, size_t ad_len)
{
	return wc_ChaChaPoly_oneshot_decrypt(out, out_space, key, in, in_len,
					     ad, ad_len);
}

static bool chachapoly_seal_sg(struct scatterlist *sg, size_t len,
			       const u8 *ad, size_t ad_len,
			       u64 counter, const u8 *key)
{
	return wc_ChaChaPoly_encrypt_sg_inplace(sg, len, ad, ad_len, counter,
						key,
						CHACHA20_POLY1305_AEAD_KEYSIZE);
}

static bool chachapoly_open_sg(struct scatterlist *sg, size_t len,
			       const u8 *ad, size_t ad_len,
			       u64 counter, const u8 *key)
{
	return wc_ChaChaPoly_decrypt_sg_inplace(sg, len, ad, ad_len, counter,
						key,
						CHACHA20_POLY1305_AEAD_KEYSIZE);
}

const struct wg_aead_ops wg_aead_chacha20poly1305 = {
	.key_len = CHACHA20_POLY1305_AEAD_KEYSIZE,
	.tag_len = CHACHA20_POLY1305_AEAD_AUTHTAG_SIZE,
	.seal = chachapoly_seal,
	.open = chachapoly_open,
	.seal_sg = chachapoly_seal_sg,
	.open_sg = chachapoly_open_sg,
};

/* The cookie reply's AEAD is a DIFFERENT algorithm from the transcript's, which
 * is the whole reason a suite carries two: XChaCha20-Poly1305 takes a 24-byte
 * nonce, and a random nonce is what the cookie key needs, since that key is
 * derived from the responder's static public key and never changes.
 */
static int xchachapoly_cookie_seal(u8 *out, size_t out_space, const u8 *key,
				   const u8 *nonce, const u8 *in, size_t in_len,
				   const u8 *ad, size_t ad_len)
{
	return wc_XChaChaPoly_oneshot_encrypt(out, out_space, key,
					      nonce, XCHACHA20_POLY1305_AEAD_NONCE_SIZE,
					      in, in_len, ad, ad_len);
}

static int xchachapoly_cookie_open(u8 *out, size_t out_space, const u8 *key,
				   const u8 *nonce, const u8 *in, size_t in_len,
				   const u8 *ad, size_t ad_len)
{
	return wc_XChaChaPoly_oneshot_decrypt(out, out_space, key,
					      nonce, XCHACHA20_POLY1305_AEAD_NONCE_SIZE,
					      in, in_len, ad, ad_len);
}

const struct wg_cookie_aead_ops wg_cookie_aead_xchacha20poly1305 = {
	.key_len = CHACHA20_POLY1305_AEAD_KEYSIZE,
	.tag_len = CHACHA20_POLY1305_AEAD_AUTHTAG_SIZE,
	.nonce_len = XCHACHA20_POLY1305_AEAD_NONCE_SIZE,
	.seal = xchachapoly_cookie_seal,
	.open = xchachapoly_cookie_open,
};

/* BLAKE2s, and the three constructions stock builds on it. This is the family
 * the whole ops mechanism exists for: BLAKE2s is absent from wolfCrypt's
 * generic hash dispatch AND from its HMAC dispatch, so none of these can be
 * reached by a wc_HashType, and they are three different constructions rather
 * than one with different widths.
 */
static int blake2s_hash2(const struct wg_hash_ops *h, u8 *out,
			 const u8 *a, size_t a_len,
			 const u8 *b, size_t b_len)
{
	return wc_blake2s_hash2(out, h->digest_len, a, a_len, b, b_len);
}

static int blake2s_hmac(const struct wg_hash_ops *h, void *ctx,
			u8 *out, size_t out_space,
			const u8 *key, size_t key_len,
			const u8 *msg, size_t msg_len)
{
	if (out_space < h->digest_len)
		return -EINVAL;
	return wc_blake2s_hmac_prealloc((Blake2s *)ctx, out, h->digest_len,
					msg, msg_len, key, key_len);
}

static int blake2s_mac(const struct wg_hash_ops *h, u8 *out, size_t out_len,
		       const u8 *key, size_t key_len,
		       const u8 *msg, size_t msg_len)
{
	if (out_len > h->mac_max_len)
		return -EINVAL;
	/* Keyed BLAKE2s of exactly out_len bytes, which for WireGuard is 16.
	 * Not a truncated 32-byte digest: a keyed BLAKE2s-128 and the first 16
	 * bytes of a keyed BLAKE2s-256 are different values, because the
	 * output length is bound into the parameter block.
	 */
	return wc_blake2s_mac(out, out_len, key, key_len, msg, msg_len);
}

const struct wg_hash_ops wg_hash_blake2s = {
	.digest_len = BLAKE2S_OUTBYTES,
	.mac_max_len = BLAKE2S_OUTBYTES,
	.hmac_ctx_size = WG_BLAKE2S_HMAC_CTX_SIZE,
	/* Not in wolfCrypt's generic dispatch at all, which is the fact that
	 * made a function table necessary.
	 */
	.wc_hash_type = WC_HASH_TYPE_NONE,
	.hash2 = blake2s_hash2,
	.hmac = blake2s_hmac,
	.mac = blake2s_mac,
};

#endif /* WG_HAVE_STOCK_PRIMITIVES */

#ifdef DEBUG
#include "selftest/suite_ops.c"
#endif
