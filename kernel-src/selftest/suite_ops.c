// SPDX-License-Identifier: GPL-2.0
/*
 * Copyright (C) 2020-2026 wolfSSL Inc. <info@wolfssl.com>
 *
 * Stock WireGuard's primitives against known answers from outside this module.
 *
 * The vectors come from oracles/stock-primitives-oracle.py in the
 * WOLFGUARD-AGILITY project, which computes them with Python's hashlib and hmac,
 * pyca/cryptography and libsodium. Three sources, none of them wolfCrypt and
 * none of them ours, because every bug this epic has produced had one shape: an
 * implementation checked against itself. A wolfCrypt BLAKE2s compared against a
 * wolfCrypt BLAKE2s agrees with itself whatever it computes.
 *
 * They are the SAME numbers the Go tree's suitewolfstock tests use, from the
 * same script, so a disagreement between the two implementations shows up here
 * rather than as a handshake that silently fails.
 *
 * Tested through the ops tables rather than through the glue, because the
 * wiring is what has gone wrong before: a correct primitive reached with the
 * wrong nonce, the wrong key length or the wrong construction is the failure
 * mode, and only an ops-level test sees it.
 */

#ifdef DEBUG

#ifdef WG_HAVE_STOCK_PRIMITIVES

/* Same directory as this file: a quoted include resolves against the
 * directory of the file containing the directive, which is this one and not
 * the suite_ops.c that includes it.
 */
#include "stock-primitives-vectors.h"

bool __init wg_suite_ops_selftest(void)
{
	const u8 *msg = (const u8 *)KAT_MESSAGE;
	const size_t msg_len = KAT_MESSAGE_LEN;
	const u8 *aad = (const u8 *)KAT_AEADAAD;
	const size_t aad_len = KAT_AEADAAD_LEN;
	bool success = true;

#define T(cond, fmt, ...) do {                                         \
		if (!(cond)) {                                         \
			pr_err("suite_ops self-test: " fmt ": FAIL\n", \
			       ##__VA_ARGS__);                         \
			success = false;                               \
		}                                                      \
	} while (0)

	/* --- BLAKE2s-256, the transcript hash --- */
	{
		const struct wg_hash_ops *h = &wg_hash_blake2s;
		u8 out[BLAKE2S_OUTBYTES];

		T(h->digest_len == sizeof(out), "BLAKE2s digest length is %u",
		  h->digest_len);

		T(h->hash2(h, out, msg, msg_len, NULL, 0) == 0,
		  "BLAKE2s-256 of one input failed outright");
		T(!memcmp(out, KAT_BLAKE2S256, sizeof(out)),
		  "BLAKE2s-256 does not match the oracle");

		/* The two-input form over the SAME bytes split in the middle.
		 * The transcript always hashes two things, so this is the path
		 * that actually runs, and splitting an external vector is what
		 * checks it without inventing a second answer.
		 */
		memset(out, 0, sizeof(out));
		T(h->hash2(h, out, msg, 7, msg + 7, msg_len - 7) == 0,
		  "BLAKE2s-256 of two inputs failed outright");
		T(!memcmp(out, KAT_BLAKE2S256, sizeof(out)),
		  "H(a || b) differs from H(ab), so the two-input path is wrong");
	}

	/* --- keyed BLAKE2s-128, which is mac1 and mac2 --- */
	{
		const struct wg_hash_ops *h = &wg_hash_blake2s;
		u8 out[16];

		T(h->mac(h, out, sizeof(out), KAT_MACKEY, 32,
			 msg, msg_len) == 0,
		  "keyed BLAKE2s-128 failed outright");
		T(!memcmp(out, KAT_BLAKE2S128_KEYED, sizeof(out)),
		  "keyed BLAKE2s-128 does not match the oracle");

		/* A 16-byte keyed BLAKE2s is NOT the first 16 bytes of a
		 * 32-byte one: the output length is bound into the parameter
		 * block. An implementation that truncates instead of asking for
		 * the width produces a MAC no stock peer accepts, and this is
		 * what catches it.
		 */
		{
			u8 wide[BLAKE2S_OUTBYTES];

			T(h->mac(h, wide, sizeof(wide), KAT_MACKEY, 32,
				 msg, msg_len) == 0,
			  "keyed BLAKE2s-256 failed outright");
			T(memcmp(wide, out, sizeof(out)) != 0,
			  "a 16-byte keyed BLAKE2s equals the first 16 bytes of "
			  "a 32-byte one, which BLAKE2s does not do");
		}

		/* mac2's key is the 16-byte cookie, not a digest, so a keyed
		 * BLAKE2s has to accept a short key at all.
		 */
		T(h->mac(h, out, sizeof(out), KAT_MACKEY, 16,
			 msg, msg_len) == 0,
		  "keyed BLAKE2s refused a 16-byte key, which is what mac2 uses");
	}

	/* --- HMAC-BLAKE2s, the key derivation's PRF --- */
	{
		const struct wg_hash_ops *h = &wg_hash_blake2s;
		u8 out[BLAKE2S_OUTBYTES];
		void *ctx;

		ctx = kmalloc(h->hmac_ctx_size, GFP_KERNEL);
		if (!ctx) {
			T(false, "no memory for an HMAC context");
		} else {
			T(h->hmac(h, ctx, out, sizeof(out), KAT_HMACKEY, 32,
				  msg, msg_len) == 0,
			  "HMAC-BLAKE2s failed outright");
			T(!memcmp(out, KAT_BLAKE2S_HMAC, sizeof(out)),
			  "HMAC-BLAKE2s does not match the oracle");

			/* The PRF and the field MAC are different
			 * constructions over the same hash. Interchanging them
			 * computes a perfectly correct MAC of the wrong thing,
			 * whose only symptom is a peer rejecting mac1.
			 */
			{
				u8 as_mac[BLAKE2S_OUTBYTES];

				T(h->mac(h, as_mac, sizeof(as_mac),
					 KAT_HMACKEY, 32, msg, msg_len) == 0,
				  "keyed BLAKE2s-256 failed outright");
				T(memcmp(as_mac, out, sizeof(out)) != 0,
				  "HMAC-BLAKE2s and keyed BLAKE2s agree, so one "
				  "of them is not the construction it claims");
			}
			kfree(ctx);
		}
	}

	/* --- X25519 --- */
	{
		const struct wg_dh_ops *d = &wg_dh_x25519;
		u8 pub[CURVE25519_KEYSIZE];
		u8 shared[CURVE25519_KEYSIZE];

		T(d->public_key_len == CURVE25519_KEYSIZE &&
		  d->private_key_len == CURVE25519_KEYSIZE,
		  "X25519 key lengths are %u and %u", d->public_key_len,
		  d->private_key_len);

		/* The oracle's private keys are UNCLAMPED, which is the point:
		 * every other implementation accepts one and wolfCrypt refuses
		 * it before doing any arithmetic, so a public key derived here
		 * proves the clamping happens.
		 */
		T((KAT_ALICE_PRIV[0] & 7) != 0 ||
		  (KAT_ALICE_PRIV[31] & 192) != 64,
		  "the oracle's key is already clamped, so this proves nothing");

		T(d->derive_public(KAT_ALICE_PRIV, CURVE25519_KEYSIZE,
				   pub, sizeof(pub)) == 0,
		  "deriving alice's public key failed outright");
		T(!memcmp(pub, KAT_ALICE_PUB, sizeof(pub)),
		  "alice's public key does not match the oracle");

		T(d->derive_public(KAT_BOB_PRIV, CURVE25519_KEYSIZE,
				   pub, sizeof(pub)) == 0,
		  "deriving bob's public key failed outright");
		T(!memcmp(pub, KAT_BOB_PUB, sizeof(pub)),
		  "bob's public key does not match the oracle");

		/* Both directions. A byte-reversed shared secret, which the
		 * wrong endianness produces, passes neither; one that agrees
		 * with itself but not with the oracle is the shape of the bug
		 * this catches.
		 */
		T(d->shared(shared, sizeof(shared),
			    KAT_ALICE_PRIV, CURVE25519_KEYSIZE,
			    KAT_BOB_PUB, CURVE25519_KEYSIZE) == 0,
		  "alice's shared secret failed outright");
		T(!memcmp(shared, KAT_X25519_SHARED, sizeof(shared)),
		  "alice's shared secret does not match the oracle");

		memset(shared, 0, sizeof(shared));
		T(d->shared(shared, sizeof(shared),
			    KAT_BOB_PRIV, CURVE25519_KEYSIZE,
			    KAT_ALICE_PUB, CURVE25519_KEYSIZE) == 0,
		  "bob's shared secret failed outright");
		T(!memcmp(shared, KAT_X25519_SHARED, sizeof(shared)),
		  "bob's shared secret does not match the oracle");

		/* A P-256 point must be refused rather than reinterpreted: a
		 * cross-curve public key is the symptom of a misrouted
		 * handshake, and both curves take a 32-byte private key so the
		 * public key length is the only thing that can tell.
		 */
		T(d->shared(shared, sizeof(shared),
			    KAT_ALICE_PRIV, CURVE25519_KEYSIZE,
			    KAT_BOB_PUB, 65) != 0,
		  "X25519 accepted a 65-byte public key");
	}

	/* --- ChaCha20-Poly1305, the transcript and data AEAD --- */
	{
		const struct wg_aead_ops *a = &wg_aead_chacha20poly1305;
		u8 sealed[KAT_MESSAGE_LEN + 16];
		u8 opened[KAT_MESSAGE_LEN];

		T(a->key_len == 32 && a->tag_len == 16,
		  "ChaCha20-Poly1305 lengths are %u and %u", a->key_len,
		  a->tag_len);

		/* Sealed under an ALL-ZERO nonce, which is what the transcript
		 * uses, so this checks the wiring and not only the primitive.
		 */
		T(a->seal(sealed, sizeof(sealed), KAT_AEADKEY,
			  msg, msg_len, aad, aad_len) == 0,
		  "sealing failed outright");
		T(!memcmp(sealed, KAT_CHA_CHA_SEALED_ZERO_NONCE, sizeof(sealed)),
		  "the sealed message does not match the oracle");

		/* Opening the ORACLE'S ciphertext, not our own: a round trip
		 * through one implementation proves nothing.
		 */
		T(a->open(opened, sizeof(opened), KAT_AEADKEY,
			  KAT_CHA_CHA_SEALED_ZERO_NONCE,
			  sizeof(sealed), aad, aad_len) == 0,
		  "opening the oracle's ciphertext failed outright");
		T(!memcmp(opened, msg, msg_len),
		  "the opened plaintext is not the message");

		/* A tampered tag must fail. */
		{
			u8 broken[sizeof(sealed)];

			memcpy(broken, KAT_CHA_CHA_SEALED_ZERO_NONCE,
			       sizeof(broken));
			broken[sizeof(broken) - 1] ^= 1;
			T(a->open(opened, sizeof(opened), KAT_AEADKEY,
				  broken, sizeof(broken), aad, aad_len) != 0,
			  "a flipped tag bit still authenticated");
		}

		/* An EMPTY plaintext, with and without additional data. The
		 * first is a handshake response's encrypted_nothing and the
		 * second is every keepalive, and wolfCrypt refuses a NULL data
		 * pointer even at zero length, so an implementation that passes
		 * one fails on the two packets that happen most often. That was
		 * 6ytx.56 in the Go binding.
		 */
		T(a->seal(sealed, 16, KAT_AEADKEY, NULL, 0,
			  aad, aad_len) == 0,
		  "sealing an empty plaintext with AAD failed outright");
		T(!memcmp(sealed, KAT_CHA_CHA_SEALED_EMPTY, 16),
		  "the sealed empty message does not match the oracle");

		T(a->seal(sealed, 16, KAT_AEADKEY, NULL, 0, NULL, 0) == 0,
		  "sealing an empty plaintext with no AAD failed outright");
		T(!memcmp(sealed, KAT_CHA_CHA_SEALED_EMPTY_NO_AAD, 16),
		  "the sealed keepalive does not match the oracle");

		/* And opening one, where the caller wants only the
		 * authentication and passes no plaintext buffer at all.
		 */
		T(a->open(NULL, 0, KAT_AEADKEY, KAT_CHA_CHA_SEALED_EMPTY_NO_AAD,
			  16, NULL, 0) == 0,
		  "opening a keepalive failed outright");
	}

	/* --- XChaCha20-Poly1305, the cookie reply --- */
	{
		const struct wg_cookie_aead_ops *c =
			&wg_cookie_aead_xchacha20poly1305;
		u8 sealed[KAT_MESSAGE_LEN + 16];
		u8 opened[KAT_MESSAGE_LEN];

		T(c->nonce_len == 24,
		  "the cookie AEAD's nonce is %u bytes, not 24", c->nonce_len);

		T(c->seal(sealed, sizeof(sealed), KAT_AEADKEY, KAT_XNONCE,
			  msg, msg_len, aad, aad_len) == 0,
		  "sealing a cookie failed outright");
		T(!memcmp(sealed, KAT_XCHA_CHA_SEALED, sizeof(sealed)),
		  "the sealed cookie does not match the oracle, which is "
		  "libsodium");

		T(c->open(opened, sizeof(opened), KAT_AEADKEY, KAT_XNONCE,
			  KAT_XCHA_CHA_SEALED, sizeof(sealed),
			  aad, aad_len) == 0,
		  "opening libsodium's sealed cookie failed outright");
		T(!memcmp(opened, msg, msg_len),
		  "the opened cookie is not the message");

		/* The cookie AEAD and the transcript AEAD are different
		 * algorithms. Sealing a cookie with the transcript's would
		 * frame a reply of the right length that round trips against
		 * itself and against nothing else.
		 */
		T(memcmp(KAT_XCHA_CHA_SEALED, KAT_CHA_CHA_SEALED_ZERO_NONCE,
			 sizeof(sealed)) != 0,
		  "the two AEADs produced the same ciphertext");
	}

#undef T

	if (success)
		pr_info("suite_ops self-test: pass\n");
	return success;
}

#else /* !WG_HAVE_STOCK_PRIMITIVES */

/* A build without the stock primitives has nothing here to check, and says so
 * rather than silently reporting a pass it did not perform.
 */
bool __init wg_suite_ops_selftest(void)
{
	pr_info("suite_ops self-test: skipped, this build has no stock primitives\n");
	return true;
}

#endif /* WG_HAVE_STOCK_PRIMITIVES */

#endif /* DEBUG */
