// SPDX-License-Identifier: GPL-2.0
/*
 * Copyright (C) 2020-2026 wolfSSL Inc. <info@wolfssl.com>
 */

#ifdef DEBUG

/* The per-suite transcript starting state, against vectors computed outside
 * this module.
 *
 * The oracle is Python's hashlib, not wolfCrypt and not this file:
 *
 *   ChainKey = SHA256(suite name)
 *   Hash     = SHA256(ChainKey || "WolfGuard v1 info@wolfssl.com")
 *
 * That matters more here than in most places. These two values are the root of
 * every handshake transcript, so if they are wrong the module still builds,
 * still loads, and simply cannot talk to anything, with no indication of why.
 * Checking them against the code that produced them would prove nothing.
 */
bool __init wg_noise_selftest(void)
{
	/* Noise_IKpsk2_SECP256R1_AesGcm_SHA256, the suite compiled in. */
	static const u8 legacy_ck[NOISE_HASH_LEN] __initconst = {
		0x08, 0x2d, 0xaf, 0xe0, 0xb1, 0x9f, 0xee, 0x70,
		0x6a, 0x69, 0xf2, 0xb9, 0x5c, 0xa6, 0xe1, 0x36,
		0x9f, 0xab, 0xd5, 0x36, 0x5f, 0x0e, 0x91, 0x62,
		0x25, 0x74, 0x73, 0x5b, 0x7f, 0x24, 0xbe, 0x48,
	};
	static const u8 legacy_hash[NOISE_HASH_LEN] __initconst = {
		0x05, 0xb6, 0x88, 0xc3, 0xb9, 0x6e, 0xc7, 0x79,
		0x40, 0x77, 0x80, 0xba, 0xec, 0xbf, 0x19, 0x8e,
		0x39, 0xa1, 0x3d, 0x2c, 0x42, 0x74, 0x45, 0xef,
		0x28, 0x39, 0xcb, 0x5e, 0x21, 0x1b, 0x6a, 0x00,
	};
	/* The SHA-384 suite, which IS registered, checked at its own hash
	 * length against SHA-384 vectors. This is the case the whole per-suite
	 * transcript table exists for: a different name AND a different hash
	 * giving a different root, with an oracle outside this module.
	 */
	static const u8 sha384_ck[WC_SHA384_DIGEST_SIZE] __initconst = {
		0xed, 0x3a, 0x2b, 0x61, 0x9e, 0xfb, 0xf7, 0x55,
		0xe2, 0x92, 0x60, 0x32, 0x52, 0xa9, 0xd4, 0xbd,
		0x61, 0x27, 0xe5, 0x12, 0x2a, 0xb8, 0xd2, 0x50,
		0xfa, 0xcf, 0xc3, 0xf8, 0x6b, 0x08, 0x79, 0x95,
		0x9b, 0xa0, 0x8c, 0xff, 0x0b, 0xf0, 0x1d, 0x0b,
		0x97, 0xa2, 0x7c, 0x1f, 0xa2, 0x16, 0xde, 0x8c,
	};
	static const u8 sha384_hash[WC_SHA384_DIGEST_SIZE] __initconst = {
		0x64, 0xab, 0x5c, 0x5b, 0x46, 0xd4, 0xfc, 0xad,
		0x8e, 0xf4, 0x3d, 0x77, 0xb0, 0x1f, 0xed, 0x35,
		0x16, 0xf2, 0x21, 0x67, 0x49, 0xe3, 0xf7, 0x01,
		0xab, 0x8f, 0x33, 0xa6, 0xf2, 0x06, 0x78, 0x3a,
		0x1e, 0x60, 0xeb, 0xda, 0x19, 0xeb, 0xc5, 0x35,
		0x73, 0xea, 0x3c, 0xf6, 0xcd, 0xa2, 0x80, 0x13,
	};
	/* Noise_IKpsk2_SECP256R1_C_AesGcm_SHA256, the compressed-key suite.
	 * Not registered yet, which is 6ytx.22. Its vectors are here to show
	 * the NAME is what varies the starting state: if it were not bound in,
	 * two suites would share a transcript root and a peer speaking the
	 * wrong one could get further than it should.
	 */
	static const char compressed_name[] __initconst =
		"Noise_IKpsk2_SECP256R1_C_AesGcm_SHA256";
	static const u8 compressed_ck[NOISE_HASH_LEN] __initconst = {
		0x63, 0xa7, 0x17, 0x9a, 0xe1, 0xe2, 0xab, 0x4b,
		0xaf, 0xa1, 0x4a, 0x8b, 0xef, 0x1a, 0xa4, 0x68,
		0xe0, 0x14, 0x66, 0x5b, 0x8e, 0x92, 0xcf, 0xb6,
		0x1d, 0xe3, 0xa8, 0x8d, 0xca, 0x1c, 0xaa, 0x31,
	};
	static const u8 compressed_hash[NOISE_HASH_LEN] __initconst = {
		0x6c, 0xe7, 0x9a, 0xc2, 0xfc, 0x4e, 0x76, 0x82,
		0x36, 0xbe, 0xda, 0xfd, 0x19, 0x57, 0x01, 0x1d,
		0x36, 0x7d, 0x6d, 0x6c, 0x9d, 0xa4, 0x6b, 0x84,
		0xb1, 0xba, 0xe0, 0x2e, 0x73, 0xb5, 0x15, 0xbb,
	};
#ifdef WG_HAVE_STOCK_PRIMITIVES
	/* STOCK WIREGUARD'S transcript root, which is the most load-bearing
	 * pair of values in the whole stock suite: get them wrong and the
	 * module builds, loads, reports no error, and simply cannot talk to
	 * anything.
	 *
	 *   ChainKey = BLAKE2s-256("Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s")
	 *   Hash     = BLAKE2s-256(ChainKey || "WireGuard v1 zx2c4 Jason@zx2c4.com")
	 *
	 * Confirmed three ways, none of them this module. Python hashlib
	 * computes these bytes; the authoritative in-tree module at
	 * wireguard-linux-compat/src/noise.c:34 builds them with exactly that
	 * construction, over arrays sized to strlen with no NUL; and the Go
	 * tree's initialstate tests already assert the same two values and pass
	 * against real stock peers on a rig.
	 *
	 * So this also checks the identifier string, which is the one piece of
	 * the stock suite that is a quotation rather than a computation.
	 */
	static const u8 stock_ck[BLAKE2S_OUTBYTES] __initconst = {
		0x60, 0xe2, 0x6d, 0xae, 0xf3, 0x27, 0xef, 0xc0,
		0x2e, 0xc3, 0x35, 0xe2, 0xa0, 0x25, 0xd2, 0xd0,
		0x16, 0xeb, 0x42, 0x06, 0xf8, 0x72, 0x77, 0xf5,
		0x2d, 0x38, 0xd1, 0x98, 0x8b, 0x78, 0xcd, 0x36,
	};
	static const u8 stock_hash[BLAKE2S_OUTBYTES] __initconst = {
		0x22, 0x11, 0xb3, 0x61, 0x08, 0x1a, 0xc5, 0x66,
		0x69, 0x12, 0x43, 0xdb, 0x45, 0x8a, 0xd5, 0x32,
		0x2d, 0x9c, 0x6c, 0x66, 0x22, 0x93, 0xe8, 0xb7,
		0x0e, 0xe1, 0x9c, 0x65, 0xba, 0x07, 0x9e, 0xf3,
	};
#endif
	const struct noise_suite_transcript *t;
	struct noise_suite_transcript scratch;
	/* Legacy with one field changed, which is how this test asks its
	 * question now that a transcript is computed from a suite rather than
	 * from a layout and a loose string: same hash, same identifier,
	 * different name.
	 */
	struct wg_suite compressed_suite;
	bool success = true;

#define T(cond, fmt, ...) do {                                         \
		if (!(cond)) {                                         \
			pr_err("noise self-test: " fmt ": FAIL\n",     \
			       ##__VA_ARGS__);                         \
			success = false;                               \
		}                                                      \
	} while (0)

	t = wg_noise_transcript_of(WG_SUITE_LEGACY);
	T(t != NULL, "the legacy suite has no precomputed transcript");
	if (t) {
		T(!memcmp(t->chaining_key, legacy_ck, NOISE_HASH_LEN),
		  "the legacy chaining key does not match SHA256(name)");
		T(!memcmp(t->hash, legacy_hash, NOISE_HASH_LEN),
		  "the legacy hash does not match SHA256(ChainKey || identifier)");
	}

	t = wg_noise_transcript_of(WG_SUITE_SHA384);
	T(t != NULL, "the SHA-384 suite has no precomputed transcript");
	if (t) {
		T(!memcmp(t->chaining_key, sha384_ck, WC_SHA384_DIGEST_SIZE),
		  "the SHA-384 chaining key does not match SHA384(name)");
		T(!memcmp(t->hash, sha384_hash, WC_SHA384_DIGEST_SIZE),
		  "the SHA-384 hash does not match SHA384(ChainKey || identifier)");
		/* And the two suites must not share a root. */
		T(memcmp(t->chaining_key, legacy_ck, NOISE_HASH_LEN) != 0,
		  "the SHA-384 and legacy suites share a chaining key prefix");
	}

#ifdef WG_HAVE_STOCK_PRIMITIVES
	t = wg_noise_transcript_of(WG_SUITE_STOCK);
	T(t != NULL, "the stock suite has no precomputed transcript");
	if (t) {
		T(!memcmp(t->chaining_key, stock_ck, BLAKE2S_OUTBYTES),
		  "the stock chaining key does not match BLAKE2s(name): either "
		  "the hash is wrong or the suite name is not stock's");
		T(!memcmp(t->hash, stock_hash, BLAKE2S_OUTBYTES),
		  "the stock hash does not match BLAKE2s(ChainKey || identifier): "
		  "the identifier is probably not stock's");
		/* And it must not share a root with either of ours, which is
		 * what keeps a peer speaking the wrong protocol from getting
		 * further than it should.
		 */
		T(memcmp(t->chaining_key, legacy_ck, NOISE_HASH_LEN) != 0,
		  "the stock and legacy suites share a chaining key");
	}
#endif

	T(wg_noise_transcript_of(WG_SUITE_NONE) == NULL,
	  "WG_SUITE_NONE resolved to a transcript");
	T(wg_noise_transcript_of(200) == NULL,
	  "an unregistered suite id resolved to a transcript");

	/* A different name must give a different root, and the right one. */
	compressed_suite = wg_suite_legacy;
	compressed_suite.name = compressed_name;
	if (precompute_transcript(&compressed_suite, &scratch) == 0) {
		T(!memcmp(scratch.chaining_key, compressed_ck, NOISE_HASH_LEN),
		  "the compressed-suite chaining key is wrong");
		T(!memcmp(scratch.hash, compressed_hash, NOISE_HASH_LEN),
		  "the compressed-suite hash is wrong");
		T(memcmp(scratch.chaining_key, legacy_ck, NOISE_HASH_LEN) != 0,
		  "two different suite names produced the same chaining key, so "
		  "the name is not bound into the transcript");
	} else {
		T(false, "precompute_transcript failed on a second name");
	}

	memzero_explicit(&scratch, sizeof(scratch));

	/* --- the three-output kdf, against vectors computed outside wolfCrypt ---
	 *
	 * This is the test that was missing, and its absence is why 6ytx.48 took
	 * three sessions to find. Everything here checked transcript ROOTS; the
	 * chain built on them was checked only by one implementation talking to
	 * another, and a kernel-to-kernel handshake agrees with itself however
	 * wrong it is.
	 *
	 * The third expansion specifically: it is the one mix_psk asks for, psk2
	 * is mixed in the response, and the step was hardcoded to SHA-256 while
	 * the first two followed the suite. Legacy hid it because legacy IS
	 * SHA-256.
	 *
	 * Vectors from oracles/kdf3-sha384-oracle.py in the WOLFGUARD-AGILITY
	 * project, which uses Python's hmac and hashlib and nothing of ours.
	 */
	{
	/* sha384: HKDF-SHA384 over a 0x01.. chaining key and a 0xf0.. psk. */
	static const u8 sha384_kdf_ck[48] __initconst = {
		0x74, 0xf0, 0xbb, 0x8b, 0xe7, 0x2a, 0xe1, 0x0c, 0x0d, 0xc9, 0xea,
		0x11, 0xb6, 0x08, 0x92, 0xd6, 0x9e, 0x08, 0x0f, 0x50, 0xd1, 0x94,
		0x05, 0x53, 0x70, 0xa0, 0x0f, 0xda, 0x00, 0xa4, 0x14, 0xfb, 0x0f,
		0x3f, 0xb2, 0x7b, 0x9f, 0xe1, 0x4e, 0xeb, 0x2f, 0xb1, 0xd3, 0xd2,
		0x60, 0x2f, 0xb7, 0xb6
	};
	static const u8 sha384_kdf_temp[48] __initconst = {
		0xbc, 0x8e, 0x41, 0x47, 0x15, 0x62, 0xee, 0x2f, 0x46, 0x59, 0xac,
		0x64, 0xb0, 0xee, 0x09, 0xd7, 0x4f, 0xc1, 0xf9, 0xae, 0xc4, 0xdc,
		0x48, 0x28, 0xdf, 0x10, 0xe7, 0x13, 0x5f, 0x5e, 0x7a, 0x86, 0x9a,
		0x4e, 0xd6, 0x80, 0x7c, 0xed, 0x52, 0x1b, 0x83, 0xa7, 0xa9, 0x97,
		0x8e, 0x42, 0x6d, 0x9d
	};
	static const u8 sha384_kdf_key[32] __initconst = {
		0xbd, 0x3e, 0x49, 0xec, 0xcb, 0x9b, 0x70, 0xc6, 0x49, 0x0c, 0x18,
		0x53, 0xac, 0x78, 0xdb, 0x1c, 0xf3, 0xc6, 0x96, 0x0f, 0x55, 0xb0,
		0xac, 0x16, 0xf0, 0x47, 0x91, 0x7d, 0xd4, 0x9d, 0x76, 0x03
	};

	/* sha256: HKDF-SHA256 over a 0x01.. chaining key and a 0xf0.. psk. */
	static const u8 sha256_kdf_ck[32] __initconst = {
		0xaf, 0x6e, 0xfb, 0xfc, 0x6c, 0xf4, 0x1e, 0xc9, 0x56, 0x93, 0xb8,
		0xec, 0xcc, 0xff, 0x82, 0xec, 0xaa, 0x64, 0x3e, 0xad, 0xd8, 0xeb,
		0x1f, 0x5c, 0x46, 0x92, 0x6e, 0x4f, 0x29, 0x96, 0x0e, 0xad
	};
	static const u8 sha256_kdf_temp[32] __initconst = {
		0xef, 0xe0, 0xac, 0x17, 0x7f, 0x5f, 0x21, 0x97, 0x80, 0x01, 0x49,
		0xa4, 0xe3, 0xf8, 0x02, 0xcf, 0x3c, 0xe9, 0xdc, 0xbb, 0xc4, 0x18,
		0xdb, 0x38, 0x54, 0xaa, 0xbb, 0x68, 0x6a, 0x01, 0x26, 0x47
	};
	static const u8 sha256_kdf_key[32] __initconst = {
		0xb1, 0xf4, 0x5b, 0xf7, 0xb0, 0xa4, 0x1d, 0xa2, 0xcc, 0x7e, 0xfc,
		0xb1, 0x8a, 0x44, 0xef, 0x7d, 0xff, 0xbc, 0x9a, 0xbf, 0x06, 0x93,
		0x1e, 0x98, 0x13, 0xf4, 0x5e, 0xe2, 0x91, 0xba, 0xa5, 0x63
	};

		const struct wg_suite *s384 = &wg_suite_sha384;
		const struct wg_suite *s256 = &wg_suite_legacy;
		const struct wg_wire_layout *l384 = s384->layout;
		const struct wg_wire_layout *l256 = s256->layout;
		u8 ck[WG_MAX_HASH_LEN], temp[WG_MAX_HASH_LEN];
		u8 key[NOISE_SYMMETRIC_KEY_LEN];
		u8 psk[NOISE_SYMMETRIC_KEY_LEN];
		u8 seed[WG_MAX_HASH_LEN];
		size_t i;

		for (i = 0; i < sizeof(psk); ++i)
			psk[i] = (u8)(0xf0 + i);

		/* SHA-384: all three outputs, which is what mix_psk asks for. */
		for (i = 0; i < l384->hash_len; ++i)
			seed[i] = (u8)(i + 1);
		memcpy(ck, seed, l384->hash_len);
		T(kdf(s384, ck, temp, key, psk, l384->hash_len, l384->hash_len,
		      sizeof(key), sizeof(psk), ck) == 0,
		  "the SHA-384 three-output kdf failed outright");
		T(!memcmp(ck, sha384_kdf_ck, l384->hash_len),
		  "SHA-384 kdf T(1), the chaining key, does not match the oracle");
		T(!memcmp(temp, sha384_kdf_temp, l384->hash_len),
		  "SHA-384 kdf T(2), the psk temp hash, does not match the oracle");
		T(!memcmp(key, sha384_kdf_key, sizeof(key)),
		  "SHA-384 kdf T(3), the AEAD key, does not match the oracle: this is 6ytx.48");

		/* SHA-256 too, so a fix to the third expansion cannot quietly
		 * break the suite that is actually deployed.
		 */
		for (i = 0; i < l256->hash_len; ++i)
			seed[i] = (u8)(i + 1);
		memcpy(ck, seed, l256->hash_len);
		T(kdf(s256, ck, temp, key, psk, l256->hash_len, l256->hash_len,
		      sizeof(key), sizeof(psk), ck) == 0,
		  "the SHA-256 three-output kdf failed outright");
		T(!memcmp(ck, sha256_kdf_ck, l256->hash_len),
		  "SHA-256 kdf T(1) does not match the oracle");
		T(!memcmp(temp, sha256_kdf_temp, l256->hash_len),
		  "SHA-256 kdf T(2) does not match the oracle");
		T(!memcmp(key, sha256_kdf_key, sizeof(key)),
		  "SHA-256 kdf T(3) does not match the oracle");
	}

#undef T

	if (success)
		pr_info("noise self-test: pass\n");
	return success;
}

#endif
