/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Copyright (C) 2015-2019 Jason A. Donenfeld <Jason@zx2c4.com>. All Rights Reserved.
 *
 * Portions Copyright (C) 2020-2026 wolfSSL Inc. <info@wolfssl.com>
 */
#ifndef _WG_NOISE_H
#define _WG_NOISE_H

#include "messages.h"
#include "wire.h"
#include "peerlookup.h"

#include <linux/types.h>
#include <linux/spinlock.h>
#include <linux/atomic.h>
#include <linux/rwsem.h>
#include <linux/mutex.h>
#include <linux/kref.h>

struct noise_replay_counter {
	u64 counter;
	spinlock_t lock;
	unsigned long backtrack[COUNTER_BITS_TOTAL / BITS_PER_LONG];
};

struct noise_symmetric_key {
	u8 key[NOISE_SYMMETRIC_KEY_LEN];
	u64 birthdate;
	bool is_valid;
};

struct noise_keypair {
	struct index_hashtable_entry entry;
	/* The suite these keys were derived under, and so the AEAD the data
	 * plane must use. Taken from the handshake at session start: a keypair
	 * outlives its handshake, and a device can accept several suites, so
	 * looking it up later would be looking up an answer this already knows.
	 */
	const struct wg_suite *suite;
	struct noise_symmetric_key sending;
	atomic64_t sending_counter;
	struct noise_symmetric_key receiving;
	struct noise_replay_counter receiving_counter;
	__le32 remote_index;
	bool i_am_the_initiator;
	struct kref refcount;
	struct rcu_head rcu;
	u64 internal_id;
};

struct noise_keypairs {
	struct noise_keypair __rcu *current_keypair;
	struct noise_keypair __rcu *previous_keypair;
	struct noise_keypair __rcu *next_keypair;
	spinlock_t keypair_update_lock;
};

struct noise_static_identity {
	/* Sized by the maxima, used to the suite's lengths. See wire.h on why
	 * sizeof here is capacity and not a semantic length.
	 */
	u8 static_public[WG_MAX_PUBLIC_KEY_LEN];
	u8 static_private[WG_MAX_PRIVATE_KEY_LEN];
	struct rw_semaphore lock;
	bool has_identity;
};

enum noise_handshake_state {
	HANDSHAKE_ZEROED,
	HANDSHAKE_CREATED_INITIATION,
	HANDSHAKE_CONSUMED_INITIATION,
	HANDSHAKE_CREATED_RESPONSE,
	HANDSHAKE_CONSUMED_RESPONSE
};

struct noise_handshake {
	struct index_hashtable_entry entry;

	enum noise_handshake_state state;
	u64 last_initiation_consumption;

	struct noise_static_identity *static_identity;

	/* The suite this handshake runs under, and therefore the source of
	 * every length below. Set at init to the one the device is built with;
	 * 6ytx.28 is what lets a peer be configured with a different one, and
	 * 6ytx.24 already resolves it per inbound packet.
	 */
	const struct wg_suite *suite;

	/* Sized by the maxima over supported suites, used to this suite's
	 * lengths. None of this is wire-facing, which is what makes max-sizing
	 * safe: it cannot change a byte of a handshake message.
	 */
	u8 ephemeral_private[WG_MAX_PRIVATE_KEY_LEN];		/* ephemeral secret key */
	u8 remote_static[WG_MAX_PUBLIC_KEY_LEN];		/* long term key */
	u8 remote_ephemeral[WG_MAX_PUBLIC_KEY_LEN];		/* ephemeral public key */
	u8 precomputed_static_static[WG_MAX_PRIVATE_KEY_LEN];	/* precomputed shared secret */

	/* 32 bytes by definition of the protocol, not by suite. */
	u8 preshared_key[NOISE_SYMMETRIC_KEY_LEN];

	u8 hash[WG_MAX_HASH_LEN];
	u8 chaining_key[WG_MAX_HASH_LEN];

	u8 latest_timestamp[NOISE_TIMESTAMP_LEN];
	__le32 remote_index;

	/* Protects all members except the immutable (after noise_handshake_
	 * init): remote_static, precomputed_static_static, static_identity.
	 */
	struct rw_semaphore lock;
};

struct wg_device;

int wg_noise_init(void);

void wg_noise_handshake_init(struct noise_handshake *handshake,
			     struct noise_static_identity *static_identity,
			     const u8 peer_public_key[NOISE_PUBLIC_KEY_LEN],
			     const u8 peer_preshared_key[NOISE_SYMMETRIC_KEY_LEN],
			     struct wg_peer *peer);
void wg_noise_handshake_clear(struct noise_handshake *handshake);
static inline void wg_noise_reset_last_sent_handshake(atomic64_t *handshake_ns)
{
	atomic64_set(handshake_ns, ktime_get_coarse_boottime_ns() -
				       (u64)(REKEY_TIMEOUT + 1) * NSEC_PER_SEC);
}

void wg_noise_keypair_put(struct noise_keypair *keypair, bool unreference_now);
struct noise_keypair *wg_noise_keypair_get(struct noise_keypair *keypair);
void wg_noise_keypairs_clear(struct noise_keypairs *keypairs);
bool wg_noise_received_with_keypair(struct noise_keypairs *keypairs,
				    struct noise_keypair *received_keypair);
void wg_noise_expire_current_peer_keypairs(struct wg_peer *peer);

void wg_noise_set_static_identity_private_key(
	struct noise_static_identity *static_identity,
	const struct wg_dh_ops *dh,
	const u8 private_key[NOISE_PRIVATE_KEY_LEN]);
/* The starting state of a handshake transcript, precomputed per suite:
 *   ChainKey = H(suite name)
 *   Hash     = H(ChainKey || identifier)
 * The suite's name is hashed into both, so a peer speaking a different suite
 * cannot complete a handshake even before any length check. That is why this
 * is per suite and not shared bookkeeping.
 */
struct noise_suite_transcript {
	u8 chaining_key[WG_MAX_HASH_LEN];
	u8 hash[WG_MAX_HASH_LEN];
};

const struct noise_suite_transcript *wg_noise_transcript_of(u8 suite_id);

#ifdef DEBUG
bool wg_noise_selftest(void);
#endif

void wg_noise_precompute_static_static(struct wg_peer *peer);

/* The create functions take a buffer and its length rather than a struct,
 * because the message size depends on the suite. They check the length against
 * the layout and refuse a buffer that does not match exactly, so a caller
 * cannot half-fill one. The consume functions take a view, which the caller
 * has already pointed at the received packet.
 */
bool
wg_noise_handshake_create_initiation(u8 *dst, size_t dst_len,
				     struct noise_handshake *handshake);
struct wg_peer *
wg_noise_handshake_consume_initiation(const struct wg_initiation_view *src,
				      const struct wg_suite *suite,
				      struct wg_device *wg);

bool wg_noise_handshake_create_response(u8 *dst, size_t dst_len,
					struct noise_handshake *handshake);
struct wg_peer *
wg_noise_handshake_consume_response(const struct wg_response_view *src,
				    const struct wg_suite *suite,
				    struct wg_device *wg);

bool wg_noise_handshake_begin_session(struct noise_handshake *handshake,
				      struct noise_keypairs *keypairs);

#endif /* _WG_NOISE_H */
