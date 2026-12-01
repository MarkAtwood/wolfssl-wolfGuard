/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Copyright (C) 2015-2019 Jason A. Donenfeld <Jason@zx2c4.com>. All Rights Reserved.
 *
 * Portions Copyright (C) 2020-2026 wolfSSL Inc. <info@wolfssl.com>
 *
 * Handshake message layout, computed from the suite in force rather than fixed
 * at compile time.
 *
 * The packed message_handshake_* structs this replaces made every field offset
 * a compile-time constant, which is correct for exactly one suite. Two things
 * move the handshake messages around: the public key encoding, which sets the
 * ephemeral field and the plaintext of encrypted_static, and the hash, which
 * sets the MAC length and the cookie. message_data does not move under either,
 * so it keeps its struct.
 *
 * Unlike the Go wire package this mirrors, nothing here copies. Go parses into
 * a struct of its own; a kernel module cannot, because Kbuild sets
 * -Wframe-larger-than=2048 and a parsed initiation is 246 bytes today and
 * around 1100 under a post-quantum suite, which with the rest of a frame gets
 * uncomfortable. So a view is a set of pointers into the caller's buffer, and
 * both parsing and building go through the same view.
 *
 * Scalars are read and written with the unaligned helpers. The packed structs
 * got away without them by construction; a pointer into skb->data has no such
 * guarantee, and the integer fields sit at offset 4 and 8 of a UDP payload
 * whose alignment is not ours to assume.
 */

#ifndef _WG_WIRE_H
#define _WG_WIRE_H

#include <linux/kernel.h>
#include <linux/types.h>
/* The unaligned helpers moved from asm/ to linux/ during the 6.12 cycle, and
 * this tree builds against kernels on both sides of that. __has_include rather
 * than a version test, matching wolfcrypt_glue.h, because a vendor kernel's
 * version number says little about which headers it carries.
 */
#if defined(__has_include)
#if __has_include(<linux/unaligned.h>)
#include <linux/unaligned.h>
#else
#include <asm/unaligned.h>
#endif
#else
#include <asm/unaligned.h>
#endif

#include "messages.h"
#include "wire_name.h"
#include "suite_ops.h"

/* The lengths a suite contributes to the wire format. Everything else about a
 * message is fixed: the 4-byte header, the index fields, and the timestamp
 * plaintext.
 */
struct wg_wire_layout {
	u16 public_key_len;   /* ephemeral, and the plaintext of encrypted_static */
	u16 private_key_len;  /* not wire-facing; sizes handshake state */
	u16 hash_len;         /* transcript hash and chaining key; not wire-facing */
	/* The hash ALGORITHM used to live here, as a wolfCrypt wc_HashType, and
	 * is now a function table on the suite. An enum reaches every algorithm
	 * wolfCrypt dispatches generically and no others, which excludes
	 * BLAKE2s; see suite_ops.h. What remains here is lengths, which is what
	 * a wire layout should have been all along.
	 */
	u16 authtag_len;      /* AEAD tag on each encrypted field */
	u16 mac_len;          /* mac1 and mac2, each */
	u16 cookie_len;       /* the cookie value inside a cookie reply */
	u16 cookie_nonce_len; /* the cookie reply's nonce */
};

/* The maxima over every suite this module knows, used to SIZE state that is
 * not wire-facing. Handshake state is sized by these and used to the suite's
 * length, so one struct serves every suite and nothing is reallocated per
 * handshake.
 *
 * The distinction that keeps this honest: sizeof on one of those arrays is its
 * CAPACITY and stays correct for zeroing and for bounds. A length handed to a
 * crypto call is a SEMANTIC length and must come from the suite, because after
 * max-sizing the two are no longer the same number. WOLFGUARD-AGILITY-6ytx.25
 * is exactly that substitution.
 */
#define WG_MAX_PUBLIC_KEY_LEN NOISE_PUBLIC_KEY_LEN
#define WG_MAX_PRIVATE_KEY_LEN NOISE_PRIVATE_KEY_LEN
/* 48, a SHA-384 digest, not NOISE_HASH_LEN. Every buffer holding a transcript
 * hash, chaining key, or a key derived from one is sized by this and used to
 * the suite's hash_len. Raising it is what lets a SHA-384 suite coexist with
 * the SHA-256 one in the same build.
 */
#define WG_MAX_HASH_LEN 48

/* The layout of the single suite compiled into this module. Per-suite tables
 * are WOLFGUARD-AGILITY-6ytx.26 and .27; this bead lands the mechanism and
 * wires it to the one suite, so that routing by length has something to route
 * to.
 */
extern const struct wg_wire_layout wg_wire_compiled_layout;

/* Field widths that no suite changes. */
enum wg_wire_fixed {
	WG_WIRE_HEADER_LEN = 4,
	WG_WIRE_INDEX_LEN = 4,
	WG_WIRE_TIMESTAMP_LEN = NOISE_TIMESTAMP_LEN,
};

static inline size_t wg_wire_encrypted(const struct wg_wire_layout *l,
				       size_t plain_len)
{
	return plain_len + l->authtag_len;
}

static inline size_t wg_wire_initiation_size(const struct wg_wire_layout *l)
{
	return WG_WIRE_HEADER_LEN + WG_WIRE_INDEX_LEN +
	       l->public_key_len +
	       wg_wire_encrypted(l, l->public_key_len) +
	       wg_wire_encrypted(l, WG_WIRE_TIMESTAMP_LEN) +
	       2 * (size_t)l->mac_len;
}

static inline size_t wg_wire_response_size(const struct wg_wire_layout *l)
{
	return WG_WIRE_HEADER_LEN + 2 * (size_t)WG_WIRE_INDEX_LEN +
	       l->public_key_len +
	       wg_wire_encrypted(l, 0) +
	       2 * (size_t)l->mac_len;
}

static inline size_t wg_wire_cookie_size(const struct wg_wire_layout *l)
{
	return WG_WIRE_HEADER_LEN + WG_WIRE_INDEX_LEN +
	       l->cookie_nonce_len +
	       wg_wire_encrypted(l, l->cookie_len);
}

/* The MACs are the last two fields of both handshake messages, so their
 * offsets come from the message length. cookie.c works in these terms because
 * it does not care which of the two message types it is covering.
 */
static inline size_t wg_wire_mac1_offset(const struct wg_wire_layout *l,
					 size_t msg_len)
{
	return msg_len - 2 * (size_t)l->mac_len;
}

static inline size_t wg_wire_mac2_offset(const struct wg_wire_layout *l,
					 size_t msg_len)
{
	return msg_len - (size_t)l->mac_len;
}

/* The largest handshake message any supported suite can frame, for stack
 * buffers on the send path. Derived from the compiled layout for now; when a
 * second suite arrives this becomes a max over the table, and the build will
 * fail loudly here rather than overflow a buffer, because the buffers are
 * sized by this and checked against the runtime length.
 */
#define WG_WIRE_MAX_PUBLIC_KEY_LEN WG_PUBLIC_KEY_LEN
/* 48, not NOISE_HASH_LEN: the MACs are hash-length, so a SHA-384 suite makes
 * them 48 and the maximum handshake 282 bytes. Left at 32 this evaluates to
 * 250, which is SHORTER than a 278-byte SHA-384 initiation, and the send path
 * would refuse to frame one.
 */
#define WG_WIRE_MAX_MAC_LEN WG_MAX_HASH_LEN

/* The name tail is part of the bound, not an afterthought. A named suite puts
 * its name and a length byte after the MACs, so a buffer sized from the layout
 * alone is one name short and the send path would refuse to frame the very
 * initiation it was sizing for.
 */
#define WG_WIRE_MAX_HANDSHAKE_LEN                                            \
	(WG_WIRE_HEADER_LEN + 2 * WG_WIRE_INDEX_LEN +                        \
	 WG_WIRE_MAX_PUBLIC_KEY_LEN +                                        \
	 (WG_WIRE_MAX_PUBLIC_KEY_LEN + NOISE_AUTHTAG_LEN) +                  \
	 (NOISE_TIMESTAMP_LEN + NOISE_AUTHTAG_LEN) +                         \
	 2 * WG_WIRE_MAX_MAC_LEN + WG_NAME_MAX_LEN + 1)

/* Views. Each field points into the caller's buffer; none of this owns
 * anything, and a view is only valid while that buffer is.
 */
struct wg_initiation_view {
	u8 *sender_index;
	u8 *unencrypted_ephemeral;
	u8 *encrypted_static;
	u8 *encrypted_timestamp;
	u8 *mac1;
	u8 *mac2;
};

struct wg_response_view {
	u8 *sender_index;
	u8 *receiver_index;
	u8 *unencrypted_ephemeral;
	u8 *encrypted_nothing;
	u8 *mac1;
	u8 *mac2;
};

struct wg_cookie_view {
	u8 *receiver_index;
	u8 *nonce;
	u8 *encrypted_cookie;
};

/* Scalar access. The buffer's alignment is not ours to assume. */
static inline __le32 wg_wire_get_index(const u8 *p)
{
	return get_unaligned((const __le32 *)p);
}

static inline void wg_wire_set_index(u8 *p, __le32 v)
{
	put_unaligned(v, (__le32 *)p);
}

/* Point a view at a buffer. The length is checked against the layout, so a
 * caller that has already routed by length gets a second, cheap confirmation
 * that it routed to the right place.
 */
bool wg_wire_view_initiation(struct wg_initiation_view *v,
			     const struct wg_wire_layout *l,
			     u8 *data, size_t len);
bool wg_wire_view_response(struct wg_response_view *v,
			   const struct wg_wire_layout *l,
			   u8 *data, size_t len);
bool wg_wire_view_cookie(struct wg_cookie_view *v,
			 const struct wg_wire_layout *l,
			 u8 *data, size_t len);

/* Write a message header. Build paths call this first, then fill the view. */
void wg_wire_put_header(u8 *data, enum message_type type);

/* A suite, as far as the wire is concerned: an identifier and the lengths it
 * contributes. The per-suite transcript tables, which is the rest of what a
 * suite means, are 6ytx.26 and .27. The layout is a pointer rather than a
 * value so there is exactly one definition of each suite's lengths.
 */
struct wg_suite {
	u8 id;
	const char *name;
	const struct wg_wire_layout *layout;

	/* The protocol identifier hashed into the transcript root, after the
	 * suite's own name: Hash = H(ChainKey || identifier). It belongs to the
	 * suite rather than to the module because a suite that exists to speak
	 * someone else's protocol has to use their string. Stock WireGuard's is
	 * "WireGuard v1 zx2c4 Jason@zx2c4.com" and ours is
	 * "WolfGuard v1 info@wolfssl.com", and a handshake under the wrong one
	 * derives a different root and fails to authenticate, which is the
	 * intended outcome for every suite but theirs.
	 */
	const char *identifier;

	/* The primitives. Separately pointed at rather than inlined so there is
	 * one definition of each algorithm however many suites name it, and
	 * checked against the layout at module init by wg_suite_ops_check.
	 */
	const struct wg_dh_ops *dh;
	const struct wg_aead_ops *aead;
	const struct wg_cookie_aead_ops *cookie_aead;
	const struct wg_hash_ops *hash;
};

enum wg_suite_ids {
	WG_SUITE_NONE = 0,
	WG_SUITE_LEGACY = 1,
	WG_SUITE_SHA384 = 2,
	WG_SUITE_STOCK = 3,
};

extern const struct wg_suite wg_suite_legacy;
extern const struct wg_suite wg_suite_sha384;
#ifdef WG_HAVE_STOCK_PRIMITIVES
/* Stock WireGuard. Absent from a build whose wolfSSL lacks its primitives,
 * which is how a validated build declines to contain it.
 */
extern const struct wg_suite wg_suite_stock;
#endif

/* Every suite this module knows how to speak, as opposed to the per-device
 * accept set below, which is the subset a given device will answer for.
 * wg_noise_init precomputes a transcript starting state for each of these.
 */
extern const struct wg_suite *const wg_known_suites[];
extern const unsigned int wg_known_suites_n;

/* Small enough that the index is a linear scan. There is no point in a hash
 * table for a handful of entries, and the scan runs once per handshake packet,
 * not per data packet.
 */
enum { WG_MAX_SUITES = 4 };

/* The per-device accept set, indexed by nothing: a scan is the index. An
 * inbound handshake is routed to a suite by its length, so this is what
 * decides which suites a device will answer for.
 */
struct wg_suite_index {
	u8 n;
	const struct wg_suite *suites[WG_MAX_SUITES];
};

void wg_suite_index_init(struct wg_suite_index *ix);

/* Add a suite to a device's accept set.
 *
 * Returns -EEXIST when the suite's initiation or response length already
 * belongs to another suite in the set.
 *
 * Two NAMED suites of equal length are fine and are no longer refused: an
 * initiation carries its suite's name, so identical framing is not ambiguous.
 * What is refused is anything that makes the NAMELESS path ambiguous, because
 * those are told apart by length alone: a suite with no leading colon that is
 * not one of the two frozen constructions, and a named suite whose framing plus
 * its name plus the length byte lands exactly on a nameless initiation size,
 * which would arrive looking nameless.
 */
int wg_suite_index_add(struct wg_suite_index *ix, const struct wg_suite *s);

/* Is this one of the two construction strings permitted to travel with no name
 * at all? Both are deployed and frozen, which is what keeps the set closed.
 */
bool wg_suite_is_frozen_nameless(const struct wg_suite *s);

/* The key exchange a device's accept set is on, or NULL if the set is empty.
 *
 * wg_suite_index_add refuses a suite whose exchange differs from the set's, so
 * this is well defined: a device has one static key pair and every suite it
 * serves is on that key's curve.
 */
const struct wg_dh_ops *wg_suite_index_dh(const struct wg_suite_index *ix);

/* Split a received initiation into the message its suite framed and the name
 * appended after it. False if there is no well-formed tail.
 *
 * name_out must have room for WG_NAME_MAX_LEN bytes and receives a copy. The
 * length is the packet's FINAL byte rather than a fixed offset from the start,
 * because that offset is a property of the suite the name is there to identify:
 * reading it from the front would mean needing the answer to find the question.
 */
bool wg_wire_split_name_tail(const u8 *data, size_t len, size_t *body_len,
			     u8 *name_out, size_t *name_len);

/* Append a name and its length byte, returning the new total or 0 if the name
 * will not fit in cap. The tail sits outside mac1 and mac2 and needs no MAC:
 * altering it changes the initial chaining key, so every key derived afterwards
 * is wrong and the handshake fails to authenticate.
 */
size_t wg_wire_append_name_tail(u8 *data, size_t len, size_t cap,
				const char *name);

/* The length an initiation of this suite has ON THE WIRE, which for a named
 * suite is longer than the message its layout describes.
 */
size_t wg_wire_framed_initiation_size(const struct wg_suite *s);

/* Resolve an initiation's suite from the exact name bytes it carried, or NULL.
 *
 * The match is byte-exact against the accepted name, and a suite's precomputed
 * transcript root is the hash of exactly those bytes, so a hit here means what
 * seeds the handshake is what the peer sent rather than a re-rendering of it.
 */
const struct wg_suite *wg_suite_by_wire_name(const struct wg_suite_index *ix,
					     const u8 *name, size_t len);

/* Resolve a NAMELESS initiation by its length, or NULL.
 *
 * Only the two frozen constructions reach this, and wg_suite_index_add keeps
 * that set closed, so this comparison cannot grow back into the routing table
 * it replaced.
 */
const struct wg_suite *wg_suite_nameless_for_length(const struct wg_suite_index *ix,
						    size_t len);

/* Would this device admit a handshake of this type and length at all?
 *
 * The pre-authentication length gate, and a sanity test rather than a router:
 * it says the length is plausible for something this device serves and nothing
 * about which suite framed it. That question is answered afterwards, by the
 * name an initiation carries or by the index a response or cookie reply names.
 */
bool wg_suite_index_admits_handshake(const struct wg_suite_index *ix,
				     enum message_type type, size_t len);

/* The index a response or cookie reply names, which sits at the same offset
 * under every suite and so is readable before the framing is known. False for
 * a type that names none, or a packet too short to hold one.
 *
 * This is what lets those two messages reach their suite through the handshake
 * or peer they identify, which is why only the initiation carries a name: it is
 * the one handshake message that creates the association the others look up.
 */
bool wg_wire_receiver_index(enum message_type type, const u8 *data, size_t len,
			    __le32 *out);

const struct wg_suite *wg_suite_by_id(const struct wg_suite_index *ix, u8 id);

/* The suite's slot in this index, or -1. Per-suite state that a device holds,
 * such as the cookie keys, is indexed by this rather than by suite id, so the
 * arrays stay WG_MAX_SUITES wide instead of as wide as the id space.
 */
int wg_suite_slot(const struct wg_suite_index *ix, u8 id);

/* A suite by name, over everything this module knows rather than over one
 * device's accept set, because configuration names a suite before any device
 * has agreed to accept it. NULL if the name is not one we implement.
 */
const struct wg_suite *wg_suite_by_name(const char *name);

#ifdef DEBUG
bool wg_wire_selftest(void);
#endif

#endif /* _WG_WIRE_H */
