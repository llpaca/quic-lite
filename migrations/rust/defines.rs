//! @file: defines.rs
//! @brief: just a file for me keep all the defines in places and easy to get to
//!
//! DATE: 2026-12-19

#![allow(dead_code)]

pub const QL_VARINT_MAX: u64 = 4_611_686_018_427_387_903; /* 2^62 − 1  16 */
pub const QL_VARINT_1B_MAX: u64 = 63;
pub const QL_VARINT_2B_MAX: u64 = 16_383;
pub const QL_VARINT_4B_MAX: u64 = 1_073_741_823;

/* Minimum encoded sizes for varints — useful for buffer-size assertions */
pub const QL_VARINT_1B_SIZE: usize = 1;
pub const QL_VARINT_2B_SIZE: usize = 2;
pub const QL_VARINT_4B_SIZE: usize = 4;
pub const QL_VARINT_8B_SIZE: usize = 8;

/*
 * Sentinel "no packet number yet received" value.
 * Must not collide with any valid packet number (0 .. 2^62-1).
 */
pub const QL_PKT_NUM_NONE: u64 = u64::MAX;

/* Connection ID 5.1 — opaque, 1–20 bytes; len=0 means zero-length CID */
pub const QL_CID_MAX_LEN: usize = 20;
/* Stateless Reset Token 10.3.2 — exactly 16 bytes */
pub const QL_RESET_TOKEN_LEN: usize = 16;
/* Path validation data 19.17–19.18 — exactly 8 bytes */
pub const QL_PATH_DATA_LEN: usize = 8;

/* 15 — QUIC version identifiers */
pub const QL_VERSION_1: u32 = 0x0000_0001; /* QUIC v1 */
pub const QL_VERSION_NEGOTIATION: u32 = 0x0000_0000; /* Version Negotiation 17.2.1 */
pub const QL_VERSION_RESERVED_MASK: u32 = 0x0A0A_0A0A; /* 6.3 force version-neg */

/* 14.1 — Datagram / MTU limits */
pub const QL_MIN_INITIAL_DATAGRAM_SIZE: usize = 1200; /* client Initial MUST be >= 1200 bytes */
pub const QL_MIN_UDP_PAYLOAD_SIZE: usize = 1200; /* 14.1 path minimum */
pub const QL_MAX_UDP_PAYLOAD_DEFAULT: usize = 65527; /* 18.2 tp default */
pub const QL_PATH_MTU_DEFAULT: usize = 1200; /* conservative initial MTU */
pub const QL_PATH_MTU_ETHERNET: usize = 1472; /* 1500 - 20(IP) - 8(UDP) */

/* 13.2 — ACK tracking */
pub const QL_ACK_RANGE_MAX: usize = 64; /* max ACK ranges we track in one frame */
pub const QL_ACK_DELAY_THRESHOLD: u32 = 2; /* send ACK after this many ack-eliciting pkts */
pub const QL_ACK_TIMEOUT_MS: u64 = 25; /* max ACK delay when not in threshold path */

/* RFC 9002 6.1 / 6.2 — loss detection constants */
pub const QL_LOSS_PACKET_THRESHOLD: u64 = 3; /* kPacketThreshold */
pub const QL_LOSS_TIME_THRESHOLD_NUM: u64 = 9; /* kTimeThreshold = 9/8 */
pub const QL_LOSS_TIME_THRESHOLD_DEN: u64 = 8;
pub const QL_TIMER_GRANULARITY_MS: u64 = 1; /* kGranularity */
pub const QL_INITIAL_RTT_US: u64 = 500_000; /* kInitialRtt = 500ms, used before any sample */

/* Key material sizes (RFC 9001) */
pub const QL_AEAD_KEY_MAX_LEN: usize = 32; /* AES-256-GCM key */
pub const QL_AEAD_IV_MAX_LEN: usize = 12; /* AEAD nonce / IV */
pub const QL_HP_KEY_MAX_LEN: usize = 32; /* header-protection key */
pub const QL_SECRET_MAX_LEN: usize = 48; /* HKDF secret (SHA-384 output size) */

/* 12.1 / RFC 9001 5.3 — AEAD tag is always 16 bytes */
pub const QL_AEAD_TAG_LEN: usize = 16;

/* RFC 9001 5.4.2 — Header-protection sample is always 16 bytes,
 * taken starting 4 bytes after the start of the encoded packet number */
pub const QL_HP_SAMPLE_LEN: usize = 16;
pub const QL_HP_SAMPLE_OFFSET: usize = 4; /* bytes after start of pkt-num field */

/* 12.2 — Coalescing: max datagrams we'll pack before flushing */
pub const QL_MAX_COALESCE_PKTS: usize = 8;

/* Send ring sizes — must be powers of 2 */
pub const QL_SENT_PKT_MAX: usize = 4096; /* sent-packet tracking ring */
pub const QL_STREAM_BUF_SIZE: usize = 65536; /* per-stream tx/rx ring */
pub const QL_OUTBUF_SIZE: usize = 65536; /* assembled-datagram output queue */
pub const QL_CRYPTO_BUF_SIZE: usize = 16384; /* per-level CRYPTO reorder buffer */
pub const QL_CONN_FC_WINDOW_DEFAULT: usize = QL_STREAM_BUF_SIZE * 4; /* connection-level recv window step (4.4.3) */

/* Server limits */
pub const QL_SERVER_MAX_CONNS: usize = 1024;
pub const QL_MAX_CIDS: usize = 8; /* connection IDs we issue/track 5.1 */
pub const QL_MAX_VERSIONS: usize = 16; /* Version Negotiation list */

/* 21.3 — Anti-amplification limit: 3x received bytes before addr validation */
pub const QL_AMPLIFICATION_FACTOR: u64 = 3;

pub const QL_TOKEN_MAX_LEN: usize = 256;

/* 19.8 — STREAM frame bit-flags (within 0x08..0x0F) */
pub const QL_STREAM_FLAG_FIN: u8 = 0x01;
pub const QL_STREAM_FLAG_LEN: u8 = 0x02;
pub const QL_STREAM_FLAG_OFF: u8 = 0x04;

/* 18.2 — Transport parameter defaults */
pub const QL_DEFAULT_ACK_DELAY_EXP: u64 = 3; /* 2^3 = 8 µs units */
pub const QL_DEFAULT_MAX_ACK_DELAY_MS: u64 = 25;
pub const QL_DEFAULT_ACTIVE_CID_LIMIT: u64 = 2;

/* Long-header first-byte bit masks 17.2 */
pub const QL_LONG_HDR_FORM: u8 = 0x80; /* bit 7 = 1 → long header */
pub const QL_LONG_HDR_FIXED_BIT: u8 = 0x40; /* MUST be 1 */
pub const QL_LONG_HDR_TYPE_MASK: u8 = 0x30; /* bits 4-5: long-header packet type */
pub const QL_LONG_HDR_TYPE_SHIFT: u8 = 4;
pub const QL_LONG_HDR_RESERVED_MASK: u8 = 0x0C; /* MUST be 0 after header protection */
pub const QL_LONG_HDR_PKT_NUM_MASK: u8 = 0x03; /* encoded pkt-num length − 1 */

/* Short (1-RTT) header first-byte bit masks 17.3 */
pub const QL_SHORT_HDR_FORM: u8 = 0x00; /* bit 7 = 0 → short header */
pub const QL_SHORT_HDR_FIXED_BIT: u8 = 0x40; /* MUST be 1 */
pub const QL_SHORT_HDR_SPIN_BIT: u8 = 0x20; /* 17.4 latency spin */
pub const QL_SHORT_HDR_RESERVED_MASK: u8 = 0x18; /* MUST be 0 after header protection */
pub const QL_SHORT_HDR_KEY_PHASE: u8 = 0x04; /* key-update phase bit RFC 9001 5.4 */
pub const QL_SHORT_HDR_PKT_NUM_MASK: u8 = 0x03; /* encoded pkt-num length − 1 */

/* Test first byte: long or short? */
#[inline]
pub const fn ql_pkt_is_long(first_byte: u8) -> bool {
    (first_byte & 0x80) != 0
}

#[inline]
pub const fn ql_pkt_is_short(first_byte: u8) -> bool {
    (first_byte & 0x80) == 0
}

/* 17.1 — Maximum packet-number field length in bytes */
pub const QL_PKT_NUM_MAX_ENCODED_LEN: usize = 4;

/* Bitmask of retransmittable frame types for ql_sent_pkt_t.frame_flags */
pub const QL_RETX_FLAG_CRYPTO: u32 = 1 << 0;
pub const QL_RETX_FLAG_STREAM: u32 = 1 << 1;
pub const QL_RETX_FLAG_RESET_STREAM: u32 = 1 << 2;
pub const QL_RETX_FLAG_STOP_SENDING: u32 = 1 << 3;
pub const QL_RETX_FLAG_MAX_DATA: u32 = 1 << 4;
pub const QL_RETX_FLAG_MAX_STREAM_DATA: u32 = 1 << 5;
pub const QL_RETX_FLAG_MAX_STREAMS: u32 = 1 << 6;
pub const QL_RETX_FLAG_NEW_CID: u32 = 1 << 7;
pub const QL_RETX_FLAG_RETIRE_CID: u32 = 1 << 8;
pub const QL_RETX_FLAG_PATH_CHALLENGE: u32 = 1 << 9;
pub const QL_RETX_FLAG_HANDSHAKE_DONE: u32 = 1 << 10;
pub const QL_RETX_FLAG_NEW_TOKEN: u32 = 1 << 11;
pub const QL_RETX_FLAG_PING: u32 = 1 << 12;
pub const QL_RETX_FLAG_DATA_BLOCKED: u32 = 1 << 13;

/*
 * ql_listener_t — a server's shared UDP socket plus a registry of the
 * connections it has demuxed onto it (chunk 7.1). One socket serves every
 * connection; ql_conn_t.fd for a server-side connection just aliases this
 * fd for sending — inbound demux happens here, not in ql_conn_tick.
 */
pub const QL_LISTENER_MAX_CONNS: usize = 256;
pub const QL_LISTENER_ACCEPT_QUEUE: usize = 64;

/*
 * Scratch buffer big enough to hold an unprotected header (first byte +
 * version + two CIDs + token + length field + max 4-byte pkt-num):
 * 1 + 4 + (1+20) + (1+20) + 2 + QL_TOKEN_MAX_LEN + 2 + 4 = 311, rounded up.
 */
pub const QL_PKT_HDR_SCRATCH_MAX: usize = 320;

/* Compile-time sanity checks for the "must be powers of 2" ring sizes */
const _: () = {
    assert!(QL_SENT_PKT_MAX.is_power_of_two());
    assert!(QL_STREAM_BUF_SIZE.is_power_of_two());
    assert!(QL_OUTBUF_SIZE.is_power_of_two());
    assert!(QL_CRYPTO_BUF_SIZE.is_power_of_two());
};