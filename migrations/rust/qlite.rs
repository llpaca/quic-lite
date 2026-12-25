/* this is a migration from c to rust */
/* date: 20DEC2026 */

#![allow(non_camel_case_types)]
#![allow(nonstandard_style)]

#![allow(dead_code)] // remove this once the whole migration is done

mod defines;

use crate::defines::*;

type ql_variant_t = u64;
struct ql_token_t{
    data: [u8; QL_TOKEN_MAX_LEN],
    len: usize,
    issued_at_ms: u64,
}

struct ql_addr_valid_t{
    validated: bool,
    bytes_received: u64,
    bytes_sent: u64,
}

#[repr(i32)]
enum qlite_err_t{
    OK             = 0,
    ERR_AGAIN      = -1,
    ERR_BUF        = -2,
    ERR_PROTO      = -3,
    ERR_CRYPTO     = -4,
    ERR_STREAM     = -5,
    ERR_FC         = -6,
    ERR_ARGS       = -7,
    ERR_NOMEM      = -8,
    ERR_CLOSED     = -9,
    ERR_INTERNAL   = -10,
    ERR_WOULDBLOCK = -11,
}

#[repr(i32)]
enum ql_pn_space_t{
    PN_SPACE_INITIAL = 0,
    PN_SPACE_HANDSHAKE = 1,
    PN_SPACE_APP = 2,
    PN_SPACE_COUNT = 3,
}

#[repr(u64)]
enum ql_tp_id_t {
    ORIGINAL_DST_CID                    = 0x00,
    MAX_IDLE_TIMEOUT                    = 0x01,
    STATELESS_RESET_TOKEN               = 0x02,
    MAX_UDP_PAYLOAD_SIZE                = 0x03,
    INITIAL_MAX_DATA                    = 0x04,
    INITIAL_MAX_STREAM_DATA_BIDI_LOCAL  = 0x05,
    INITIAL_MAX_STREAM_DATA_BIDI_REMOTE = 0x06,
    INITIAL_MAX_STREAM_DATA_UNI         = 0x07,
    INITIAL_MAX_STREAMS_BIDI            = 0x08,
    INITIAL_MAX_STREAMS_UNI             = 0x09,
    ACK_DELAY_EXPONENT                  = 0x0A,
    MAX_ACK_DELAY                       = 0x0B,
    DISABLE_ACTIVE_MIGRATION            = 0x0C,
    PREFERRED_ADDRESS                   = 0x0D,
    ACTIVE_CONNECTION_ID_LIMIT          = 0x0E,
    INITIAL_SOURCE_CID                  = 0x0F,
    RETRY_SOURCE_CID                    = 0x10,
}

struct ql_keys_t{
    key: [u8; QL_AEAD_KEY_MAX_LEN],
    iv: [u8; QL_AEAD_IV_MAX_LEN],
    hp: [u8; QL_HP_KEY_MAX_LEN],
    key_len: u8,
    iv_len: u8,
    hp_len: u8,
    is_set: bool,
}

struct ql_key_pair_t{
    read: ql_keys_t,
    write: ql_keys_t,
}

struct ql_key_update_t{
    current: ql_key_pair_t,
    next: ql_key_pair_t,
    current_phase: bool,
    update_pending: bool,
    peer_updated: bool,
    update_sent_pn: u64,

    next_read_secret: [u8; QL_SECRET_MAX_LEN],
    next_read_secret_len: usize,
    next_write_secret: [u8; QL_SECRET_MAX_LEN],
    next_write_secret_len: usize,
}

#[repr(i32)]
enum ql_pkt_type_t{
    PKT_VERSION_NEGOTIATION = 0,
    PKT_INITIAL = 1,
    PKT_0RRT = 2,
    PKT_HANDSHAKE = 3,
    PKT_RETRY = 4,
    PKT_1RTT = 5,
}

struct ql_long_hdr_t{
    pkt_type: ql_pkt_type_t,
    first_byte: u8,
    version: u32,
    dst_cid: ql_cid_t,
    src_cid: ql_cid_t,
    token: [u8; QL_TOKEN_MAX_LEN],
    token_len: usize,
    retry_integrity_tag: [u8; QL_AEAD_TAG_LEN],
    is_retry: bool,
    length: u64,
    pkt_num: ql_pkt_num_t,
    pkt_num_len: u8,
}

struct ql_short_hdr_t{
    first_byte: u8,
    dst_cid: ql_cid_t,
    pkt_num: ql_pkt_num_t,
    pkt_num_len: u8,
    spin_bit: bool,
    key_phase: bool,
}

union ql_pkt_hdr_union{
    lhdr: ql_long_hdr_t,
    shdr: ql_short_hdr_t,
}

struct ql_pkt_hdr_t{
    is_long: bool,
    h: ql_pkt_hdr_union,

    payload: *const u8,
    payload_len: usize,
}

fn main(){
    
}