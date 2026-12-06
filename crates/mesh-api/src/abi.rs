//! Canonical C-visible ABI constants and the 64-byte portable [`Event`] descriptor
//! shared across MCU (`esp-xip-modules`), host, WASM, and GPU runtimes.
//!
//! This module is parsed by `cbindgen` when generating `include/xip.h`.

pub const ABI_VERSION: u32 = 4;

/// Success.
pub const OK: i32 = 0;
/// Invalid argument.
pub const ERR_ARG: i32 = -1;
/// The host does not implement this call (or the pin or bus is not allowed).
pub const ERR_UNSUPPORTED: i32 = -2;
/// The peripheral failed.
pub const ERR_IO: i32 = -3;
/// A bounded wait expired.
pub const ERR_TIMEOUT: i32 = -4;
/// The resource is in use (pin owned by another module, no free handle, previous request not yet dispatched).
pub const ERR_BUSY: i32 = -5;
/// Out of memory.
pub const ERR_NOMEM: i32 = -6;
/// No such setting, handle or service.
pub const ERR_NOTFOUND: i32 = -7;
/// The buffer is too small (`*len` says how much is needed).
pub const ERR_SIZE: i32 = -8;
/// A module ended holding managed memory (`mem_alloc`: not recoverable, the slot needs a reboot to be replaced). The stop is reported as failed.
pub const ERR_LEAK: i32 = -9;
/// A nonblocking socket operation would block; wait for another readiness event.
pub const ERR_AGAIN: i32 = -10;
/// A signature or authentication tag did not verify.
pub const ERR_AUTH: i32 = -11;
/// Policy or access check denied the request.
pub const ERR_DENIED: i32 = -12;
/// Malformed or unexpected CBOR payload.
pub const ERR_CBOR: i32 = -13;
/// Event exceeded the bus hop limit.
pub const ERR_HOPS: i32 = -14;
/// In-flight operation or context was canceled.
pub const ERR_CANCELED: i32 = -15;

// PKT: Packets: the unit of every message between modules, and between a module and the application. A packet is a fixed buffer from the host's pool with room in front of the payload for whoever frames it next (a network header, an envelope) and behind it for a tag; a module writes only the payload window. The numbers are the contract of every host, whatever its pool (the C pool of esp-xip-modules, QUIC-lite's pool in a Rust host).
/// Ethernet II + IPv6 + UDP require 62 bytes (66 with one VLAN tag), within this reserve.
/// Bytes in front of the payload window: 80 for link and relay headers, 13 short header, 3 frame header, 36 tagged-CBOR envelope, rounded up to 16.
pub const PKT_HEADROOM: u32 = 144;
/// Largest payload a module can write or send. Larger records are refused with `ERR_SIZE`.
pub const PKT_MAX: u32 = 1500;
/// Smallest pool slot that holds `HEADROOM`, `MAX` and a 60-byte tail (AEAD tag, FCS).
pub const PKT_SLOT_MIN: u32 = 1704;
/// Packet handle meaning "no packet".
pub const PKT_NONE: u32 = 0;
/// Tail reserve behind the payload window (AEAD tag, FCS).
pub const PKT_TAIL: u32 = 60;

// ADDR: Where a packet is sent. A module is addressed by its component (the slot tag), which is also the `from` of what it sends.
/// The application (its packet hook). As `from`: the message came from the application, or the sender cannot be answered.
pub const ADDR_MAIN: u32 = 0;
/// The first address of a link (`link` component): `ADDR_LINK + n`. Frames arrive `from` it, and `send` to it transmits. It is below 2^31 so that
/// `link.open` can return an address like a result, positive, and an error stays negative. Module addresses (component numbers) are below it.
pub const ADDR_LINK: u32 = 0x4000_0000;
/// `send` to this address hands the runtime a CBOR envelope `{1: component, 2: method, 3: id, 5: fields}` to dispatch, the way it dispatches a 0x444d0002 datagram: parsed
/// by the runtime, delivered to the module of the component (or to the sys module, the native fallback, for a native component) as an ordinary request (`CALL_ENVELOPE`), with `from` the
/// sender and `id` the `id` argument of the `send`. The answer comes back to the sender as a message from the module, wrapped as `{1, 2, 3, 6: result}` or `{.., 7: error}`,
/// with the request's component and method and the same `id`. `ERR_ARG` if it is not a valid request envelope, `ERR_NOTFOUND` if no module serves it.
pub const ADDR_ENVELOPE: u32 = 0x3fff_fff0;

// EV: Portable event delivery flags (used in `Event::flags` and `Hw::send_ex`).
/// Request expecting an answer (`EV_REPLY` back to `src_component` with `correlation_id`).
pub const EV_REQUEST: u32 = 1 << 0;
/// Fire-and-forget notification.
pub const EV_ONEWAY: u32 = 1 << 1;
/// Reply to an earlier `EV_REQUEST`.
pub const EV_REPLY: u32 = 1 << 2;
/// Topic publish (router fans out to all matching subscribers).
pub const EV_PUBLISH: u32 = 1 << 3;
/// Cancel an in-flight context/request.
pub const EV_CANCEL: u32 = 1 << 4;

/// Fixed 64-byte portable event descriptor shared across CPU, MCU, WASM, and GPU runtimes.
/// Payloads live in packet slot `pkt_id` at `[data_off .. data_off + data_len]`.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct Event {
    pub correlation_id: u64,
    pub src_component: u32,
    pub dst_component: u32,
    pub method: u32,
    pub flags: u32,
    pub context_id: u32,
    pub generation: u32,
    pub pkt_id: u32,
    pub data_off: u16,
    pub data_len: u16,
    pub hop_count: u16,
    pub status: i16,
    pub timestamp_us: u32,
    pub aux: [u32; 4],
}
const _: () = assert!(core::mem::size_of::<Event>() == 64);
