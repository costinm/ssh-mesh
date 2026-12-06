//! Lock-free shared-memory event bus, O(1)-LUT parallel/serial router, zero-alloc
//! per-context coroutine slot, and portable packet/event bridge.
//!
//! Pure `core`-only (`#![no_std]`, no `alloc`) so it compiles identically on CPU hosts,
//! 32-bit MCUs, WebAssembly, and GPU SPIR-V (`-Z build-std=core`).

#![allow(unsafe_op_in_unsafe_fn)]

use core::future::Future;
use core::mem::{MaybeUninit, size_of};
use core::pin::Pin;
use core::sync::atomic::{AtomicU32, Ordering};
use core::task::{Context, Poll, RawWaker, RawWakerVTable, Waker};

pub use crate::abi::{
    ABI_VERSION, ADDR_MAIN, ERR_ARG, ERR_NOMEM, ERR_SIZE, EV_CANCEL, EV_ONEWAY, EV_PUBLISH,
    EV_REPLY, EV_REQUEST, Event, PKT_MAX, PKT_NONE,
};

pub const PKT_STRIDE: usize = 2048;
pub const PKT_HEADROOM: usize = crate::PKT_HEADROOM as usize;
pub const PKT_TAIL: usize = crate::PKT_TAIL as usize;
pub const PKT_MAX_PAYLOAD: usize = PKT_STRIDE - PKT_HEADROOM - PKT_TAIL; // 1844

pub const MAX_MODULES: usize = 16;
pub const MAX_ROUTES: usize = 64;
pub const MAX_COMPONENTS: usize = 128;
pub const ROUTES_BUF_ENTRIES: usize = MAX_ROUTES + MAX_COMPONENTS;
pub const ROUTER_INDIRECT_SLOT: usize = MAX_MODULES;
pub const INBOX_CAP: usize = 2048;
pub const MAX_CTXS: usize = 1024;
pub const MAX_ROUTER_IN: usize = 8192;
pub const ROUTER_SCRATCH_HDR_U32S: usize = 16;
pub const ROUTER_SCRATCH_U32S: usize =
    ROUTER_SCRATCH_HDR_U32S + MAX_MODULES * MAX_CTXS + MAX_ROUTER_IN;
pub const INBOX_RING_BYTES: usize = size_of::<EventRingHeader>() + INBOX_CAP * size_of::<Event>();
const _: () = assert!(INBOX_RING_BYTES == 131_136);

pub const CTX_STATELESS: u32 = 0xFFFF_FFFF;
pub const MOD_CPU: u32 = 0xFFFF_FFFF;
pub const METHOD_ANY: u32 = 0xFFFF_FFFF;

// Route entry flags
pub const ROUTE_ACTIVE: u32 = 1 << 0;
pub const ROUTE_SUBSCRIBER: u32 = 1 << 1;
pub const ROUTE_FALLBACK: u32 = 1 << 2;

// Status codes (aligned with `crate::ERR_*` negative errno conventions)
pub const ST_OK: i16 = crate::OK as i16;
pub const ST_ERR_ARG: i16 = crate::ERR_ARG as i16;
pub const ST_ERR_UNSUPPORTED: i16 = crate::ERR_UNSUPPORTED as i16;
pub const ST_ERR_BUSY: i16 = crate::ERR_BUSY as i16;
pub const ST_ERR_NOMEM: i16 = crate::ERR_NOMEM as i16;
pub const ST_ERR_NOTFOUND: i16 = crate::ERR_NOTFOUND as i16;
pub const ST_ERR_SIZE: i16 = crate::ERR_SIZE as i16;
pub const ST_ERR_AUTH: i16 = crate::ERR_AUTH as i16;
pub const ST_ERR_DENIED: i16 = crate::ERR_DENIED as i16;
pub const ST_ERR_CBOR: i16 = crate::ERR_CBOR as i16;
pub const ST_ERR_HOPS: i16 = crate::ERR_HOPS as i16;
pub const ST_ERR_CANCELED: i16 = crate::ERR_CANCELED as i16;

#[inline(always)]
const fn bda_ptr<T>(addr: u64) -> *const T {
    addr as usize as *const T
}

#[inline(always)]
const fn bda_ptr_mut<T>(addr: u64) -> *mut T {
    addr as usize as *mut T
}

/// Lock-free / single-writer event ring header stored at the front of every ring buffer.
/// Immediately followed in memory by `events: [Event; cap]`.
#[repr(C, align(64))]
pub struct EventRingHeader {
    pub count: AtomicU32,
    pub cap: u32,
    pub wg_size: u32,
    pub _pad: [u32; 13],
}
const _: () = assert!(size_of::<EventRingHeader>() == 64);

#[repr(C, align(16))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct RouteEntry {
    pub dst_component: u32,
    pub method: u32,
    pub target_mod: u32,
    pub target_comp: u32,
    pub target_method: u32,
    pub flags: u32,
    pub _pad: [u32; 2],
}
const _: () = assert!(size_of::<RouteEntry>() == 32);

#[repr(C, align(16))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct DispatchIndirectCmd {
    pub x: u32,
    pub y: u32,
    pub z: u32,
    pub _pad: u32,
}
const _: () = assert!(size_of::<DispatchIndirectCmd>() == 16);

#[repr(C, align(64))]
pub struct BusHeader {
    pub abi_version: u32,
    pub max_pkts: u32,
    pub max_modules: u32,
    pub num_routes: u32,
    pub max_hops: u16,
    pub defer_sel: u16,
    pub defer_count: u32,
    pub defer_cap: u32,
    pub _pad0: u32,

    // Device/host flat BDA pointers
    pub pkts_data: u64,
    pub pkts_meta: u64,
    pub outbox_ring: u64,
    pub egress_ring: u64,
    pub defer_rings: [u64; 2],
    pub inboxes: u64,
    pub routes: u64,
    pub programs: u64,
    pub indirect: u64,
    pub router_scratch: u64,

    // 32-bit atomic allocator & router counters
    pub pkt_next_hint: AtomicU32,
    pub pkt_live: AtomicU32,
    pub dropped_hops: AtomicU32,
    pub dropped_unrouted: AtomicU32,
    pub dropped_overflow: AtomicU32,
    pub deferred_count: AtomicU32,
    pub total_routed: AtomicU32,
    pub total_fanout: AtomicU32,
    pub now_us: AtomicU32,
    pub _pad1: [u32; 3],
}
const _: () = assert!(size_of::<BusHeader>() == 192);

// ---------- Shared Ring & Packet Helpers ----------

/// Pointer to the `Event` array immediately following `ring`.
///
/// # Safety
/// `ring` must point to a valid `EventRingHeader` followed by at least `(*ring).cap` `Event` slots.
#[inline(always)]
pub unsafe fn ring_events_mut(ring: *mut EventRingHeader) -> *mut Event {
    (ring as *mut u8).add(size_of::<EventRingHeader>()) as *mut Event
}

/// Atomically append `ev` to `ring`, returning `false` when full.
///
/// # Safety
/// `ring` must be valid for concurrent atomic appends up to `(*ring).cap` entries.
#[inline(always)]
pub unsafe fn ring_push_atomic(ring: *mut EventRingHeader, ev: Event) -> bool {
    let r = &*ring;
    let idx = r.count.fetch_add(1, Ordering::AcqRel);
    if idx >= r.cap {
        let _ = r.count.fetch_sub(1, Ordering::AcqRel);
        return false;
    }
    ring_events_mut(ring).add(idx as usize).write(ev);
    true
}

/// Append `ev` to `ring` from a single serialized writer, returning `false` when full.
///
/// # Safety
/// `ring` must be valid and only mutated by the caller during this operation.
#[inline(always)]
pub unsafe fn ring_push_single(ring: *mut EventRingHeader, ev: Event) -> bool {
    let r = &*ring;
    let idx = r.count.load(Ordering::Relaxed);
    if idx >= r.cap {
        return false;
    }
    ring_events_mut(ring).add(idx as usize).write(ev);
    r.count.store(idx + 1, Ordering::Release);
    true
}

/// Pointer to module `mod_id`'s inbox ring header inside `bus`.
///
/// # Safety
/// `bus` must be valid and `mod_id < MAX_MODULES`.
#[inline(always)]
pub unsafe fn inbox_ptr(bus: *const BusHeader, mod_id: u32) -> *mut EventRingHeader {
    let base = bda_ptr_mut::<u8>((*bus).inboxes);
    base.add((mod_id as usize) * INBOX_RING_BYTES) as *mut EventRingHeader
}

/// Module-local handle to the lock-free `BusHeader` packet pool and outbox ring.
#[derive(Clone, Copy)]
pub struct EventCtx {
    pub bus: *mut BusHeader,
    pub mod_id: u32,
}

impl EventCtx {
    /// # Safety
    /// `bus` must remain valid for the lifetime of this `EventCtx`.
    #[inline(always)]
    pub unsafe fn new(bus: *mut BusHeader, mod_id: u32) -> Self {
        Self { bus, mod_id }
    }

    /// # Safety
    /// `self.bus` must be valid and `self.mod_id < MAX_MODULES`.
    #[inline(always)]
    pub unsafe fn inbox(&self) -> *mut EventRingHeader {
        inbox_ptr(self.bus, self.mod_id)
    }

    /// # Safety
    /// `self.bus` must be valid and `pkt_id` must reference a live slot for the borrow duration.
    #[inline(always)]
    pub unsafe fn pkt_slice(&self, pkt_id: u32) -> Option<&'static [u8]> {
        let b = &*self.bus;
        if pkt_id == PKT_NONE || pkt_id >= b.max_pkts || b.pkts_data == 0 {
            return None;
        }
        let p = bda_ptr::<u8>(b.pkts_data).add((pkt_id as usize) * PKT_STRIDE);
        Some(core::slice::from_raw_parts(p, PKT_STRIDE))
    }

    /// # Safety
    /// `self.bus` must be valid and `pkt_id` must be uniquely owned for mutation.
    #[inline(always)]
    pub unsafe fn pkt_slice_mut(&self, pkt_id: u32) -> Option<&'static mut [u8]> {
        let b = &*self.bus;
        if pkt_id == PKT_NONE || pkt_id >= b.max_pkts || b.pkts_data == 0 {
            return None;
        }
        let p = bda_ptr_mut::<u8>(b.pkts_data).add((pkt_id as usize) * PKT_STRIDE);
        Some(core::slice::from_raw_parts_mut(p, PKT_STRIDE))
    }

    /// Allocate a packet slot from the shared pool (`PKT_NONE` when full).
    ///
    /// # Safety
    /// `self.bus` must be valid and initialized via `init_pkt_pool`.
    #[inline(never)]
    pub unsafe fn pkt_alloc(&self) -> u32 {
        let b = &*self.bus;
        if b.max_pkts <= 1 || b.pkts_meta == 0 {
            return PKT_NONE;
        }
        let usable = (b.max_pkts - 1) as usize;
        let meta = bda_ptr::<AtomicU32>(b.pkts_meta);
        let start = (b.pkt_next_hint.fetch_add(1, Ordering::Relaxed) as usize) % usable;
        for step in 0..usable {
            let mut slot0 = start + step;
            if slot0 >= usable {
                slot0 -= usable;
            }
            let idx = 1 + slot0;
            if (*meta.add(idx))
                .compare_exchange(0, 1, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                b.pkt_live.fetch_add(1, Ordering::Relaxed);
                return idx as u32;
            }
        }
        PKT_NONE
    }

    /// Retain one additional reference to `pkt_id`.
    ///
    /// # Safety
    /// `self.bus` must be valid and `pkt_id` must already be live (`refcount >= 1`).
    #[inline(never)]
    pub unsafe fn pkt_keep(&self, pkt_id: u32) {
        self.pkt_keep_n(pkt_id, 1);
    }

    /// Retain `extra` additional references to `pkt_id`.
    ///
    /// # Safety
    /// `self.bus` must be valid and `pkt_id` must already be live (`refcount >= 1`).
    #[inline(never)]
    pub unsafe fn pkt_keep_n(&self, pkt_id: u32, extra: u32) {
        let b = &*self.bus;
        if extra == 0 || pkt_id == PKT_NONE || pkt_id >= b.max_pkts || b.pkts_meta == 0 {
            return;
        }
        let meta = bda_ptr::<AtomicU32>(b.pkts_meta);
        (*meta.add(pkt_id as usize)).fetch_add(extra, Ordering::AcqRel);
    }

    /// Release one reference to `pkt_id`, returning the slot to the pool when it reaches 0.
    ///
    /// # Safety
    /// `self.bus` must be valid and caller must own the released reference.
    #[inline(never)]
    pub unsafe fn pkt_free(&self, pkt_id: u32) {
        let b = &*self.bus;
        if pkt_id == PKT_NONE || pkt_id >= b.max_pkts || b.pkts_meta == 0 {
            return;
        }
        let meta = bda_ptr::<AtomicU32>(b.pkts_meta);
        let prev = (*meta.add(pkt_id as usize)).fetch_sub(1, Ordering::AcqRel);
        if prev == 1 {
            b.pkt_live.fetch_sub(1, Ordering::Relaxed);
        }
    }

    /// Emit `ev` into `bus.outbox_ring`, consuming `ev.pkt_id` on both success and overflow.
    ///
    /// # Safety
    /// `self.bus` must be valid.
    #[inline(never)]
    pub unsafe fn emit(&self, ev: Event) -> bool {
        let b = &*self.bus;
        let out = bda_ptr_mut::<EventRingHeader>(b.outbox_ring);
        if ring_push_atomic(out, ev) {
            true
        } else {
            b.dropped_overflow.fetch_add(1, Ordering::Relaxed);
            self.pkt_free(ev.pkt_id);
            false
        }
    }
}

// ---------- O(1) Unicast Route LUT + CPU/GPU Bus Routers ----------

/// Populate the direct-indexed O(1) unicast LUT stored immediately after `routes[0..MAX_ROUTES]`.
/// Entries with multiple active unicast routes for the same `dst_component` (e.g. distinct methods)
/// set `ROUTE_FALLBACK` so lookup falls back to scanning `routes[0..num_routes]`.
///
/// # Safety
/// `routes_base` must point to a writable array of `ROUTES_BUF_ENTRIES` `RouteEntry` items.
pub unsafe fn rebuild_route_lut(routes_base: *mut RouteEntry, num_routes: u32) {
    let lut = routes_base.add(MAX_ROUTES);
    for c in 0..MAX_COMPONENTS {
        lut.add(c).write(RouteEntry::default());
    }
    let n = (num_routes as usize).min(MAX_ROUTES);
    for i in 0..n {
        let r = *routes_base.add(i);
        if (r.flags & (ROUTE_ACTIVE | ROUTE_SUBSCRIBER)) != ROUTE_ACTIVE {
            continue;
        }
        let comp = r.dst_component as usize;
        if comp >= MAX_COMPONENTS {
            continue;
        }
        let slot = &mut *lut.add(comp);
        if (slot.flags & ROUTE_ACTIVE) == 0 {
            *slot = r;
        } else {
            slot.flags |= ROUTE_FALLBACK;
        }
    }
}

#[inline(always)]
unsafe fn lookup_unicast(
    routes: *const RouteEntry,
    n_routes: usize,
    dst_component: u32,
    method: u32,
) -> (bool, RouteEntry) {
    if (dst_component as usize) < MAX_COMPONENTS {
        let lut_e = *routes.add(MAX_ROUTES + (dst_component as usize));
        if (lut_e.flags & ROUTE_FALLBACK) == 0 {
            if (lut_e.flags & ROUTE_ACTIVE) != 0
                && (lut_e.method == METHOD_ANY || lut_e.method == method)
            {
                return (true, lut_e);
            }
            return (false, RouteEntry::default());
        }
    }

    let mut found_idx: u32 = u32::MAX;
    let mut r_i: usize = 0;
    while r_i < n_routes {
        let r = *routes.add(r_i);
        let is_first = (found_idx == u32::MAX) as u32;
        let is_uni = ((r.flags & (ROUTE_ACTIVE | ROUTE_SUBSCRIBER)) == ROUTE_ACTIVE) as u32;
        let comp_ok = (r.dst_component == dst_component) as u32;
        let meth_ok = ((r.method == METHOD_ANY) as u32) | ((r.method == method) as u32);
        let hit = is_first & is_uni & comp_ok & meth_ok;
        let mask = 0u32.wrapping_sub(hit);
        found_idx = (found_idx & !mask) | ((r_i as u32) & mask);
        r_i += 1;
    }
    if found_idx == u32::MAX {
        (false, RouteEntry::default())
    } else {
        (true, *routes.add(found_idx as usize))
    }
}

#[inline(always)]
unsafe fn reset_router_scratch_tables(scratch: *mut u32) {
    let ctx_winner = scratch.add(ROUTER_SCRATCH_HDR_U32S);
    let mut i = 0usize;
    while i < MAX_MODULES * MAX_CTXS {
        *ctx_winner.add(i) = u32::MAX;
        i += 1;
    }
    let defer_mark = scratch.add(ROUTER_SCRATCH_HDR_U32S + MAX_MODULES * MAX_CTXS);
    let mut j = 0usize;
    while j < MAX_ROUTER_IN {
        *defer_mark.add(j) = 0;
        j += 1;
    }
}

#[inline(always)]
unsafe fn advance_round_gen(scratch: *mut u32) -> u32 {
    let mut round_gen = (*scratch).wrapping_add(1);
    if round_gen == 0 || round_gen >= 65535 {
        reset_router_scratch_tables(scratch);
        round_gen = 1;
    }
    *scratch = round_gen;
    round_gen
}

#[inline(always)]
unsafe fn route_deliver(
    b: &BusHeader,
    ctx: &EventCtx,
    mut ev: Event,
    target_mod: u32,
    defer_out: *mut EventRingHeader,
    ctx_winner: *mut u32,
    round_tag: u32,
) {
    if target_mod == MOD_CPU || ev.dst_component == ADDR_MAIN {
        let eg = bda_ptr_mut::<EventRingHeader>(b.egress_ring);
        if !ring_push_single(eg, ev) {
            b.dropped_overflow.fetch_add(1, Ordering::Relaxed);
            ctx.pkt_free(ev.pkt_id);
        }
        return;
    }
    if target_mod >= b.max_modules {
        b.dropped_unrouted.fetch_add(1, Ordering::Relaxed);
        ctx.pkt_free(ev.pkt_id);
        return;
    }

    if ev.context_id != CTX_STATELESS {
        let slot_idx =
            (target_mod as usize) * MAX_CTXS + ((ev.context_id as usize) & (MAX_CTXS - 1));
        if (*ctx_winner.add(slot_idx) & 0xFFFF_0000) == round_tag {
            // Preserve per-context FIFO exclusivity: defer second event to next round
            ev.flags &= !EV_PUBLISH;
            if ev.hop_count > 0 {
                ev.hop_count -= 1; // Do not charge hop count for deferral
            }
            if ring_push_single(defer_out, ev) {
                b.deferred_count.fetch_add(1, Ordering::Relaxed);
            } else {
                b.dropped_overflow.fetch_add(1, Ordering::Relaxed);
                ctx.pkt_free(ev.pkt_id);
            }
            return;
        }
        *ctx_winner.add(slot_idx) = round_tag;
    }

    let inb = inbox_ptr(b as *const BusHeader, target_mod);
    if !ring_push_single(inb, ev) {
        b.dropped_overflow.fetch_add(1, Ordering::Relaxed);
        ctx.pkt_free(ev.pkt_id);
    } else {
        b.total_routed.fetch_add(1, Ordering::Relaxed);
    }
}

/// Serialized one-round bus router step (CPU or single-lane GPU fallback).
///
/// # Safety
/// `bus` must be exclusively accessible to the caller for the duration of the routing step.
#[inline(never)]
pub unsafe fn route_step(bus: *mut BusHeader, default_wg: u32) {
    let b = &mut *bus;
    let ctx = EventCtx::new(bus, 0);
    let routes = bda_ptr::<RouteEntry>(b.routes);
    let n_routes = (b.num_routes as usize).min(MAX_ROUTES);

    let sel = (b.defer_sel as usize) & 1;
    let defer_in = bda_ptr_mut::<EventRingHeader>(b.defer_rings[sel]);
    let defer_out = bda_ptr_mut::<EventRingHeader>(b.defer_rings[sel ^ 1]);
    let outbox = bda_ptr_mut::<EventRingHeader>(b.outbox_ring);

    let scratch = bda_ptr_mut::<u32>(b.router_scratch);
    let round_gen = advance_round_gen(scratch);
    let round_tag = (0xFFFFu32 - round_gen) << 16;
    let ctx_winner = scratch.add(ROUTER_SCRATCH_HDR_U32S);

    // Clear module inboxes and outgoing defer ring cleanly
    for m in 0..(b.max_modules as usize).min(MAX_MODULES) {
        let inb = inbox_ptr(bus, m as u32);
        (*inb).count.store(0, Ordering::Relaxed);
    }
    (*defer_out).count.store(0, Ordering::Relaxed);

    let n_defer = b.defer_count.min((*defer_in).cap);
    let n_out = (*outbox).count.load(Ordering::Acquire).min((*outbox).cap);
    (*outbox).count.store(0, Ordering::Relaxed);

    let total_in = (n_defer as usize) + (n_out as usize);
    for i in 0..total_in {
        let mut ev = if i < (n_defer as usize) {
            ring_events_mut(defer_in).add(i).read()
        } else {
            ring_events_mut(outbox).add(i - (n_defer as usize)).read()
        };

        if ev.hop_count >= b.max_hops {
            b.dropped_hops.fetch_add(1, Ordering::Relaxed);
            ctx.pkt_free(ev.pkt_id);
            continue;
        }
        if ev.dst_component == ADDR_MAIN {
            ev.hop_count = ev.hop_count.wrapping_add(1);
            let eg = bda_ptr_mut::<EventRingHeader>(b.egress_ring);
            if !ring_push_single(eg, ev) {
                b.dropped_overflow.fetch_add(1, Ordering::Relaxed);
                ctx.pkt_free(ev.pkt_id);
            }
            continue;
        }

        if (ev.flags & EV_PUBLISH) != 0 {
            let mut match_cnt = 0u32;
            let mut r_i = 0usize;
            while r_i < n_routes {
                let r = *routes.add(r_i);
                let is_sub = ((r.flags & (ROUTE_ACTIVE | ROUTE_SUBSCRIBER))
                    == (ROUTE_ACTIVE | ROUTE_SUBSCRIBER)) as u32;
                let comp_ok = (r.dst_component == ev.dst_component) as u32;
                let meth_ok = ((r.method == METHOD_ANY) as u32) | ((r.method == ev.method) as u32);
                match_cnt += is_sub & comp_ok & meth_ok;
                r_i += 1;
            }
            if match_cnt == 0 {
                ctx.pkt_free(ev.pkt_id);
                continue;
            }
            if match_cnt > 1 {
                ctx.pkt_keep_n(ev.pkt_id, match_cnt - 1);
            }
            b.total_fanout.fetch_add(match_cnt, Ordering::Relaxed);
            for r_i in 0..n_routes {
                let r = &*routes.add(r_i);
                if (r.flags & (ROUTE_ACTIVE | ROUTE_SUBSCRIBER))
                    == (ROUTE_ACTIVE | ROUTE_SUBSCRIBER)
                    && r.dst_component == ev.dst_component
                    && (r.method == METHOD_ANY || r.method == ev.method)
                {
                    let mut sub = ev;
                    sub.flags = (ev.flags & !EV_PUBLISH) | EV_ONEWAY;
                    sub.dst_component = r.target_comp;
                    if r.target_method != METHOD_ANY {
                        sub.method = r.target_method;
                    }
                    sub.hop_count = sub.hop_count.wrapping_add(1);
                    route_deliver(b, &ctx, sub, r.target_mod, defer_out, ctx_winner, round_tag);
                }
            }
        } else {
            let (found, r) = lookup_unicast(routes, n_routes, ev.dst_component, ev.method);
            if !found {
                b.dropped_unrouted.fetch_add(1, Ordering::Relaxed);
                ctx.pkt_free(ev.pkt_id);
                continue;
            }
            if r.target_comp != 0 {
                ev.dst_component = r.target_comp;
            }
            if r.target_method != METHOD_ANY {
                ev.method = r.target_method;
            }
            ev.hop_count = ev.hop_count.wrapping_add(1);
            route_deliver(b, &ctx, ev, r.target_mod, defer_out, ctx_winner, round_tag);
        }
    }

    (*defer_in).count.store(0, Ordering::Relaxed);
    b.defer_sel = (sel ^ 1) as u16;
    b.defer_count = (*defer_out).count.load(Ordering::Relaxed);

    let indirect = bda_ptr_mut::<DispatchIndirectCmd>(b.indirect);
    if !indirect.is_null() {
        for m in 0..(b.max_modules as usize).min(MAX_MODULES) {
            let inb = inbox_ptr(bus, m as u32);
            let cnt = (*inb).count.load(Ordering::Relaxed).min((*inb).cap);
            let wg = (*inb).wg_size.max(default_wg).max(1);
            let gx = if cnt == 0 { 0 } else { cnt.div_ceil(wg) };
            indirect.add(m).write(DispatchIndirectCmd {
                x: gx,
                y: 1,
                z: 1,
                _pad: 0,
            });
        }
    }
}

// ---------- Parallel Multi-Lane GPU Bus Router (Prep -> Claim -> Emit -> Finalize) ----------

/// Pass 0 (`gx = 1, wg = 16`): clear module inboxes in parallel, snapshot `n_defer`/`n_out`,
/// advance `round_gen` (clearing tables only on 65535 wrap), and write `d_indirect[ROUTER_INDIRECT_SLOT]`.
///
/// # Safety
/// `bus` must be valid and invoked with distinct `lane` values across the prep dispatch.
#[inline(never)]
pub unsafe fn router_prep_lane(bus: *mut BusHeader, router_wg: u32, lane: u32) {
    let b = &*bus;
    let max_m = (b.max_modules as usize).min(MAX_MODULES);
    if (lane as usize) < max_m {
        let inb = inbox_ptr(bus, lane);
        (*inb).count.store(0, Ordering::Relaxed);
    }
    if lane == 0 {
        let scratch = bda_ptr_mut::<u32>(b.router_scratch);
        let round_gen = advance_round_gen(scratch);
        let sel = (b.defer_sel as usize) & 1;
        let defer_in = bda_ptr_mut::<EventRingHeader>(b.defer_rings[sel]);
        let defer_out = bda_ptr_mut::<EventRingHeader>(b.defer_rings[sel ^ 1]);
        let outbox = bda_ptr_mut::<EventRingHeader>(b.outbox_ring);

        let n_defer = b.defer_count.min((*defer_in).cap);
        let n_out = (*outbox).count.load(Ordering::Acquire).min((*outbox).cap);
        let total_in = (n_defer + n_out).min(MAX_ROUTER_IN as u32);

        (*defer_out).count.store(0, Ordering::Relaxed);
        *scratch.add(1) = n_defer;
        *scratch.add(2) = n_out;
        *scratch.add(3) = total_in;
        *scratch.add(4) = sel as u32;
        (*(scratch.add(5) as *const AtomicU32)).store(0, Ordering::Relaxed);

        let indirect = bda_ptr_mut::<DispatchIndirectCmd>(b.indirect);
        if !indirect.is_null() {
            let rwg = router_wg.max(1);
            let rgx = if total_in == 0 {
                0
            } else {
                total_in.div_ceil(rwg)
            };
            indirect.add(ROUTER_INDIRECT_SLOT).write(DispatchIndirectCmd {
                x: rgx,
                y: 1,
                z: 1,
                _pad: 0,
            });
        }
        let _ = round_gen;
    }
}

/// Pass 1 (`indirect[ROUTER_INDIRECT_SLOT]`): stateful GPU-bound unicast events race via
/// `atomic_min(&ctx_winner[slot], round_tag | lane)` so strictly the lowest input index wins FIFO.
///
/// # Safety
/// `bus` must be valid, prepared by `router_prep_lane`, and invoked with distinct `lane` values.
#[inline(never)]
pub unsafe fn router_claim_lane(bus: *mut BusHeader, lane: u32) {
    let b = &*bus;
    let scratch = bda_ptr::<u32>(b.router_scratch);
    let total_in = *scratch.add(3);
    if lane >= total_in {
        return;
    }
    let round_gen = *scratch;
    let n_defer = *scratch.add(1);
    let sel = (*scratch.add(4) as usize) & 1;
    let defer_in = bda_ptr_mut::<EventRingHeader>(b.defer_rings[sel]);
    let outbox = bda_ptr_mut::<EventRingHeader>(b.outbox_ring);

    let ev = if lane < n_defer {
        ring_events_mut(defer_in).add(lane as usize).read()
    } else {
        ring_events_mut(outbox)
            .add((lane - n_defer) as usize)
            .read()
    };

    if ev.hop_count >= b.max_hops
        || ev.dst_component == ADDR_MAIN
        || (ev.flags & EV_PUBLISH) != 0
        || ev.context_id == CTX_STATELESS
    {
        return;
    }

    let routes = bda_ptr::<RouteEntry>(b.routes);
    let n_routes = (b.num_routes as usize).min(MAX_ROUTES);
    let (found, r) = lookup_unicast(routes, n_routes, ev.dst_component, ev.method);
    if !found || r.target_mod == MOD_CPU || r.target_mod >= b.max_modules {
        return;
    }

    let slot = (r.target_mod as usize) * MAX_CTXS + ((ev.context_id as usize) & (MAX_CTXS - 1));
    let round_tag = (0xFFFFu32 - round_gen) << 16;
    let key = round_tag | (lane & 0xFFFF);
    let ctx_winner = bda_ptr::<AtomicU32>(b.router_scratch).add(ROUTER_SCRATCH_HDR_U32S);
    let _ = (*ctx_winner.add(slot)).fetch_min(key, Ordering::AcqRel);
}

/// Pass 2 (`indirect[ROUTER_INDIRECT_SLOT]`): deliver winning/stateless/egress/pub-sub events in
/// parallel via `ring_push_atomic`; mark losing same-context events in `defer_mark[lane] = round_gen`.
///
/// # Safety
/// `bus` must be valid, claimed by `router_claim_lane`, and invoked with distinct `lane` values.
#[inline(never)]
pub unsafe fn router_emit_lane(bus: *mut BusHeader, lane: u32) {
    let b = &*bus;
    let scratch = bda_ptr_mut::<u32>(b.router_scratch);
    let total_in = *scratch.add(3);
    if lane >= total_in {
        return;
    }
    let ctx = EventCtx::new(bus, 0);
    let round_gen = *scratch;
    let n_defer = *scratch.add(1);
    let sel = (*scratch.add(4) as usize) & 1;
    let defer_in = bda_ptr_mut::<EventRingHeader>(b.defer_rings[sel]);
    let outbox = bda_ptr_mut::<EventRingHeader>(b.outbox_ring);
    let egress = bda_ptr_mut::<EventRingHeader>(b.egress_ring);

    let mut ev = if lane < n_defer {
        ring_events_mut(defer_in).add(lane as usize).read()
    } else {
        ring_events_mut(outbox)
            .add((lane - n_defer) as usize)
            .read()
    };

    if ev.hop_count >= b.max_hops {
        b.dropped_hops.fetch_add(1, Ordering::Relaxed);
        ctx.pkt_free(ev.pkt_id);
        return;
    }
    if ev.dst_component == ADDR_MAIN {
        ev.hop_count = ev.hop_count.wrapping_add(1);
        if !ring_push_atomic(egress, ev) {
            b.dropped_overflow.fetch_add(1, Ordering::Relaxed);
            ctx.pkt_free(ev.pkt_id);
        }
        return;
    }

    let routes = bda_ptr::<RouteEntry>(b.routes);
    let n_routes = (b.num_routes as usize).min(MAX_ROUTES);

    if (ev.flags & EV_PUBLISH) != 0 {
        let mut match_cnt = 0u32;
        let mut r_i = 0usize;
        while r_i < n_routes {
            let r = *routes.add(r_i);
            let is_sub =
                ((r.flags & (ROUTE_ACTIVE | ROUTE_SUBSCRIBER)) == (ROUTE_ACTIVE | ROUTE_SUBSCRIBER))
                    as u32;
            let comp_ok = (r.dst_component == ev.dst_component) as u32;
            let meth_ok = ((r.method == METHOD_ANY) as u32) | ((r.method == ev.method) as u32);
            match_cnt += is_sub & comp_ok & meth_ok;
            r_i += 1;
        }
        if match_cnt == 0 {
            ctx.pkt_free(ev.pkt_id);
            return;
        }
        if match_cnt > 1 {
            ctx.pkt_keep_n(ev.pkt_id, match_cnt - 1);
        }
        b.total_fanout.fetch_add(match_cnt, Ordering::Relaxed);

        let mut r_j = 0usize;
        while r_j < n_routes {
            let r = *routes.add(r_j);
            if (r.flags & (ROUTE_ACTIVE | ROUTE_SUBSCRIBER)) == (ROUTE_ACTIVE | ROUTE_SUBSCRIBER)
                && r.dst_component == ev.dst_component
                && (r.method == METHOD_ANY || r.method == ev.method)
            {
                let mut sub = ev;
                sub.flags = (ev.flags & !EV_PUBLISH) | EV_ONEWAY;
                sub.dst_component = r.target_comp;
                if r.target_method != METHOD_ANY {
                    sub.method = r.target_method;
                }
                sub.hop_count = sub.hop_count.wrapping_add(1);
                if r.target_mod == MOD_CPU || sub.dst_component == ADDR_MAIN {
                    if !ring_push_atomic(egress, sub) {
                        b.dropped_overflow.fetch_add(1, Ordering::Relaxed);
                        ctx.pkt_free(sub.pkt_id);
                    }
                } else if r.target_mod < b.max_modules {
                    let inb = inbox_ptr(bus, r.target_mod);
                    if !ring_push_atomic(inb, sub) {
                        b.dropped_overflow.fetch_add(1, Ordering::Relaxed);
                        ctx.pkt_free(sub.pkt_id);
                    } else {
                        b.total_routed.fetch_add(1, Ordering::Relaxed);
                    }
                } else {
                    b.dropped_unrouted.fetch_add(1, Ordering::Relaxed);
                    ctx.pkt_free(sub.pkt_id);
                }
            }
            r_j += 1;
        }
        return;
    }

    let (found, r) = lookup_unicast(routes, n_routes, ev.dst_component, ev.method);
    if !found {
        b.dropped_unrouted.fetch_add(1, Ordering::Relaxed);
        ctx.pkt_free(ev.pkt_id);
        return;
    }
    if r.target_comp != 0 {
        ev.dst_component = r.target_comp;
    }
    if r.target_method != METHOD_ANY {
        ev.method = r.target_method;
    }
    if r.target_mod == MOD_CPU || ev.dst_component == ADDR_MAIN {
        ev.hop_count = ev.hop_count.wrapping_add(1);
        if !ring_push_atomic(egress, ev) {
            b.dropped_overflow.fetch_add(1, Ordering::Relaxed);
            ctx.pkt_free(ev.pkt_id);
        }
        return;
    }
    if r.target_mod >= b.max_modules {
        b.dropped_unrouted.fetch_add(1, Ordering::Relaxed);
        ctx.pkt_free(ev.pkt_id);
        return;
    }

    if ev.context_id != CTX_STATELESS {
        let slot = (r.target_mod as usize) * MAX_CTXS + ((ev.context_id as usize) & (MAX_CTXS - 1));
        let round_tag = (0xFFFFu32 - round_gen) << 16;
        let key = round_tag | (lane & 0xFFFF);
        let ctx_winner = bda_ptr::<AtomicU32>(b.router_scratch).add(ROUTER_SCRATCH_HDR_U32S);
        let win = (*ctx_winner.add(slot)).load(Ordering::Acquire);
        if win != key {
            let defer_mark = scratch.add(ROUTER_SCRATCH_HDR_U32S + MAX_MODULES * MAX_CTXS);
            *defer_mark.add(lane as usize) = round_gen;
            (*(scratch.add(5) as *const AtomicU32)).fetch_add(1, Ordering::Relaxed);
            b.deferred_count.fetch_add(1, Ordering::Relaxed);
            return;
        }
    }

    ev.hop_count = ev.hop_count.wrapping_add(1);
    let inb = inbox_ptr(bus, r.target_mod);
    if !ring_push_atomic(inb, ev) {
        b.dropped_overflow.fetch_add(1, Ordering::Relaxed);
        ctx.pkt_free(ev.pkt_id);
    } else {
        b.total_routed.fetch_add(1, Ordering::Relaxed);
    }
}

/// Pass 3 (`gx = 1, wg = 16`): compute `d_indirect[0..15]` in parallel; lane 0 compacts any
/// deferred events in strict ascending arrival order (fast-path no-op when `defer_any == 0`),
/// clears `outbox`/`defer_in`, and flips `defer_sel`.
///
/// # Safety
/// `bus` must be valid, emitted by `router_emit_lane`, and invoked with distinct `lane` values.
#[inline(never)]
pub unsafe fn router_finalize_lane(bus: *mut BusHeader, default_wg: u32, lane: u32) {
    let b = &mut *bus;
    let max_m = (b.max_modules as usize).min(MAX_MODULES);
    let indirect = bda_ptr_mut::<DispatchIndirectCmd>(b.indirect);
    if !indirect.is_null() && (lane as usize) < max_m {
        let inb = inbox_ptr(bus, lane);
        let cnt = (*inb).count.load(Ordering::Acquire).min((*inb).cap);
        let wg = (*inb).wg_size.max(default_wg).max(1);
        let gx = if cnt == 0 { 0 } else { cnt.div_ceil(wg) };
        indirect.add(lane as usize).write(DispatchIndirectCmd {
            x: gx,
            y: 1,
            z: 1,
            _pad: 0,
        });
    }

    if lane == 0 {
        let scratch = bda_ptr_mut::<u32>(b.router_scratch);
        let round_gen = *scratch;
        let n_defer = *scratch.add(1) as usize;
        let total_in = *scratch.add(3) as usize;
        let sel = (*scratch.add(4) as usize) & 1;
        let defer_any = (*(scratch.add(5) as *const AtomicU32)).load(Ordering::Acquire);

        let defer_in = bda_ptr_mut::<EventRingHeader>(b.defer_rings[sel]);
        let defer_out = bda_ptr_mut::<EventRingHeader>(b.defer_rings[sel ^ 1]);
        let outbox = bda_ptr_mut::<EventRingHeader>(b.outbox_ring);

        let mut out_cnt = 0u32;
        if defer_any != 0 {
            let ctx = EventCtx::new(bus, 0);
            let defer_mark = scratch.add(ROUTER_SCRATCH_HDR_U32S + MAX_MODULES * MAX_CTXS);
            let cap = (*defer_out).cap;
            let mut i = 0usize;
            while i < total_in {
                if *defer_mark.add(i) == round_gen {
                    let mut ev = if i < n_defer {
                        ring_events_mut(defer_in).add(i).read()
                    } else {
                        ring_events_mut(outbox).add(i - n_defer).read()
                    };
                    ev.flags &= !EV_PUBLISH;
                    if out_cnt < cap {
                        ring_events_mut(defer_out).add(out_cnt as usize).write(ev);
                        out_cnt += 1;
                    } else {
                        b.dropped_overflow.fetch_add(1, Ordering::Relaxed);
                        ctx.pkt_free(ev.pkt_id);
                    }
                }
                i += 1;
            }
            (*defer_out).count.store(out_cnt, Ordering::Release);
        }

        (*outbox).count.store(0, Ordering::Release);
        (*defer_in).count.store(0, Ordering::Release);
        b.defer_sel = (sel ^ 1) as u16;
        b.defer_count = out_cnt;
    }
}

/// Initialize or reset the packet pool metadata, router scratch tables, and bus counters.
///
/// # Safety
/// `bus` must point to a valid `BusHeader` whose buffer fields point to allocated backing regions.
pub unsafe fn init_pkt_pool(bus: *mut BusHeader) {
    let b = &mut *bus;
    if b.pkts_meta != 0 {
        let meta = bda_ptr::<AtomicU32>(b.pkts_meta);
        for i in 0..b.max_pkts as usize {
            (*meta.add(i)).store(0, Ordering::Relaxed);
        }
    }
    if b.router_scratch != 0 {
        let scratch = bda_ptr_mut::<u32>(b.router_scratch);
        let mut h = 0usize;
        while h < ROUTER_SCRATCH_HDR_U32S {
            *scratch.add(h) = 0;
            h += 1;
        }
        reset_router_scratch_tables(scratch);
    }
    b.pkt_next_hint.store(0, Ordering::Relaxed);
    b.pkt_live.store(0, Ordering::Relaxed);
    b.dropped_hops.store(0, Ordering::Relaxed);
    b.dropped_unrouted.store(0, Ordering::Relaxed);
    b.dropped_overflow.store(0, Ordering::Relaxed);
    b.deferred_count.store(0, Ordering::Relaxed);
    b.total_routed.store(0, Ordering::Relaxed);
    b.total_fanout.store(0, Ordering::Relaxed);
    b.defer_sel = 0;
    b.defer_count = 0;
}

// ---------- Compact Pinned Async Coroutine Slot (no payload buffers in Future!) ----------

#[repr(C)]
pub struct PollBridge {
    pub reply_seq: u32,
    pub reply_pkt: u32,
    pub reply_off: u16,
    pub reply_len: u16,
    pub reply_status: i16,
    pub _pad: u16,
}

impl PollBridge {
    #[inline(always)]
    pub fn from_context<'a>(cx: &Context<'a>) -> &'a Self {
        let p = cx.waker().data() as *const PollBridge;
        unsafe { &*p }
    }
}

#[derive(Clone, Copy)]
pub struct AsyncReply {
    pub pkt_id: u32,
    pub data_off: u16,
    pub data_len: u16,
    pub status: i16,
}

pub struct WaitReply {
    expected_gen: u32,
}

impl Future for WaitReply {
    type Output = AsyncReply;

    #[inline]
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let b = PollBridge::from_context(cx);
        if b.reply_seq == self.expected_gen && self.expected_gen != 0 {
            Poll::Ready(AsyncReply {
                pkt_id: b.reply_pkt,
                data_off: b.reply_off,
                data_len: b.reply_len,
                status: b.reply_status,
            })
        } else {
            Poll::Pending
        }
    }
}

#[inline(always)]
pub fn wait_reply(expected_gen: u32) -> WaitReply {
    WaitReply { expected_gen }
}

/// Drop guard that automatically releases a retained packet if a suspended async task is canceled.
pub struct PacketGuard {
    pub ctx: EventCtx,
    pub pkt_id: u32,
}

impl PacketGuard {
    #[inline(always)]
    pub fn new(ctx: EventCtx, pkt_id: u32) -> Self {
        Self { ctx, pkt_id }
    }

    #[inline(always)]
    pub fn disarm(mut self) -> u32 {
        let p = self.pkt_id;
        self.pkt_id = PKT_NONE;
        p
    }
}

impl Drop for PacketGuard {
    #[inline]
    fn drop(&mut self) {
        if self.pkt_id != PKT_NONE {
            unsafe { self.ctx.pkt_free(self.pkt_id) };
            self.pkt_id = PKT_NONE;
        }
    }
}

#[repr(C)]
pub struct TaskSlot<F> {
    pub active: u32,
    pub generation: u32,
    pub poll_count: u32,
    pub cancel_count: u32,
    pub future: MaybeUninit<F>,
}

impl<F> TaskSlot<F> {
    pub const fn empty() -> Self {
        Self {
            active: 0,
            generation: 0,
            poll_count: 0,
            cancel_count: 0,
            future: MaybeUninit::uninit(),
        }
    }
}

static NOOP_VTABLE: RawWakerVTable = RawWakerVTable::new(
    |p| RawWaker::new(p, &NOOP_VTABLE),
    |_| {},
    |_| {},
    |_| {},
);

#[inline]
unsafe fn make_waker(bridge: &PollBridge) -> Waker {
    Waker::from_raw(RawWaker::new(
        (bridge as *const PollBridge).cast(),
        &NOOP_VTABLE,
    ))
}

/// Drive a pinned per-context coroutine slot on one incoming request, reply, or cancel event.
///
/// # Safety
/// `slot` must point to an exclusive `TaskSlot<F>` for `ev.context_id`, and `ctx` must hold a valid `BusHeader`.
#[inline]
pub unsafe fn drive_async_slot<F, M>(
    ctx: &EventCtx,
    ev: &Event,
    slot: *mut TaskSlot<F>,
    make_fut: M,
) where
    F: Future<Output = ()>,
    M: FnOnce(EventCtx, Event) -> F,
{
    let st = &mut *slot;
    if (ev.flags & EV_CANCEL) != 0 {
        if st.active != 0 && st.generation == ev.generation {
            core::ptr::drop_in_place(st.future.as_mut_ptr());
            st.active = 0;
            st.cancel_count = st.cancel_count.wrapping_add(1);
        }
        ctx.pkt_free(ev.pkt_id);
        return;
    }

    let is_reply = (ev.flags & EV_REPLY) != 0;
    if !is_reply {
        // Fresh request starts a pinned coroutine in `slot`
        if st.active != 0 {
            core::ptr::drop_in_place(st.future.as_mut_ptr());
            st.active = 0;
        }
        st.generation = ev.generation;
        st.poll_count = 0;
        st.future.as_mut_ptr().write(make_fut(*ctx, *ev));
        st.active = 1;
    } else if st.active == 0 || st.generation != ev.generation {
        // Stale reply for an already completed or canceled coroutine
        ctx.pkt_free(ev.pkt_id);
        return;
    }

    let bridge = PollBridge {
        reply_seq: if is_reply { ev.generation } else { 0 },
        reply_pkt: if is_reply { ev.pkt_id } else { PKT_NONE },
        reply_off: ev.data_off,
        reply_len: ev.data_len,
        reply_status: ev.status,
        _pad: 0,
    };
    let waker = make_waker(&bridge);
    let mut cx = Context::from_waker(&waker);
    let fut = Pin::new_unchecked(&mut *st.future.as_mut_ptr());
    st.poll_count = st.poll_count.wrapping_add(1);
    if let Poll::Ready(()) = fut.poll(&mut cx) {
        core::ptr::drop_in_place(st.future.as_mut_ptr());
        st.active = 0;
    }
}

// ---------- Portable Packet/Event Bus Bridge ----------

/// Query packet headroom and wire payload maximum for the bus packet pool.
///
/// # Safety
/// Non-null output pointers must be writable.
#[inline(always)]
pub unsafe fn pkt_info(headroom: *mut u32, max: *mut u32) -> i32 {
    if !headroom.is_null() {
        *headroom = PKT_HEADROOM as u32;
    }
    if !max.is_null() {
        *max = PKT_MAX;
    }
    0
}

/// Allocate a bus packet into `out`.
///
/// # Safety
/// `bus` and `out` must be valid pointers.
#[inline(always)]
pub unsafe fn pkt_alloc(bus: *mut BusHeader, mod_id: u32, out: *mut u32) -> i32 {
    if bus.is_null() || out.is_null() {
        return ERR_ARG;
    }
    let ectx = EventCtx::new(bus, mod_id);
    let pkt = ectx.pkt_alloc();
    if pkt == PKT_NONE {
        ERR_NOMEM
    } else {
        *out = pkt;
        0
    }
}

/// Obtain the payload window pointer (`+ PKT_HEADROOM`) and capacity for `pkt`.
///
/// # Safety
/// `bus`, `ptr_out`, and `max_out` must be valid pointers.
#[inline(always)]
pub unsafe fn pkt_buf(
    bus: *mut BusHeader,
    mod_id: u32,
    pkt: u32,
    ptr_out: *mut *mut u8,
    max_out: *mut usize,
) -> i32 {
    if bus.is_null() || ptr_out.is_null() || max_out.is_null() {
        return ERR_ARG;
    }
    let ectx = EventCtx::new(bus, mod_id);
    match ectx.pkt_slice_mut(pkt) {
        Some(slice) => {
            *ptr_out = slice.as_mut_ptr().add(PKT_HEADROOM);
            *max_out = PKT_MAX as usize;
            0
        }
        None => ERR_ARG,
    }
}

/// Obtain the full packet slot span (`PKT_STRIDE` bytes) for `pkt`.
///
/// # Safety
/// `bus`, `base_out`, and `cap_out` must be valid pointers.
#[inline(always)]
pub unsafe fn pkt_span(
    bus: *mut BusHeader,
    mod_id: u32,
    pkt: u32,
    base_out: *mut *mut u8,
    cap_out: *mut usize,
) -> i32 {
    if bus.is_null() || base_out.is_null() || cap_out.is_null() {
        return ERR_ARG;
    }
    let ectx = EventCtx::new(bus, mod_id);
    match ectx.pkt_slice_mut(pkt) {
        Some(slice) => {
            *base_out = slice.as_mut_ptr();
            *cap_out = slice.len();
            0
        }
        None => ERR_ARG,
    }
}

/// Retain one additional reference to `pkt`.
///
/// # Safety
/// `bus` must be valid and `pkt` must be live (`refcount >= 1`).
#[inline(always)]
pub unsafe fn pkt_keep(bus: *mut BusHeader, mod_id: u32, pkt: u32) -> i32 {
    if bus.is_null() || pkt == PKT_NONE {
        return ERR_ARG;
    }
    let ectx = EventCtx::new(bus, mod_id);
    ectx.pkt_keep(pkt);
    0
}

/// Release one reference to `pkt`.
///
/// # Safety
/// `bus` must be valid and caller must own the released reference.
#[inline(always)]
pub unsafe fn pkt_free(bus: *mut BusHeader, mod_id: u32, pkt: u32) -> i32 {
    if bus.is_null() || pkt == PKT_NONE {
        return 0;
    }
    let ectx = EventCtx::new(bus, mod_id);
    ectx.pkt_free(pkt);
    0
}

/// Read the bus microsecond clock.
///
/// # Safety
/// `bus` must be null or a valid `BusHeader` pointer.
#[inline(always)]
pub unsafe fn now_us(bus: *mut BusHeader) -> u64 {
    if bus.is_null() {
        0
    } else {
        (*bus).now_us.load(Ordering::Relaxed) as u64
    }
}

/// Emit a raw `Event` onto `bus.outbox_ring`, consuming `ev.pkt_id`.
///
/// # Safety
/// `bus` must be valid.
#[inline(always)]
pub unsafe fn send_event(bus: *mut BusHeader, mod_id: u32, ev: Event) -> i32 {
    if bus.is_null() {
        return ERR_ARG;
    }
    let ectx = EventCtx::new(bus, mod_id);
    if ectx.emit(ev) { 0 } else { ERR_NOMEM }
}

/// Extended bus send carrying explicit payload offset, `context_id`, and `EV_*` flags.
///
/// # Safety
/// `bus` must be valid.
#[inline(always)]
#[allow(clippy::too_many_arguments)]
pub unsafe fn send_ex(
    bus: *mut BusHeader,
    mod_id: u32,
    src_component: u32,
    generation: u32,
    pkt: u32,
    off: u16,
    len: usize,
    dst: u32,
    component: i32,
    method: i32,
    id: u64,
    context_id: u32,
    flags: u32,
) -> i32 {
    if len > PKT_MAX_PAYLOAD {
        if pkt != PKT_NONE {
            pkt_free(bus, mod_id, pkt);
        }
        return ERR_SIZE;
    }
    let dst_comp = if dst == ADDR_MAIN {
        ADDR_MAIN
    } else if component > 0 {
        component as u32
    } else {
        dst
    };
    let ev = Event {
        correlation_id: id,
        src_component,
        dst_component: dst_comp,
        method: method as u32,
        flags,
        context_id,
        generation,
        pkt_id: pkt,
        data_off: off,
        data_len: len as u16,
        hop_count: 0,
        status: 0,
        timestamp_us: 0,
        aux: [0; 4],
    };
    send_event(bus, mod_id, ev)
}

/// Portable bus send matching `Hw::send`.
///
/// # Safety
/// `bus` must be valid.
#[inline(always)]
#[allow(clippy::too_many_arguments)]
pub unsafe fn send(
    bus: *mut BusHeader,
    mod_id: u32,
    src_component: u32,
    context_id: u32,
    generation: u32,
    pkt: u32,
    len: usize,
    dst: u32,
    component: i32,
    method: i32,
    id: u64,
) -> i32 {
    let flags = if dst == ADDR_MAIN {
        EV_REPLY
    } else {
        EV_REQUEST
    };
    send_ex(
        bus,
        mod_id,
        src_component,
        generation,
        pkt,
        PKT_HEADROOM as u16,
        len,
        dst,
        component,
        method,
        id,
        context_id,
        flags,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::mem::MaybeUninit;
    use std::{boxed::Box, vec};

    const MOD_ID_QUIC_AEAD: u32 = 0;
    const MOD_ID_CEL: u32 = 1;
    const MOD_ID_AUDIT: u32 = 4;
    const MOD_ID_ECHO: u32 = 5;

    const COMP_QUIC_AEAD: u32 = 55;
    const COMP_AUDIT: u32 = 63;
    const COMP_ECHO: u32 = 64;
    const COMP_TELEM_TOPIC: u32 = 70;

    const M_QUIC_RX: u32 = 1;
    const M_AUDIT_LOG: u32 = 1;
    const M_ECHO: u32 = 1;
    const M_TELEM_EVT: u32 = 1;

    #[repr(C, align(64))]
    #[derive(Clone, Copy)]
    struct Blk64([u8; 64]);

    struct TestBus {
        bus: Box<BusHeader>,
        _pkts: Box<[Blk64]>,
        _meta: Box<[AtomicU32]>,
        _out: Box<[Blk64]>,
        _eg: Box<[Blk64]>,
        _def0: Box<[Blk64]>,
        _def1: Box<[Blk64]>,
        _inboxes: Box<[Blk64]>,
        _routes: Box<[RouteEntry]>,
        _ind: Box<[DispatchIndirectCmd]>,
        _scratch: Box<[u32]>,
    }

    impl TestBus {
        fn new() -> Self {
            let max_pkts = 128usize;
            let ring_sz = size_of::<EventRingHeader>() + 2048 * size_of::<Event>();
            let ring_blks = ring_sz.div_ceil(64);
            let mut pkts = vec![Blk64([0; 64]); (max_pkts * PKT_STRIDE) / 64].into_boxed_slice();
            let meta: Box<[AtomicU32]> = (0..max_pkts).map(|_| AtomicU32::new(0)).collect();
            let mut out = vec![Blk64([0; 64]); ring_blks].into_boxed_slice();
            let mut eg = vec![Blk64([0; 64]); ring_blks].into_boxed_slice();
            let mut def0 = vec![Blk64([0; 64]); ring_blks].into_boxed_slice();
            let mut def1 = vec![Blk64([0; 64]); ring_blks].into_boxed_slice();
            let mut inboxes =
                vec![Blk64([0; 64]); (MAX_MODULES * INBOX_RING_BYTES) / 64].into_boxed_slice();
            let routes = vec![RouteEntry::default(); ROUTES_BUF_ENTRIES].into_boxed_slice();
            let ind = vec![DispatchIndirectCmd::default(); MAX_MODULES + 1].into_boxed_slice();
            let scratch = vec![0u32; ROUTER_SCRATCH_U32S].into_boxed_slice();

            unsafe {
                for r in [&mut out, &mut eg, &mut def0, &mut def1] {
                    let h = &mut *(r.as_mut_ptr() as *mut EventRingHeader);
                    h.cap = 2048;
                }
                for m in 0..MAX_MODULES {
                    let h = &mut *((inboxes.as_mut_ptr() as *mut u8).add(m * INBOX_RING_BYTES)
                        as *mut EventRingHeader);
                    h.cap = INBOX_CAP as u32;
                    h.wg_size = 16;
                }
            }

            let mut bus: Box<BusHeader> = unsafe { Box::new(MaybeUninit::zeroed().assume_init()) };
            bus.abi_version = ABI_VERSION;
            bus.max_pkts = max_pkts as u32;
            bus.max_modules = MAX_MODULES as u32;
            bus.max_hops = 8;
            bus.defer_cap = 2048;
            bus.pkts_data = pkts.as_mut_ptr() as usize as u64;
            bus.pkts_meta = meta.as_ptr() as usize as u64;
            bus.outbox_ring = out.as_mut_ptr() as usize as u64;
            bus.egress_ring = eg.as_mut_ptr() as usize as u64;
            bus.defer_rings = [
                def0.as_mut_ptr() as usize as u64,
                def1.as_mut_ptr() as usize as u64,
            ];
            bus.inboxes = inboxes.as_mut_ptr() as usize as u64;
            bus.routes = routes.as_ptr() as usize as u64;
            bus.indirect = ind.as_ptr() as usize as u64;
            bus.router_scratch = scratch.as_ptr() as usize as u64;
            unsafe { init_pkt_pool(&mut *bus) };

            Self {
                bus,
                _pkts: pkts,
                _meta: meta,
                _out: out,
                _eg: eg,
                _def0: def0,
                _def1: def1,
                _inboxes: inboxes,
                _routes: routes,
                _ind: ind,
                _scratch: scratch,
            }
        }
    }

    #[test]
    fn route_unicast_defer_fifo_and_publish_fanout() {
        let mut tb = TestBus::new();
        let bus_ptr = &mut *tb.bus as *mut BusHeader;
        unsafe {
            let routes = bda_ptr_mut::<RouteEntry>(tb.bus.routes);
            routes.add(0).write(RouteEntry {
                dst_component: COMP_QUIC_AEAD,
                method: METHOD_ANY,
                target_mod: MOD_ID_QUIC_AEAD,
                target_comp: COMP_QUIC_AEAD,
                target_method: METHOD_ANY,
                flags: ROUTE_ACTIVE,
                _pad: [0; 2],
            });
            routes.add(1).write(RouteEntry {
                dst_component: COMP_TELEM_TOPIC,
                method: METHOD_ANY,
                target_mod: MOD_ID_AUDIT,
                target_comp: COMP_AUDIT,
                target_method: M_AUDIT_LOG,
                flags: ROUTE_ACTIVE | ROUTE_SUBSCRIBER,
                _pad: [0; 2],
            });
            routes.add(2).write(RouteEntry {
                dst_component: COMP_TELEM_TOPIC,
                method: METHOD_ANY,
                target_mod: MOD_CPU,
                target_comp: ADDR_MAIN,
                target_method: M_TELEM_EVT,
                flags: ROUTE_ACTIVE | ROUTE_SUBSCRIBER,
                _pad: [0; 2],
            });
            tb.bus.num_routes = 3;
            rebuild_route_lut(routes, tb.bus.num_routes);

            let ctx = EventCtx::new(bus_ptr, 0);
            let p1 = ctx.pkt_alloc();
            let p2 = ctx.pkt_alloc();
            let pt = ctx.pkt_alloc();
            assert_eq!(tb.bus.pkt_live.load(Ordering::Relaxed), 3);

            // Two back-to-back events for same context_id=7 + one publish
            ctx.emit(Event {
                correlation_id: 1,
                dst_component: COMP_QUIC_AEAD,
                method: M_QUIC_RX,
                flags: EV_ONEWAY,
                context_id: 7,
                pkt_id: p1,
                ..Default::default()
            });
            ctx.emit(Event {
                correlation_id: 2,
                dst_component: COMP_QUIC_AEAD,
                method: M_QUIC_RX,
                flags: EV_ONEWAY,
                context_id: 7,
                pkt_id: p2,
                ..Default::default()
            });
            ctx.emit(Event {
                correlation_id: 3,
                dst_component: COMP_TELEM_TOPIC,
                method: M_TELEM_EVT,
                flags: EV_PUBLISH,
                context_id: CTX_STATELESS,
                pkt_id: pt,
                ..Default::default()
            });

            // Round 1: p1 goes to QUIC inbox, p2 is deferred FIFO, pt fans out to audit + CPU egress!
            route_step(bus_ptr, 16);
            let inb_q = inbox_ptr(bus_ptr, MOD_ID_QUIC_AEAD);
            let inb_a = inbox_ptr(bus_ptr, MOD_ID_AUDIT);
            let eg = bda_ptr_mut::<EventRingHeader>(tb.bus.egress_ring);
            assert_eq!((*inb_q).count.load(Ordering::Relaxed), 1);
            assert_eq!(ring_events_mut(inb_q).read().correlation_id, 1);
            assert_eq!(tb.bus.defer_count, 1);
            assert_eq!((*inb_a).count.load(Ordering::Relaxed), 1);
            assert_eq!((*eg).count.load(Ordering::Relaxed), 1);
            // pt now has refcount 2, plus p1 + p2 -> pkt_live == 3!
            assert_eq!(tb.bus.pkt_live.load(Ordering::Relaxed), 3);
            assert_eq!(tb._ind[MOD_ID_QUIC_AEAD as usize].x, 1);
            assert_eq!(tb._ind[MOD_ID_CEL as usize].x, 0);

            // Free audit + CPU copies of pt, and p1
            ctx.pkt_free(pt);
            ctx.pkt_free(pt);
            ctx.pkt_free(p1);
            assert_eq!(tb.bus.pkt_live.load(Ordering::Relaxed), 1);

            // Round 2: deferred p2 is admitted cleanly to QUIC inbox
            route_step(bus_ptr, 16);
            assert_eq!((*inb_q).count.load(Ordering::Relaxed), 1);
            assert_eq!(ring_events_mut(inb_q).read().correlation_id, 2);
            assert_eq!(tb.bus.defer_count, 0);
            ctx.pkt_free(p2);
            assert_eq!(tb.bus.pkt_live.load(Ordering::Relaxed), 0);
        }
    }

    #[test]
    fn hop_limit_drops_and_frees_packet() {
        let mut tb = TestBus::new();
        let bus_ptr = &mut *tb.bus as *mut BusHeader;
        unsafe {
            let ctx = EventCtx::new(bus_ptr, 0);
            let p = ctx.pkt_alloc();
            ctx.emit(Event {
                dst_component: COMP_QUIC_AEAD,
                hop_count: 8,
                pkt_id: p,
                ..Default::default()
            });
            route_step(bus_ptr, 16);
            assert_eq!(tb.bus.dropped_hops.load(Ordering::Relaxed), 1);
            assert_eq!(tb.bus.pkt_live.load(Ordering::Relaxed), 0);
        }
    }

    #[test]
    fn parallel_router_strict_fifo_reverse_lanes_and_fanout() {
        let mut tb = TestBus::new();
        let bus_ptr = &mut *tb.bus as *mut BusHeader;
        unsafe {
            let routes = bda_ptr_mut::<RouteEntry>(tb.bus.routes);
            routes.add(0).write(RouteEntry {
                dst_component: COMP_QUIC_AEAD,
                method: METHOD_ANY,
                target_mod: MOD_ID_QUIC_AEAD,
                target_comp: COMP_QUIC_AEAD,
                target_method: METHOD_ANY,
                flags: ROUTE_ACTIVE,
                _pad: [0; 2],
            });
            routes.add(1).write(RouteEntry {
                dst_component: COMP_TELEM_TOPIC,
                method: METHOD_ANY,
                target_mod: MOD_ID_AUDIT,
                target_comp: COMP_AUDIT,
                target_method: M_AUDIT_LOG,
                flags: ROUTE_ACTIVE | ROUTE_SUBSCRIBER,
                _pad: [0; 2],
            });
            routes.add(2).write(RouteEntry {
                dst_component: COMP_TELEM_TOPIC,
                method: METHOD_ANY,
                target_mod: MOD_CPU,
                target_comp: ADDR_MAIN,
                target_method: M_TELEM_EVT,
                flags: ROUTE_ACTIVE | ROUTE_SUBSCRIBER,
                _pad: [0; 2],
            });
            tb.bus.num_routes = 3;
            rebuild_route_lut(routes, tb.bus.num_routes);

            let ctx = EventCtx::new(bus_ptr, 0);
            // 8 connections x 8 packets = 64 stateful events + 2 pub/sub events
            for seq in 1..=8u32 {
                for c in 0..8u32 {
                    let p = ctx.pkt_alloc();
                    assert_ne!(p, PKT_NONE);
                    assert!(ctx.emit(Event {
                        correlation_id: ((seq as u64) << 8) | (c as u64),
                        dst_component: COMP_QUIC_AEAD,
                        method: M_QUIC_RX,
                        flags: EV_REQUEST,
                        context_id: c,
                        pkt_id: p,
                        aux: [seq, 0, 0, 0],
                        ..Default::default()
                    }));
                }
            }
            for t in 0..2u32 {
                let pt = ctx.pkt_alloc();
                assert!(ctx.emit(Event {
                    correlation_id: 900 + t as u64,
                    dst_component: COMP_TELEM_TOPIC,
                    method: M_TELEM_EVT,
                    flags: EV_PUBLISH,
                    context_id: CTX_STATELESS,
                    pkt_id: pt,
                    ..Default::default()
                }));
            }

            let mut expected_seq = [1u32; 8];
            let mut total_delivered = 0usize;
            for round in 0..8usize {
                for lane in (0..MAX_MODULES as u32).rev() {
                    router_prep_lane(bus_ptr, 32, lane);
                }
                let gx = tb._ind[ROUTER_INDIRECT_SLOT].x;
                assert!(gx >= 1);
                let total_lanes = gx * 32;
                // Execute claim & emit in REVERSE lane order to stress-test FIFO determinism!
                for lane in (0..total_lanes).rev() {
                    router_claim_lane(bus_ptr, lane);
                }
                for lane in (0..total_lanes).rev() {
                    router_emit_lane(bus_ptr, lane);
                }
                for lane in (0..MAX_MODULES as u32).rev() {
                    router_finalize_lane(bus_ptr, 16, lane);
                }

                let inb_q = inbox_ptr(bus_ptr, MOD_ID_QUIC_AEAD);
                let qcnt = (*inb_q).count.load(Ordering::Relaxed) as usize;
                assert_eq!(qcnt, 8, "round {round} expected 8 events (1 per conn)");
                let mut seen_conn = [false; 8];
                for i in 0..qcnt {
                    let ev = ring_events_mut(inb_q).add(i).read();
                    let c = ev.context_id as usize;
                    assert!(!seen_conn[c], "duplicate conn {c} in same round {round}");
                    seen_conn[c] = true;
                    assert_eq!(
                        ev.aux[0], expected_seq[c],
                        "FIFO violation conn {c} round {round}"
                    );
                    expected_seq[c] += 1;
                    ctx.pkt_free(ev.pkt_id);
                    total_delivered += 1;
                }

                if round == 0 {
                    let inb_a = inbox_ptr(bus_ptr, MOD_ID_AUDIT);
                    let eg = bda_ptr_mut::<EventRingHeader>(tb.bus.egress_ring);
                    assert_eq!((*inb_a).count.load(Ordering::Relaxed), 2);
                    assert_eq!((*eg).count.load(Ordering::Relaxed), 2);
                    for i in 0..2 {
                        ctx.pkt_free(ring_events_mut(inb_a).add(i).read().pkt_id);
                        ctx.pkt_free(ring_events_mut(eg).add(i).read().pkt_id);
                    }
                    (*eg).count.store(0, Ordering::Relaxed);
                }
            }
            assert_eq!(total_delivered, 64);
            assert_eq!(tb.bus.defer_count, 0);
            assert_eq!(tb.bus.pkt_live.load(Ordering::Relaxed), 0);
        }
    }

    #[test]
    fn parallel_router_round_gen_wrap_and_cpu_interop() {
        let mut tb = TestBus::new();
        let bus_ptr = &mut *tb.bus as *mut BusHeader;
        unsafe {
            let routes = bda_ptr_mut::<RouteEntry>(tb.bus.routes);
            routes.add(0).write(RouteEntry {
                dst_component: COMP_ECHO,
                method: METHOD_ANY,
                target_mod: MOD_ID_ECHO,
                target_comp: COMP_ECHO,
                target_method: METHOD_ANY,
                flags: ROUTE_ACTIVE,
                _pad: [0; 2],
            });
            tb.bus.num_routes = 1;
            rebuild_route_lut(routes, 1);

            // Force round_gen to wrap on next prep!
            *bda_ptr_mut::<u32>(tb.bus.router_scratch) = 65534;
            let ctx = EventCtx::new(bus_ptr, 0);
            ctx.emit(Event {
                correlation_id: 42,
                dst_component: COMP_ECHO,
                method: M_ECHO,
                flags: EV_REQUEST,
                context_id: 3,
                ..Default::default()
            });
            for lane in 0..MAX_MODULES as u32 {
                router_prep_lane(bus_ptr, 16, lane);
            }
            assert_eq!(*bda_ptr::<u32>(tb.bus.router_scratch), 1);
            for lane in 0..16 {
                router_claim_lane(bus_ptr, lane);
            }
            for lane in 0..16 {
                router_emit_lane(bus_ptr, lane);
            }
            for lane in 0..MAX_MODULES as u32 {
                router_finalize_lane(bus_ptr, 16, lane);
            }
            let inb = inbox_ptr(bus_ptr, MOD_ID_ECHO);
            assert_eq!((*inb).count.load(Ordering::Relaxed), 1);
            assert_eq!(ring_events_mut(inb).read().correlation_id, 42);

            // Follow immediately with CPU route_step on the exact same context_id=3!
            ctx.emit(Event {
                correlation_id: 43,
                dst_component: COMP_ECHO,
                method: M_ECHO,
                flags: EV_REQUEST,
                context_id: 3,
                ..Default::default()
            });
            route_step(bus_ptr, 16);
            assert_eq!((*inb).count.load(Ordering::Relaxed), 1);
            assert_eq!(ring_events_mut(inb).read().correlation_id, 43);
        }
    }

    #[test]
    fn async_slot_packet_guard_releases_on_cancel_and_bridge_roundtrip() {
        let mut tb = TestBus::new();
        let bus_ptr = &mut *tb.bus as *mut BusHeader;
        unsafe {
            let ctx = EventCtx::new(bus_ptr, MOD_ID_ECHO);
            let p = ctx.pkt_alloc();
            assert_ne!(p, PKT_NONE);
            let payload = b"bus-bridge-roundtrip";
            let (ptr, room) = {
                let mut ptr = core::ptr::null_mut();
                let mut room = 0usize;
                assert_eq!(pkt_buf(bus_ptr, MOD_ID_ECHO, p, &mut ptr, &mut room), 0);
                assert_eq!(room, PKT_MAX as usize);
                (ptr, room)
            };
            let _ = room;
            core::ptr::copy_nonoverlapping(payload.as_ptr(), ptr, payload.len());

            let req = Event {
                correlation_id: 77,
                src_component: ADDR_MAIN,
                dst_component: COMP_ECHO,
                method: M_ECHO,
                flags: EV_REQUEST,
                context_id: 4,
                generation: 9,
                pkt_id: p,
                data_off: PKT_HEADROOM as u16,
                data_len: payload.len() as u16,
                ..Default::default()
            };

            let mut slot = TaskSlot::empty();
            drive_async_slot(&ctx, &req, &mut slot, |c, ev| async move {
                let _guard = PacketGuard::new(c, ev.pkt_id);
                let _ = wait_reply(ev.generation).await;
            });
            assert_eq!(slot.active, 1);
            assert_eq!(tb.bus.pkt_live.load(Ordering::Relaxed), 1);

            let cancel = Event {
                flags: EV_CANCEL,
                context_id: 4,
                generation: 9,
                pkt_id: PKT_NONE,
                ..Default::default()
            };
            drive_async_slot(&ctx, &cancel, &mut slot, |_, _| unreachable!());
            assert_eq!(slot.active, 0);
            assert_eq!(slot.cancel_count, 1);
            assert_eq!(tb.bus.pkt_live.load(Ordering::Relaxed), 0);

            // Round-trip send_event -> outbox
            let p2 = ctx.pkt_alloc();
            assert_eq!(tb.bus.pkt_live.load(Ordering::Relaxed), 1);
            assert_eq!(
                send_event(
                    bus_ptr,
                    MOD_ID_ECHO,
                    Event {
                        correlation_id: 88,
                        src_component: COMP_ECHO,
                        dst_component: ADDR_MAIN,
                        method: M_ECHO,
                        flags: EV_REPLY,
                        pkt_id: p2,
                        ..Default::default()
                    }
                ),
                0
            );
            let outbox = bda_ptr_mut::<EventRingHeader>(tb.bus.outbox_ring);
            assert_eq!((*outbox).count.load(Ordering::Relaxed), 1);
            let out_ev = ring_events_mut(outbox).read();
            assert_eq!(out_ev.correlation_id, 88);
            assert_eq!(out_ev.pkt_id, p2);
            ctx.pkt_free(p2);
            assert_eq!(tb.bus.pkt_live.load(Ordering::Relaxed), 0);
        }
    }
}
