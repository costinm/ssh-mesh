//! Re-exports the transport-neutral packet pool traits, `fval::wire::Sink` adapter,
//! and aligned pool implementations from [`frpc::pool`].

pub use frpc::pool::{
    DEFAULT_HEADROOM, DEFAULT_MAX_PAYLOAD, DEFAULT_SLOT_SIZE, DEFAULT_TAIL, PacketPool,
    PacketSink, PoolError, PoolGeometry, PoolPacket, StaticPacketLease, StaticPool,
};
#[cfg(any(feature = "std", feature = "host-pools", test))]
pub use frpc::pool::{LazyPacket, LazyPool};
