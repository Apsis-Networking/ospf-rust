//! Sans-I/O OSPFv2/OSPFv3 protocol engine: FSMs, LSDB, flooding, SPF, and RIB diffing.

pub mod engine;
pub mod events;
mod grace;
mod limits;
mod nssa;
pub use nssa::{TranslationRange, TranslatorPolicy};
mod ranges;
pub mod rib;
pub mod spf_delay;
pub mod types;
pub mod v2;
pub mod v3;

pub use engine::OspfEngine;
pub use events::{OspfAction, OspfEvent};
pub use rib::diff_rib;
pub use spf_delay::SpfDelay;
pub use types::{
    AreaConfig, AreaRange, AreaType, AuthConfig, EngineConfig, EngineSnapshot, FibUpdate,
    InterfaceConfig, InterfaceState, LsdbEntrySnapshot, NeighborSnapshot, NeighborState,
    NetworkType, Nexthop, RouteEntry, SpfDelayConfig, VirtualLinkConfig,
};
pub use v2::spf::compute_spf_v2;
pub use v3::spf::compute_spf_v3;
