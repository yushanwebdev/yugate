//! The gateway's pure core.
//!
//! Rules for this crate (design, "Code shape"):
//! - no I/O: no network, no storage engine, no system clock;
//! - time comes from an injected [`clock::Clock`];
//! - state goes through the [`store::CasStore`] trait, whose only write is a
//!   compare-and-swap, so the adapter can back it with D1 conditional updates
//!   or a Durable Object transaction;
//! - downstream and upstream credentials are distinct types with no
//!   conversion between them ([`token`], control C12).
//!
//! The Workers adapter (`yugate-worker`) is the only place that touches HTTP,
//! D1, Durable Objects, Web Crypto or outbound fetch.

pub mod clock;
pub mod naming;
pub mod routes;
pub mod store;
pub mod token;

pub use yugate_mcp_schema as schema;
