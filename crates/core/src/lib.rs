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

pub mod access_jwt;
pub mod admin;
pub mod admin_manage;
pub mod as_server;
pub mod audit;
pub mod authorize;
pub mod b64;
pub mod client;
pub mod clock;
pub mod code;
pub mod connection;
pub mod consent;
pub mod envelope;
pub mod family;
pub mod grant_ops;
pub mod grant_token;
pub mod jsonrpc;
pub mod mcp;
pub mod metadata;
pub mod naming;
pub mod origin;
pub mod pages;
pub mod pkce;
pub mod policy;
pub mod purge;
pub mod ratelimit;
pub mod redact;
pub mod redirect;
pub mod result_policy;
pub mod rng;
pub mod routes;
pub mod scope;
pub mod store;
pub mod token;
pub mod token_endpoint;
pub mod tooldef;
pub mod upstream_creds;
pub mod upstream_mcp;
pub mod upstream_oauth;
pub mod upstream_pin;
pub mod url_policy;

pub use yugate_mcp_schema as schema;
