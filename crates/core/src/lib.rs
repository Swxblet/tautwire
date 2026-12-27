//! Pure analysis engine for BIND9, Nginx, Docker Compose and .env
//! configurations: no disk writes, no subprocesses, no UI. External
//! parser types never leak outside adapters; errors are typed (no
//! unwrap/expect in library code).

pub mod adapters;
pub mod error;
pub mod graph;
pub mod ir;
pub mod rules;
pub mod snapshot;
