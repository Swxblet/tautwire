//! The only layer allowed to touch disk and spawn processes. Every
//! subprocess is Command::new with explicit args; shells are forbidden.
//! parser types never leak outside adapters; errors are typed (no

pub mod backup;
pub mod error;
pub mod fs_loader;
pub mod store;
pub mod verifier;
