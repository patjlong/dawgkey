//! A local secrets broker with age-encrypted values, signed policies and audited child processes.

pub mod api;
pub mod cli;
pub mod crypto;
mod metadata;
pub mod model;
pub mod paths;
pub mod policy;
pub mod store;
pub mod unlock;
pub mod when;
