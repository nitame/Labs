//! Shared code of the three services: what a token says, the data C protects, and (for the broken
//! version of the lab) how the services mint and trust their own tokens.

pub mod auth;
pub mod claims;
pub mod data;
pub mod http;
pub mod idp;
pub mod weak;
