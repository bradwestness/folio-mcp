//! `folio-mcp` — Cross-platform, token-blind, read-only-by-default MCP server
//! for system Mail, Calendar, Contacts, and Tasks.

#![cfg_attr(not(target_os = "macos"), forbid(unsafe_code))]

pub mod accounts;
pub mod caldav;
pub mod carddav;
pub mod config;
pub mod eds;
pub mod error;
pub mod keyring_store;
pub mod macos;
pub mod mail;
pub mod mcp;
pub mod model;
pub mod sanitize;
pub mod tasks;
pub mod webdav;
