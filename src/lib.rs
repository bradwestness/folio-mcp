//! `folio-mcp` — Cross-platform, token-blind, read-only-by-default MCP server
//! for system Mail, Calendar, Contacts, and Tasks.

#![cfg_attr(
    not(any(target_os = "macos", target_os = "windows")),
    forbid(unsafe_code)
)]

pub mod accounts;
pub mod caldav;
pub mod carddav;
pub mod config;
pub mod eds;
pub mod error;
pub mod kde;
pub mod keyring_store;
pub mod macos;
pub mod mail;
pub mod mcp;
pub mod model;
pub mod sanitize;
pub mod tasks;
pub mod webdav;
pub mod windows;
