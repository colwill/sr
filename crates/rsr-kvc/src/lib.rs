//! A small key-value cache that two users share during a session.
//!
//! Each user's node keeps the whole cache in memory and on disk. The creator orders every write,
//! and a joiner receives each record as it is committed and takes over if the creator leaves.
//! Connections are encrypted with keys derived from the session key in the join ticket.
pub mod codec;
pub mod door;
mod node;
pub mod portmap;
pub mod secure;
pub mod store;
pub mod ticket;
pub mod wire;

pub use door::Hub;
pub use node::{Event, Node, Options, Role, Stats, Status};
pub use portmap::Router;
pub use store::Op;
pub use wire::{Expect, Outcome, Peer, SessionInfo};
