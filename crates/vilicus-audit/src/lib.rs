//! The Vilicus audit writer: a separate process, under a user of its own, that adds entries to the audit
//! log and never changes one (`doc/architecture.md` section 14; spine AD-17; D22, D171; Story 6.1).
//!
//! It alone has the audit key and `audit.db`. The Core gives it entries on one socket, root asks it about
//! the log on another, and nobody else is served. It holds no data key and depends on no crate of the Core
//! but those of the key memory and of SQLCipher, which it needs for its own key and its own file.
//!
//! # What the chain says
//!
//! Each record's hash covers the one before it, under a key the Core does not have:
//!
//! - whoever has neither key nor this process, such as a plugin or a thief of the disk, reads nothing and
//!   changes nothing unseen, but for putting an older copy of the whole file back;
//! - a compromised Core can leave entries out and add false ones from then on, and changes none it gave
//!   before;
//! - whoever has the audit key, root or this process, can write another chain. Only a hash kept elsewhere
//!   tells, and only as far back as the last one kept.
//!
//! While it runs, the writer knows where its log ends and refuses one that ends elsewhere. When it starts
//! it takes the end it finds: an end that was cut meanwhile is not visible in the file. The Core, which keeps the
//! last place it knows, asks on each connection whether the log still has it (D178).

mod log;
mod process;
mod race;
mod sockets;
mod store;

pub use process::run;
