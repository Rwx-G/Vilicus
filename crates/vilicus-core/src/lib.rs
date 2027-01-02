//! The Vilicus Core: the action pipeline, policy, capability tokens, module registry, event
//! bus, write journal, keys and timers.
//!
//! The Core is the only policy decision point, the only key holder and the only executor of
//! writes; it is the only crate that depends on `vilicus-crypto` and `vilicus-storage`
//! (`doc/architecture-spine.md`, Design Paradigm, AD-1 and AD-3). Unsafe code is allowed here
//! for the system calls D140 names, per block and with a `// SAFETY:` comment.
//!
//! [`registry`] holds the modules compiled into the binary and checks every module file against
//! its declaration; [`record`] runs a module's writes through the typed record API, stamping each
//! record's envelope, taint and data types, and holds every field a write gives to its
//! declaration (FR-18, FR-58, AD-6, AD-7); [`bus`] delivers the events and link requests of a
//! module file's outbox once its call committed (FR-24, AD-10, AD-27, AD-29). [`availability`]
//! holds the state of every module file (AD-54), [`boundary`] runs every call of a module's code
//! inside the fault boundary of AD-9, [`handlers`] binds each module's code to its declaration,
//! [`api`] serves the typed APIs modules read each other through (AD-5), and [`startup`] brings a
//! partition's files up once its keys are derived: re-key, migration, then outbox delivery
//! (FR-11). [`keys`] derives each module file's key from its partition root at the file's key
//! epoch, lends its key text to the storage layer for each connection, and authenticates
//! `wrappers.db` as a whole (AD-4, AD-5); [`member_keys`] creates the household key and hands it to
//! each member the Core authenticated, who confirms it before it is used (AD-36, D121); [`unlock`] opens a member's DEK with their passphrase,
//! after their first factor and through the Argon2id limiter (FR-11, AD-9, D128); [`strength`]
//! refuses a weak one when it is chosen (FR-7, FR-110); [`recovery`] writes and opens the wrapper of
//! their recovery secret (FR-14, D6). [`passkeys`] verifies what a browser hands back from a passkey ceremony
//! (FR-10). [`tokens`] says for whom and for what an AI process or a plugin acts, on each of its requests (AD-11).
//!
//! [`process`] is the Core as a process: its start order, its main loop and its orderly end;
//! [`execution`] is the threads it runs on, one writer per open file and a bounded pool (AD-9, D136);
//! [`sockets`] is who may talk to it and over what (AD-24, AD-55); [`egress`] tells the egress proxy who may
//! reach what (AD-16), [`private_destinations`] which hosts of the household's own network the Core may (D105); [`audit`] is the one way an entry reaches the audit log (AD-17), and [`audit_sink`] tells a server elsewhere where the log ends (FR-32); `member_list` is what the instance admin is told of the members (D5);
//! [`settings`] holds the three values the host may tune (AD-22). [`core_db`] is the Core's own
//! metadata file, with the durable [`deadlines`] (AD-30) and the queue of its typed alerts
//! ([`alert`], AD-32); [`clock`] is what time is read from. [`instance`] makes a new instance, in a command
//! of root and never in the Core (D170).

// AD-9, D131: a module's panic is caught at the boundary of its call and never unwinds into the
// Core, which needs unwinding; a build that aborts on panic would take the Core down with any
// module.
#[cfg(not(panic = "unwind"))]
compile_error!("vilicus-core needs panic = \"unwind\" (AD-9): a module's panic must be caught");

pub mod alert;
pub mod api;
pub mod audit;
pub mod audit_sink;
pub mod availability;
pub mod bootstrap;
pub mod boundary;
pub mod bus;
pub mod clock;
pub mod core_db;
pub mod deadlines;
pub mod egress;
pub mod execution;
pub mod gateway;
pub mod handlers;
pub mod host_cli;
pub mod household;
mod https;
pub mod instance;
mod instance_admin;
pub mod instances;
pub mod keys;
mod log;
pub mod member_keys;
mod member_list;
mod outgoing;
pub mod passkeys;
pub mod pipeline;
pub mod plugin_state;
pub mod private_destinations;
pub mod process;
pub mod push;
pub mod record;
pub mod recovery;
pub mod registry;
pub mod settings;
pub mod sockets;
pub mod startup;
pub mod strength;
mod suspension;
pub mod tokens;
pub mod unlock;
// The test builds of the Core compile it too, for the key text of their test files.
#[cfg(any(test, feature = "testing"))]
pub mod testing;
