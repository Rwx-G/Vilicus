//! Which systemd unit the client of a Unix socket is a process of, for every component that listens on
//! one: the Core and the egress proxy (AD-24, D125, D168). The host's CLI asks it the other way round, of
//! the process that listens (D169).
//!
//! There is one implementation because the order of its steps is the check:
//!
//! - [`pidfd`]: what the kernel says of the process that connected, and the one place of unsafe code;
//! - [`identity`]: the check itself;
//! - [`units`]: how the cgroup of a unit is learnt, from the units helper of D166;
//! - [`thread`]: the thread that reads and closes the clients of one socket, since what a client
//!   passes with its bytes can make that wait.
//!
//! It holds no key, logs nothing and knows no protocol: each caller says what it lets in and what it
//! tells the operator.

pub mod identity;
pub mod pidfd;
pub mod thread;
pub mod units;

pub use identity::{
    Client, ControlGroup, Evidence, ExpectedUnit, NotVerified, PeerUnit, UnitCgroups, Unverified,
    Waits,
};
pub use pidfd::{ProcessEnd, check_kernel};
pub use units::{Change, Changed, Running, UnitsHelper};
