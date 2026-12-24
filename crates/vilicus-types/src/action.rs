//! The name of an action, as an audit entry carries it.

use core::fmt;
use std::borrow::Cow;

use crate::error::dotted_name;
use crate::name::{DOTTED_NAME_MAX_LEN, NameError, is_dotted_name};

dotted_name! {
    /// The name of an action, such as `member.unlock`: one of the names the code declares, never text a
    /// caller gave. It never changes meaning once released, since entries of the audit log keep it.
    ///
    /// ```
    /// use vilicus_types::ActionName;
    ///
    /// const UNLOCK: ActionName = ActionName::from_static("member.unlock");
    /// assert_eq!(ActionName::parse("member.unlock"), Ok(UNLOCK));
    /// assert!(ActionName::parse("Unlock Alice's partition").is_err());
    /// ```
    ActionName, "action name"
}
