//! ⭐ **Why a typed operation did not answer what was asked** — the error every `sdk-conventions` op
//! returns, so a verb, a window and an agent read the host's `status` and `code` off a variant and
//! never out of a sentence (core-rust `CR-14h-2`, browser-rust `CR-14e-2`).
//!
//! [`DispatchError`] types *we could not ask*. An op has three more ways to fail, and they send a
//! person to different places, so they stay four:
//!
//! | | Means | Where the problem is |
//! |---|---|---|
//! | [`OpError::Answered`] | the host answered, and not with success | the host's answer: its `status`, `code`, words |
//! | [`OpError::Dispatch`] | the dispatch never answered | the road to the host |
//! | [`OpError::Invalid`] | the ask could not be built from what the caller gave; **nothing was sent** | the caller's arguments |
//! | [`OpError::Malformed`] | an answer arrived that is not what the operation returns | the host's implementation |
//!
//! [`Display`](std::fmt::Display) is for people: `403 capability_denied (the grant names no such
//! program)`, the shape the SDK already prints. **Code branches on [`OpError::status`] and
//! [`OpError::code`].** `From<OpError> for String` lets a caller whose own error is still a sentence
//! keep using `?`; that caller is what the shrink-only count in `tests/` measures.

use entity_entity::Entity;
use entity_handler::HandlerResult;

use crate::error::DispatchError;

/// Why a typed operation did not answer what was asked. See the module doc's table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OpError {
    /// The host answered with a status other than success. `code` and `message` are the
    /// `system/protocol/error`'s, when the answer is one that carries them.
    Answered {
        status: u32,
        code: Option<String>,
        message: Option<String>,
    },
    /// The dispatch itself did not answer: the road, the worker channel, this peer's SDK.
    Dispatch(DispatchError),
    /// The ask could not be built from the caller's arguments. Nothing was sent.
    Invalid(String),
    /// An answer arrived and is not what the operation returns.
    Malformed(String),
}

impl OpError {
    /// The host's non-success answer, read as the protocol carries it.
    pub fn answered(r: &HandlerResult) -> Self {
        let (code, message) = entity_handler::decode_error_entity(&r.result).unwrap_or_default();
        OpError::Answered {
            status: r.status,
            code,
            message,
        }
    }

    /// The answer's entity when its status is `200`; otherwise [`OpError::answered`].
    pub fn ok(r: HandlerResult) -> Result<Entity, OpError> {
        if r.status == 200 {
            Ok(r.result)
        } else {
            Err(OpError::answered(&r))
        }
    }

    /// For `map_err` on building the ask.
    pub fn invalid(e: impl std::fmt::Display) -> Self {
        OpError::Invalid(e.to_string())
    }

    /// For `map_err` on reading the answer.
    pub fn malformed(e: impl std::fmt::Display) -> Self {
        OpError::Malformed(e.to_string())
    }

    /// The protocol status: the host's answer's, or the one this peer's SDK reported.
    pub fn status(&self) -> Option<u32> {
        match self {
            OpError::Answered { status, .. } => Some(*status),
            OpError::Dispatch(e) => e.status(),
            OpError::Invalid(_) | OpError::Malformed(_) => None,
        }
    }

    /// The structured error `code`: the host's answer's, or the one this peer's SDK reported.
    pub fn code(&self) -> Option<&str> {
        match self {
            OpError::Answered { code, .. } => code.as_deref(),
            OpError::Dispatch(e) => e.code(),
            OpError::Invalid(_) | OpError::Malformed(_) => None,
        }
    }
}

impl std::fmt::Display for OpError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            OpError::Answered {
                status,
                code,
                message,
            } => {
                write!(f, "{status}")?;
                if let Some(code) = code {
                    write!(f, " {code}")?;
                }
                if let Some(message) = message {
                    write!(f, " ({message})")?;
                }
                Ok(())
            }
            OpError::Dispatch(e) => write!(f, "{e}"),
            OpError::Invalid(why) => write!(f, "not sent: {why}"),
            OpError::Malformed(why) => write!(f, "the answer could not be read: {why}"),
        }
    }
}

impl std::error::Error for OpError {}

impl From<DispatchError> for OpError {
    fn from(e: DispatchError) -> Self {
        OpError::Dispatch(e)
    }
}

/// For a caller whose own error is still a sentence: `?` keeps the text, and the variant ends there.
impl From<OpError> for String {
    fn from(e: OpError) -> String {
        e.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn answer(status: u32, code: &str, message: &str) -> HandlerResult {
        HandlerResult::error(status, entity_handler::error_entity(code, message))
    }

    #[test]
    fn a_refusal_keeps_the_hosts_status_and_code() {
        let e = OpError::answered(&answer(
            403,
            "capability_denied",
            "the grant names no such program",
        ));
        assert_eq!(
            (e.status(), e.code()),
            (Some(403), Some("capability_denied"))
        );
        assert_eq!(
            e.to_string(),
            "403 capability_denied (the grant names no such program)"
        );
    }

    #[test]
    fn a_success_is_the_answer_and_anything_else_is_not() {
        let ok = HandlerResult::ok(Entity::new("t/x", vec![0xf6]).unwrap());
        assert!(OpError::ok(ok).is_ok());
        assert_eq!(
            OpError::ok(answer(404, "entity_not_found", "gone"))
                .unwrap_err()
                .status(),
            Some(404)
        );
        // An answer that is not a protocol error still carries its status.
        let bare = HandlerResult::error(500, Entity::new("t/x", vec![0xf6]).unwrap());
        assert_eq!(OpError::answered(&bare).to_string(), "500");
    }

    #[test]
    fn what_was_never_sent_and_what_could_not_be_read_carry_no_status() {
        for e in [OpError::invalid("cols 0"), OpError::malformed("not a map")] {
            assert_eq!((e.status(), e.code()), (None, None));
        }
    }

    #[test]
    fn a_dispatch_failure_carries_the_sdks_status_through() {
        let refused = DispatchError::Peer {
            status: Some(503),
            code: Some("no_open_connection".into()),
            text: "t".into(),
        };
        let e = OpError::from(refused);
        assert_eq!(
            (e.status(), e.code()),
            (Some(503), Some("no_open_connection"))
        );
    }
}
