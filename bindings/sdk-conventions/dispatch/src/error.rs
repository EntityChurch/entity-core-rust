//! ⭐ **Why a dispatch did not answer — typed, so a caller branches on a variant and never on a
//! sentence** (`CR-09g-5`).
//!
//! Each variant carries the text the handle has always produced, and [`Display`](std::fmt::Display)
//! prints exactly that, so a log line or a message shown to a person reads as it did. **The text is
//! for people; the variant is for code.** Rewording a message must never change which branch a
//! caller takes, and before this type the two classifiers in [`remote_read`](crate::remote_read)
//! matched English to tell *we could not reach them* from *nothing was asked*.
//!
//! What this does not type: an **answer**. A `403`, a `404` or the kernel's `503
//! no_open_connection` is a `HandlerResult`, not an `Err`, and [`remote_read`](crate::remote_read)
//! classifies it ([`RemoteReadError`](crate::remote_read::RemoteReadError)).

/// Why a [`DispatchFuture`](crate::dispatch_handle::DispatchFuture) ended in `Err`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DispatchError {
    /// This peer's SDK failed or refused the operation (the Direct arm). `status` and `code` are the
    /// SDK error's §12 status and the substrate's structured `code`, when it carries them.
    Peer {
        status: Option<u32>,
        code: Option<String>,
        text: String,
    },
    /// The Worker channel failed: the worker's own error, a dropped response, its transport.
    Worker { text: String },
    /// An answer arrived and could not be read as one.
    Decode { text: String },
    /// ⛔ [`remote_execute`](crate::remote_read::remote_execute) **gave up**: no attempt of its
    /// establish ladder was answered, so we could not reach the peer. `last` is the final attempt's
    /// error. A single attempt that failed is never this.
    Unreachable {
        attempts: usize,
        last: Box<DispatchError>,
    },
}

impl DispatchError {
    /// The Direct arm's failure, `text` being what the handle reports and `e` the SDK's error.
    pub fn peer(text: String, e: &entity_sdk::SdkError) -> Self {
        use entity_sdk::SdkError as E;
        let (status, code) = match e {
            E::BadRequest { status, code, .. }
            | E::Forbidden { status, code, .. }
            | E::NotFound { status, code, .. }
            | E::Conflict { status, code, .. }
            | E::Internal { status, code, .. }
            | E::NotSupported { status, code, .. } => (Some(*status), code.clone()),
            _ => (None, None),
        };
        DispatchError::Peer { status, code, text }
    }

    /// The Worker channel's failure.
    pub fn worker(text: String) -> Self {
        DispatchError::Worker { text }
    }

    /// An answer that could not be read.
    pub fn decode(text: String) -> Self {
        DispatchError::Decode { text }
    }

    /// Did the dispatch give up for want of a path to the peer? Only
    /// [`DispatchError::Unreachable`]: a single failed attempt is not an established absence of one.
    pub fn is_unreachable(&self) -> bool {
        matches!(self, DispatchError::Unreachable { .. })
    }

    /// ⭐ **Was nothing asked?** The kernel's open-only refusal (`503 no_open_connection`,
    /// `SDK-OPERATIONS` §12.6) reached us as an `Err` — [`DispatchHandle::connect_to`] on an
    /// [open-only](crate::dispatch_handle::DispatchHandle::open_only) handle says it so. Never
    /// [`Self::is_unreachable`]: nobody tried to reach the peer. Read off the typed status and code.
    ///
    /// [`DispatchHandle::connect_to`]: crate::dispatch_handle::DispatchHandle::connect_to
    pub fn is_no_open_link(&self) -> bool {
        matches!(
            self,
            DispatchError::Peer { status: Some(status), code: Some(code), .. }
                if *status == entity_handler::STATUS_UNAVAILABLE
                    && code == entity_handler::CODE_NO_OPEN_CONNECTION
        )
    }

    /// The SDK's §12 status, when the peer's SDK reported one.
    pub fn status(&self) -> Option<u32> {
        match self {
            DispatchError::Peer { status, .. } => *status,
            DispatchError::Unreachable { last, .. } => last.status(),
            DispatchError::Worker { .. } | DispatchError::Decode { .. } => None,
        }
    }

    /// The substrate's structured error `code`, when the peer's SDK reported one.
    pub fn code(&self) -> Option<&str> {
        match self {
            DispatchError::Peer { code, .. } => code.as_deref(),
            DispatchError::Unreachable { last, .. } => last.code(),
            DispatchError::Worker { .. } | DispatchError::Decode { .. } => None,
        }
    }
}

impl std::fmt::Display for DispatchError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            DispatchError::Peer { text, .. }
            | DispatchError::Worker { text }
            | DispatchError::Decode { text } => f.write_str(text),
            DispatchError::Unreachable { attempts, last } => write!(
                f,
                "{last} (gave up after {attempts} attempts — {}; if you met by \
                 name, check both sides installed an establisher)",
                crate::remote_read::NO_PATH
            ),
        }
    }
}

impl std::error::Error for DispatchError {}

/// For a caller whose own error is still a sentence: `?` keeps the text, and the variant ends there.
impl From<DispatchError> for String {
    fn from(e: DispatchError) -> String {
        e.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// ⭐ The branch never reads the text: a give-up whose last attempt says anything at all is
    /// unreachable, and a single failure whose text names the ladder's phrase is not.
    #[test]
    fn unreachable_is_the_variant_never_the_sentence() {
        let gave_up = DispatchError::Unreachable {
            attempts: 10,
            last: Box::new(DispatchError::worker("anything".into())),
        };
        assert!(gave_up.is_unreachable());
        assert!(gave_up.to_string().contains(crate::remote_read::NO_PATH));
        let once = DispatchError::worker(crate::remote_read::NO_PATH.to_string());
        assert!(!once.is_unreachable());
    }

    #[test]
    fn a_peer_error_keeps_its_status_and_code() {
        let e = entity_sdk::SdkError::Conflict {
            status: 409,
            code: Some("cas_mismatch".into()),
            message: "moved".into(),
        };
        let d = DispatchError::peer(format!("direct put /p: {e}"), &e);
        assert_eq!((d.status(), d.code()), (Some(409), Some("cas_mismatch")));
        assert_eq!(d.to_string(), format!("direct put /p: {e}"));
        let untyped = DispatchError::peer("x".into(), &entity_sdk::SdkError::TreeError("t".into()));
        assert_eq!((untyped.status(), untyped.code()), (None, None));
    }

    /// `B-352`: nothing asked is the typed `503 no_open_connection`, and only that — another `503`,
    /// a sentence naming the code, or a give-up whose last attempt was one is not.
    #[test]
    fn no_open_link_is_the_status_and_code_never_the_sentence() {
        let refused = |code: &str| DispatchError::Peer {
            status: Some(entity_handler::STATUS_UNAVAILABLE),
            code: Some(code.into()),
            text: "x".into(),
        };
        let no_link = refused(entity_handler::CODE_NO_OPEN_CONNECTION);
        assert!(no_link.is_no_open_link() && !no_link.is_unreachable());
        assert!(!refused("rate_limited").is_no_open_link());
        assert!(
            !DispatchError::worker(entity_handler::CODE_NO_OPEN_CONNECTION.into())
                .is_no_open_link()
        );
        let gave_up = DispatchError::Unreachable {
            attempts: 10,
            last: Box::new(no_link),
        };
        assert!(!gave_up.is_no_open_link());
    }
}
