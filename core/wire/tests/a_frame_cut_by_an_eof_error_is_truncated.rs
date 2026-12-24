//! ⛔ **A frame cut by the transport is a truncation whichever way the reader
//! reports the end** (core §4.11's framing row; conformance a2-end).
//!
//! A TCP reader reports the end of the transport as a read of **zero** bytes,
//! and `read_frame` has always turned that into [`WireError::TruncatedFrame`]
//! inside a started frame. A TLS reader reports the same event — the TCP
//! stream ending with no `close_notify` — as an **`UnexpectedEof` error**
//! (rustls: *"peer closed connection without sending TLS close_notify"*).
//! `read_frame` propagated that as `WireError::Io(UnexpectedEof)`, which the
//! responder reads as the clean boundary and answers with nothing. So go's
//! `session_frame_cut_by_transport_end_invalid_request` passed over `ecs` and
//! `plain` and failed over `tls13` (the session ended with no answer), and
//! every test here was green: none drove a reader that ends with an error.
//!
//! At the boundary (no byte of a frame read) the error is still the clean end.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use entity_wire::{read_frame, WireError};
use tokio::io::{AsyncRead, ReadBuf};

/// Serves `bytes`, then fails every read with `UnexpectedEof`, as a TLS
/// stream does when the TCP stream under it ends without `close_notify`.
struct EndsWithAnEofError {
    bytes: Vec<u8>,
    at: usize,
}

impl AsyncRead for EndsWithAnEofError {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.at < self.bytes.len() {
            let n = buf.remaining().min(self.bytes.len() - self.at);
            let start = self.at;
            buf.put_slice(&self.bytes[start..start + n]);
            self.at += n;
            return Poll::Ready(Ok(()));
        }
        Poll::Ready(Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "peer closed connection without sending TLS close_notify",
        )))
    }
}

async fn read(bytes: Vec<u8>) -> Result<Vec<u8>, WireError> {
    read_frame(&mut EndsWithAnEofError { bytes, at: 0 }, 1 << 20).await
}

#[tokio::test]
async fn a_payload_cut_by_an_eof_error_is_a_truncated_frame() {
    // A prefix promising 16 bytes, then 5 of them, then the transport ends.
    let mut bytes = 16u32.to_be_bytes().to_vec();
    bytes.extend_from_slice(b"hello");
    match read(bytes).await {
        Err(WireError::TruncatedFrame {
            phase,
            read,
            expected,
        }) => {
            assert_eq!((phase, read, expected), ("payload", 5, 16));
        }
        other => panic!("a2-end over a TLS reader: want TruncatedFrame, got {other:?}"),
    }
}

#[tokio::test]
async fn a_prefix_cut_by_an_eof_error_is_a_truncated_frame() {
    match read(vec![0, 0]).await {
        Err(WireError::TruncatedFrame { phase, read, .. }) => {
            assert_eq!((phase, read), ("length prefix", 2));
        }
        other => panic!("want TruncatedFrame in the prefix, got {other:?}"),
    }
}

/// Control: no byte of a frame read, the error is the clean end, owing nothing.
#[tokio::test]
async fn an_eof_error_at_the_boundary_is_still_the_clean_end() {
    match read(Vec::new()).await {
        Err(WireError::Io(e)) => assert_eq!(e.kind(), io::ErrorKind::UnexpectedEof),
        other => panic!("the boundary owes no answer, got {other:?}"),
    }
}

/// Control: a whole frame before the end is read whole.
#[tokio::test]
async fn a_whole_frame_before_an_eof_error_is_read() {
    let mut bytes = 3u32.to_be_bytes().to_vec();
    bytes.extend_from_slice(b"abc");
    assert_eq!(read(bytes).await.expect("whole frame"), b"abc");
}
