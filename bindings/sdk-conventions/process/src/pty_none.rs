//! No pseudo-terminal on this host (Windows): a terminal is refused at its start, `403 os_refused`
//! (Am. 4 15.6, a refusal by the host), so no [`Master`] is ever made and its methods never run.

use std::io;

/// The bridge's end of a terminal, which this host never has.
pub(crate) enum Master {}

impl Master {
    pub(crate) fn resize(&self, _cols: u16, _rows: u16) -> io::Result<()> {
        match *self {}
    }

    pub(crate) async fn read(&self, _buf: &mut [u8]) -> io::Result<usize> {
        match *self {}
    }

    pub(crate) async fn write_all(&self, _bytes: &[u8]) -> io::Result<()> {
        match *self {}
    }
}

/// Why a terminal does not start here.
pub(crate) fn unsupported() -> io::Error {
    io::Error::new(
        io::ErrorKind::Unsupported,
        "this host has no pseudo-terminal: a terminal is not started here",
    )
}
