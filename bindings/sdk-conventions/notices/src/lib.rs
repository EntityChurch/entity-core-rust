//! ⭐ **A person's notifications, as records in their tree** — and the ops every face uses on them.
//!
//! browser-rust's toolset model §6a–§6b (`B-392`): a notification is an **event about the person's data** (a chat
//! message to them, a request, a share), kept at `/{peer}/app/{CONVENTION_NS}/notices/{kind}/{key}` so a reload — and
//! any front end reading the same peer — agrees on what is new, seen and dismissed (`D29`).
//!
//! **The standard pattern** (§6b item 4): a producer calls [`ops::raise`] with a [`records::Raise`] — a kind, a key,
//! a title, a sentence, where opening it goes. **The same address raised again is the same record**: its count goes
//! up, its sentence is the latest, and it is new again, so a busy conversation is one line. A producer retracts one
//! with [`ops::delete`] when the thing stops being true. **The person owns each kind's delivery** — count it, list
//! it only, or off ([`records::Delivery`]) — and [`ops::raise`] applies it, so no producer reads a setting; a kind's
//! default is [`records::KINDS`], one table every host agrees on. The faces (a bell, a window, a shell verb, B) read
//! the records and act on them through [`ops`]; none of them writes a record any other way.
//!
//! Shaped like every verb in `sdk-conventions`: `async fn(&DispatchHandle, …) -> Result<…>`, guards inside, no
//! i18n, no DOM, no spawn — so the page, B and a test run the same body.

pub mod ops;
pub mod records;

pub use records::{Delivery, NoticeRecord, Opens, Raise};
