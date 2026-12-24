//! **The records two hosts agree on that need the substrate's encoding** (`DESIGN-2026-12-07-g` §13).
//!
//! `entity_ref` (`APP-CONVENTION-REFERENCE`), `embed` (`APP-CONVENTION-EMBED` §3) and the percent
//! codec both read. Moved out of the app's `base/` so a package (the feed's read half, B) can decode
//! what a published entry carries; the app re-exports each at its old path. [`obtained`] (an entity
//! you did not author travels as its author's bytes) followed in `B-345` slice 3, with the site format.
//! [`attribution`] (a record attributed by its detached signature) followed for `APP-CONVENTION-REPOS`,
//! and [`signer`] (who signs one, and the signature it binds) when chat began signing its entries.

pub mod attribution;
pub mod embed;
pub mod entity_ref;
pub mod obtained;
pub mod percent;
pub mod signer;
