pub mod extract;
pub mod spk;
pub mod verify;
pub use spk::{InputKind, SPKFile};

mod archive;
mod chunks;
mod luks;
mod split;
mod squashed;
