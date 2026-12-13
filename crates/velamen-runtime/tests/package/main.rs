//! Reading packages from real files.

#![cfg(windows)]

#[cfg(test)]
mod backing;
#[cfg(test)]
mod common;
#[cfg(test)]
mod handles;
#[cfg(test)]
mod large;
#[cfg(test)]
mod load;
#[cfg(test)]
mod locate;
#[cfg(test)]
mod mapping;
#[cfg(test)]
mod read;
#[cfg(test)]
#[path = "../support/volume.rs"]
mod volume;
