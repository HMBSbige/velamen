//! Packing, product structure, .NET recognition and inspection.

// `cfg(test)` extends clippy's test allowances (unwrap, indexing, panic) to the helpers.
#[cfg(test)]
mod cfg;
#[cfg(test)]
mod common;
#[cfg(test)]
mod dotnet;
#[cfg(test)]
mod imports;
#[cfg(test)]
mod inspect;
#[cfg(test)]
mod managed;
#[cfg(test)]
mod product;
#[cfg(test)]
mod rejects;
#[cfg(test)]
mod samples;
#[cfg(test)]
mod verify;
