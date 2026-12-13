//! The Velamen packer: checks an application's input tree, recognizes .NET publish output,
//! turns the entry EXE into a product carrying the package and the runtime, and inspects and
//! verifies products offline.
//!
//! Nothing here calls Windows (a file's identity comes from [`velamen_host`]), so the packer
//! runs on any host and produces products for either architecture.
//!
//! # Runtime contract
//!
//! `velamen-runtime` reaches the packer only as data, a [`RuntimeImage`] whose code is copied
//! verbatim into `.vlmn` at [`RUNTIME_CODE_OFFSET`], mapped read-only and executable. The code
//! must be position-independent and need no base relocations, import table, static TLS or
//! writable section; anything else it needs travels inside the code blob.
//!
//! With a preloader, that offset holds a TLS callback that the loader runs before the entry's
//! own TLS callbacks and entry point, in place of the entry's first one, in the array the TLS
//! directory names on entry. Before any package module initializes, it must give that slot back
//! the descriptor's `tls_callback`, or zero; once initialized, it must leave to what the slot
//! then holds, if anything, with the loader's arguments and return address, else return to the
//! loader, and while the slot is empty it must keep the loader from calling the slots after it,
//! leaving them as they were by the time the loader has passed them. Without one,
//! `AddressOfEntryPoint` points at the runtime entry, which must initialize and then jump to
//! `original_entry_point` with the original arguments, never returning to the loader first.
//!
//! The runtime also reads what the packer writes for it into the product, as
//! [`velamen_product`] lays it out: the descriptor, and `.vlmnt` with the entry's redirected
//! imports, whose symbol names are bytes of any value. A change of layout that a runtime would
//! misread or reject takes a new contract version.
//!
//! # Invariants
//!
//! - Nothing records the packing time or host, so the same inputs give identical bytes. On
//!   other hosts than Windows, hidden, system and archive attributes are clear and a missing
//!   creation time becomes 1980-01-01.
//! - A product stays below 4 GiB: the certificate table that signing appends is located by a
//!   32-bit offset. Signing only appends, so the descriptor's offsets stay valid.
#![forbid(unsafe_code)]

mod analysis;
mod arch;
mod classify;
mod collect;
mod diagnostics;
pub mod dotnet;
mod error;
mod host_file;
mod inspect;
mod manifest;
mod output;
mod pack;
mod product;
mod runtime;
mod source;
mod sxs;
mod system;
mod verify;

pub use analysis::{ImportBinding, ImportInfo, ImportTarget, ModuleInfo, ModuleKind};
pub use arch::Arch;
pub use classify::FileClass;
pub use diagnostics::{
    CodeTarget, DiagnosticPath, ImageError, ImportChain, LayoutObstacle, Problem, StructureError,
    SystemModule, Warning,
};
pub use error::{ErrorCategory, InspectError, PackError, SelfCheckError};
pub use inspect::{
    FileInfo, FileKind, Inspection, PackageInfo, RuntimeInfo, Subsystem, inspect, inspect_file,
    inspect_reader,
};
pub use manifest::ManifestError;
pub use pack::{PackMode, PackReport, Runtimes, pack};
pub use product::Mismatch;
pub use runtime::{
    MAX_RUNTIME_CODE_LEN, RUNTIME_CONTRACT_VERSION, RUNTIME_HEADER_LEN, RUNTIME_MAGIC,
    RuntimeError, RuntimeImage, encode_runtime_image, runtime_flags,
};
pub use velamen_product::{DESCRIPTOR_SECTION, Located, ProductError, RUNTIME_CODE_OFFSET, locate};
pub use verify::{Finding, FindingKind, Verification, verify, verify_reader};
