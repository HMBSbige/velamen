/// Why the bootstrap could not load the inner module; [`code`](Self::code) is what the
/// entry stub can report.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum BootstrapError {
    /// The argument block is null, truncated or inconsistent, or sets a flag the build does not
    /// honour.
    InvalidArgs,
    /// The process or thread request mutex could not be created or acquired.
    LockFailed,
    /// The request state could not be allocated.
    StateAllocate,
    /// kernel32, or its `GetModuleHandleW` or `GetProcAddress`, cannot be found.
    Kernel32,
    /// A system function this bootstrap needs could not be resolved.
    MissingSystemFunction,
    /// The inner module is not a loader-compatible x64 DLL.
    InvalidInnerImage,
    /// The logical name is not a safe relative path.
    InvalidLogicalName,
    /// The inner module cannot be represented by the placeholder shape.
    PlaceholderShape,
    /// The temporary directory query failed, or returned a path longer than it documents.
    PlaceholderPath,
    /// The placeholder's directories or file could not be written.
    PlaceholderWrite,
    /// `ntdll!NtMapViewOfSection` could not be found.
    HookNotFound,
    /// The `NtMapViewOfSection` syscall stub has an unrecognized shape.
    HookUnsupportedPrologue,
    /// A private page for the relay could not be allocated within rel32 range.
    HookAllocate,
    /// Patching or restoring the syscall stub failed.
    HookPatch,
    /// The relay cannot reach the patched export with a rel32 displacement.
    HookRelayOutOfRange,
    /// Windows refused to load the placeholder.
    LoadFailed,
    /// Filling the mapped view failed; the payload is the failing stage's own code.
    Fill(u32),
    /// The process's CFG policy could not be read.
    CfgPolicy,
    /// Restoring the inner module's CFG targets failed.
    CfgFailed,
    /// The loaded inner module does not export `velamen_runtime_main`.
    ExportMissing,
    /// The bootstrap was entered again on the thread that is already running it.
    Reentered,
    /// The mapped view is smaller than the inner module's `SizeOfImage`.
    FillViewTooSmall,
    /// The inner module's sections or relocations cannot be written.
    FillBadLayout,
    /// Changing a mapped page's protection failed.
    FillProtectFailed,
    /// Flushing the instruction cache failed.
    FillFlushFailed,
    /// Windows mapped an image under a name in the placeholder directory that the bootstrap did
    /// not fill.
    ForeignImage,
    /// The loader notification that checks the modules of the load could not be registered.
    NotificationFailed,
}

impl BootstrapError {
    /// The fixed code a caller can compare against.
    #[must_use]
    pub const fn code(self) -> u32 {
        const BASE: u32 = 0xE1B0_0000;
        match self {
            Self::InvalidArgs => BASE | 0x0001,
            Self::LockFailed => BASE | 0x0002,
            Self::StateAllocate => BASE | 0x0003,
            Self::Kernel32 => BASE | 0x0004,
            Self::MissingSystemFunction => BASE | 0x0005,
            Self::InvalidInnerImage => BASE | 0x0006,
            Self::InvalidLogicalName => BASE | 0x0007,
            Self::PlaceholderShape => BASE | 0x0008,
            Self::PlaceholderPath => BASE | 0x0009,
            Self::PlaceholderWrite => BASE | 0x000A,
            Self::HookNotFound => BASE | 0x000B,
            Self::HookUnsupportedPrologue => BASE | 0x000C,
            Self::HookAllocate => BASE | 0x000D,
            Self::HookPatch => BASE | 0x000E,
            Self::HookRelayOutOfRange => BASE | 0x000F,
            Self::LoadFailed => BASE | 0x0010,
            Self::CfgPolicy => BASE | 0x0011,
            Self::CfgFailed => BASE | 0x0012,
            Self::ExportMissing => BASE | 0x0013,
            Self::Reentered => BASE | 0x0014,
            Self::FillViewTooSmall => BASE | 0x0015,
            Self::FillBadLayout => BASE | 0x0016,
            Self::FillProtectFailed => BASE | 0x0017,
            Self::FillFlushFailed => BASE | 0x0018,
            Self::ForeignImage => BASE | 0x0019,
            Self::NotificationFailed => BASE | 0x001A,
            Self::Fill(code) => code,
        }
    }
}
