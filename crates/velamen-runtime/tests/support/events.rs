//! What the driver sample's modules record as they attach and detach.

const VARIABLE: &str = "VELAMEN_SAMPLE_EVENTS";

pub(crate) fn events() -> String {
    std::env::var(VARIABLE).unwrap_or_default()
}

pub(crate) fn clear_events() {
    // SAFETY: no other test thread reads or writes the environment while this child runs.
    unsafe { std::env::set_var(VARIABLE, "") };
}
