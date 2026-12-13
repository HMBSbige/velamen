use std::io;

use velamen_host::native_machine;

const AMD64: u16 = 0x8664;
const ARM64: u16 = 0xAA64;

#[test]
fn native_machine_is_x64_or_arm64() {
    let machine = native_machine();
    if cfg!(windows) {
        let machine = machine.unwrap();
        assert!(matches!(machine, AMD64 | ARM64), "{machine:#06x}");
        if cfg!(target_arch = "aarch64") {
            assert_eq!(machine, ARM64);
        }
    } else {
        assert_eq!(machine.unwrap_err().kind(), io::ErrorKind::Unsupported);
    }
}
