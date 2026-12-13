use super::originals;

macro_rules! functions {
    ($expand:ident) => {
        $expand! {
            VERSION [VERSION_IMPORTS] {
                scoped win32 fn GetFileVersionInfoSizeW(path: *const u16, handle: *mut u32) -> u32
                    = 0 => version::get_file_version_info_size_w;
                scoped win32 fn GetFileVersionInfoSizeA(path: *const u8, handle: *mut u32) -> u32
                    = 0 => version::get_file_version_info_size_a;
                scoped win32 fn GetFileVersionInfoSizeExW(
                    flags: u32,
                    path: *const u16,
                    handle: *mut u32,
                ) -> u32 = 0 => version::get_file_version_info_size_ex_w;
                scoped win32 fn GetFileVersionInfoSizeExA(
                    flags: u32,
                    path: *const u8,
                    handle: *mut u32,
                ) -> u32 = 0 => version::get_file_version_info_size_ex_a;
                scoped win32 fn GetFileVersionInfoW(
                    path: *const u16,
                    handle: u32,
                    length: u32,
                    data: *mut c_void,
                ) -> BOOL = FALSE => version::get_file_version_info_w;
                scoped win32 fn GetFileVersionInfoA(
                    path: *const u8,
                    handle: u32,
                    length: u32,
                    data: *mut c_void,
                ) -> BOOL = FALSE => version::get_file_version_info_a;
                scoped win32 fn GetFileVersionInfoExW(
                    flags: u32,
                    path: *const u16,
                    handle: u32,
                    length: u32,
                    data: *mut c_void,
                ) -> BOOL = FALSE => version::get_file_version_info_ex_w;
                scoped win32 fn GetFileVersionInfoExA(
                    flags: u32,
                    path: *const u8,
                    handle: u32,
                    length: u32,
                    data: *mut c_void,
                ) -> BOOL = FALSE => version::get_file_version_info_ex_a;
                scoped win32 fn GetFileVersionInfoByHandle(
                    flags: u32,
                    file: HANDLE,
                    data: *mut *mut c_void,
                    length: *mut u32,
                ) -> BOOL = FALSE => version::get_file_version_info_by_handle;
            }
            // `GetFileMUIPath` reaches it through kernelbase's import.
            NTDLL [NTDLL] {
                scoped native fn RtlGetFileMUIPath(
                    flags: u32,
                    path: *const u16,
                    language: *mut u16,
                    language_len: *mut u32,
                    mui_path: *mut u16,
                    mui_path_len: *mut u32,
                    enumerator: *mut u64,
                ) -> NTSTATUS => mui::rtl_get_file_mui_path;
            }
        }
    };
}

pub(crate) use functions;

functions!(originals);
