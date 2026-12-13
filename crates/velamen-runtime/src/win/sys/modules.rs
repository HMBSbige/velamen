use super::originals;

macro_rules! functions {
    ($expand:ident) => {
        $expand! {
            KERNEL [LOADER_IMPORTS] {
                loader win32 fn LoadLibraryA(name: *const u8) -> HMODULE
                    = null_mut() => modules::load_library_a;
                loader win32 fn LoadLibraryW(name: *const u16) -> HMODULE
                    = null_mut() => modules::load_library_w;
                loader win32 fn LoadLibraryExA(name: *const u8, file: HMODULE, flags: u32) -> HMODULE
                    = null_mut() => modules::load_library_ex_a;
                loader win32 fn LoadLibraryExW(name: *const u16, file: HMODULE, flags: u32) -> HMODULE
                    = null_mut() => modules::load_library_ex_w;
                loader win32 fn GetProcAddress(module: HMODULE, name: *const u8) -> *const c_void
                    = null() => modules::get_proc_address;
                scoped win32 fn GetModuleHandleA(name: *const u8) -> HMODULE
                    = null_mut() => modules::get_module_handle_a;
                scoped win32 fn GetModuleHandleW(name: *const u16) -> HMODULE
                    = null_mut() => modules::get_module_handle_w;
                scoped win32 fn GetModuleHandleExA(flags: u32, name: *const u8, module: *mut HMODULE)
                    -> BOOL = FALSE => modules::get_module_handle_ex_a;
                scoped win32 fn GetModuleHandleExW(flags: u32, name: *const u16, module: *mut HMODULE)
                    -> BOOL = FALSE => modules::get_module_handle_ex_w;
                scoped win32 fn GetModuleFileNameA(module: HMODULE, buffer: *mut u8, size: u32) -> u32
                    = 0 => modules::get_module_file_name_a;
                scoped win32 fn GetModuleFileNameW(module: HMODULE, buffer: *mut u16, size: u32) -> u32
                    = 0 => modules::get_module_file_name_w;
                release win32 fn FreeLibrary(module: HMODULE) -> BOOL
                    = FALSE => modules::free_library;
                // Windows declares it without return; the entry ends the thread itself when
                // the original returns.
                release win32 fn FreeLibraryAndExitThread(module: HMODULE, code: u32) -> ()
                    = () => modules::free_library_and_exit_thread;
                scoped win32 fn SetDllDirectoryA(path: *const u8) -> BOOL
                    = FALSE => modules::set_dll_directory_a;
                scoped win32 fn SetDllDirectoryW(path: *const u16) -> BOOL
                    = FALSE => modules::set_dll_directory_w;
                scoped win32 fn FindResourceA(module: HMODULE, name: *const u8, kind: *const u8)
                    -> HRSRC = null_mut() => resources::find_resource_a;
                scoped win32 fn FindResourceW(module: HMODULE, name: *const u16, kind: *const u16)
                    -> HRSRC = null_mut() => resources::find_resource_w;
                scoped win32 fn FindResourceExA(
                    module: HMODULE,
                    kind: *const u8,
                    name: *const u8,
                    language: u16,
                ) -> HRSRC = null_mut() => resources::find_resource_ex_a;
                scoped win32 fn FindResourceExW(
                    module: HMODULE,
                    kind: *const u16,
                    name: *const u16,
                    language: u16,
                ) -> HRSRC = null_mut() => resources::find_resource_ex_w;
                scoped win32 fn SizeofResource(module: HMODULE, info: HRSRC) -> u32
                    = 0 => resources::sizeof_resource;
                scoped win32 fn LoadResource(module: HMODULE, info: HRSRC) -> HGLOBAL
                    = null_mut() => resources::load_resource;
                scoped win32 fn LockResource(data: HGLOBAL) -> *mut c_void
                    = null_mut() => resources::lock_resource;
                // Windows calls the application's callbacks.
                unscoped win32 fn EnumResourceTypesA(
                    module: HMODULE,
                    function: ENUMRESTYPEPROCA,
                    param: isize,
                ) -> BOOL = FALSE => resources::enum_resource_types_a;
                unscoped win32 fn EnumResourceTypesW(
                    module: HMODULE,
                    function: ENUMRESTYPEPROCW,
                    param: isize,
                ) -> BOOL = FALSE => resources::enum_resource_types_w;
                unscoped win32 fn EnumResourceTypesExA(
                    module: HMODULE,
                    function: ENUMRESTYPEPROCA,
                    param: isize,
                    flags: u32,
                    language: u16,
                ) -> BOOL = FALSE => resources::enum_resource_types_ex_a;
                unscoped win32 fn EnumResourceTypesExW(
                    module: HMODULE,
                    function: ENUMRESTYPEPROCW,
                    param: isize,
                    flags: u32,
                    language: u16,
                ) -> BOOL = FALSE => resources::enum_resource_types_ex_w;
                unscoped win32 fn EnumResourceNamesA(
                    module: HMODULE,
                    kind: *const u8,
                    function: ENUMRESNAMEPROCA,
                    param: isize,
                ) -> BOOL = FALSE => resources::enum_resource_names_a;
                unscoped win32 fn EnumResourceNamesW(
                    module: HMODULE,
                    kind: *const u16,
                    function: ENUMRESNAMEPROCW,
                    param: isize,
                ) -> BOOL = FALSE => resources::enum_resource_names_w;
                unscoped win32 fn EnumResourceNamesExA(
                    module: HMODULE,
                    kind: *const u8,
                    function: ENUMRESNAMEPROCA,
                    param: isize,
                    flags: u32,
                    language: u16,
                ) -> BOOL = FALSE => resources::enum_resource_names_ex_a;
                unscoped win32 fn EnumResourceNamesExW(
                    module: HMODULE,
                    kind: *const u16,
                    function: ENUMRESNAMEPROCW,
                    param: isize,
                    flags: u32,
                    language: u16,
                ) -> BOOL = FALSE => resources::enum_resource_names_ex_w;
                unscoped win32 fn EnumResourceLanguagesA(
                    module: HMODULE,
                    kind: *const u8,
                    name: *const u8,
                    function: ENUMRESLANGPROCA,
                    param: isize,
                ) -> BOOL = FALSE => resources::enum_resource_languages_a;
                unscoped win32 fn EnumResourceLanguagesW(
                    module: HMODULE,
                    kind: *const u16,
                    name: *const u16,
                    function: ENUMRESLANGPROCW,
                    param: isize,
                ) -> BOOL = FALSE => resources::enum_resource_languages_w;
                unscoped win32 fn EnumResourceLanguagesExA(
                    module: HMODULE,
                    kind: *const u8,
                    name: *const u8,
                    function: ENUMRESLANGPROCA,
                    param: isize,
                    flags: u32,
                    language: u16,
                ) -> BOOL = FALSE => resources::enum_resource_languages_ex_a;
                unscoped win32 fn EnumResourceLanguagesExW(
                    module: HMODULE,
                    kind: *const u16,
                    name: *const u16,
                    function: ENUMRESLANGPROCW,
                    param: isize,
                    flags: u32,
                    language: u16,
                ) -> BOOL = FALSE => resources::enum_resource_languages_ex_w;
            }
            USER32 [USER32] {
                scoped win32 fn LoadStringA(module: HMODULE, id: u32, buffer: *mut u8, count: i32)
                    -> i32 = 0 => resources::load_string_a;
                scoped win32 fn LoadStringW(module: HMODULE, id: u32, buffer: *mut u16, count: i32)
                    -> i32 = 0 => resources::load_string_w;
            }
            NTDLL [NTDLL] {
                loader native fn LdrLoadDll(
                    search_path: *const u16,
                    characteristics: *const u32,
                    name: *const UNICODE_STRING,
                    module: *mut HMODULE,
                ) -> NTSTATUS => modules::ldr_load_dll;
                scoped native fn LdrAddRefDll(flags: u32, module: HMODULE)
                    -> NTSTATUS => modules::ldr_add_ref_dll;
                loader native fn LdrUnloadDll(module: HMODULE) -> NTSTATUS
                    => modules::ldr_unload_dll;
                // kernelbase's `AddDllDirectory`, `RemoveDllDirectory` and
                // `SetDefaultDllDirectories` call these.
                scoped native fn LdrAddDllDirectory(
                    directory: *const UNICODE_STRING,
                    cookie: *mut *mut c_void,
                ) -> NTSTATUS => modules::ldr_add_dll_directory;
                scoped native fn LdrRemoveDllDirectory(cookie: *mut c_void) -> NTSTATUS
                    => modules::ldr_remove_dll_directory;
                scoped native fn LdrSetDefaultDllDirectories(flags: u32) -> NTSTATUS
                    => modules::ldr_set_default_dll_directories;
                // kernelbase's `LoadResource` and `SizeofResource` call it, and so do callers
                // with what `FindResource` returned.
                scoped native fn LdrAccessResource(
                    module: HMODULE,
                    entry: HRSRC,
                    data: *mut *mut c_void,
                    size: *mut u32,
                ) -> NTSTATUS => resources::ldr_access_resource;
                // kernelbase's `FormatMessage` calls it.
                scoped native fn RtlFindMessage(
                    module: HMODULE,
                    table: u32,
                    language: u32,
                    id: u32,
                    entry: *mut *const c_void,
                ) -> NTSTATUS => resources::rtl_find_message;
            }
        }
    };
}

pub(crate) use functions;

functions!(originals);
