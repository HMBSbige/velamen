#![expect(
    clippy::too_many_arguments,
    reason = "the originals take the arguments of the system functions"
)]
#![expect(
    non_camel_case_types,
    reason = "the originals are named after the system functions"
)]

use super::originals;

macro_rules! functions {
    ($expand:ident) => {
        $expand! {
            KERNEL [FILE_IMPORTS] {
                scoped win32 fn CreateFileW(
                    file_name: *const u16,
                    desired_access: u32,
                    share_mode: u32,
                    security_attributes: *const SECURITY_ATTRIBUTES,
                    creation_disposition: u32,
                    flags_and_attributes: u32,
                    template_file: HANDLE,
                ) -> HANDLE = INVALID_HANDLE_VALUE => files::create_file_w;
                scoped win32 fn CreateFileA(
                    file_name: *const u8,
                    desired_access: u32,
                    share_mode: u32,
                    security_attributes: *const SECURITY_ATTRIBUTES,
                    creation_disposition: u32,
                    flags_and_attributes: u32,
                    template_file: HANDLE,
                ) -> HANDLE = INVALID_HANDLE_VALUE => files::create_file_a;
                unscoped win32 fn CreateFile2(
                    file_name: *const u16,
                    desired_access: u32,
                    share_mode: u32,
                    creation_disposition: u32,
                    parameters: *const CREATEFILE2_EXTENDED_PARAMETERS,
                ) -> HANDLE = INVALID_HANDLE_VALUE => files::create_file_2;
                // Windows 11 24H2 and later, as `RemoveDirectory2W` and `RemoveDirectory2A` are.
                #[optional]
                unscoped win32 fn CreateFile3(
                    file_name: *const u16,
                    desired_access: u32,
                    share_mode: u32,
                    creation_disposition: u32,
                    parameters: *const c_void,
                ) -> HANDLE = INVALID_HANDLE_VALUE => files::create_file_3;
                scoped win32 fn ReadFile(
                    file: HANDLE,
                    buffer: *mut u8,
                    number_of_bytes_to_read: u32,
                    number_of_bytes_read: *mut u32,
                    overlapped: *mut OVERLAPPED,
                ) -> BOOL = FALSE => files::read_file;
                scoped win32 fn GetFileType(file: HANDLE) -> u32
                    = FILE_TYPE_UNKNOWN => files::get_file_type;
                scoped win32 fn SetEndOfFile(file: HANDLE) -> BOOL
                    = FALSE => modify::set_end_of_file;
                scoped win32 fn SetFileTime(
                    file: HANDLE,
                    creation: *const FILETIME,
                    access: *const FILETIME,
                    write: *const FILETIME,
                ) -> BOOL = FALSE => modify::set_file_time;
                scoped win32 fn DeleteFileW(file_name: *const u16) -> BOOL
                    = FALSE => modify::delete_file_w;
                scoped win32 fn DeleteFileA(file_name: *const u8) -> BOOL
                    = FALSE => modify::delete_file_a;
                scoped win32 fn MoveFileW(existing: *const u16, new: *const u16) -> BOOL
                    = FALSE => modify::move_file_w;
                scoped win32 fn MoveFileA(existing: *const u8, new: *const u8) -> BOOL
                    = FALSE => modify::move_file_a;
                scoped win32 fn MoveFileExW(existing: *const u16, new: *const u16, flags: u32)
                    -> BOOL = FALSE => modify::move_file_ex_w;
                scoped win32 fn MoveFileExA(existing: *const u8, new: *const u8, flags: u32)
                    -> BOOL = FALSE => modify::move_file_ex_a;
                scoped win32 fn ReplaceFileW(
                    replaced: *const u16,
                    replacement: *const u16,
                    backup: *const u16,
                    flags: u32,
                    exclude: *const c_void,
                    reserved: *const c_void,
                ) -> BOOL = FALSE => modify::replace_file_w;
                scoped win32 fn SetFileAttributesW(file_name: *const u16, attributes: u32) -> BOOL
                    = FALSE => modify::set_file_attributes_w;
                scoped win32 fn SetFileAttributesA(file_name: *const u8, attributes: u32) -> BOOL
                    = FALSE => modify::set_file_attributes_a;
                scoped win32 fn CreateDirectoryW(
                    path: *const u16,
                    attributes: *const SECURITY_ATTRIBUTES,
                ) -> BOOL = FALSE => modify::create_directory_w;
                scoped win32 fn CreateDirectoryA(
                    path: *const u8,
                    attributes: *const SECURITY_ATTRIBUTES,
                ) -> BOOL = FALSE => modify::create_directory_a;
                scoped win32 fn RemoveDirectoryW(path: *const u16) -> BOOL
                    = FALSE => modify::remove_directory_w;
                scoped win32 fn RemoveDirectoryA(path: *const u8) -> BOOL
                    = FALSE => modify::remove_directory_a;
                #[optional]
                scoped win32 fn RemoveDirectory2W(path: *const u16, flags: u32) -> BOOL
                    = FALSE => modify::remove_directory_2_w;
                #[optional]
                scoped win32 fn RemoveDirectory2A(path: *const u8, flags: u32) -> BOOL
                    = FALSE => modify::remove_directory_2_a;
                scoped win32 fn CreateHardLinkW(
                    file_name: *const u16,
                    existing: *const u16,
                    attributes: *const SECURITY_ATTRIBUTES,
                ) -> BOOL = FALSE => modify::create_hard_link_w;
                scoped win32 fn CreateHardLinkA(
                    file_name: *const u8,
                    existing: *const u8,
                    attributes: *const SECURITY_ATTRIBUTES,
                ) -> BOOL = FALSE => modify::create_hard_link_a;
                scoped win32 fn CopyFileW(
                    existing: *const u16,
                    new: *const u16,
                    fail_if_exists: BOOL,
                ) -> BOOL = FALSE => copy::copy_file_w;
                scoped win32 fn CopyFileA(
                    existing: *const u8,
                    new: *const u8,
                    fail_if_exists: BOOL,
                ) -> BOOL = FALSE => copy::copy_file_a;
                unscoped win32 fn CopyFileExW(
                    existing: *const u16,
                    new: *const u16,
                    progress: LPPROGRESS_ROUTINE,
                    data: *const c_void,
                    cancel: *mut BOOL,
                    flags: u32,
                ) -> BOOL = FALSE => copy::copy_file_ex_w;
                unscoped win32 fn CopyFileExA(
                    existing: *const u8,
                    new: *const u8,
                    progress: LPPROGRESS_ROUTINE,
                    data: *const c_void,
                    cancel: *mut BOOL,
                    flags: u32,
                ) -> BOOL = FALSE => copy::copy_file_ex_a;
                unscoped hresult fn CopyFile2(
                    existing: *const u16,
                    new: *const u16,
                    parameters: *const COPYFILE2_EXTENDED_PARAMETERS,
                ) -> HRESULT => copy::copy_file_2;
            }
            KERNEL [FROM_APP_IMPORTS] {
                unscoped win32 fn CreateFileFromAppW(
                    file_name: *const u16,
                    desired_access: u32,
                    share_mode: u32,
                    security_attributes: *const SECURITY_ATTRIBUTES,
                    creation_disposition: u32,
                    flags_and_attributes: u32,
                    template_file: HANDLE,
                ) -> HANDLE = INVALID_HANDLE_VALUE => files::create_file_from_app_w;
                unscoped win32 fn CreateFile2FromAppW(
                    file_name: *const u16,
                    desired_access: u32,
                    share_mode: u32,
                    creation_disposition: u32,
                    parameters: *const CREATEFILE2_EXTENDED_PARAMETERS,
                ) -> HANDLE = INVALID_HANDLE_VALUE => files::create_file_2_from_app_w;
                scoped win32 fn CopyFileFromAppW(
                    existing: *const u16,
                    new: *const u16,
                    fail_if_exists: BOOL,
                ) -> BOOL = FALSE => copy::copy_file_from_app_w;
                scoped win32 fn RemoveDirectoryFromAppW(path: *const u16) -> BOOL
                    = FALSE => modify::remove_directory_from_app_w;
            }
            KERNEL32 [KERNEL32] {
                scoped win32 fn GetBinaryTypeW(application: *const u16, binary_type: *mut u32)
                    -> BOOL = FALSE => binary_type::get_binary_type_w;
                scoped win32 fn GetBinaryTypeA(application: *const u8, binary_type: *mut u32)
                    -> BOOL = FALSE => binary_type::get_binary_type_a;
                // `GetBinaryTypeA` under a second name, with its own export and imports.
                #[optional]
                scoped win32 fn GetBinaryType(application: *const u8, binary_type: *mut u32)
                    -> BOOL = FALSE => binary_type::get_binary_type;
            }
            KERNEL [FILE_IMPORTS, HANDLE_IMPORTS] {
                scoped win32 fn GetFileAttributesW(file_name: *const u16) -> u32
                    = INVALID_FILE_ATTRIBUTES => query::get_file_attributes_w;
                scoped win32 fn GetFileAttributesA(file_name: *const u8) -> u32
                    = INVALID_FILE_ATTRIBUTES => query::get_file_attributes_a;
                scoped win32 fn GetFileAttributesExW(
                    file_name: *const u16,
                    info_level: i32,
                    file_information: *mut c_void,
                ) -> BOOL = FALSE => query::get_file_attributes_ex_w;
                scoped win32 fn GetFileAttributesExA(
                    file_name: *const u8,
                    info_level: i32,
                    file_information: *mut c_void,
                ) -> BOOL = FALSE => query::get_file_attributes_ex_a;
                scoped win32 fn GetFileInformationByHandle(
                    file: HANDLE,
                    file_information: *mut BY_HANDLE_FILE_INFORMATION,
                ) -> BOOL = FALSE => query::get_file_information_by_handle;
                scoped win32 fn GetFileTime(
                    file: HANDLE,
                    creation_time: *mut FILETIME,
                    last_access_time: *mut FILETIME,
                    last_write_time: *mut FILETIME,
                ) -> BOOL = FALSE => query::get_file_time;
                scoped win32 fn GetShortPathNameW(
                    long_path: *const u16,
                    short_path: *mut u16,
                    capacity: u32,
                ) -> u32 = 0 => query::get_short_path_name_w;
                scoped win32 fn GetShortPathNameA(
                    long_path: *const u8,
                    short_path: *mut u8,
                    capacity: u32,
                ) -> u32 = 0 => query::get_short_path_name_a;
                scoped win32 fn GetFinalPathNameByHandleW(
                    file: HANDLE,
                    path: *mut u16,
                    capacity: u32,
                    flags: u32,
                ) -> u32 = 0 => query::get_final_path_name_by_handle_w;
                scoped win32 fn GetFinalPathNameByHandleA(
                    file: HANDLE,
                    path: *mut u8,
                    capacity: u32,
                    flags: u32,
                ) -> u32 = 0 => query::get_final_path_name_by_handle_a;
                scoped win32 fn FindFirstFileW(
                    file_name: *const u16,
                    find_file_data: *mut WIN32_FIND_DATAW,
                ) -> HANDLE = INVALID_HANDLE_VALUE => find::find_first_file_w;
                scoped win32 fn FindFirstFileA(
                    file_name: *const u8,
                    find_file_data: *mut WIN32_FIND_DATAA,
                ) -> HANDLE = INVALID_HANDLE_VALUE => find::find_first_file_a;
                scoped win32 fn FindFirstFileExW(
                    file_name: *const u16,
                    info_level: i32,
                    find_file_data: *mut c_void,
                    search_op: i32,
                    search_filter: *const c_void,
                    flags: u32,
                ) -> HANDLE = INVALID_HANDLE_VALUE => find::find_first_file_ex_w;
                scoped win32 fn FindFirstFileExA(
                    file_name: *const u8,
                    info_level: i32,
                    find_file_data: *mut c_void,
                    search_op: i32,
                    search_filter: *const c_void,
                    flags: u32,
                ) -> HANDLE = INVALID_HANDLE_VALUE => find::find_first_file_ex_a;
                unscoped win32 fn FindNextFileW(
                    find_file: HANDLE,
                    find_file_data: *mut WIN32_FIND_DATAW,
                ) -> BOOL = FALSE => find::find_next_file_w;
                unscoped win32 fn FindNextFileA(
                    find_file: HANDLE,
                    find_file_data: *mut WIN32_FIND_DATAA,
                ) -> BOOL = FALSE => find::find_next_file_a;
                scoped win32 fn FindClose(find_file: HANDLE) -> BOOL = FALSE => find::find_close;
            }
            KERNEL [HANDLE_IMPORTS] {
                scoped win32 fn CloseHandle(handle: HANDLE) -> BOOL = FALSE => files::close_handle;
            }
            KERNEL [FILE_IMPORTS, MEMORY_IMPORTS] {
                scoped win32 fn CreateFileMappingW(
                    file: HANDLE,
                    attributes: *const SECURITY_ATTRIBUTES,
                    protect: u32,
                    maximum_size_high: u32,
                    maximum_size_low: u32,
                    name: *const u16,
                ) -> HANDLE = null_mut() => mapping::create_file_mapping_w;
                scoped win32 fn CreateFileMappingA(
                    file: HANDLE,
                    attributes: *const SECURITY_ATTRIBUTES,
                    protect: u32,
                    maximum_size_high: u32,
                    maximum_size_low: u32,
                    name: *const u8,
                ) -> HANDLE = null_mut() => mapping::create_file_mapping_a;
                scoped win32 fn MapViewOfFile(
                    mapping: HANDLE,
                    desired_access: u32,
                    offset_high: u32,
                    offset_low: u32,
                    bytes: usize,
                ) -> *mut c_void = null_mut() => mapping::map_view_of_file;
                scoped win32 fn MapViewOfFileEx(
                    mapping: HANDLE,
                    desired_access: u32,
                    offset_high: u32,
                    offset_low: u32,
                    bytes: usize,
                    base: *const c_void,
                ) -> *mut c_void = null_mut() => mapping::map_view_of_file_ex;
                scoped win32 fn UnmapViewOfFile(base: *const c_void) -> BOOL
                    = FALSE => mapping::unmap_view_of_file;
            }
            NTDLL [NTDLL] {
                scoped native fn NtCreateFile(
                    file_handle: *mut HANDLE,
                    desired_access: u32,
                    object_attributes: *const OBJECT_ATTRIBUTES,
                    io_status_block: *mut IO_STATUS_BLOCK,
                    allocation_size: *const i64,
                    file_attributes: u32,
                    share_access: u32,
                    create_disposition: u32,
                    create_options: u32,
                    ea_buffer: *const c_void,
                    ea_length: u32,
                ) -> NTSTATUS => files::nt_create_file;
                scoped native fn NtOpenFile(
                    file_handle: *mut HANDLE,
                    desired_access: u32,
                    object_attributes: *const OBJECT_ATTRIBUTES,
                    io_status_block: *mut IO_STATUS_BLOCK,
                    share_access: u32,
                    open_options: u32,
                ) -> NTSTATUS => files::nt_open_file;
                scoped native fn NtReadFile(
                    file_handle: HANDLE,
                    event: HANDLE,
                    apc_routine: PIO_APC_ROUTINE,
                    apc_context: *const c_void,
                    io_status_block: *mut IO_STATUS_BLOCK,
                    buffer: *mut c_void,
                    length: u32,
                    byte_offset: *const i64,
                    key: *const u32,
                ) -> NTSTATUS => files::nt_read_file;
                // kernelbase's `WriteFile[Ex]` and `FlushFileBuffers` reach these through its
                // imports: every write and flush in the process costs one lookup.
                scoped native fn NtWriteFile(
                    file_handle: HANDLE,
                    event: HANDLE,
                    apc_routine: PIO_APC_ROUTINE,
                    apc_context: *const c_void,
                    io_status_block: *mut IO_STATUS_BLOCK,
                    buffer: *const c_void,
                    length: u32,
                    byte_offset: *const i64,
                    key: *const u32,
                ) -> NTSTATUS => write::nt_write_file;
                // kernelbase's `ReadFileScatter` and `WriteFileGather` reach these.
                scoped native fn NtReadFileScatter(
                    file_handle: HANDLE,
                    event: HANDLE,
                    apc_routine: PIO_APC_ROUTINE,
                    apc_context: *const c_void,
                    io_status_block: *mut IO_STATUS_BLOCK,
                    segment_array: *const c_void,
                    length: u32,
                    byte_offset: *const i64,
                    key: *const u32,
                ) -> NTSTATUS => write::nt_read_file_scatter;
                scoped native fn NtWriteFileGather(
                    file_handle: HANDLE,
                    event: HANDLE,
                    apc_routine: PIO_APC_ROUTINE,
                    apc_context: *const c_void,
                    io_status_block: *mut IO_STATUS_BLOCK,
                    segment_array: *const c_void,
                    length: u32,
                    byte_offset: *const i64,
                    key: *const u32,
                ) -> NTSTATUS => write::nt_write_file_gather;
                scoped native fn NtFlushBuffersFile(
                    file_handle: HANDLE,
                    io_status_block: *mut IO_STATUS_BLOCK,
                ) -> NTSTATUS => write::nt_flush_buffers_file;
                scoped native fn NtFlushBuffersFileEx(
                    file_handle: HANDLE,
                    flags: u32,
                    parameters: *const c_void,
                    parameters_size: u32,
                    io_status_block: *mut IO_STATUS_BLOCK,
                ) -> NTSTATUS => write::nt_flush_buffers_file_ex;
                scoped native fn NtLockFile(
                    file_handle: HANDLE,
                    event: HANDLE,
                    apc_routine: PIO_APC_ROUTINE,
                    apc_context: *const c_void,
                    io_status_block: *mut IO_STATUS_BLOCK,
                    byte_offset: *const i64,
                    length: *const i64,
                    key: u32,
                    fail_immediately: u8,
                    exclusive_lock: u8,
                ) -> NTSTATUS => lock::nt_lock_file;
                scoped native fn NtUnlockFile(
                    file_handle: HANDLE,
                    io_status_block: *mut IO_STATUS_BLOCK,
                    byte_offset: *const i64,
                    length: *const i64,
                    key: u32,
                ) -> NTSTATUS => lock::nt_unlock_file;
                scoped native fn NtQueryInformationFile(
                    file_handle: HANDLE,
                    io_status_block: *mut IO_STATUS_BLOCK,
                    file_information: *mut c_void,
                    length: u32,
                    file_information_class: i32,
                ) -> NTSTATUS => handle_query::nt_query_information_file;
                scoped native fn NtSetInformationFile(
                    file_handle: HANDLE,
                    io_status_block: *mut IO_STATUS_BLOCK,
                    file_information: *const c_void,
                    length: u32,
                    file_information_class: i32,
                ) -> NTSTATUS => handle_query::nt_set_information_file;
                scoped native fn NtQueryVolumeInformationFile(
                    file_handle: HANDLE,
                    io_status_block: *mut IO_STATUS_BLOCK,
                    fs_information: *mut c_void,
                    length: u32,
                    fs_information_class: i32,
                ) -> NTSTATUS => handle_query::nt_query_volume_information_file;
                scoped native fn NtQueryEaFile(
                    file_handle: HANDLE,
                    io_status_block: *mut IO_STATUS_BLOCK,
                    buffer: *mut c_void,
                    length: u32,
                    return_single_entry: u8,
                    ea_list: *const c_void,
                    ea_list_length: u32,
                    ea_index: *const u32,
                    restart_scan: u8,
                ) -> NTSTATUS => handle_query::nt_query_ea_file;
                scoped native fn NtClose(handle: HANDLE) -> NTSTATUS => files::nt_close;
                scoped native fn NtCreateSection(
                    section_handle: *mut HANDLE,
                    desired_access: u32,
                    object_attributes: *const OBJECT_ATTRIBUTES,
                    maximum_size: *const i64,
                    page_protection: u32,
                    allocation_attributes: u32,
                    file_handle: HANDLE,
                ) -> NTSTATUS => mapping::nt_create_section;
                scoped native fn NtMapViewOfSection(
                    section_handle: HANDLE,
                    process_handle: HANDLE,
                    base_address: *mut *mut c_void,
                    zero_bits: usize,
                    commit_size: usize,
                    section_offset: *mut i64,
                    view_size: *mut usize,
                    inherit_disposition: i32,
                    allocation_type: u32,
                    page_protection: u32,
                ) -> NTSTATUS => mapping::nt_map_view_of_section;
                // Windows 10 1803 and later; `CreateFileMapping2` and `MapViewOfFile3` call
                // them.
                #[optional]
                scoped native fn NtCreateSectionEx(
                    section_handle: *mut HANDLE,
                    desired_access: u32,
                    object_attributes: *const OBJECT_ATTRIBUTES,
                    maximum_size: *const i64,
                    page_protection: u32,
                    allocation_attributes: u32,
                    file_handle: HANDLE,
                    extended_parameters: *mut c_void,
                    extended_parameter_count: u32,
                ) -> NTSTATUS => mapping::nt_create_section_ex;
                #[optional]
                scoped native fn NtMapViewOfSectionEx(
                    section_handle: HANDLE,
                    process_handle: HANDLE,
                    base_address: *mut *mut c_void,
                    section_offset: *mut i64,
                    view_size: *mut usize,
                    allocation_type: u32,
                    page_protection: u32,
                    extended_parameters: *mut c_void,
                    extended_parameter_count: u32,
                ) -> NTSTATUS => mapping::nt_map_view_of_section_ex;
                scoped native fn NtUnmapViewOfSection(
                    process_handle: HANDLE,
                    base_address: *const c_void,
                ) -> NTSTATUS => mapping::nt_unmap_view_of_section;
                // Windows 10 1803 and later; `UnmapViewOfFile` calls it.
                #[optional]
                scoped native fn NtUnmapViewOfSectionEx(
                    process_handle: HANDLE,
                    base_address: *const c_void,
                    flags: u32,
                ) -> NTSTATUS => mapping::nt_unmap_view_of_section_ex;
                scoped native fn NtQuerySection(
                    section_handle: HANDLE,
                    class: i32,
                    information: *mut c_void,
                    length: usize,
                    return_length: *mut usize,
                ) -> NTSTATUS => mapping::nt_query_section;
                // `DuplicateHandle` and `SetHandleInformation` reach these through kernelbase's
                // imports.
                scoped native fn NtDuplicateObject(
                    source_process: HANDLE,
                    source: HANDLE,
                    target_process: HANDLE,
                    target: *mut HANDLE,
                    desired_access: u32,
                    attributes: u32,
                    options: u32,
                ) -> NTSTATUS => files::nt_duplicate_object;
                scoped native fn NtSetInformationObject(
                    handle: HANDLE,
                    class: i32,
                    information: *const c_void,
                    length: u32,
                ) -> NTSTATUS => files::nt_set_information_object;
                // `DeviceIoControl` reaches these through kernelbase's imports, Winsock the second
                // for every socket request: a handle that is not the package's costs one lookup.
                scoped native fn NtFsControlFile(
                    file_handle: HANDLE,
                    event: HANDLE,
                    apc_routine: PIO_APC_ROUTINE,
                    apc_context: *const c_void,
                    io_status_block: *mut IO_STATUS_BLOCK,
                    code: u32,
                    input: *const c_void,
                    input_length: u32,
                    output: *mut c_void,
                    output_length: u32,
                ) -> NTSTATUS => handle_query::nt_fs_control_file;
                scoped native fn NtDeviceIoControlFile(
                    file_handle: HANDLE,
                    event: HANDLE,
                    apc_routine: PIO_APC_ROUTINE,
                    apc_context: *const c_void,
                    io_status_block: *mut IO_STATUS_BLOCK,
                    code: u32,
                    input: *const c_void,
                    input_length: u32,
                    output: *mut c_void,
                    output_length: u32,
                ) -> NTSTATUS => handle_query::nt_device_io_control_file;
                scoped native fn NtQueryDirectoryFile(
                    file_handle: HANDLE,
                    event: HANDLE,
                    apc_routine: PIO_APC_ROUTINE,
                    apc_context: *const c_void,
                    io_status_block: *mut IO_STATUS_BLOCK,
                    file_information: *mut c_void,
                    length: u32,
                    file_information_class: i32,
                    return_single_entry: u8,
                    file_name: *const UNICODE_STRING,
                    restart_scan: u8,
                ) -> NTSTATUS => directory::nt_query_directory_file;
                // Windows 10 1709 and later.
                #[optional]
                scoped native fn NtQueryDirectoryFileEx(
                    file_handle: HANDLE,
                    event: HANDLE,
                    apc_routine: PIO_APC_ROUTINE,
                    apc_context: *const c_void,
                    io_status_block: *mut IO_STATUS_BLOCK,
                    file_information: *mut c_void,
                    length: u32,
                    file_information_class: i32,
                    query_flags: u32,
                    file_name: *const UNICODE_STRING,
                ) -> NTSTATUS => directory::nt_query_directory_file_ex;
                scoped native fn NtQueryAttributesFile(
                    object_attributes: *const OBJECT_ATTRIBUTES,
                    file_information: *mut FILE_BASIC_INFORMATION,
                ) -> NTSTATUS => path_query::nt_query_attributes_file;
                scoped native fn NtQueryFullAttributesFile(
                    object_attributes: *const OBJECT_ATTRIBUTES,
                    file_information: *mut FILE_NETWORK_OPEN_INFORMATION,
                ) -> NTSTATUS => path_query::nt_query_full_attributes_file;
                scoped plain fn RtlDoesFileExists_U(path: *const u16) -> u8
                    = 0 => search::rtl_does_file_exists_u;
                scoped plain fn RtlDosSearchPath_U(
                    path: *const u16,
                    name: *const u16,
                    extension: *const u16,
                    size: u32,
                    buffer: *mut u16,
                    file_part: *mut *mut u16,
                ) -> u32 = 0 => search::rtl_dos_search_path_u;
                scoped native fn RtlDosSearchPath_Ustr(
                    flags: u32,
                    path: *const UNICODE_STRING,
                    name: *const UNICODE_STRING,
                    extension: *const UNICODE_STRING,
                    static_string: *mut UNICODE_STRING,
                    dynamic_string: *mut UNICODE_STRING,
                    full_name: *mut *mut UNICODE_STRING,
                    file_part_size: *mut usize,
                    length_needed: *mut usize,
                ) -> NTSTATUS => search::rtl_dos_search_path_ustr;
                // Windows 10 1703 and later.
                #[optional]
                scoped native fn NtQueryInformationByName(
                    object_attributes: *const OBJECT_ATTRIBUTES,
                    io_status_block: *mut IO_STATUS_BLOCK,
                    file_information: *mut c_void,
                    length: u32,
                    file_information_class: i32,
                ) -> NTSTATUS => path_query::nt_query_information_by_name;
                // `SetCurrentDirectory[A/W]` reach it through kernelbase's import.
                scoped native fn RtlSetCurrentDirectory_U(path: *const UNICODE_STRING) -> NTSTATUS
                    => files::rtl_set_current_directory_u;
            }
        }
    };
}

pub(crate) use functions;

functions!(originals);
