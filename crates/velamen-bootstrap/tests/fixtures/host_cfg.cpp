#include <windows.h>

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <vector>

struct BootstrapArgs {
    unsigned size;
    unsigned flags;
    std::uintptr_t main_image_base;
    const unsigned char* inner_bytes;
    std::uintptr_t inner_length;
    const wchar_t* logical_name;
    std::uintptr_t logical_name_len;
    std::uintptr_t* inner_base_out;
    unsigned* last_error_out;
    const std::uintptr_t** first_tls_slot;
};

using BootstrapFn = unsigned(__stdcall*)(const BootstrapArgs*);

namespace {
std::vector<unsigned char> read_file(const char* path) {
    HANDLE file = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr,
                              OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) {
        std::fprintf(stderr, "open %s failed: %lu\n", path, GetLastError());
        return {};
    }
    LARGE_INTEGER size{};
    if (!GetFileSizeEx(file, &size) || size.QuadPart <= 0 ||
        size.QuadPart > 1ll << 30) {
        CloseHandle(file);
        return {};
    }
    std::vector<unsigned char> bytes(static_cast<std::size_t>(size.QuadPart));
    DWORD read = 0;
    BOOL ok = ReadFile(file, bytes.data(), static_cast<DWORD>(bytes.size()), &read, nullptr);
    CloseHandle(file);
    if (!ok || read != bytes.size()) {
        std::fprintf(stderr, "read %s failed\n", path);
        return {};
    }
    return bytes;
}
}  // namespace

int main(int argc, char** argv) {
    if (argc < 4) {
        std::fprintf(stderr, "usage: host_cfg <inner.dll> <bootstrap.dll> <flags>\n");
        return 2;
    }
    std::vector<unsigned char> bytes = read_file(argv[1]);
    if (bytes.empty()) {
        return 3;
    }
    HMODULE bootstrap = LoadLibraryA(argv[2]);
    if (bootstrap == nullptr) {
        std::fprintf(stderr, "LoadLibraryA failed: %lu\n", GetLastError());
        return 4;
    }
    auto entry =
        reinterpret_cast<BootstrapFn>(GetProcAddress(bootstrap, "velamen_bootstrap"));
    if (entry == nullptr) {
        std::fprintf(stderr, "GetProcAddress failed: %lu\n", GetLastError());
        return 5;
    }
    HMODULE self = GetModuleHandleA(nullptr);
    wchar_t logical[] = L"inner_cpp.dll";
    std::uintptr_t inner_base = 0;
    unsigned last_error = 0;
    BootstrapArgs args{};
    args.size = static_cast<unsigned>(sizeof(BootstrapArgs));
    args.flags = static_cast<unsigned>(std::atoi(argv[3]));
    args.main_image_base = reinterpret_cast<std::uintptr_t>(self);
    args.inner_bytes = bytes.data();
    args.inner_length = bytes.size();
    args.logical_name = logical;
    args.logical_name_len = wcslen(logical);
    args.inner_base_out = &inner_base;
    args.last_error_out = &last_error;
    PROCESS_MITIGATION_CONTROL_FLOW_GUARD_POLICY policy{};
    BOOL policy_ok = GetProcessMitigationPolicy(
        GetCurrentProcess(), ProcessControlFlowGuardPolicy, &policy, sizeof(policy));
    unsigned result = entry(&args);
    std::printf("result=%u base=%llx err=%u cfg=%u policy=%d\n", result,
                static_cast<unsigned long long>(inner_base), last_error,
                policy_ok ? policy.EnableControlFlowGuard : 0, policy_ok);
    return (result == 0 && policy_ok && policy.EnableControlFlowGuard &&
            inner_base != 0)
               ? 0
               : 1;
}
