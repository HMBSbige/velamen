#include <windows.h>

#include <cstdint>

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

namespace {
__declspec(thread) int tls_static = 7;

DWORD WINAPI thread_tls(void*) {
    return tls_static == 7 ? 16u : 0u;
}

}  // namespace

extern "C" __declspec(dllexport) unsigned __stdcall velamen_runtime_main(
    const BootstrapArgs* args) {
    if (args == nullptr ||
        args->size != static_cast<unsigned>(sizeof(BootstrapArgs))) {
        return 0xFFFFFFFFu;
    }
    unsigned result = 0;
    if (args->main_image_base ==
            reinterpret_cast<std::uintptr_t>(GetModuleHandleW(nullptr)) &&
        args->inner_bytes != nullptr && args->inner_length != 0 &&
        args->logical_name != nullptr && args->logical_name_len != 0) {
        result |= 1;
    }
    if (tls_static == 7) {
        result |= 2;
    }
    DWORD index = TlsAlloc();
    if (index != TLS_OUT_OF_INDEXES) {
        BOOL set = TlsSetValue(index, reinterpret_cast<LPVOID>(std::uintptr_t{11}));
        auto value = reinterpret_cast<std::uintptr_t>(TlsGetValue(index));
        TlsFree(index);
        if (set && value == 11) {
            result |= 4;
        }
    }
    try {
        throw 42;
    } catch (int value) {
        if (value == 42) {
            result |= 8;
        }
    }
    HMODULE module = nullptr;
    if (GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS,
                           reinterpret_cast<LPCWSTR>(
                               reinterpret_cast<void*>(&velamen_runtime_main)),
                           &module) &&
        module != nullptr) {
        auto base = reinterpret_cast<const unsigned char*>(module);
        auto nt = *reinterpret_cast<const unsigned long*>(base + 0x3C);
        auto image_base = *reinterpret_cast<const unsigned long long*>(base + nt + 24 + 24);
        if (image_base == static_cast<unsigned long long>(
                              reinterpret_cast<std::uintptr_t>(module))) {
            result |= 32;
        }
    }
    HANDLE thread = CreateThread(nullptr, 0, thread_tls, nullptr, 0, nullptr);
    if (thread != nullptr) {
        WaitForSingleObject(thread, INFINITE);
        DWORD code = 0;
        GetExitCodeThread(thread, &code);
        CloseHandle(thread);
        result |= code;
    }
    return (~result) & 0x3F;
}

BOOL WINAPI DllMain(HINSTANCE, DWORD, LPVOID) { return TRUE; }
