#include <atomic>
#include <thread>
#include <vector>

#include "events.h"
#include "plugin_core.h"
#include "plugin_resource.h"

#pragma comment(lib, "user32.lib")

namespace {

sample::lifetime_events lifetime{L"plugin"};
HMODULE self;

std::atomic<int> tls_initializations{0};

int initialize_tls() {
    return ++tls_initializations;
}

// Implicit TLS: tls_value is statically initialized, tls_order needs the CRT's dynamic
// TLS initializer (a TLS callback) on every thread that touches it.
thread_local int tls_value = 7;
thread_local int tls_order = initialize_tls();

}  // namespace

BOOL WINAPI DllMain(HINSTANCE instance, DWORD reason, LPVOID) {
    if (reason == DLL_PROCESS_ATTACH) {
        self = instance;
        sample::record_event(L"plugin", L"attach");
    } else if (reason == DLL_PROCESS_DETACH) {
        sample::record_event(L"plugin", L"detach");
    }
    return TRUE;
}

extern "C" {

int plugin_version() {
    return 0x00010000;
}

int plugin_sum(int a, int b) {
    return core_add(a, b);
}

int plugin_ordinal_only() {
    return core_ordinal_value();
}

int plugin_next_core_id() {
    return core_next_id();
}

int plugin_tls_test(int thread_count) {
    std::atomic<int> passed{0};
    std::atomic<int> ready{0};
    std::vector<std::thread> threads;
    for (int i = 0; i < thread_count; ++i) {
        threads.emplace_back([i, thread_count, &passed, &ready] {
            const bool fresh = tls_value == 7;
            const int order = tls_order;
            tls_value = 1000 + i;
            ++ready;
            while (ready.load() < thread_count) {
                std::this_thread::yield();
            }
            if (fresh && tls_value == 1000 + i && tls_order == order && order > 0) {
                ++passed;
            }
        });
    }
    for (auto& thread : threads) {
        thread.join();
    }
    return passed.load();
}

// Returns the slot's previous value, so a thread that existed before this DLL was loaded
// can check it got a fresh slot.
int plugin_tls_roundtrip(int value) {
    const int previous = tls_value;
    tls_value = value;
    return tls_value == value ? previous : -1;
}

}  // extern "C"

namespace {

int throwing_callback(int value) {
    throw core_error{value * 2};
}

bool caught_seh(unsigned long code) {
    __try {
        core_raise_seh(code);
    } __except (GetExceptionCode() == code ? EXCEPTION_EXECUTE_HANDLER : EXCEPTION_CONTINUE_SEARCH) {
        return true;
    }
    return false;
}

}  // namespace

extern "C" {

// Bit 0: a C++ exception thrown in plugin_core.dll is caught here.
// Bit 1: a C++ exception thrown here unwinds through plugin_core.dll's frames.
// Bit 2: an SEH exception raised in plugin_core.dll reaches the handler here.
int plugin_exception_test() {
    int result = 0;
    try {
        core_throw(21);
    } catch (const core_error& error) {
        result |= error.code == 21 ? 1 : 0;
    }
    try {
        core_invoke(throwing_callback, 5);
    } catch (const core_error& error) {
        result |= error.code == 10 ? 2 : 0;
    }
    result |= caught_seh(0xE0564C4D) ? 4 : 0;
    return result;
}

int plugin_load_string(int id, wchar_t* buffer, int capacity) {
    return LoadStringW(self, static_cast<UINT>(id), buffer, capacity);
}

}  // extern "C"
