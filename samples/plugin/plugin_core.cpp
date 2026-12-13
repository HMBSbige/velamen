#define PLUGIN_CORE_BUILD
#include "plugin_core.h"

#include <atomic>

#include "events.h"

namespace {
sample::lifetime_events lifetime{L"plugin_core"};
std::atomic<int> next_id{0};
}  // namespace

BOOL WINAPI DllMain(HINSTANCE, DWORD reason, LPVOID) {
    if (reason == DLL_PROCESS_ATTACH) {
        sample::record_event(L"plugin_core", L"attach");
    } else if (reason == DLL_PROCESS_DETACH) {
        sample::record_event(L"plugin_core", L"detach");
    }
    return TRUE;
}

void core_throw(int code) {
    throw core_error{code};
}

int core_invoke(int (*callback)(int), int value) {
    // The callback may throw; "+ 1" keeps this frame live so the exception unwinds
    // through plugin_core.dll's unwind data.
    return callback(value) + 1;
}

int core_add(int a, int b) {
    return a + b;
}

int core_ordinal_value() {
    return 0x0C0DE;
}

int core_next_id() {
    return ++next_id;
}

void core_raise_seh(unsigned long code) {
    RaiseException(code, 0, 0, nullptr);
}
