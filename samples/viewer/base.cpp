#define BASE_BUILD
#include "base.h"

#include <atomic>

#include "events.h"

namespace {
sample::lifetime_events lifetime{L"base"};
std::atomic<int> next_id{0};
}  // namespace

BOOL WINAPI DllMain(HINSTANCE, DWORD reason, LPVOID) {
    if (reason == DLL_PROCESS_ATTACH) {
        sample::record_event(L"base", L"attach");
    } else if (reason == DLL_PROCESS_DETACH) {
        sample::record_event(L"base", L"detach");
    }
    return TRUE;
}

int base_next_id() {
    return ++next_id;
}
