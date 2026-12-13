#define CALC_BUILD
#include "calc.h"

#include <atomic>

#include "events.h"

namespace {
sample::lifetime_events lifetime{L"calc"};
std::atomic<int> next_id{0};
}  // namespace

BOOL WINAPI DllMain(HINSTANCE, DWORD reason, LPVOID) {
    if (reason == DLL_PROCESS_ATTACH) {
        sample::record_event(L"calc", L"attach");
    } else if (reason == DLL_PROCESS_DETACH) {
        sample::record_event(L"calc", L"detach");
    }
    return TRUE;
}

int calc_next_id() {
    return ++next_id;
}
