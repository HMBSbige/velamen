#define EFFECTS_BUILD
#include "effects.h"

#include "events.h"

namespace {
sample::lifetime_events lifetime{L"effects"};
}  // namespace

BOOL WINAPI DllMain(HINSTANCE, DWORD reason, LPVOID) {
    if (reason == DLL_PROCESS_ATTACH) {
        sample::record_event(L"effects", L"attach");
    } else if (reason == DLL_PROCESS_DETACH) {
        sample::record_event(L"effects", L"detach");
    }
    return TRUE;
}

int effects_blur(int value) {
    return value * 3 + 1;
}
