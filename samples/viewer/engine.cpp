#define ENGINE_BUILD
#include "engine.h"

#include "base.h"
#include "effects.h"
#include "events.h"

namespace {
sample::lifetime_events lifetime{L"engine"};
}  // namespace

BOOL WINAPI DllMain(HINSTANCE, DWORD reason, LPVOID) {
    if (reason == DLL_PROCESS_ATTACH) {
        sample::record_event(L"engine", L"attach");
    } else if (reason == DLL_PROCESS_DETACH) {
        sample::record_event(L"engine", L"detach");
    }
    return TRUE;
}

int engine_frame() {
    return base_next_id();
}

int engine_apply_effect(int value) {
    return effects_blur(value);
}
