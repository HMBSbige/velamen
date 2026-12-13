#define CODEC_BUILD
#include "codec.h"

#include <cerrno>
#include <cstdio>

#include "base.h"
#include "events.h"

namespace {
sample::lifetime_events lifetime{L"codec"};
}  // namespace

BOOL WINAPI DllMain(HINSTANCE, DWORD reason, LPVOID) {
    if (reason == DLL_PROCESS_ATTACH) {
        sample::record_event(L"codec", L"attach");
    } else if (reason == DLL_PROCESS_DETACH) {
        sample::record_event(L"codec", L"detach");
    }
    return TRUE;
}

int codec_decode(const wchar_t* path, codec_result* result) {
    *result = {};
    FILE* file = nullptr;
    if (const errno_t error = _wfopen_s(&file, path, L"rb"); error != 0) {
        result->error = error;
        return 0;
    }
    unsigned char buffer[4096];
    unsigned long long hash = 0xcbf29ce484222325ull;
    size_t got = 0;
    while ((got = fread(buffer, 1, sizeof buffer, file)) > 0) {
        hash = sample::fnv1a64(buffer, got, hash);
        result->size += static_cast<long long>(got);
    }
    result->error = ferror(file) != 0 ? errno : 0;
    result->fnv1a64 = hash;
    fclose(file);
    return result->error == 0;
}

int codec_next_base_id() {
    return base_next_id();
}
