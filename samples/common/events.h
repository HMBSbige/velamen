// Events go to a process environment variable: the environment block outlives every module,
// so detach events stay readable after unload, and kernel32-only code is safe under the
// loader lock and in TLS callbacks that run before the CRT is initialized.
#pragma once

#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

namespace sample {

inline constexpr wchar_t event_variable[] = L"VELAMEN_SAMPLE_EVENTS";

inline void record_event(const wchar_t* module, const wchar_t* event) {
    wchar_t buffer[8192];
    DWORD length = GetEnvironmentVariableW(event_variable, buffer, ARRAYSIZE(buffer));
    if (length >= ARRAYSIZE(buffer)) {
        return;
    }
    const wchar_t* parts[] = {module, L":", event, L";"};
    for (const wchar_t* part : parts) {
        for (; *part != L'\0' && length + 1 < ARRAYSIZE(buffer); ++part) {
            buffer[length++] = *part;
        }
    }
    buffer[length] = L'\0';
    SetEnvironmentVariableW(event_variable, buffer);
}

struct lifetime_events {
    const wchar_t* module;
    explicit lifetime_events(const wchar_t* name) : module(name) { record_event(module, L"construct"); }
    ~lifetime_events() { record_event(module, L"destruct"); }
    lifetime_events(const lifetime_events&) = delete;
    lifetime_events& operator=(const lifetime_events&) = delete;
};

inline unsigned long long fnv1a64(const void* data, size_t size, unsigned long long hash = 0xcbf29ce484222325ull) {
    const unsigned char* bytes = static_cast<const unsigned char*>(data);
    for (size_t i = 0; i < size; ++i) {
        hash = (hash ^ bytes[i]) * 0x100000001b3ull;
    }
    return hash;
}

}  // namespace sample
