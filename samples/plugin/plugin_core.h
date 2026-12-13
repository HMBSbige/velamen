#pragma once

#ifdef PLUGIN_CORE_BUILD
#define PLUGIN_CORE_API __declspec(dllexport)
#else
#define PLUGIN_CORE_API __declspec(dllimport)
#endif

struct core_error {
    int code;
};

// C++ linkage on purpose: /EHsc lets the compiler assume extern "C" functions never
// throw, which would drop the caller's handlers.
PLUGIN_CORE_API void core_throw(int code);
PLUGIN_CORE_API int core_invoke(int (*callback)(int), int value);

extern "C" {
int core_add(int a, int b);
int core_ordinal_value();
int core_next_id();
void core_raise_seh(unsigned long code);
}
