#pragma once

#ifdef ENGINE_BUILD
#define ENGINE_API extern "C" __declspec(dllexport)
#else
#define ENGINE_API extern "C" __declspec(dllimport)
#endif

ENGINE_API int engine_frame();
// effects.dll is delay-loaded: the first call loads it.
ENGINE_API int engine_apply_effect(int value);
