#pragma once

#ifdef EFFECTS_BUILD
#define EFFECTS_API extern "C" __declspec(dllexport)
#else
#define EFFECTS_API extern "C" __declspec(dllimport)
#endif

EFFECTS_API int effects_blur(int value);
