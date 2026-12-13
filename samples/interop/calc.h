#pragma once

#ifdef CALC_BUILD
#define CALC_API extern "C" __declspec(dllexport)
#else
#define CALC_API extern "C" __declspec(dllimport)
#endif

CALC_API int calc_next_id();
