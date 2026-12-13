#pragma once

#ifdef BASE_BUILD
#define BASE_API extern "C" __declspec(dllexport)
#else
#define BASE_API extern "C" __declspec(dllimport)
#endif

BASE_API int base_next_id();
