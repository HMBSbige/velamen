#pragma once

#ifdef CODEC_BUILD
#define CODEC_API extern "C" __declspec(dllexport)
#else
#define CODEC_API extern "C" __declspec(dllimport)
#endif

struct codec_result {
    int error;  // errno of the failing CRT call, 0 on success
    long long size;
    unsigned long long fnv1a64;
};

CODEC_API int codec_decode(const wchar_t* path, codec_result* result);
CODEC_API int codec_next_base_id();

using codec_decode_fn = decltype(&codec_decode);
using codec_next_base_id_fn = decltype(&codec_next_base_id);
