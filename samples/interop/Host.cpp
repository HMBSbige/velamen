#include <cstdio>

#include "calc.h"
#include "events.h"

extern "C" __declspec(dllimport) int bridge_report(const wchar_t* path, int native_id);

int wmain(int argc, wchar_t** argv) {
    if (argc != 2) {
        std::fputs("usage: Host <result.json>\n", stderr);
        return 2;
    }
    sample::record_event(L"Host", L"main");
    return bridge_report(argv[1], calc_next_id());
}
