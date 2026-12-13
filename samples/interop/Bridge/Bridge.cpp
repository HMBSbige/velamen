#include <string>

#include "calc.h"

#pragma unmanaged
// Exercises the CRT's C++ library from native code in the mixed-mode image.
static int native_multiply(int a, int b) {
    return std::stoi(std::to_wstring(a * b));
}
#pragma managed

using namespace System;
using namespace System::Text::Json::Nodes;
using namespace Velamen::Samples::Interop;

namespace Velamen::Samples::Interop {

public ref class Bridge abstract sealed {
public:
    static int Multiply(int a, int b) { return native_multiply(a, b); }
    static int NextId() { return calc_next_id(); }
    static String^ Greet(String^ name) { return Report::Greet(name); }

    static JsonObject^ Observe() {
        auto bridge = gcnew JsonObject();
        bridge->Add("multiply", JsonValue::Create(Multiply(6, 7)));
        bridge->Add("next_id", JsonValue::Create(NextId()));
        bridge->Add("greeting", JsonValue::Create(Greet("Velamen")));
        return bridge;
    }
};

}  // namespace Velamen::Samples::Interop

// Entry for native callers: the first call starts .NET through Ijwhost.dll.
extern "C" __declspec(dllexport) int bridge_report(const wchar_t* path, int native_id) {
    try {
        auto observations = gcnew JsonObject();
        observations->Add("entry", JsonValue::Create("Host.exe"));
        observations->Add("native_next_id", JsonValue::Create(native_id));
        observations->Add("bridge", Bridge::Observe());
        Report::Write(gcnew String(path), observations);
        return 0;
    } catch (Exception^) {
        return 1;
    }
}
