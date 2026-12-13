#include <cstdio>
#include <string>

#include <coreclr_delegates.h>
#include <hostfxr.h>
#include <nethost.h>

#include "calc.h"
#include "events.h"

namespace {

using next_id_fn = int (*)();
using launch_fn = int(CORECLR_DELEGATE_CALLTYPE*)(const wchar_t* path, int native_id, int aot_id);

template <typename T>
T proc(HMODULE module, const char* name) {
    return reinterpret_cast<T>(reinterpret_cast<void*>(GetProcAddress(module, name)));
}

std::wstring exe_directory() {
    wchar_t path[MAX_PATH];
    DWORD length = GetModuleFileNameW(nullptr, path, MAX_PATH);
    std::wstring directory(path, length);
    return directory.substr(0, directory.find_last_of(L'\\') + 1);
}

launch_fn load_launch(const std::wstring& directory) {
    std::wstring assembly = directory + L"Probe.dll";
    get_hostfxr_parameters parameters{sizeof(parameters), assembly.c_str(), nullptr};
    wchar_t hostfxr_path[MAX_PATH];
    size_t size = MAX_PATH;
    if (get_hostfxr_path(hostfxr_path, &size, &parameters) != 0) {
        return nullptr;
    }
    HMODULE hostfxr = LoadLibraryW(hostfxr_path);
    auto initialize = proc<hostfxr_initialize_for_runtime_config_fn>(hostfxr, "hostfxr_initialize_for_runtime_config");
    auto get_delegate = proc<hostfxr_get_runtime_delegate_fn>(hostfxr, "hostfxr_get_runtime_delegate");
    auto close = proc<hostfxr_close_fn>(hostfxr, "hostfxr_close");
    if (initialize == nullptr || get_delegate == nullptr || close == nullptr) {
        return nullptr;
    }
    hostfxr_handle context = nullptr;
    std::wstring config = directory + L"Probe.runtimeconfig.json";
    if (initialize(config.c_str(), nullptr, &context) != 0 || context == nullptr) {
        close(context);
        return nullptr;
    }
    load_assembly_and_get_function_pointer_fn load = nullptr;
    int status = get_delegate(context, hdt_load_assembly_and_get_function_pointer, reinterpret_cast<void**>(&load));
    close(context);
    launch_fn launch = nullptr;
    if (status != 0 || load(assembly.c_str(), L"Velamen.Samples.Interop.Report, Probe", L"Launch",
                            UNMANAGEDCALLERSONLY_METHOD, nullptr, reinterpret_cast<void**>(&launch)) != 0) {
        return nullptr;
    }
    return launch;
}

}  // namespace

int wmain(int argc, wchar_t** argv) {
    if (argc != 2) {
        std::fputs("usage: Launcher <result.json>\n", stderr);
        return 2;
    }
    sample::record_event(L"Launcher", L"main");
    int native_id = calc_next_id();
    auto aot_next_id = proc<next_id_fn>(LoadLibraryW(L"AotLib.dll"), "aot_next_id");
    launch_fn launch = load_launch(exe_directory());
    if (aot_next_id == nullptr || launch == nullptr) {
        std::fputs("cannot load AotLib.dll or Probe.dll\n", stderr);
        return 1;
    }
    return launch(argv[1], native_id, aot_next_id());
}
