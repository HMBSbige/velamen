#include <algorithm>
#include <cstdio>
#include <string>
#include <vector>

#include "codec.h"
#include "engine.h"
#include "events.h"

namespace {

// Written by the TLS callback, which runs before the CRT is initialized: only zero-
// initialized storage and kernel32 calls.
bool tls_ran;
DWORD tls_error;
char tls_marker[256];
DWORD tls_marker_length;

DWORD exe_directory(wchar_t* buffer, DWORD capacity) {
    DWORD length = GetModuleFileNameW(nullptr, buffer, capacity);
    if (length == 0 || length >= capacity) {
        return 0;
    }
    while (length > 0 && buffer[length - 1] != L'\\') {
        --length;
    }
    buffer[length] = L'\0';
    return length;
}

void NTAPI on_tls(PVOID, DWORD reason, PVOID) {
    if (reason != DLL_PROCESS_ATTACH) {
        return;
    }
    tls_ran = true;
    sample::record_event(L"Viewer", L"tls-callback");
    wchar_t path[MAX_PATH + 32];
    DWORD length = exe_directory(path, MAX_PATH);
    if (length == 0) {
        tls_error = GetLastError();
        return;
    }
    for (const wchar_t* tail = L"assets\\marker.txt"; *tail != L'\0'; ++tail) {
        path[length++] = *tail;
    }
    path[length] = L'\0';
    HANDLE file = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, 0, nullptr);
    if (file == INVALID_HANDLE_VALUE) {
        tls_error = GetLastError();
        return;
    }
    if (!ReadFile(file, tls_marker, sizeof tls_marker - 1, &tls_marker_length, nullptr)) {
        tls_error = GetLastError();
    }
    CloseHandle(file);
}

}  // namespace

#pragma comment(linker, "/INCLUDE:_tls_used")
#pragma comment(linker, "/INCLUDE:viewer_tls_callback")
#pragma const_seg(".CRT$XLB")
extern "C" const PIMAGE_TLS_CALLBACK viewer_tls_callback = on_tls;
#pragma const_seg()

namespace {

LONG replaced_thread_attaches;

void NTAPI on_tls_replaced(PVOID, DWORD reason, PVOID) {
    if (reason == DLL_THREAD_ATTACH) {
        InterlockedIncrement(&replaced_thread_attaches);
    }
}

DWORD WINAPI idle_thread(LPVOID) {
    return 0;
}

// Puts another callback in the entry's own TLS callback slot, which the loader reads for each
// new thread, and starts a thread; -1 on failure.
long replace_tls_callback() {
    auto slot = const_cast<PIMAGE_TLS_CALLBACK volatile*>(&viewer_tls_callback);
    DWORD protection = 0;
    if (!VirtualProtect(const_cast<PIMAGE_TLS_CALLBACK*>(slot), sizeof *slot, PAGE_READWRITE, &protection)) {
        return -1;
    }
    *slot = on_tls_replaced;
    HANDLE thread = CreateThread(nullptr, 0, idle_thread, nullptr, 0, nullptr);
    if (thread == nullptr) {
        return -1;
    }
    WaitForSingleObject(thread, INFINITE);
    CloseHandle(thread);
    return replaced_thread_attaches;
}

std::string utf8(std::wstring_view text) {
    if (text.empty()) {
        return {};
    }
    const int size = WideCharToMultiByte(CP_UTF8, 0, text.data(), static_cast<int>(text.size()), nullptr, 0, nullptr, nullptr);
    std::string out(static_cast<size_t>(size), '\0');
    WideCharToMultiByte(CP_UTF8, 0, text.data(), static_cast<int>(text.size()), out.data(), size, nullptr, nullptr);
    return out;
}

std::string hex64(unsigned long long value) {
    char buffer[17];
    snprintf(buffer, sizeof buffer, "%016llx", value);
    return buffer;
}

class json {
public:
    json& begin_object() { return open('{'); }
    json& end_object() { return close('}'); }
    json& begin_array() { return open('['); }
    json& end_array() { return close(']'); }

    json& key(std::string_view name) {
        separate();
        quote(name);
        out_ += ':';
        after_key_ = true;
        return *this;
    }
    json& string(std::string_view value) {
        separate();
        quote(value);
        return *this;
    }
    json& string(std::wstring_view value) { return string(std::string_view{utf8(value)}); }
    json& number(long long value) {
        separate();
        out_ += std::to_string(value);
        return *this;
    }
    json& boolean(bool value) {
        separate();
        out_ += value ? "true" : "false";
        return *this;
    }
    json& null() {
        separate();
        out_ += "null";
        return *this;
    }
    const std::string& text() const { return out_; }

private:
    json& open(char bracket) {
        separate();
        out_ += bracket;
        first_.push_back(true);
        return *this;
    }
    json& close(char bracket) {
        first_.pop_back();
        out_ += bracket;
        return *this;
    }
    void separate() {
        if (after_key_) {
            after_key_ = false;
            return;
        }
        if (!first_.empty()) {
            if (!first_.back()) {
                out_ += ',';
            }
            first_.back() = false;
        }
    }
    void quote(std::string_view value) {
        out_ += '"';
        for (const char c : value) {
            if (c == '"' || c == '\\') {
                out_ += '\\';
                out_ += c;
            } else if (static_cast<unsigned char>(c) < 0x20) {
                char escape[8];
                snprintf(escape, sizeof escape, "\\u%04x", c);
                out_ += escape;
            } else {
                out_ += c;
            }
        }
        out_ += '"';
    }

    std::string out_;
    std::vector<bool> first_;
    bool after_key_ = false;
};

std::wstring directory;

size_t events_taken;

// Events recorded since the previous call.
std::vector<std::wstring> events() {
    wchar_t buffer[8192];
    const DWORD length = GetEnvironmentVariableW(sample::event_variable, buffer, ARRAYSIZE(buffer));
    std::wstring_view rest{buffer, length < ARRAYSIZE(buffer) ? length : 0};
    std::vector<std::wstring> result;
    while (!rest.empty()) {
        const size_t end = rest.find(L';');
        result.emplace_back(rest.substr(0, end));
        rest.remove_prefix(end == std::wstring_view::npos ? rest.size() : end + 1);
    }
    const size_t taken = std::min(events_taken, result.size());
    events_taken = result.size();
    result.erase(result.begin(), result.begin() + static_cast<ptrdiff_t>(taken));
    return result;
}

void write_events(json& out, std::string_view name, const std::vector<std::wstring>& list) {
    out.key(name).begin_array();
    for (const std::wstring& event : list) {
        out.string(std::wstring_view{event});
    }
    out.end_array();
}

void write_module_path(json& out, const wchar_t* name) {
    HMODULE module = GetModuleHandleW(name);
    wchar_t path[MAX_PATH];
    const DWORD length = module != nullptr ? GetModuleFileNameW(module, path, MAX_PATH) : 0;
    if (length == 0 || length >= MAX_PATH) {
        out.null();
        return;
    }
    std::wstring_view full{path, length};
    const bool inside = full.size() > directory.size() &&
                        CompareStringOrdinal(full.data(), static_cast<int>(directory.size()), directory.data(),
                                             static_cast<int>(directory.size()), TRUE) == CSTR_EQUAL;
    out.string(inside ? full.substr(directory.size()) : full);
}

void write_module(json& out, const wchar_t* name) {
    out.key(utf8(name));
    write_module_path(out, name);
}

struct asset {
    std::wstring name;
    long long size = 0;
    unsigned long long hash = 0xcbf29ce484222325ull;
    DWORD error = 0;
};

void collect_assets(const std::wstring& relative, std::vector<asset>& assets) {
    WIN32_FIND_DATAW data;
    HANDLE find = FindFirstFileW((directory + relative + L"*").c_str(), &data);
    if (find == INVALID_HANDLE_VALUE) {
        assets.push_back({relative + L"*", 0, 0, GetLastError()});
        return;
    }
    do {
        const std::wstring name = data.cFileName;
        if (name == L"." || name == L"..") {
            continue;
        }
        if (data.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
            collect_assets(relative + name + L"\\", assets);
            continue;
        }
        asset item{relative + name};
        HANDLE file = CreateFileW((directory + item.name).c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr,
                                  OPEN_EXISTING, 0, nullptr);
        if (file == INVALID_HANDLE_VALUE) {
            item.error = GetLastError();
        } else {
            unsigned char buffer[4096];
            DWORD got = 0;
            while (ReadFile(file, buffer, sizeof buffer, &got, nullptr) && got > 0) {
                item.hash = sample::fnv1a64(buffer, got, item.hash);
                item.size += got;
            }
            CloseHandle(file);
        }
        assets.push_back(item);
    } while (FindNextFileW(find, &data));
    FindClose(find);
}

}  // namespace

int wmain(int argc, wchar_t** argv) {
    if (argc != 2) {
        fwprintf(stderr, L"usage: Viewer.exe <result.json>\n");
        return 2;
    }
    sample::record_event(L"Viewer", L"main");
    wchar_t buffer[MAX_PATH];
    directory.assign(buffer, exe_directory(buffer, MAX_PATH));

    const auto at_main = events();
    const int frame_id = engine_frame();
    const auto engine_call = events();
    const int effect = engine_apply_effect(5);
    const auto delay_load = events();

    std::vector<asset> assets;
    collect_assets(L"assets\\", assets);
    std::sort(assets.begin(), assets.end(), [](const asset& a, const asset& b) { return a.name < b.name; });

    json out;
    out.begin_object().key("sample").string("viewer");
    out.key("tls_callback").begin_object();
    out.key("ran").boolean(tls_ran).key("error").number(tls_error);
    out.key("marker").string(std::string_view{tls_marker, tls_marker_length});
    out.key("replaced_thread_attaches").number(replace_tls_callback());
    out.end_object();

    out.key("exports").begin_object();
    out.key("engine_frame").number(frame_id).key("engine_apply_effect").number(effect);
    out.end_object();

    out.key("modules").begin_object();
    for (const wchar_t* name : {L"engine.dll", L"base.dll", L"effects.dll", L"codec.dll"}) {
        write_module(out, name);
    }
    out.end_object();

    out.key("assets").begin_array();
    for (const asset& item : assets) {
        out.begin_object().key("name").string(std::wstring_view{item.name});
        out.key("size").number(item.size).key("fnv1a64").string(hex64(item.hash));
        out.key("error").number(item.error).end_object();
    }
    out.end_array();

    const auto before_plugin = events();
    out.key("plugin").begin_object();
    HMODULE codec = LoadLibraryW((directory + L"plugins\\codec.dll").c_str());
    out.key("load_error").number(codec == nullptr ? GetLastError() : 0);
    std::vector<std::wstring> plugin_load, plugin_free;
    if (codec != nullptr) {
        plugin_load = events();
        const auto decode = reinterpret_cast<codec_decode_fn>(GetProcAddress(codec, "codec_decode"));
        const auto next_id = reinterpret_cast<codec_next_base_id_fn>(GetProcAddress(codec, "codec_next_base_id"));
        codec_result decoded{};
        if (decode != nullptr) {
            decode((directory + L"assets\\palette.json").c_str(), &decoded);
        }
        out.key("decode").begin_object();
        out.key("error").number(decoded.error).key("size").number(decoded.size);
        out.key("fnv1a64").string(hex64(decoded.fnv1a64)).end_object();
        out.key("next_base_id").number(next_id != nullptr ? next_id() : -1);
        out.key("module");
        write_module_path(out, L"codec.dll");
        out.key("freed").boolean(FreeLibrary(codec) != FALSE);
        plugin_free = events();
    }
    out.end_object();

    out.key("events").begin_object();
    write_events(out, "at_main", at_main);
    write_events(out, "engine_call", engine_call);
    write_events(out, "delay_load", delay_load);
    write_events(out, "before_plugin", before_plugin);
    write_events(out, "plugin_load", plugin_load);
    write_events(out, "plugin_free", plugin_free);
    out.end_object();
    out.end_object();

    FILE* file = nullptr;
    if (_wfopen_s(&file, argv[1], L"wb") != 0 || file == nullptr) {
        fwprintf(stderr, L"cannot write %ls\n", argv[1]);
        return 1;
    }
    const std::string& text = out.text();
    const bool written = fwrite(text.data(), 1, text.size(), file) == text.size();
    return fclose(file) == 0 && written ? 0 : 1;
}
