using System.Text;
using System.Text.Json.Nodes;
using static Velamen.Samples.Driver.Native;

namespace Velamen.Samples.Driver;

internal static unsafe class ModuleChecks
{
    private const string Plugin = "plugin.dll";
    private const string Core = "plugin_core.dll";
    private const uint StringId = 101;
    private const nint BlobId = 201;
    private const nint PluginOrdinalOnly = 5;
    private const nint CoreOrdinalOnly = 2;

    public static JsonObject Run(string root)
    {
        var pluginPath = Path.Combine(root, Plugin);
        var result = new JsonObject
        {
            ["events_before_plugin"] = Events.Take(),
            ["data_files"] = DataFiles(pluginPath),
        };

        // Started before the plugin is loaded: implicit TLS must also work on threads that
        // already existed when the DLL arrived.
        using var earlyThread = new EarlyThread();

        var plugin = LoadLibrary(pluginPath);
        result["load"] = new JsonObject { ["loaded"] = plugin != 0, ["error"] = plugin != 0 ? 0 : Error, ["events"] = Events.Take() };
        if (plugin == 0)
            return result;

        var roundtrip = (delegate* unmanaged<int, int>)GetProcAddress(plugin, "plugin_tls_roundtrip");
        result["identity"] = Identity(root, pluginPath, plugin);
        result["exports"] = Exports(plugin);
        result["resources"] = Resources(plugin);
        result["tls"] = new JsonObject
        {
            ["threads_passed"] = ((delegate* unmanaged<int, int>)GetProcAddress(plugin, "plugin_tls_test"))(8),
            ["threads_started"] = 8,
            ["main_thread_initial"] = roundtrip(42),
            ["main_thread_stored"] = roundtrip(43),
            ["early_thread_initial"] = earlyThread.Run(roundtrip, 99),
        };
        var exceptions = ((delegate* unmanaged<int>)GetProcAddress(plugin, "plugin_exception_test"))();
        result["exceptions"] = new JsonObject
        {
            ["cpp_thrown_in_core_caught_in_plugin"] = (exceptions & 1) != 0,
            ["cpp_unwinds_through_core"] = (exceptions & 2) != 0,
            ["seh_raised_in_core_caught_in_plugin"] = (exceptions & 4) != 0,
        };
        result["events_after_calls"] = Events.Take();
        result["lifetime"] = Lifetime(pluginPath, plugin);
        result["search"] = Search(root, pluginPath);
        result["pin"] = Pin(pluginPath);
        return result;
    }

    private static string? Relative(string root, nint module) => ModuleFileName(module) is { } path ? Path.GetRelativePath(root, path) : null;

    private static JsonObject DataFiles(string pluginPath)
    {
        (string Name, uint Flags)[] modes =
        [
            ("datafile", LoadLibraryAsDatafile),
            ("datafile_exclusive", LoadLibraryAsDatafileExclusive),
            ("image_resource", LoadLibraryAsImageResource),
            ("image_resource_datafile", LoadLibraryAsImageResource | LoadLibraryAsDatafile),
        ];
        var result = new JsonObject();
        foreach (var (name, flags) in modes)
        {
            var module = LoadLibraryEx(pluginPath, 0, flags);
            if (module == 0)
            {
                result[name] = new JsonObject { ["loaded"] = false, ["error"] = Error };
                continue;
            }

            var entry = ReadResources(module);
            entry["loaded"] = true;
            entry["visible_to_get_module_handle"] = GetModuleHandle(Plugin) != 0;
            entry["freed"] = FreeLibrary(module);
            entry["events"] = Events.Take();
            result[name] = entry;
        }

        return result;
    }

    private static JsonObject ReadResources(nint module)
    {
        var result = new JsonObject();
        var info = FindResource(module, BlobId, RtRcData);
        if (info == 0)
        {
            result["rcdata_error"] = Error;
        }
        else
        {
            var size = SizeofResource(module, info);
            var bytes = LockResource(LoadResource(module, info));
            result["rcdata"] = bytes is null ? null : Encoding.UTF8.GetString(bytes, (int)size);
        }

        var buffer = stackalloc char[256];
        var length = LoadString(module, StringId, buffer, 256);
        result["string"] = length > 0 ? new string(buffer, 0, length) : null;
        return result;
    }

    private static JsonObject Identity(string root, string pluginPath, nint plugin)
    {
        var core = GetModuleHandle(Core);
        return new JsonObject
        {
            ["handle_by_name"] = GetModuleHandle(Plugin) == plugin,
            ["handle_by_upper_case_name"] = GetModuleHandle("PLUGIN.DLL") == plugin,
            ["handle_by_name_without_extension"] = GetModuleHandle("plugin") == plugin,
            ["handle_by_full_path"] = GetModuleHandle(pluginPath) == plugin,
            ["core_loaded"] = core != 0,
            ["plugin_file"] = Relative(root, plugin),
            ["core_file"] = core != 0 ? Relative(root, core) : null,
        };
    }

    private static JsonObject Exports(nint plugin)
    {
        var core = GetModuleHandle(Core);
        var version = GetProcAddress(plugin, "plugin_version");
        var sum = (delegate* unmanaged<int, int, int>)GetProcAddress(plugin, "plugin_sum");
        var ordinalOnly = GetProcAddressByOrdinal(plugin, PluginOrdinalOnly);
        var pluginNextId = (delegate* unmanaged<int>)GetProcAddress(plugin, "plugin_next_core_id");
        var coreNextId = (delegate* unmanaged<int>)GetProcAddress(core, "core_next_id");
        var coreOrdinal = GetProcAddressByOrdinal(core, CoreOrdinalOnly);
        var unnamed = GetProcAddress(plugin, "plugin_ordinal_only");
        var unnamedError = Error;
        var missingName = GetProcAddress(plugin, "plugin_missing");
        var missingNameError = Error;
        var missingOrdinal = GetProcAddressByOrdinal(plugin, 99);
        var missingOrdinalError = Error;
        return new JsonObject
        {
            ["version_by_name"] = ((delegate* unmanaged<int>)version)(),
            ["version_name_and_ordinal_agree"] = version == GetProcAddressByOrdinal(plugin, 1),
            ["sum_2_3"] = sum(2, 3),
            ["plugin_ordinal_only"] = ordinalOnly != 0 ? ((delegate* unmanaged<int>)ordinalOnly)() : null,
            ["plugin_ordinal_only_by_name"] = new JsonObject { ["found"] = unnamed != 0, ["error"] = unnamedError },
            ["core_ordinal_only"] = coreOrdinal != 0 ? ((delegate* unmanaged<int>)coreOrdinal)() : null,
            ["missing_name"] = new JsonObject { ["found"] = missingName != 0, ["error"] = missingNameError },
            ["missing_ordinal"] = new JsonObject { ["found"] = missingOrdinal != 0, ["error"] = missingOrdinalError },
            ["shared_core_ids"] = new JsonArray(pluginNextId(), coreNextId(), pluginNextId()),
        };
    }

    private static JsonObject Resources(nint plugin)
    {
        var result = ReadResources(plugin);
        var buffer = stackalloc char[256];
        var length = ((delegate* unmanaged<int, char*, int, int>)GetProcAddress(plugin, "plugin_load_string"))((int)StringId, buffer, 256);
        result["string_loaded_by_plugin"] = length > 0 ? new string(buffer, 0, length) : null;
        return result;
    }

    private static JsonObject Lifetime(string pluginPath, nint plugin)
    {
        var second = LoadLibrary(pluginPath);
        var result = new JsonObject { ["second_load_same_handle"] = second == plugin, ["events_after_second_load"] = Events.Take() };
        result["first_free"] = FreeLibrary(plugin);
        result["loaded_after_first_free"] = GetModuleHandle(Plugin) != 0;
        result["events_after_first_free"] = Events.Take();
        result["second_free"] = FreeLibrary(plugin);
        result["loaded_after_second_free"] = GetModuleHandle(Plugin) != 0;
        result["core_loaded_after_second_free"] = GetModuleHandle(Core) != 0;
        result["events_after_second_free"] = Events.Take();

        var reloaded = LoadLibrary(pluginPath);
        result["reloaded"] = reloaded != 0;
        result["events_after_reload"] = Events.Take();
        if (reloaded != 0)
        {
            result["core_id_after_reload"] = ((delegate* unmanaged<int>)GetProcAddress(reloaded, "plugin_next_core_id"))();
            result["final_free"] = FreeLibrary(reloaded);
            result["events_after_final_free"] = Events.Take();
        }

        return result;
    }

    private static JsonObject Search(string root, string pluginPath)
    {
        return new JsonObject
        {
            ["no_extension"] = Load("plugin_core", 0, root),
            ["trailing_dot"] = Load("plugin_core.", 0, root),
            ["missing_name"] = Load("velamen_missing_module", 0, root),
            ["missing_full_path"] = Load(Path.Combine(root, "velamen_missing_module.dll"), 0, root),
            ["flags_zero_bare_name"] = Load(Plugin, 0, root),
            ["altered_search_path"] = Load(pluginPath, LoadWithAlteredSearchPath, root),
            ["search_application_dir"] = Load(Plugin, LoadLibrarySearchApplicationDir, root),
            ["search_default_dirs"] = Load(Plugin, LoadLibrarySearchDefaultDirs, root),
            ["search_system32_only"] = Load(Plugin, LoadLibrarySearchSystem32, root),
        };

        static JsonObject Load(string name, uint flags, string root)
        {
            var module = LoadLibraryEx(name, 0, flags);
            if (module == 0)
                return new JsonObject { ["loaded"] = false, ["error"] = Error, ["events"] = Events.Take() };

            var entry = new JsonObject { ["loaded"] = true, ["file"] = Relative(root, module), ["events"] = Events.Take() };
            entry["freed"] = FreeLibrary(module);
            entry["events_after_free"] = Events.Take();
            return entry;
        }
    }

    // Last on purpose: a pinned module stays loaded until the process exits.
    private static JsonObject Pin(string pluginPath)
    {
        var module = LoadLibrary(pluginPath);
        var result = new JsonObject { ["loaded"] = module != 0, ["events_after_load"] = Events.Take() };
        if (module == 0)
            return result;

        result["pinned"] = GetModuleHandleEx(GetModuleHandleExFlagPin, Plugin, out var pinned) && pinned == module;
        result["freed"] = FreeLibrary(module);
        result["loaded_after_free"] = GetModuleHandle(Plugin) == module;
        result["events_after_free"] = Events.Take();
        return result;
    }

    private sealed class EarlyThread : IDisposable
    {
        private readonly ManualResetEventSlim _go = new();
        private readonly Thread _thread;
        private delegate* unmanaged<int, int> _function;
        private int _argument;
        private int _result;

        public EarlyThread()
        {
            _thread = new Thread(() =>
            {
                _go.Wait();
                if (_function != null)
                    _result = _function(_argument);
            });
            _thread.Start();
        }

        public int Run(delegate* unmanaged<int, int> function, int argument)
        {
            _function = function;
            _argument = argument;
            _go.Set();
            _thread.Join();
            return _result;
        }

        public void Dispose()
        {
            _go.Set();
            _thread.Join();
            _go.Dispose();
        }
    }
}
