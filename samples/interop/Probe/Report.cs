using System.Runtime.InteropServices;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Velamen.Samples.Interop;

public static partial class Report
{
    static readonly string[] Modules =
    [
        "calc.dll", "Bridge.dll", "Ijwhost.dll", "vcruntime140.dll", "vcruntime140_1.dll", "msvcp140.dll",
        "AotLib.dll", "nethost.dll",
    ];

    public static string Greet(string name) => $"你好，{name}";

    [UnmanagedCallersOnly]
    public static int Launch(nint path, int nativeId, int aotId)
    {
        try
        {
            Write(Marshal.PtrToStringUni(path)!, new JsonObject
            {
                ["entry"] = "Launcher.exe",
                ["native_next_id"] = nativeId,
                ["aot_next_id"] = aotId,
                ["managed_next_id"] = calc_next_id(),
            });
            return 0;
        }
        catch (Exception error)
        {
            Console.Error.WriteLine(error);
            return 1;
        }
    }

    [LibraryImport("calc")]
    private static partial int calc_next_id();

    public static void Write(string path, JsonObject observations)
    {
        observations["runtime"] = RuntimeInformation.FrameworkDescription;
        var assemblies = new JsonObject();
        foreach (var assembly in AppDomain.CurrentDomain.GetAssemblies())
        {
            var name = assembly.GetName().Name;
            if (name is "Interop" or "Bridge" or "Probe")
            {
#pragma warning disable IL3000 // Empty for an assembly in a single-file bundle, which the result shows.
                assemblies[name] = Relative(assembly.Location);
#pragma warning restore IL3000
            }
        }
        observations["assemblies"] = assemblies;
        var modules = new JsonObject();
        foreach (var module in Modules)
        {
            modules[module] = ModulePath(module);
        }
        observations["modules"] = modules;
        observations["events"] = Environment.GetEnvironmentVariable("VELAMEN_SAMPLE_EVENTS");
        File.WriteAllText(path, observations.ToJsonString(new JsonSerializerOptions { WriteIndented = true }));
    }

    static unsafe string? ModulePath(string name)
    {
        var handle = GetModuleHandleW(name);
        if (handle == 0)
        {
            return null;
        }
        var buffer = stackalloc char[32768];
        var length = GetModuleFileNameW(handle, buffer, 32768);
        return Relative(new string(buffer, 0, (int)length));
    }

    /// <summary>Not <see cref="AppContext.BaseDirectory"/>, which is not the EXE's directory under Ijwhost.</summary>
    static readonly string Root = Path.GetDirectoryName(Environment.ProcessPath) + Path.DirectorySeparatorChar;

    static string Relative(string path) =>
        path.StartsWith(Root, StringComparison.OrdinalIgnoreCase) ? path[Root.Length..] : path;

    [LibraryImport("kernel32.dll", StringMarshalling = StringMarshalling.Utf16)]
    private static partial nint GetModuleHandleW(string name);

    [LibraryImport("kernel32.dll")]
    private static unsafe partial uint GetModuleFileNameW(nint module, char* buffer, uint capacity);
}
