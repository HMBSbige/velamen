using System.Diagnostics;
using System.Reflection;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Json.Nodes;
using Avalonia;
using Avalonia.Controls.ApplicationLifetimes;

namespace Velamen.Samples.AvaloniaProbe;

internal static partial class Probe
{
    private static readonly string[] s_nativeLibraries = ["libSkiaSharp.dll", "libHarfBuzzSharp.dll", "av_libglesv2.dll"];
    private static readonly string[] s_runtimeModules = ["hostfxr.dll", "hostpolicy.dll", "coreclr.dll"];
    private static readonly TimeSpan s_timeout = TimeSpan.FromSeconds(60);

    private static string s_resultPath = "";
    private static Timer? s_watchdog;

    public static void Start(string resultPath)
    {
        s_resultPath = Path.GetFullPath(resultPath);
        s_watchdog = new Timer(_ =>
        {
            Write(new JsonObject { ["error"] = $"no frame rendered within {s_timeout.TotalSeconds} s" });
            Environment.Exit(3);
        }, null, s_timeout, Timeout.InfiniteTimeSpan);
    }

    public static void Finish(Renderer renderer)
    {
        s_watchdog?.Dispose();
        var exitCode = 0;
        try
        {
            Write(Collect(renderer));
        }
        catch (Exception exception)
        {
            Write(new JsonObject { ["error"] = exception.ToString() });
            exitCode = 1;
        }

        if (Application.Current?.ApplicationLifetime is IClassicDesktopStyleApplicationLifetime desktop)
            desktop.Shutdown(exitCode);
    }

    private static JsonObject Collect(Renderer renderer)
    {
        var root = Path.GetDirectoryName(Environment.ProcessPath) ?? throw new InvalidOperationException("No process path.");
        var modules = new JsonObject();
        foreach (var name in s_nativeLibraries)
            modules[name] = Module(root, name, withVersion: false);
        var runtimeModules = new JsonObject();
        foreach (var name in s_runtimeModules)
            runtimeModules[name] = Module(root, name, withVersion: true);

        return new JsonObject
        {
            ["sample"] = "avalonia",
            ["runtime"] = new JsonObject
            {
                ["framework"] = RuntimeInformation.FrameworkDescription,
                ["architecture"] = RuntimeInformation.ProcessArchitecture.ToString(),
                ["dynamic_code"] = RuntimeFeature.IsDynamicCodeSupported,
                ["avalonia"] = typeof(Application).Assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion,
                ["modules"] = runtimeModules,
            },
            ["renderer"] = new JsonObject { ["skia"] = renderer.Skia, ["gpu"] = renderer.Gpu },
            ["base_directory"] = Location(root, AppContext.BaseDirectory, directory: true),
            ["config"] = Config(Path.Combine(root, "appsettings.json")),
            ["data"] = Data(Path.Combine(root, "data")),
            ["native_libraries"] = modules,
        };
    }

    // Files the single-file host extracted are reported relative to its extraction directory,
    // <DOTNET_BUNDLE_EXTRACT_BASE_DIR, else %TEMP%\.net>\<app>\<bundle id> (a relative base
    // resolves against the current directory), so results do not depend on that location.
    private static JsonObject Location(string root, string path, bool directory = false)
    {
        var full = Path.TrimEndingDirectorySeparator(Path.GetFullPath(path));
        var relative = Below(root, full);
        var extractBase = Environment.GetEnvironmentVariable("DOTNET_BUNDLE_EXTRACT_BASE_DIR") is { Length: > 0 } configured ? Path.GetFullPath(configured) : Path.Combine(Path.GetTempPath(), ".net");
        var appDirectory = Path.Combine(extractBase, Path.GetFileNameWithoutExtension(Environment.ProcessPath) ?? "");
        // A configured cache can be inside the deployment, or the deployment inside the cache.
        if ((relative is null || Below(root, appDirectory) is not null) && Below(appDirectory, full) is { } extracted and not ".")
        {
            var split = extracted.IndexOf(Path.DirectorySeparatorChar);
            if (split >= 0 || directory)
                return new JsonObject { ["relative_to"] = "extraction_directory", ["bundle_id"] = split < 0 ? extracted : extracted[..split], ["path"] = split < 0 ? "." : extracted[(split + 1)..] };
        }

        return new JsonObject { ["relative_to"] = relative is null ? null : "deployment_root", ["path"] = relative ?? full };

        static string? Below(string directory, string path) => Path.GetRelativePath(directory, path) is var relative && relative != ".." && !relative.StartsWith(".." + Path.DirectorySeparatorChar, StringComparison.Ordinal) && !Path.IsPathRooted(relative) ? relative : null;
    }

    private static JsonObject Config(string path)
    {
        var exists = File.Exists(path);
        var text = File.ReadAllText(path);
        using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
        var length = stream.Length;
        var tail = new byte[Math.Min(16, (int)length)];
        stream.Seek(-tail.Length, SeekOrigin.End);
        stream.ReadExactly(tail);
        using var document = JsonDocument.Parse(text);
        return new JsonObject
        {
            ["exists"] = exists,
            ["text"] = text,
            ["stream_length"] = length,
            ["stream_tail"] = Convert.ToHexStringLower(tail),
            ["greeting"] = document.RootElement.GetProperty("Greeting").GetString(),
        };
    }

    private static JsonObject Data(string path)
    {
        return new JsonObject
        {
            ["files"] = Sorted(Directory.EnumerateFiles(path, "*", SearchOption.AllDirectories).Select(p => Path.GetRelativePath(path, p))),
            ["directories"] = Sorted(Directory.EnumerateDirectories(path, "*", SearchOption.AllDirectories).Select(p => Path.GetRelativePath(path, p))),
            ["file_sizes"] = Sorted(new DirectoryInfo(path).EnumerateFiles("*", SearchOption.AllDirectories).Select(f => $"{Path.GetRelativePath(path, f.FullName)}:{f.Length}")),
        };

        static JsonArray Sorted(IEnumerable<string> names) => [.. names.Order(StringComparer.Ordinal).Select(n => (JsonNode)n)];
    }

    // A module that is not loaded has no version, rather than one guessed from installed versions.
    private static JsonObject Module(string root, string name, bool withVersion)
    {
        var handle = GetModuleHandleW(name);
        if (handle == 0)
            return new JsonObject { ["loaded"] = false };

        var path = ModuleFileName(handle);
        var module = new JsonObject { ["loaded"] = true, ["location"] = path is null ? null : Location(root, path) };
        if (withVersion)
            module["product_version"] = path is null ? null : FileVersionInfo.GetVersionInfo(path).ProductVersion;
        return module;
    }

    private static unsafe string? ModuleFileName(nint module)
    {
        var buffer = stackalloc char[32768];
        var length = GetModuleFileNameW(module, buffer, 32768);
        return length is > 0 and < 32768 ? new string(buffer, 0, (int)length) : null;
    }

    private static void Write(JsonObject result)
    {
        var options = new JsonSerializerOptions { WriteIndented = true, Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping };
        File.WriteAllText(s_resultPath, result.ToJsonString(options));
    }

    [LibraryImport("kernel32.dll", StringMarshalling = StringMarshalling.Utf16)]
    private static partial nint GetModuleHandleW(string name);

    [LibraryImport("kernel32.dll")]
    private static unsafe partial uint GetModuleFileNameW(nint module, char* buffer, uint capacity);
}
