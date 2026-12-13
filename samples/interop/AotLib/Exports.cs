using System.Runtime.InteropServices;

namespace Velamen.Samples.Interop;

static partial class Exports
{
    [UnmanagedCallersOnly(EntryPoint = "aot_next_id")]
    static int NextId() => calc_next_id();

    [LibraryImport("calc")]
    private static partial int calc_next_id();
}
