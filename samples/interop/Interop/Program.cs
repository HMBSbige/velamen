using System.Runtime.InteropServices;
using System.Text.Json.Nodes;
using Velamen.Samples.Interop;

if (args is not [var resultPath])
{
    Console.Error.WriteLine("usage: Interop <result.json>");
    return 2;
}
// The P/Invoke and the import of Bridge.dll must share one calc.dll.
var observations = new JsonObject
{
    ["entry"] = "Interop.exe",
    ["pinvoke_next_id"] = Native.calc_next_id(),
    ["bridge"] = Bridge.Observe(),
};
try
{
    Report.Write(resultPath, observations);
    return 0;
}
catch (IOException error)
{
    Console.Error.WriteLine(error.Message);
    return 1;
}

static partial class Native
{
    [LibraryImport("calc")]
    internal static partial int calc_next_id();
}
