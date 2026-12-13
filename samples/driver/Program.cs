using System.Runtime.InteropServices;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Json.Nodes;
using Velamen.Samples.Driver;

if (args is not [var resultPath])
{
    Console.Error.WriteLine("usage: Driver.exe <result.json>");
    return 2;
}

var root = Path.GetDirectoryName(Environment.ProcessPath) ?? throw new InvalidOperationException("No process path.");
var result = new JsonObject
{
    ["sample"] = "driver",
    ["runtime"] = RuntimeInformation.FrameworkDescription,
    ["architecture"] = RuntimeInformation.ProcessArchitecture.ToString(),
    ["ansi_code_page"] = Native.GetACP(),
    ["initial_events"] = Events.Take(),
    ["modules"] = Section.Run(() => ModuleChecks.Run(root)),
};

var options = new JsonSerializerOptions { WriteIndented = true, Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping };
File.WriteAllText(resultPath, result.ToJsonString(options));
return 0;
