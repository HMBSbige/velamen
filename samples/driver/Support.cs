using System.Text.Json.Nodes;

namespace Velamen.Samples.Driver;

internal static class Section
{
    public static JsonNode Run(Func<JsonNode> checks)
    {
        try
        {
            return checks();
        }
        catch (Exception exception)
        {
            return new JsonObject { ["exception"] = exception.ToString() };
        }
    }
}

internal static class Events
{
    private static int s_consumed;

    /// <summary>Events recorded since the previous call.</summary>
    public static JsonArray Take()
    {
        var all = (Environment.GetEnvironmentVariable("VELAMEN_SAMPLE_EVENTS") ?? "").Split(';', StringSplitOptions.RemoveEmptyEntries);
        var fresh = new JsonArray();
        foreach (var name in all.AsSpan(Math.Min(s_consumed, all.Length)))
            fresh.Add((JsonNode)name);
        s_consumed = all.Length;
        return fresh;
    }
}
