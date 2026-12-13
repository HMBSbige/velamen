using Avalonia;

namespace Velamen.Samples.AvaloniaProbe;

internal static class Program
{
    [STAThread]
    public static int Main(string[] args)
    {
        if (args is not [var resultPath])
            return 2;

        Probe.Start(resultPath);
        BuildAvaloniaApp().StartWithClassicDesktopLifetime(args);
        return Environment.ExitCode;
    }

    public static AppBuilder BuildAvaloniaApp() => AppBuilder.Configure<App>().UsePlatformDetect().WithInterFont().LogToTrace();
}
