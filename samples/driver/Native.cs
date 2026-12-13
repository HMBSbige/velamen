using System.Runtime.InteropServices;

namespace Velamen.Samples.Driver;

internal static unsafe partial class Native
{
    public const uint LoadLibraryAsDatafile = 0x2;
    public const uint LoadWithAlteredSearchPath = 0x8;
    public const uint LoadLibraryAsImageResource = 0x20;
    public const uint LoadLibraryAsDatafileExclusive = 0x40;
    public const uint LoadLibrarySearchApplicationDir = 0x200;
    public const uint LoadLibrarySearchSystem32 = 0x800;
    public const uint LoadLibrarySearchDefaultDirs = 0x1000;
    public const uint GetModuleHandleExFlagPin = 0x1;
    public const nint RtRcData = 10;

    [LibraryImport("kernel32.dll")]
    public static partial uint GetACP();

    [LibraryImport("kernel32.dll", EntryPoint = "LoadLibraryW", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
    public static partial nint LoadLibrary(string name);

    [LibraryImport("kernel32.dll", EntryPoint = "LoadLibraryExW", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
    public static partial nint LoadLibraryEx(string name, nint reserved, uint flags);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static partial bool FreeLibrary(nint module);

    [LibraryImport("kernel32.dll", EntryPoint = "GetModuleHandleW", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
    public static partial nint GetModuleHandle(string name);

    [LibraryImport("kernel32.dll", EntryPoint = "GetModuleHandleExW", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static partial bool GetModuleHandleEx(uint flags, string name, out nint module);

    [LibraryImport("kernel32.dll", EntryPoint = "GetModuleFileNameW", SetLastError = true)]
    public static partial uint GetModuleFileName(nint module, char* buffer, uint capacity);

    [LibraryImport("kernel32.dll", SetLastError = true, StringMarshalling = StringMarshalling.Utf8)]
    public static partial nint GetProcAddress(nint module, string name);

    [LibraryImport("kernel32.dll", EntryPoint = "GetProcAddress", SetLastError = true)]
    public static partial nint GetProcAddressByOrdinal(nint module, nint ordinal);

    [LibraryImport("kernel32.dll", EntryPoint = "FindResourceW", SetLastError = true)]
    public static partial nint FindResource(nint module, nint name, nint type);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    public static partial nint LoadResource(nint module, nint resource);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    public static partial uint SizeofResource(nint module, nint resource);

    [LibraryImport("kernel32.dll")]
    public static partial byte* LockResource(nint data);

    [LibraryImport("user32.dll", EntryPoint = "LoadStringW", SetLastError = true)]
    public static partial int LoadString(nint module, uint id, char* buffer, int capacity);

    public static int Error => Marshal.GetLastPInvokeError();

    public static string? ModuleFileName(nint module)
    {
        var buffer = stackalloc char[32768];
        var length = GetModuleFileName(module, buffer, 32768);
        return length is > 0 and < 32768 ? new string(buffer, 0, (int)length) : null;
    }
}
