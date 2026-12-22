using System.Reflection;
using System.Runtime.InteropServices;
using WinArpExplorer.Core.Npcap;
using WinArpExplorer.Core.Storage;

namespace WinArpExplorer.Core;

/// <summary>
/// Registers a single <see cref="NativeLibrary.SetDllImportResolver"/> for the entire
/// <c>WinArpExplorer.Core</c> assembly. .NET only allows one resolver per assembly;
/// calling <c>SetDllImportResolver</c> separately from both <see cref="NpcapNative"/>
/// and <see cref="WinSqliteNative"/> throws <see cref="InvalidOperationException"/>
/// wrapped in a <see cref="TypeInitializationException"/> at runtime.
/// </summary>
internal static class CoreNativeLibraryResolver
{
    private static int _registered;

    public static void EnsureRegistered()
    {
        if (Interlocked.Exchange(ref _registered, 1) != 0)
            return;

        NativeLibrary.SetDllImportResolver(typeof(CoreNativeLibraryResolver).Assembly, Resolve);
    }

    private static IntPtr Resolve(string libraryName, Assembly assembly, DllImportSearchPath? searchPath)
    {
        if (string.Equals(libraryName, "wpcap.dll", StringComparison.OrdinalIgnoreCase))
        {
            return NpcapNative.ResolveWpcapHandle(out _, out _);
        }

        if (string.Equals(libraryName, "winsqlite3.dll", StringComparison.OrdinalIgnoreCase))
        {
            return WinSqliteNative.ResolveSqliteHandle(assembly, searchPath);
        }

        return IntPtr.Zero;
    }
}
