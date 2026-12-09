using System.Reflection;
[assembly: AssemblyTitle("Sideys")]
[assembly: AssemblyProduct("Sideys")]
[assembly: AssemblyVersion(SideysVersion.FileVersion)]
[assembly: AssemblyFileVersion(SideysVersion.FileVersion)]
[assembly: AssemblyInformationalVersion(SideysVersion.Version)]

// Single source of truth for application and release versions.
internal static class SideysVersion
{
    internal const string Version = "1.0.0";
    internal const string FileVersion = Version + ".0";
    internal const string DisplayName = "Sideys " + Version;
}
