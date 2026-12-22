using System.Runtime.InteropServices;

// Without this the runtime falls back to the operating system's own search when the bundled library
// is missing, which on Windows includes the current directory and PATH (CWE-427).
[assembly: DefaultDllImportSearchPaths(
    DllImportSearchPath.AssemblyDirectory | DllImportSearchPath.SafeDirectories)]
