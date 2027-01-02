using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32.SafeHandles;
using ShellKrypt.Vault.Format;

namespace ShellKrypt.Vault.Storage;

internal sealed class VaultFileAccess : IDisposable
{
    private const string NativeLibraryName = "shellkrypt_vfs";
    private static readonly HashSet<FileIdentity> OpenFiles = [];
    private static readonly Encoding PathEncoding = new UTF8Encoding(false, true);
    private readonly SafeFileHandle _directory;
    private readonly string _name;

    internal string Path { get; }

    internal VaultFileAccess(string path)
    {
        if (!OperatingSystem.IsLinux() && !OperatingSystem.IsAndroid())
        {
            throw new PlatformNotSupportedException("Vault file access is available on Linux and Android.");
        }

        ArgumentException.ThrowIfNullOrWhiteSpace(path);
        string fullPath = System.IO.Path.GetFullPath(path);
        _name = System.IO.Path.GetFileName(fullPath);
        ArgumentException.ThrowIfNullOrWhiteSpace(_name, nameof(path));

        byte[] resolved = new byte[4096];
        CheckResult(LockDirectory(System.IO.Path.GetDirectoryName(fullPath)!, resolved, resolved.Length, out int fd),
            fullPath, directory: true);
        _directory = new SafeFileHandle((nint)fd, ownsHandle: true);
        try
        {
            Path = System.IO.Path.Combine(PathEncoding.GetString(resolved.AsSpan(0, Array.IndexOf(resolved, (byte)0))), _name);
        }
        catch
        {
            _directory.Dispose();
            throw;
        }
    }

    internal FileLease LockFile()
    {
        CheckResult(IdentifyFile(_directory, _name, out int fd, out ulong device, out ulong inode), Path);
        using var identifiedFile = new SafeFileHandle((nint)fd, ownsHandle: true);
        var identity = new FileIdentity(device, inode);
        lock (OpenFiles)
        {
            if (!OpenFiles.Add(identity))
            {
                throw new IOException("The vault is already in use.");
            }
        }

        try
        {
            CheckResult(LockIdentifiedFile(identifiedFile, out int leaseFd), Path);
            return new FileLease(new SafeFileHandle((nint)leaseFd, ownsHandle: true), identity);
        }
        catch
        {
            lock (OpenFiles)
            {
                OpenFiles.Remove(identity);
            }

            throw;
        }
    }

    internal void VerifyPath(FileLease file)
        => CheckResult(ValidateFile(_directory, _name, file.Identity.Device, file.Identity.Inode), Path);

    public void Dispose() => _directory.Dispose();

    private static void CheckResult(int result, string path, bool directory = false)
    {
        if (result == 0)
        {
            return;
        }

        throw result switch
        {
            -1 => new NotSupportedException("The vault must be on a supported local filesystem."),
            -2 => new NotSupportedException("Vault files must be regular files without symbolic or hard links."),
            -3 => new IOException("The vault file changed during the operation."),
            2 when directory => new DirectoryNotFoundException($"The vault directory was not found: {path}"),
            2 => new FileNotFoundException("The vault file was not found.", path),
            11 => new IOException(directory ? "Another vault file operation is in progress." : "The vault is already in use."),
            13 or 1 => new UnauthorizedAccessException($"Cannot access the vault path: {path}"),
            _ => new IOException($"Could not secure access to the vault path (system error {result}): {path}")
        };
    }

    internal readonly record struct FileIdentity(ulong Device, ulong Inode);

    internal sealed class FileLease(SafeFileHandle handle, FileIdentity identity) : IDisposable
    {
        private SafeFileHandle? _handle = handle;

        internal FileIdentity Identity { get; } = identity;
        internal SafeFileHandle Handle => _handle ?? throw new ObjectDisposedException(nameof(FileLease));

        internal byte[] ReadMetadata()
        {
            byte[] header = new byte[VaultHeaderFormat.HeaderSize];
            int offset = 0;
            while (offset < header.Length)
            {
                int read = RandomAccess.Read(Handle, header.AsSpan(offset), offset);
                if (read == 0)
                {
                    throw new EndOfStreamException("The vault header is incomplete.");
                }

                offset += read;
            }

            return VaultHeaderFormat.ReadMetadata(header).ToArray();
        }

        public void Dispose()
        {
            SafeFileHandle? owned = Interlocked.Exchange(ref _handle, null);
            if (owned is null)
            {
                return;
            }

            // Keep the inode reserved until this descriptor closes, since close can clear SQLite locks.
            lock (OpenFiles)
            {
                owned.Dispose();
                OpenFiles.Remove(Identity);
            }
        }
    }

    [DllImport(NativeLibraryName, EntryPoint = "shellkrypt_lock_vault_directory", CallingConvention = CallingConvention.Cdecl)]
    private static extern int LockDirectory([MarshalAs(UnmanagedType.LPUTF8Str)] string path,
        [Out] byte[] resolved, int capacity, out int handle);

    [DllImport(NativeLibraryName, EntryPoint = "shellkrypt_identify_vault_file", CallingConvention = CallingConvention.Cdecl)]
    private static extern int IdentifyFile(SafeFileHandle directory, [MarshalAs(UnmanagedType.LPUTF8Str)] string name,
        out int handle, out ulong device, out ulong inode);

    [DllImport(NativeLibraryName, EntryPoint = "shellkrypt_lock_identified_vault", CallingConvention = CallingConvention.Cdecl)]
    private static extern int LockIdentifiedFile(SafeFileHandle identity, out int handle);

    [DllImport(NativeLibraryName, EntryPoint = "shellkrypt_validate_vault_file", CallingConvention = CallingConvention.Cdecl)]
    private static extern int ValidateFile(SafeFileHandle directory, [MarshalAs(UnmanagedType.LPUTF8Str)] string name,
        ulong device, ulong inode);
}
