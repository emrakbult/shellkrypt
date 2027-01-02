using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using ShellKrypt.Vault.Storage;
using SQLitePCL;
using Xunit;

namespace ShellKrypt.Tests.Vault.Storage;

public sealed class VaultSessionTests : IDisposable
{
    private static readonly TimeSpan ProcessTimeout = TimeSpan.FromSeconds(15);
    private readonly DirectoryInfo _directory = Directory.CreateTempSubdirectory("ShellKrypt.SessionTests-");

    [Fact]
    public async Task PublicMetadataAndRejectedOpenPreserveTheRealSqliteWriteLock()
    {
        string path = CreateVault();
        using VaultSession session = VaultFile.Open(path, VaultTestProgram.Password);
        byte[] sqlCipherKey = VaultTestProgram.DeriveTestDatabaseKey(session.PublicMetadata);
        using Process child = StartChild("--vault-probe-sqlite", path);
        CancellationToken cancellation = TestContext.Current.CancellationToken;
        try
        {
            await child.StandardInput.WriteLineAsync(Convert.ToHexString(sqlCipherKey).AsMemory(), cancellation);
            Assert.Equal(raw.SQLITE_OK, session.Use(db => raw.sqlite3_exec(db, "BEGIN IMMEDIATE;")));
            try
            {
                Assert.Equal(raw.SQLITE_BUSY, await ProbeSqliteWriteAsync(child, cancellation));
                Assert.Equal("Session test", session.PublicMetadata.Name);
                Assert.Throws<IOException>(() => VaultFile.ReadPublicMetadata(path));
                Assert.Throws<IOException>(() => VaultFile.Open(path, VaultTestProgram.Password));
                Assert.Equal(raw.SQLITE_BUSY, await ProbeSqliteWriteAsync(child, cancellation));
            }
            finally
            {
                Assert.Equal(raw.SQLITE_OK, session.Use(db => raw.sqlite3_exec(db, "ROLLBACK;")));
            }

            session.Dispose();
            Assert.Equal(raw.SQLITE_OK, await ProbeSqliteWriteAsync(child, cancellation));
            child.StandardInput.Close();
            await child.WaitForExitAsync(cancellation).WaitAsync(ProcessTimeout, cancellation);
            Assert.True(child.ExitCode == 0, await child.StandardError.ReadToEndAsync(cancellation));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(sqlCipherKey);
            await TerminateChildAsync(child);
        }

        using VaultSession reopened = VaultFile.Open(path, VaultTestProgram.Password);
        Assert.Equal("Session test", reopened.PublicMetadata.Name);
    }

    [Fact]
    public async Task ConcurrentOpensAllowOnlyOneSession()
    {
        string path = CreateVault();
        var start = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        CancellationToken cancellation = TestContext.Current.CancellationToken;
        Task<VaultSession?>[] attempts = Enumerable.Range(0, 4).Select(_ => Task.Run(async () =>
        {
            await start.Task;
            try
            {
                return VaultFile.Open(path, VaultTestProgram.Password);
            }
            catch (IOException)
            {
                return null;
            }
        }, cancellation)).ToArray();
        start.SetResult();
        VaultSession?[] sessions = await Task.WhenAll(attempts);
        try
        {
            Assert.Single(sessions.OfType<VaultSession>());
        }
        finally
        {
            foreach (VaultSession? session in sessions)
            {
                session?.Dispose();
            }
        }
    }

    [Fact]
    public void EquivalentPathsStayLockedAndFileLinksAreRejected()
    {
        string path = CreateVault();
        string relativePath = Path.GetRelativePath(Directory.GetCurrentDirectory(), path);
        string linkedDirectory = Path.Combine(_directory.FullName, "linked-directory");
        Directory.CreateSymbolicLink(linkedDirectory, _directory.FullName);
        string directoryAlias = Path.Combine(linkedDirectory, Path.GetFileName(path));
        string symlink = Path.Combine(_directory.FullName, "symbolic.skvault");
        string hardlink = Path.Combine(_directory.FullName, "hard.skvault");
        File.CreateSymbolicLink(symlink, path);

        using (VaultSession session = VaultFile.Open(relativePath, VaultTestProgram.Password))
        {
            Assert.Throws<IOException>(() => VaultFile.Open(directoryAlias, VaultTestProgram.Password));
            Assert.Throws<NotSupportedException>(() => VaultFile.ReadPublicMetadata(symlink));
            Assert.Equal(0, CreateHardLink(path, hardlink));
            Assert.Throws<NotSupportedException>(() => VaultFile.Open(hardlink, VaultTestProgram.Password));
        }

        Assert.Throws<NotSupportedException>(() => VaultFile.Open(path, VaultTestProgram.Password));
        File.Delete(hardlink);
        using VaultSession reopened = VaultFile.Open(directoryAlias, VaultTestProgram.Password);
        Assert.Equal("Session test", reopened.PublicMetadata.Name);
    }

    [Fact]
    public void ActiveSessionBlocksDeleteAndPasswordChangeWithoutChangingTheFile()
    {
        string path = CreateVault();
        byte[] original = File.ReadAllBytes(path);
        byte[] newPassword = "Synthetic replacement password"u8.ToArray();
        using (VaultSession session = VaultFile.Open(path, VaultTestProgram.Password))
        {
            Assert.Throws<IOException>(() => VaultFile.Delete(path));
            Assert.Throws<IOException>(() => VaultFile.ChangePassword(path, VaultTestProgram.Password, newPassword));
            Assert.Empty(new VaultLoginStore(session).List());
        }

        Assert.Equal(original, File.ReadAllBytes(path));
        VaultFile.ChangePassword(path, VaultTestProgram.Password, newPassword);
        using (VaultSession reopened = VaultFile.Open(path, newPassword))
        {
            Assert.Equal("Session test", reopened.PublicMetadata.Name);
        }
        VaultFile.Delete(path);
        Assert.False(File.Exists(path));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task AnOpenRacingAFileChangeCannotWinAlongsideIt(bool changePassword)
    {
        string path = CreateVault();
        byte[] newPassword = "Synthetic replacement password"u8.ToArray();
        byte[] original = File.ReadAllBytes(path);
        var start = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        CancellationToken cancellation = TestContext.Current.CancellationToken;
        Task<VaultSession?> open = Task.Run(async () =>
        {
            await start.Task;
            try
            {
                return VaultFile.Open(path, VaultTestProgram.Password);
            }
            catch (Exception exception) when (exception is IOException or CryptographicException)
            {
                return null;
            }
        }, cancellation);
        Task<bool> change = Task.Run(async () =>
        {
            await start.Task;
            try
            {
                if (changePassword)
                {
                    VaultFile.ChangePassword(path, VaultTestProgram.Password, newPassword);
                }
                else
                {
                    VaultFile.Delete(path);
                }
                return true;
            }
            catch (IOException)
            {
                return false;
            }
        }, cancellation);
        start.SetResult();

        using (VaultSession? session = await open)
        {
            bool modified = await change;
            Assert.NotEqual(session is not null, modified);
        }

        if (!await change)
        {
            Assert.Equal(original, File.ReadAllBytes(path));
        }
        else if (changePassword)
        {
            using VaultSession reopened = VaultFile.Open(path, newPassword);
            Assert.Equal("Session test", reopened.PublicMetadata.Name);
        }
        else
        {
            Assert.False(File.Exists(path));
        }
    }

    [Fact]
    public void FailedUnlockAndDoubleDisposeReleaseOwnership()
    {
        string path = CreateVault();
        byte[] original = File.ReadAllBytes(path);
        Assert.ThrowsAny<CryptographicException>(() => VaultFile.Open(path, "Wrong synthetic password"u8.ToArray()));
        Assert.Equal(original, File.ReadAllBytes(path));

        VaultSession session = VaultFile.Open(path, VaultTestProgram.Password);
        var logins = new VaultLoginStore(session);
        session.Dispose();
        session.Dispose();
        Assert.Throws<ObjectDisposedException>(() => logins.List());
        Assert.Throws<ObjectDisposedException>(() => session.PublicMetadata);

        using VaultSession reopened = VaultFile.Open(path, VaultTestProgram.Password);
        Assert.Empty(new VaultLoginStore(reopened).List());
    }

    [Fact]
    public async Task DisposeWaitsForTheRunningOperation()
    {
        string path = CreateVault();
        using VaultSession session = VaultFile.Open(path, VaultTestProgram.Password);
        var running = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        using var release = new ManualResetEventSlim();
        CancellationToken cancellation = TestContext.Current.CancellationToken;
        Task<int> operation = Task.Run(() => session.Use(db =>
        {
            running.SetResult();
            if (!release.Wait(ProcessTimeout, cancellation))
            {
                throw new TimeoutException();
            }
            return raw.sqlite3_exec(db, "SELECT 1;");
        }), cancellation);
        await running.Task.WaitAsync(ProcessTimeout, cancellation);

        Task dispose = Task.Run(session.Dispose, cancellation);
        try
        {
            Assert.True(SpinWait.SpinUntil(() => session.IsClosing, ProcessTimeout));
            Assert.False(dispose.IsCompleted);
            Assert.Throws<ObjectDisposedException>(() => new VaultLoginStore(session).List());
        }
        finally
        {
            release.Set();
        }

        Assert.Equal(raw.SQLITE_OK, await operation);
        await dispose.WaitAsync(ProcessTimeout, cancellation);
        using VaultSession reopened = VaultFile.Open(path, VaultTestProgram.Password);
    }

    [Fact]
    public async Task OtherProcessCannotModifyAnOpenVaultAndTerminationReleasesOwnership()
    {
        string path = CreateVault();
        byte[] original = File.ReadAllBytes(path);
        using Process child = StartChild("--vault-hold-session", path);
        CancellationToken cancellation = TestContext.Current.CancellationToken;
        try
        {
            Assert.Equal("ready", await child.StandardOutput.ReadLineAsync(cancellation).AsTask()
                .WaitAsync(ProcessTimeout, cancellation));
            Assert.Throws<IOException>(() => VaultFile.Open(path, VaultTestProgram.Password));
            Assert.Throws<IOException>(() => VaultFile.Delete(path));
            Assert.Throws<IOException>(() => VaultFile.ChangePassword(path, VaultTestProgram.Password,
                "Synthetic replacement password"u8.ToArray()));
        }
        finally
        {
            await TerminateChildAsync(child);
        }

        Assert.Equal(original, File.ReadAllBytes(path));
        using VaultSession reopened = VaultFile.Open(path, VaultTestProgram.Password);
        Assert.Equal("Session test", reopened.PublicMetadata.Name);
    }

    private string CreateVault()
    {
        if (!OperatingSystem.IsLinux())
        {
            Assert.Skip("The file ownership integration tests require Linux.");
        }

        string path = Path.Combine(_directory.FullName, "session.skvault");
        VaultFile.Create(path, "Session test", VaultTestProgram.Password,
            memoryCostKiB: 1024, iterations: 2, parallelism: 1);
        return path;
    }

    private static async Task<int> ProbeSqliteWriteAsync(Process child, CancellationToken cancellation)
    {
        await child.StandardInput.WriteLineAsync("probe".AsMemory(), cancellation);
        await child.StandardInput.FlushAsync(cancellation);
        string? result = await child.StandardOutput.ReadLineAsync(cancellation).AsTask()
            .WaitAsync(ProcessTimeout, cancellation);
        if (result is null)
        {
            throw new InvalidOperationException(await child.StandardError.ReadToEndAsync(cancellation));
        }

        return int.Parse(result, System.Globalization.CultureInfo.InvariantCulture);
    }

    private static async Task TerminateChildAsync(Process child)
    {
        if (!child.HasExited)
        {
            child.Kill(entireProcessTree: true);
        }
        using var cleanup = new CancellationTokenSource(ProcessTimeout);
        await child.WaitForExitAsync(cleanup.Token);
    }

    private static Process StartChild(string command, string path)
    {
        var start = new ProcessStartInfo(Environment.GetEnvironmentVariable("DOTNET_HOST_PATH") ?? "dotnet")
        {
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardInput = true,
            RedirectStandardError = true
        };
        start.ArgumentList.Add(typeof(VaultTestProgram).Assembly.Location);
        start.ArgumentList.Add(command);
        start.ArgumentList.Add(path);
        return Process.Start(start) ?? throw new InvalidOperationException("Could not start the vault test child process.");
    }

    [DllImport("libc", EntryPoint = "link", CallingConvention = CallingConvention.Cdecl)]
    private static extern int CreateHardLink([MarshalAs(UnmanagedType.LPUTF8Str)] string existingPath,
        [MarshalAs(UnmanagedType.LPUTF8Str)] string newPath);

    public void Dispose() => _directory.Delete(recursive: true);
}
