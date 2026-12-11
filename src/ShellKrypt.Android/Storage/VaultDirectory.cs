namespace ShellKrypt.Android.Storage;

internal static class VaultDirectory
{
    public static string GetPath()
        => global::Android.App.Application.Context.FilesDir?.AbsolutePath
            ?? throw new IOException("The application files directory is unavailable.");
}
