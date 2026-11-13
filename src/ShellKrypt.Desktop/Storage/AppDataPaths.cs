namespace ShellKrypt.Desktop.Storage;

public static class AppDataPaths
{
    public static string GetDirectoryPath()
    {
        string basePath = Environment.GetFolderPath(
            Environment.SpecialFolder.LocalApplicationData
        );

        if (string.IsNullOrWhiteSpace(basePath))
        {
            throw new InvalidOperationException(
                "The local application data directory could not be determined."
            );
        }

        return Path.Combine(basePath, "ShellKrypt");
    }
}
