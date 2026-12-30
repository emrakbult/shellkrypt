using System.Text.Json;
using Avalonia;
using Avalonia.Controls.ApplicationLifetimes;
using Avalonia.Markup.Xaml;
using ShellKrypt.Desktop.Storage;
using ShellKrypt.Desktop.Views;
using ShellKrypt.Vault.Identity;

namespace ShellKrypt.Desktop;

public partial class App : Application
{
    public DeviceIdentityEntry? DeviceIdentity { get; private set; }

    public override void Initialize()
        => AvaloniaXamlLoader.Load(this);

    public override void OnFrameworkInitializationCompleted()
    {
        if (ApplicationLifetime is IClassicDesktopStyleApplicationLifetime desktop)
        {
            try
            {
                string directoryPath = AppDataPaths.GetDirectoryPath();

                var store = new DeviceIdentityStore(directoryPath);
                DeviceIdentity = store.LoadOrCreate();
            }
            catch (Exception exception) when (
                exception is JsonException
                or InvalidDataException
                or IOException
                or UnauthorizedAccessException
                or InvalidOperationException)
            {
                desktop.MainWindow = new StartupErrorWindow(
                    "ShellKrypt could not load or create its device identity."
                    + "\n\n"
                    + exception.Message);

                base.OnFrameworkInitializationCompleted();
                return;
            }

            desktop.MainWindow = new MainWindow();
        }

        base.OnFrameworkInitializationCompleted();
    }
}
