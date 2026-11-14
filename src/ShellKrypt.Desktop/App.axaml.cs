using Avalonia;
using Avalonia.Controls.ApplicationLifetimes;
using Avalonia.Markup.Xaml;
using ShellKrypt.Desktop.Storage;
using ShellKrypt.Desktop.Views;

namespace ShellKrypt.Desktop;

public partial class App : Application
{
    public DeviceIdentity? DeviceIdentity { get; private set; }

    public override void Initialize()
        => AvaloniaXamlLoader.Load(this);

    public override void OnFrameworkInitializationCompleted()
    {
        if (ApplicationLifetime is IClassicDesktopStyleApplicationLifetime desktop)
        {
            string directoryPath = AppDataPaths.GetDirectoryPath();

            var store = new DeviceIdentityStore(directoryPath);
            DeviceIdentity = store.LoadOrCreate();
            
            desktop.MainWindow = new MainWindow();
        }

        base.OnFrameworkInitializationCompleted();
    }
}
