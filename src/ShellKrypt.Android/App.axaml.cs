using System.Text.Json;
using Avalonia.Controls.ApplicationLifetimes;
using Avalonia.Markup.Xaml;
using ShellKrypt.Android.Views;
using ShellKrypt.Vault.Identity;

namespace ShellKrypt.Android;

public partial class App : Avalonia.Application
{
    internal DeviceIdentityEntry? DeviceIdentity { get; private set; }

    public override void Initialize()
        => AvaloniaXamlLoader.Load(this);

    public override void OnFrameworkInitializationCompleted()
    {
        if (ApplicationLifetime is IActivityApplicationLifetime activity)
        {
            activity.MainViewFactory = CreateMainView;
        }

        base.OnFrameworkInitializationCompleted();
    }

    private MainView CreateMainView()
    {
        try
        {
            if (DeviceIdentity is null)
            {
                string directoryPath = global::Android.App.Application.Context.NoBackupFilesDir?.AbsolutePath
                    ?? throw new IOException("The device identity directory is unavailable.");
                DeviceIdentity = new DeviceIdentityStore(directoryPath).LoadOrCreate();
            }

            return new MainView(DeviceIdentity.DeviceId);
        }
        catch (Exception exception) when (
            exception is JsonException or InvalidDataException or IOException or UnauthorizedAccessException)
        {
            var view = new MainView();
            view.ShowStartupError("ShellKrypt could not load or create its device identity.");
            return view;
        }
    }
}
