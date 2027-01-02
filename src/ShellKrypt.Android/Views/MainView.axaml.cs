using Avalonia.Controls;
using Avalonia.Controls.ApplicationLifetimes;
using Avalonia.Interactivity;
using ShellKrypt.Android.Storage;
using ShellKrypt.Vault.Format;
using ShellKrypt.Vault.Storage;

namespace ShellKrypt.Android.Views;

public partial class MainView : UserControl
{
    private readonly Guid _deviceId;
    private IActivatableLifetime? _activatableLifetime;
    private VaultListEntry? _vaultToDelete;
    private bool _startupFailed;

    public MainView()
        => InitializeComponent();

    internal MainView(Guid deviceId) : this()
        => _deviceId = deviceId;

    internal void ShowStartupError(string message)
    {
        _startupFailed = true;
        NewVaultButton.IsEnabled = false;
        VaultList.IsEnabled = false;
        StatusText.Text = message;
        StatusText.IsVisible = true;
    }

    private async void OnVaultListLoaded(object? sender, RoutedEventArgs e)
    {
        if (_startupFailed || Design.IsDesignMode)
        {
            return;
        }

        if (_activatableLifetime is null
            && Avalonia.Application.Current?.TryGetFeature(typeof(IActivatableLifetime)) is IActivatableLifetime lifetime)
        {
            _activatableLifetime = lifetime;
            lifetime.Deactivated += OnApplicationDeactivated;
        }

        await LoadVaultsAsync();
    }

    private void OnVaultListUnloaded(object? sender, RoutedEventArgs e)
    {
        if (_activatableLifetime is { } lifetime)
        {
            lifetime.Deactivated -= OnApplicationDeactivated;
            _activatableLifetime = null;
        }

        ShowVaultList();
    }

    private void OnApplicationDeactivated(object? sender, ActivatedEventArgs e)
    {
        if (e.Kind == ActivationKind.Background
            && (DeleteVaultPage.IsVisible || VaultPageHost.Content is UnlockedVaultView or UnlockVaultView))
        {
            ShowVaultList();
        }
    }

    private void OnNewVaultClicked(object? sender, RoutedEventArgs e)
    {
        var createVaultView = new CreateVaultView();
        createVaultView.BackRequested += (_, _) => ShowVaultList();
        createVaultView.VaultCreated += async (_, _) =>
        {
            if (!ReferenceEquals(VaultPageHost.Content, createVaultView))
            {
                return;
            }

            ShowVaultList();
            await LoadVaultsAsync();
        };

        ShowVaultPage(createVaultView);
    }

    private void OnVaultSelected(object? sender, RoutedEventArgs e)
    {
        if (sender is not Avalonia.Controls.Button { DataContext: VaultListEntry { CanUnlock: true } vault })
        {
            return;
        }

        var unlockView = new UnlockVaultView { DataContext = vault };
        unlockView.BackRequested += (_, _) => ShowVaultList();
        unlockView.VaultOpened += async (_, session) =>
        {
            if (!ReferenceEquals(VaultPageHost.Content, unlockView))
            {
                session.Dispose();
                return;
            }

            try
            {
                var unlockedVaultView = new UnlockedVaultView();
                unlockedVaultView.LockRequested += (_, _) => ShowVaultList();
                ShowVaultPage(unlockedVaultView);
                await unlockedVaultView.OpenAsync(session, vault.Name, _deviceId);
            }
            catch
            {
                session.Dispose();
                throw;
            }
        };

        ShowVaultPage(unlockView);
    }

    private void OnDeleteVaultRequested(object? sender, RoutedEventArgs e)
    {
        if (sender is not Avalonia.Controls.Button { DataContext: VaultListEntry vault })
        {
            return;
        }

        _vaultToDelete = vault;
        DeleteVaultName.Text = vault.Name;
        DeleteVaultError.IsVisible = false;
        VaultListPage.IsVisible = false;
        DeleteVaultPage.IsVisible = true;
    }

    private void OnCancelDeleteVaultClicked(object? sender, RoutedEventArgs e)
        => ShowVaultList();

    private async void OnConfirmDeleteVaultClicked(object? sender, RoutedEventArgs e)
    {
        if (_vaultToDelete is not { } vault)
        {
            return;
        }

        try
        {
            VaultFile.Delete(vault.VaultPath);
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException
            or NotSupportedException or DllNotFoundException or EntryPointNotFoundException)
        {
            DeleteVaultError.Text = exception is DllNotFoundException or EntryPointNotFoundException
                ? "Vault storage is unavailable on this device."
                : exception.Message;
            DeleteVaultError.IsVisible = true;
            return;
        }

        ShowVaultList();
        await LoadVaultsAsync();
    }

    private void ShowVaultPage(Control page)
    {
        VaultListPage.IsVisible = false;
        VaultPageHost.Content = page;
        VaultPageHost.IsVisible = true;
    }

    private void HideVaultPage()
    {
        VaultPageHost.IsVisible = false;
        VaultPageHost.Content = null;
    }

    private async void ShowVaultList()
    {
        Task closing = VaultPageHost.Content switch
        {
            UnlockedVaultView unlockedVaultView => unlockedVaultView.CloseAsync(),
            UnlockVaultView unlockVaultView => unlockVaultView.PendingOperation,
            _ => Task.CompletedTask
        };

        _vaultToDelete = null;
        DeleteVaultPage.IsVisible = false;
        HideVaultPage();
        VaultListPage.IsVisible = true;

        if (!closing.IsCompletedSuccessfully)
        {
            VaultListPage.IsEnabled = false;
            try
            {
                await closing;
            }
            finally
            {
                VaultListPage.IsEnabled = true;
            }
        }
    }

    private async Task LoadVaultsAsync()
    {
        NewVaultButton.IsEnabled = false;
        VaultList.IsEnabled = false;
        VaultListEntry[] vaults = [];
        string status = "No vaults yet";

        try
        {
            vaults = await Task.Run(() => ReadVaults(VaultDirectory.GetPath()));
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            status = "The vault list could not be loaded.";
        }
        finally
        {
            NewVaultButton.IsEnabled = true;
            VaultList.IsEnabled = true;
        }

        VaultList.ItemsSource = vaults;
        StatusText.Text = status;
        StatusText.IsVisible = vaults.Length == 0;
    }

    private static VaultListEntry[] ReadVaults(string directory)
        => Directory.EnumerateFiles(directory)
            .Where(path => string.Equals(Path.GetExtension(path), ".skvault",
                StringComparison.OrdinalIgnoreCase))
            .Select(ReadVault)
            .OrderBy(vault => vault.Name, StringComparer.OrdinalIgnoreCase)
            .ToArray();

    private static VaultListEntry ReadVault(string path)
    {
        string fileName = Path.GetFileName(path);

        try
        {
            VaultPublicMetadata metadata = VaultFile.ReadPublicMetadata(path);
            string name = string.IsNullOrWhiteSpace(metadata.Name) ? fileName : metadata.Name;
            return new VaultListEntry(name, metadata.Description, path);
        }
        catch (Exception exception) when (
            exception is IOException or InvalidDataException or UnauthorizedAccessException
                or NotSupportedException or DllNotFoundException or EntryPointNotFoundException)
        {
            return new VaultListEntry(fileName, "Vault file unavailable.", path, CanUnlock: false);
        }
    }
}

public sealed record VaultListEntry(string Name, string Details, string VaultPath, bool CanUnlock = true)
{
    public bool HasDetails => !string.IsNullOrWhiteSpace(Details);
}
