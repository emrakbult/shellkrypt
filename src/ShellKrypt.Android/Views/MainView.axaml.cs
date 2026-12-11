using Avalonia.Controls;
using Avalonia.Controls.ApplicationLifetimes;
using Avalonia.Interactivity;
using ShellKrypt.Android.Storage;
using ShellKrypt.Vault.Format;
using SQLitePCL;

namespace ShellKrypt.Android.Views;

public partial class MainView : UserControl
{
    private IActivatableLifetime? _activatableLifetime;
    private sqlite3? _unlockedDatabase;

    public MainView()
        => InitializeComponent();

    private async void OnVaultListLoaded(object? sender, RoutedEventArgs e)
    {
        if (Design.IsDesignMode)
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
            && (_unlockedDatabase is not null || VaultPageHost.Content is UnlockVaultView))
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
        unlockView.VaultOpened += (_, database) =>
        {
            if (!ReferenceEquals(VaultPageHost.Content, unlockView))
            {
                database.Dispose();
                return;
            }

            _unlockedDatabase = database;
            HideVaultPage();
            UnlockedVaultName.Text = vault.Name;
            UnlockedVaultPage.IsVisible = true;
        };

        ShowVaultPage(unlockView);
    }

    private void OnLockVaultClicked(object? sender, RoutedEventArgs e)
        => ShowVaultList();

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

    private void ShowVaultList()
    {
        _unlockedDatabase?.Dispose();
        _unlockedDatabase = null;
        UnlockedVaultPage.IsVisible = false;
        HideVaultPage();
        VaultListPage.IsVisible = true;
    }

    private async Task LoadVaultsAsync()
    {
        NewVaultButton.IsEnabled = false;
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
            VaultPublicMetadata metadata = VaultHeaderFormat.ReadPublicMetadataFromFile(path);
            string name = string.IsNullOrWhiteSpace(metadata.Name) ? fileName : metadata.Name;
            return new VaultListEntry(name, metadata.Description, path);
        }
        catch (Exception exception) when (
            exception is IOException or InvalidDataException or UnauthorizedAccessException)
        {
            return new VaultListEntry(fileName, "Vault file unavailable.");
        }
    }
}

public sealed record VaultListEntry(string Name, string Details, string? VaultPath = null)
{
    public bool HasDetails => !string.IsNullOrWhiteSpace(Details);
    public bool CanUnlock => VaultPath is not null;
}
