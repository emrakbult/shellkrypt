using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Avalonia.Controls;
using Avalonia.Platform.Storage;
using ShellKrypt.Desktop.Storage;
using ShellKrypt.Desktop.Views.Locked.Content;
using ShellKrypt.Vault.Storage;

namespace ShellKrypt.Desktop.Views.Locked;

public partial class LockedView : UserControl
{
    public LockedView()
        => InitializeComponent();

    private async void OnVaultSelected(object? sender, VaultListItem vault)
    {
        var unlockVaultView = new UnlockVaultView();
        unlockVaultView.BackRequested += OnBackRequested;

        var detailsView = new VaultDetailsView { DataContext = vault };
        await ShowPanelsAsync(detailsView, unlockVaultView, isReversed: false);
    }

    private async void OnCreateVaultRequested(object? sender, EventArgs e)
    {
        var createVaultView = new CreateVaultView();
        createVaultView.BackRequested += OnBackRequested;

        var detailsView = new VaultDetailsView();
        detailsView.ShowForm();
        createVaultView.CreateRequested += async (_, _) =>
            await CreateVaultAsync(detailsView, createVaultView);
        await ShowPanelsAsync(detailsView, createVaultView, isReversed: false);
    }

    private async void OnBackRequested(object? sender, EventArgs e)
        => await ShowVaultListAsync();

    private async Task CreateVaultAsync(VaultDetailsView detailsView, CreateVaultView createView)
    {
        if (!createView.IsEnabled || !ReferenceEquals(RightContent.Content, createView))
        {
            return;
        }

        createView.ShowError(null);
        createView.SetBusy(true);
        detailsView.IsEnabled = false;

        try
        {
            VaultRegistryEntry? entry = createView.PendingRegistration;
            if (entry is null)
            {
                entry = await SaveNewVaultAsync(detailsView, createView);
                if (entry is null)
                {
                    return;
                }

                createView.SetPendingRegistration(entry);
            }

            await Task.Run(() =>
            {
                var registry = new VaultRegistryStore(AppDataPaths.GetDirectoryPath());
                registry.Register(entry);
            });
        }
        catch (Exception exception) when (exception is JsonException or IOException
            or InvalidDataException or UnauthorizedAccessException or ArgumentException
            or InvalidOperationException or CryptographicException or NotSupportedException
            or DllNotFoundException or EntryPointNotFoundException)
        {
            string reason = exception is DllNotFoundException or EntryPointNotFoundException
                ? "The native vault libraries could not be loaded."
                : exception.Message;

            string message = createView.PendingRegistration is { } savedVault
                ? $"The vault was saved to {savedVault.VaultPath}, but the list could not be updated. {reason}"
                : reason;

            createView.ShowError(message);
            return;
        }
        finally
        {
            createView.SetBusy(false);
            detailsView.IsEnabled = createView.PendingRegistration is null;
        }

        await ShowVaultListAsync();
    }

    private async Task<VaultRegistryEntry?> SaveNewVaultAsync(
        VaultDetailsView detailsView, CreateVaultView createView)
    {
        string name = detailsView.VaultName;
        if (name.Length == 0)
        {
            createView.ShowError("Enter a vault name.");
            return null;
        }

        if (createView.Password.Length == 0)
        {
            createView.ShowError("Enter a master password.");
            return null;
        }

        if (!string.Equals(createView.Password, createView.PasswordConfirmation, StringComparison.Ordinal))
        {
            createView.ShowError("Master passwords do not match.");
            return null;
        }

        IStorageProvider? storageProvider = TopLevel.GetTopLevel(this)?.StorageProvider;
        if (storageProvider is null || !storageProvider.CanSave)
        {
            createView.ShowError("The system save dialog is unavailable.");
            return null;
        }

        using IStorageFile? file = await storageProvider.SaveFilePickerAsync(new FilePickerSaveOptions
        {
            Title = "Save New Vault",
            SuggestedFileName = "Vault.skvault",
            DefaultExtension = "skvault",
            ShowOverwritePrompt = false,
            FileTypeChoices = [new FilePickerFileType("ShellKrypt Vault") { Patterns = ["*.skvault"] }]
        });

        if (file is null)
        {
            return null;
        }

        string? path = file.TryGetLocalPath();
        if (string.IsNullOrWhiteSpace(path) || !Path.IsPathFullyQualified(path))
        {
            createView.ShowError("Choose a local file path for your vault.");
            return null;
        }

        if (!string.Equals(Path.GetExtension(path), ".skvault", StringComparison.OrdinalIgnoreCase))
        {
            createView.ShowError("Use the .skvault extension for your vault.");
            return null;
        }

        if (File.Exists(path))
        {
            createView.ShowError("A file already exists at this location. Choose a different file name.");
            return null;
        }

        string description = detailsView.VaultDescription;
        byte[] passwordBytes = Encoding.UTF8.GetBytes(createView.Password);

        try
        {
            Guid vaultId = await Task.Run(() => VaultFile.Create(
                path, name, passwordBytes, memoryCostKiB: 64 * 1024, iterations: 3,
                parallelism: 4, description: description));

            return new VaultRegistryEntry { VaultId = vaultId, VaultPath = path };
        }
        finally
        {
            CryptographicOperations.ZeroMemory(passwordBytes);
        }
    }

    private async Task ShowVaultListAsync()
    {
        var vaultListView = new VaultListView();
        vaultListView.VaultSelected += OnVaultSelected;
        vaultListView.CreateVaultRequested += OnCreateVaultRequested;

        await ShowPanelsAsync(new WelcomeView(), vaultListView, isReversed: true);
    }

    private async Task ShowPanelsAsync(Control left, Control right, bool isReversed)
    {
        LeftContent.IsTransitionReversed = isReversed;
        RightContent.IsTransitionReversed = isReversed;
        RightContent.Content = right;

        await Task.Delay(300);

        if (ReferenceEquals(RightContent.Content, right))
        {
            LeftContent.Content = left;
        }
    }
}
