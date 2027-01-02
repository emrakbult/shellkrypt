using System.Text.Json;
using Avalonia.Controls;
using Avalonia.Interactivity;
using ShellKrypt.Desktop.Storage;
using ShellKrypt.Vault.Format;
using ShellKrypt.Vault.Storage;

namespace ShellKrypt.Desktop.Views.Locked.Content;

public partial class VaultListView : UserControl
{
    public event EventHandler<VaultListItem>? VaultSelected;

    public IReadOnlyList<VaultListItem> Vaults { get; }
    public string ListMessage { get; private set; } = "Select a vault to continue.";

    public event EventHandler? CreateVaultRequested;

    private void OnCreateVaultClicked(object? sender, RoutedEventArgs e)
        => CreateVaultRequested?.Invoke(this, EventArgs.Empty);

    public VaultListView()
    {
        Vaults = Design.IsDesignMode
            ? [
                new("Personal Vault", "Personal accounts"),
                new("Work Vault", "Work accounts"),
                new("Archive Vault", "Archived records")
            ]
            : LoadVaults();

        InitializeComponent();
    }

    private IReadOnlyList<VaultListItem> LoadVaults()
    {
        List<VaultRegistryEntry> entries;

        try
        {
            var store = new VaultRegistryStore(AppDataPaths.GetDirectoryPath());
            entries = store.LoadOrEmpty();
        }
        catch (Exception exception) when (
            exception is JsonException or IOException or InvalidDataException
                or UnauthorizedAccessException or InvalidOperationException)
        {
            ListMessage = "The vault list could not be loaded.";
            return [];
        }

        if (entries.Count == 0)
        {
            ListMessage = "No vaults registered.";
        }

        return entries.Select(ReadVault).ToArray();
    }

    private static VaultListItem ReadVault(VaultRegistryEntry entry)
    {
        string fileName = Path.GetFileName(entry.VaultPath);

        try
        {
            VaultPublicMetadata metadata =
                VaultFile.ReadPublicMetadata(entry.VaultPath);

            if (metadata.VaultId != entry.VaultId)
            {
                return new VaultListItem(fileName, "Vault ID mismatch.");
            }

            return new VaultListItem(metadata.Name, metadata.Description, entry);
        }
        catch (Exception exception) when (
            exception is IOException or InvalidDataException or UnauthorizedAccessException or ArgumentException
                or NotSupportedException or DllNotFoundException or EntryPointNotFoundException)
        {
            return new VaultListItem(fileName, "Vault file unavailable.");
        }
    }

    private void OnVaultSelectionChanged(object? sender, SelectionChangedEventArgs e)
    {
        if (sender is ListBox
            { SelectedItem: VaultListItem { RegistryEntry: not null } vault })
        {
            VaultSelected?.Invoke(this, vault);
        }
    }
}

public sealed record VaultListItem(
    string Name,
    string Description,
    VaultRegistryEntry? RegistryEntry = null);
