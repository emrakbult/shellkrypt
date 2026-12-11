using System.Security.Cryptography;
using System.Text;
using Avalonia.Controls;
using Avalonia.Interactivity;
using ShellKrypt.Android.Storage;
using ShellKrypt.Vault.Storage;

namespace ShellKrypt.Android.Views;

public partial class CreateVaultView : UserControl
{
    internal event EventHandler? BackRequested;
    internal event EventHandler? VaultCreated;

    public CreateVaultView()
        => InitializeComponent();

    private async void OnCreateClicked(object? sender, RoutedEventArgs e)
    {
        string name = NameInput.Text?.Trim() ?? string.Empty;
        if (name.Length == 0)
        {
            ShowError("Enter a vault name.");
            return;
        }

        if (PasswordInput.Text is not { Length: > 0 } password)
        {
            ShowError("Enter a master password.");
            return;
        }

        if (!string.Equals(password, PasswordConfirmationInput.Text, StringComparison.Ordinal))
        {
            ShowError("Master passwords do not match.");
            return;
        }

        string description = DescriptionInput.Text ?? string.Empty;
        byte[] passwordBytes = Encoding.UTF8.GetBytes(password);
        ErrorText.IsVisible = false;
        FormPage.IsEnabled = false;
        CreateButton.Content = "Creating Vault…";

        try
        {
            await Task.Run(() =>
            {
                string path = Path.Combine(VaultDirectory.GetPath(), $"{Guid.NewGuid():N}.skvault");
                VaultFile.Create(path, name, passwordBytes, memoryCostKiB: 64 * 1024,
                    iterations: 3, parallelism: 4, description: description);
            });
        }
        catch (Exception exception) when (exception is IOException or InvalidDataException
            or UnauthorizedAccessException or ArgumentException or InvalidOperationException
            or CryptographicException or NotSupportedException or DllNotFoundException
            or EntryPointNotFoundException)
        {
            ShowError(exception is DllNotFoundException or EntryPointNotFoundException
                ? "Vault storage is unavailable on this device."
                : exception.Message);
            return;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(passwordBytes);
            FormPage.IsEnabled = true;
            CreateButton.Content = "Create Vault";
        }

        ClearPasswords();
        VaultCreated?.Invoke(this, EventArgs.Empty);
    }

    private void OnBackClicked(object? sender, RoutedEventArgs e)
    {
        ClearPasswords();
        BackRequested?.Invoke(this, EventArgs.Empty);
    }

    private void ShowError(string message)
    {
        ErrorText.Text = message;
        ErrorText.IsVisible = true;
    }

    private void ClearPasswords()
    {
        PasswordInput.Clear();
        PasswordConfirmationInput.Clear();
    }
}
