using System.Security.Cryptography;
using System.Text;
using Avalonia.Controls;
using Avalonia.Interactivity;
using ShellKrypt.Vault.Storage;
using SQLitePCL;

namespace ShellKrypt.Android.Views;

public partial class UnlockVaultView : UserControl
{
    internal event EventHandler? BackRequested;
    internal event EventHandler<sqlite3>? VaultOpened;
    internal Task OpeningTask { get; private set; } = Task.CompletedTask;

    public UnlockVaultView()
        => InitializeComponent();

    private async void OnUnlockClicked(object? sender, RoutedEventArgs e)
    {
        if (!OpeningTask.IsCompleted || DataContext is not VaultListEntry { CanUnlock: true } vault)
        {
            return;
        }

        if (PasswordInput.Text is not { Length: > 0 } password)
        {
            ShowError("Enter your master password.");
            return;
        }

        OpeningTask = OpenVaultAsync(vault.VaultPath, password);
        await OpeningTask;
    }

    private async Task OpenVaultAsync(string path, string password)
    {
        byte[] passwordBytes = Encoding.UTF8.GetBytes(password);
        PasswordInput.Clear();
        ErrorText.IsVisible = false;
        FormPage.IsEnabled = false;
        UnlockButton.Content = "Unlocking…";

        sqlite3 database;
        try
        {
            database = await Task.Run(() => VaultFile.Open(path, passwordBytes));
        }
        catch (CryptographicException)
        {
            ShowError("The master password is incorrect or the vault key is damaged.");
            return;
        }
        catch (Exception exception) when (exception is IOException or InvalidDataException
            or UnauthorizedAccessException or ArgumentException or InvalidOperationException
            or NotSupportedException or DllNotFoundException or EntryPointNotFoundException)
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
            UnlockButton.Content = "Unlock";
        }

        if (VaultOpened is { } vaultOpened)
        {
            vaultOpened(this, database);
        }
        else
        {
            database.Dispose();
        }
    }

    private void OnBackClicked(object? sender, RoutedEventArgs e)
    {
        PasswordInput.Clear();
        BackRequested?.Invoke(this, EventArgs.Empty);
    }

    private void OnUnlockViewUnloaded(object? sender, RoutedEventArgs e)
        => PasswordInput.Clear();

    private void ShowError(string message)
    {
        ErrorText.Text = message;
        ErrorText.IsVisible = true;
    }
}
