using System.Security.Cryptography;
using System.Text;
using Avalonia.Automation;
using Avalonia.Controls;
using Avalonia.Interactivity;
using ShellKrypt.Vault.Storage;
using SQLitePCL;

namespace ShellKrypt.Android.Views;

public partial class UnlockVaultView : UserControl
{
    internal event EventHandler? BackRequested;
    internal event EventHandler<sqlite3>? VaultOpened;
    internal Task PendingOperation { get; private set; } = Task.CompletedTask;

    public UnlockVaultView()
        => InitializeComponent();

    private async void OnUnlockClicked(object? sender, RoutedEventArgs e)
    {
        if (!PendingOperation.IsCompleted || DataContext is not VaultListEntry { CanUnlock: true } vault)
        {
            return;
        }

        if (PasswordInput.Text is not { Length: > 0 } password)
        {
            ShowError("Enter your master password.");
            return;
        }

        PendingOperation = OpenVaultAsync(vault.VaultPath, password);
        await PendingOperation;
    }

    private async Task OpenVaultAsync(string path, string password)
    {
        byte[] passwordBytes = Encoding.UTF8.GetBytes(password);
        PasswordInput.Clear();
        ErrorText.IsVisible = false;
        PasswordChangedText.IsVisible = false;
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

    private void OnShowPasswordChangeClicked(object? sender, RoutedEventArgs e)
        => SetPasswordChangeMode(true);

    private async void OnChangePasswordClicked(object? sender, RoutedEventArgs e)
    {
        if (!PendingOperation.IsCompleted || DataContext is not VaultListEntry { CanUnlock: true } vault)
        {
            return;
        }

        if (PasswordInput.Text is not { Length: > 0 } currentPassword)
        {
            ShowError("Enter the current master password.");
            return;
        }

        if (NewPasswordInput.Text is not { Length: > 0 } newPassword)
        {
            ShowError("Enter a new master password.");
            return;
        }

        if (!string.Equals(newPassword, ConfirmPasswordInput.Text, StringComparison.Ordinal))
        {
            ShowError("New master passwords do not match.");
            return;
        }

        PendingOperation = ChangePasswordAsync(vault.VaultPath, currentPassword, newPassword);
        await PendingOperation;
    }

    private async Task ChangePasswordAsync(string path, string currentPassword, string newPassword)
    {
        byte[] currentPasswordBytes = Encoding.UTF8.GetBytes(currentPassword);
        byte[] newPasswordBytes = Encoding.UTF8.GetBytes(newPassword);
        ClearPasswords();
        ErrorText.IsVisible = false;
        FormPage.IsEnabled = false;
        SavePasswordButton.Content = "Changing Password…";

        try
        {
            await Task.Run(() => VaultFile.ChangePassword(path, currentPasswordBytes, newPasswordBytes));
        }
        catch (CryptographicException)
        {
            ShowError("The current master password is incorrect or the vault key is damaged.");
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
            CryptographicOperations.ZeroMemory(currentPasswordBytes);
            CryptographicOperations.ZeroMemory(newPasswordBytes);
            FormPage.IsEnabled = true;
            SavePasswordButton.Content = "Change Password";
        }

        SetPasswordChangeMode(false);
        PasswordChangedText.IsVisible = true;
    }

    private void SetPasswordChangeMode(bool changing)
    {
        ClearPasswords();
        ErrorText.IsVisible = false;
        PasswordChangedText.IsVisible = false;
        PageTitle.Text = changing ? "Change Master Password" : "Unlock Vault";
        string passwordLabel = changing ? "Current master password" : "Master password";
        PasswordInput.PlaceholderText = passwordLabel;
        AutomationProperties.SetName(PasswordInput, passwordLabel);
        ChangePasswordFields.IsVisible = changing;
        ChangePasswordButton.IsVisible = !changing;
        UnlockButton.IsVisible = !changing;
    }

    private void OnBackClicked(object? sender, RoutedEventArgs e)
    {
        if (ChangePasswordFields.IsVisible)
        {
            SetPasswordChangeMode(false);
            return;
        }

        ClearPasswords();
        BackRequested?.Invoke(this, EventArgs.Empty);
    }

    private void OnUnlockViewUnloaded(object? sender, RoutedEventArgs e)
        => ClearPasswords();

    private void ClearPasswords()
    {
        PasswordInput.Clear();
        NewPasswordInput.Clear();
        ConfirmPasswordInput.Clear();
    }

    private void ShowError(string message)
    {
        ErrorText.Text = message;
        ErrorText.IsVisible = true;
    }
}
