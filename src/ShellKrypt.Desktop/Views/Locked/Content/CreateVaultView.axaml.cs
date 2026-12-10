using Avalonia.Controls;
using Avalonia.Interactivity;
using ShellKrypt.Desktop.Storage;

namespace ShellKrypt.Desktop.Views.Locked.Content;

public partial class CreateVaultView : UserControl
{
    private bool _isPasswordVisible;

    public event EventHandler? BackRequested;
    internal event EventHandler? CreateRequested;

    internal string Password => PasswordInput.Text ?? string.Empty;
    internal string PasswordConfirmation => PasswordConfirmationInput.Text ?? string.Empty;
    internal VaultRegistryEntry? PendingRegistration { get; private set; }

    public CreateVaultView()
        => InitializeComponent();

    internal void ShowError(string? message)
    {
        CreateError.Text = message;
        CreateError.IsVisible = message is not null;
    }

    internal void SetBusy(bool isBusy)
    {
        IsEnabled = !isBusy;
        CreateActionText.Text = (isBusy, PendingRegistration is not null) switch
        {
            (true, false) => "Creating Vault…",
            (true, true) => "Registering Vault…",
            (false, true) => "Retry Registration",
            _ => "Create Vault"
        };
    }

    internal void SetPendingRegistration(VaultRegistryEntry entry)
    {
        PendingRegistration = entry;
        ClearPasswords();
        PasswordInput.IsEnabled = false;
        PasswordConfirmationInput.IsEnabled = false;
        PasswordVisibilityButton.IsEnabled = false;
    }

    private void OnCreateClicked(object? sender, RoutedEventArgs e)
        => CreateRequested?.Invoke(this, EventArgs.Empty);

    private void OnBackClicked(object? sender, RoutedEventArgs e)
    {
        ClearPasswords();
        BackRequested?.Invoke(this, EventArgs.Empty);
    }

    private void ClearPasswords()
    {
        PasswordInput.Clear();
        PasswordConfirmationInput.Clear();
    }

    private void OnTogglePasswordVisibilityClicked(object? sender, RoutedEventArgs e)
    {
        _isPasswordVisible = !_isPasswordVisible;
        char passwordChar = _isPasswordVisible ? '\0' : '⦁';
        PasswordInput.PasswordChar = passwordChar;
        PasswordConfirmationInput.PasswordChar = passwordChar;
    }
}
