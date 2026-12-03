using Avalonia.Controls;
using Avalonia.Interactivity;

namespace ShellKrypt.Desktop.Views.Locked.Content;

public partial class CreateVaultView : UserControl
{
    private bool _isPasswordVisible;

    public event EventHandler? BackRequested;

    public CreateVaultView()
        => InitializeComponent();

    private void OnBackClicked(object? sender, RoutedEventArgs e)
        => BackRequested?.Invoke(this, EventArgs.Empty);

    private void OnTogglePasswordVisibilityClicked(object? sender, RoutedEventArgs e)
    {
        _isPasswordVisible = !_isPasswordVisible;
        char passwordChar = _isPasswordVisible ? '\0' : '⦁';
        PasswordInput.PasswordChar = passwordChar;
        PasswordConfirmationInput.PasswordChar = passwordChar;
    }
}
