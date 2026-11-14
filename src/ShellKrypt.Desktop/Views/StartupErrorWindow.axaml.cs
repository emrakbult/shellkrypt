using Avalonia.Controls;
using Avalonia.Interactivity;

namespace ShellKrypt.Desktop.Views;

public partial class StartupErrorWindow : Window
{
    public StartupErrorWindow()
    {
        InitializeComponent();
    }

    public StartupErrorWindow(string message) : this()
    {
        this.FindControl<TextBlock>("MessageText")!.Text = message;
    }

    private void Close_Click(object? sender, RoutedEventArgs e)
    {
        Close();
    }
}