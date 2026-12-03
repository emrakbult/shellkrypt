using Avalonia.Controls;
using ShellKrypt.Desktop.Views.Locked.Content;

namespace ShellKrypt.Desktop.Views.Locked;

public partial class LockedView : UserControl
{
    public LockedView()
        => InitializeComponent();

    private async void OnVaultSelected(object? sender, VaultListItem vault)
    {
        LeftContent.IsTransitionReversed = false;
        RightContent.IsTransitionReversed = false;

        var unlockVaultView = new UnlockVaultView();
        unlockVaultView.BackRequested += OnBackRequested;
        RightContent.Content = unlockVaultView;

        await Task.Delay(300);

        LeftContent.Content = new VaultDetailsView { DataContext = vault };
    }

    private void OnCreateVaultRequested(object? sender, EventArgs e)
    {
        var createVaultView = new CreateVaultView();
        createVaultView.BackRequested += (_, _) => ShowVaultList();

        RightContent.IsTransitionReversed = false;
        RightContent.Content = createVaultView;
    }

    private async void OnBackRequested(object? sender, EventArgs e)
    {
        LeftContent.IsTransitionReversed = true;
        ShowVaultList();

        await Task.Delay(300);

        LeftContent.Content = new WelcomeView();
    }

    private void ShowVaultList()
    {
        var vaultListView = new VaultListView();
        vaultListView.VaultSelected += OnVaultSelected;
        vaultListView.CreateVaultRequested += OnCreateVaultRequested;

        RightContent.IsTransitionReversed = true;
        RightContent.Content = vaultListView;
    }
}
