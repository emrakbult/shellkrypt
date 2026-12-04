using Avalonia.Controls;
using ShellKrypt.Desktop.Views.Locked.Content;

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
        await ShowPanelsAsync(detailsView, createVaultView, isReversed: false);
    }

    private async void OnBackRequested(object? sender, EventArgs e)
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
