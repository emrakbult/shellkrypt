using Avalonia.Controls;

namespace ShellKrypt.Desktop.Views.Locked.Content;

public partial class VaultDetailsView : UserControl
{
    public VaultDetailsView()
    {
        InitializeComponent();

        if (Design.IsDesignMode)
        {
            Design.SetDataContext(this, new VaultListItem("Personal Vault", "Personal accounts"));
        }
    }

    internal void ShowForm()
    {
        VaultSummary.IsVisible = false;
        VaultActions.IsVisible = false;
        VaultForm.IsVisible = true;
    }
}
