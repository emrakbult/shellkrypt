using Avalonia.Controls;

namespace ShellKrypt.Desktop.Views.Locked.Content;

public partial class VaultDetailsView : UserControl
{
    public VaultDetailsView()
    {
        InitializeComponent();

        if (Design.IsDesignMode)
        {
            Design.SetDataContext(this, new VaultListItem("Personal Vault", ""));
        }
    }
}
