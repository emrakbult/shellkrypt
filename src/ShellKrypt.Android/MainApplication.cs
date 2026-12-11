using Android.Runtime;
using Avalonia.Android;

namespace ShellKrypt.Android;

[global::Android.App.Application]
public sealed class MainApplication : AvaloniaAndroidApplication<App>
{
    public MainApplication(nint javaReference, JniHandleOwnership transfer)
        : base(javaReference, transfer)
    {
    }
}
