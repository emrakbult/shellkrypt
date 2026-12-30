using System.Globalization;
using Avalonia.Controls;
using Avalonia.Interactivity;
using Avalonia.Threading;
using ShellKrypt.Vault.Cryptography;
using ShellKrypt.Vault.Storage;

namespace ShellKrypt.Android.Views;

public partial class UnlockedVaultView
{
    private readonly DispatcherTimer _totpTimer = new() { Interval = TimeSpan.FromMilliseconds(250) };
    private (TextBlock Code, TextBlock Remaining, string Secret, string Algorithm, int Digits, int PeriodSeconds)? _openTotp;
    private VaultTotpSummary? _selectedOtp;
    private long? _lastTotpSecond;

    private void OnNewOtpClicked(object? sender, RoutedEventArgs e)
    {
        ClearOtpPage();
        SetOtpEditing(true);
        ShowForm(OtpPage);
    }

    private async void OnOtpClicked(object? sender, RoutedEventArgs e)
    {
        if (sender is not Avalonia.Controls.Button { DataContext: VaultTotpSummary otp })
        {
            return;
        }

        await OpenOtpAsync(otp);
    }

    private Task OpenOtpAsync(VaultTotpSummary otp, bool editing = false)
        => RunStorageActionAsync(database => new VaultTotpStore(database).Find(otp.Id), entry =>
        {
            if (entry is null)
            {
                ShowError("This OTP is no longer available.");
                return;
            }

            _selectedOtp = otp;
            SetOtpEditing(editing);
            SetOtpEditorFields(editing ? entry : null);
            ShowRecordDetails(OtpPage, otp.Id, otp.CreatedAt);

            if (editing)
            {
                StopTotpCode();
                return;
            }

            OtpTitle.Text = entry.Title;
            OtpAccount.Text = entry.AccountName;
            OtpNotes.Text = entry.Notes;
            StartTotpCode(OtpCode, OtpTimeRemaining, entry.Secret, entry.Algorithm, entry.Digits, entry.PeriodSeconds);
        }, "The OTP could not be loaded.");

    private async void OnEditOtpClicked(object? sender, RoutedEventArgs e)
    {
        if (_selectedOtp is { } otp)
        {
            await OpenOtpAsync(otp, editing: true);
        }
    }

    private async void OnCancelOtpEditClicked(object? sender, RoutedEventArgs e)
    {
        if (_selectedOtp is { } otp)
        {
            await OpenOtpAsync(otp);
        }
    }

    private async void OnSaveOtpClicked(object? sender, RoutedEventArgs e)
    {
        string title = OtpTitleInput.Text?.Trim() ?? "";
        if (title.Length == 0)
        {
            ShowError("Enter a title.");
            return;
        }

        string? secret = OtpSecretInput.Text;
        if (string.IsNullOrWhiteSpace(secret))
        {
            ShowError("Enter a Base32 secret.");
            return;
        }

        if (OtpAlgorithmInput.SelectedItem is not ComboBoxItem { Content: string algorithm }
            || OtpDigitsInput.SelectedItem is not ComboBoxItem { Content: string digitText }
            || !int.TryParse(digitText, CultureInfo.InvariantCulture, out int digits))
        {
            ShowError("Select an algorithm and code length.");
            return;
        }

        if (!TryReadOptionalInteger(OtpPeriodInput.Text, out int? period)
            || period is not int periodSeconds || periodSeconds < 1)
        {
            ShowError("Enter a positive period in seconds.");
            return;
        }

        var entry = new VaultTotpEntry(title, secret)
        {
            AccountName = OptionalText(OtpAccountInput.Text),
            Algorithm = algorithm,
            Digits = digits,
            PeriodSeconds = periodSeconds,
            Notes = OptionalText(OtpNotesInput.Text)
        };

        Guid? otpId = _selectedOtp?.Id;
        await SaveRecordAsync(database =>
        {
            var store = new VaultTotpStore(database);
            return otpId is { } id ? store.Update(_deviceId, id, entry) : store.Add(_deviceId, entry);
        }, "The OTP could not be saved.");
    }

    private void StartTotpCode(TextBlock code, TextBlock remaining, string secret, string algorithm = Totp.DefaultAlgorithm,
        int digits = Totp.DefaultDigits, int periodSeconds = Totp.DefaultPeriodSeconds)
    {
        StopTotpCode();
        _openTotp = (code, remaining, secret, algorithm, digits, periodSeconds);
        _totpTimer.Start();
        UpdateTotpCode();
    }

    private void UpdateTotpCode()
    {
        DateTimeOffset now = DateTimeOffset.UtcNow;
        long unixSecond = now.ToUnixTimeSeconds();
        if (_openTotp is not { } entry || _lastTotpSecond == unixSecond)
        {
            return;
        }

        _lastTotpSecond = unixSecond;
        try
        {
            (string code, int remaining) = Totp.Generate(
                entry.Secret, now, entry.Algorithm, entry.Digits, entry.PeriodSeconds);
            entry.Code.Text = code;
            entry.Remaining.Text = $"{remaining} s remaining";
        }
        catch (Exception exception) when (exception is FormatException or ArgumentException)
        {
            StopTotpCode();
            ShowError("The OTP code could not be generated.");
        }
    }

    private void ClearOtpPage()
    {
        StopTotpCode();
        _selectedOtp = null;
        SetOtpEditorFields(null);
        SetOtpEditing(false);
        OtpTitle.Text = null;
        OtpAccount.Text = null;
        OtpNotes.Text = null;
    }

    private void SetOtpEditorFields(VaultTotpEntry? entry)
    {
        OtpTitleInput.Text = entry?.Title;
        OtpAccountInput.Text = entry?.AccountName;
        OtpSecretInput.Text = entry?.Secret;
        OtpNotesInput.Text = entry?.Notes;
        SelectOtpOption(OtpAlgorithmInput, entry?.Algorithm ?? Totp.DefaultAlgorithm);
        SelectOtpOption(OtpDigitsInput, (entry?.Digits ?? Totp.DefaultDigits).ToString(CultureInfo.InvariantCulture));
        OtpPeriodInput.Text = (entry?.PeriodSeconds ?? Totp.DefaultPeriodSeconds).ToString(CultureInfo.InvariantCulture);
    }

    private static void SelectOtpOption(ComboBox input, string value)
        => input.SelectedItem = input.Items.OfType<ComboBoxItem>()
            .FirstOrDefault(item => item.Content is string option && option == value);

    private void SetOtpEditing(bool editing)
    {
        EditOtpButton.IsVisible = !editing && _selectedOtp is not null;
        CancelOtpEditButton.IsVisible = editing && _selectedOtp is not null;
        SaveOtpButton.Content = _selectedOtp is null ? "Save OTP" : "Save Changes";
        OtpEditor.IsVisible = editing;
        OtpDetails.IsVisible = !editing && _selectedOtp is not null;
    }

    private void StopTotpCode()
    {
        _totpTimer.Stop();
        if (_openTotp is { } entry)
        {
            entry.Code.Text = null;
            entry.Remaining.Text = null;
        }

        _openTotp = null;
        _lastTotpSecond = null;
    }
}
