using System.Globalization;
using Avalonia.Automation;
using Avalonia.Controls;
using Avalonia.Interactivity;
using ShellKrypt.Vault.Cryptography;
using ShellKrypt.Vault.Storage;
using SQLitePCL;

namespace ShellKrypt.Android.Views;

public partial class UnlockedVaultView : UserControl
{
    private sqlite3? _database;
    private Guid _deviceId;
    private bool _isBusy;
    private TaskCompletionSource? _databaseClosed;
    private VaultLoginSummary? _openLogin;
    private VaultCardSummary? _openCard;
    private bool _hasLinkedLoginOtp;

    internal event EventHandler? LockRequested;

    public UnlockedVaultView()
    {
        InitializeComponent();
        _totpTimer.Tick += (_, _) => UpdateTotpCode();
        CardNumberInput.TextChanged += (_, _) => UpdateCardNumberWarning();
    }

    internal Task OpenAsync(sqlite3 database, string name, Guid deviceId)
    {
        _database = database;
        _deviceId = deviceId;
        VaultName.Text = name;
        return RefreshRecordsAsync();
    }

    internal Task CloseAsync()
    {
        sqlite3? database = _database;
        _database = null;

        if (_isBusy)
        {
            _databaseClosed ??= new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        }
        else
        {
            database?.Dispose();
        }

        SetLoginFields(null);
        SetCardFields(null);
        ClearOtpPage();
        ClearRecordMetadata();
        LoginList.ItemsSource = null;
        CardList.ItemsSource = null;
        OtpList.ItemsSource = null;
        return _databaseClosed?.Task ?? Task.CompletedTask;
    }

    private void OnLockClicked(object? sender, RoutedEventArgs e)
        => LockRequested?.Invoke(this, EventArgs.Empty);

    private void OnNewLoginClicked(object? sender, RoutedEventArgs e)
        => ShowForm(LoginForm);

    private async void OnLoginClicked(object? sender, RoutedEventArgs e)
    {
        if (sender is not Avalonia.Controls.Button { DataContext: VaultLoginSummary login })
        {
            return;
        }

        await OpenLoginAsync(login);
    }

    private Task OpenLoginAsync(VaultLoginSummary login)
        => RunStorageActionAsync(database =>
        {
            VaultLoginEntry? entry = new VaultLoginStore(database).Find(login.Id);
            VaultTotpEntry? otp = entry?.OtpItemId is { } otpId
                ? new VaultTotpStore(database).Find(otpId) : null;
            return (Login: entry, Otp: otp);
        }, details =>
        {
            if (details.Login is null)
            {
                ShowError("This login is no longer available.");
                return;
            }

            StopTotpCode();
            SetLoginFields(details.Login, login);
            ShowRecordDetails(LoginForm, login.Id, login.CreatedAt);
            if (details.Otp is { } otp)
            {
                LoginTotpDetails.IsVisible = true;
                StartTotpCode(LoginTotpCode, LoginTotpRemaining, otp.Secret, otp.Algorithm,
                    otp.Digits, otp.PeriodSeconds);
            }
        }, "The login could not be loaded.");

    private void OnNewCardClicked(object? sender, RoutedEventArgs e)
        => ShowForm(CardForm);

    private async void OnCardClicked(object? sender, RoutedEventArgs e)
    {
        if (sender is not Avalonia.Controls.Button { DataContext: VaultCardSummary card })
        {
            return;
        }

        await OpenCardAsync(card);
    }

    private Task OpenCardAsync(VaultCardSummary card)
        => RunStorageActionAsync(database => new VaultCardStore(database).Find(card.Id), entry =>
        {
            if (entry is null)
            {
                ShowError("This card is no longer available.");
                return;
            }

            SetCardFields(entry, card);
            ShowRecordDetails(CardForm, card.Id, card.CreatedAt);
        }, "The card could not be loaded.");

    private void OnEditCardClicked(object? sender, RoutedEventArgs e)
    {
        SetCardEditable(true);
        ErrorText.IsVisible = false;
    }

    private async void OnCancelCardEditClicked(object? sender, RoutedEventArgs e)
    {
        if (_openCard is { } card)
        {
            await OpenCardAsync(card);
        }
    }

    private void OnBackClicked(object? sender, RoutedEventArgs e)
        => ShowList();

    private void OnEditLoginClicked(object? sender, RoutedEventArgs e)
    {
        SetPasswordVisibility(false);
        SetLoginEditable(true);
        ErrorText.IsVisible = false;
    }

    private async void OnCancelLoginEditClicked(object? sender, RoutedEventArgs e)
    {
        if (_openLogin is { } login)
        {
            await OpenLoginAsync(login);
        }
    }

    private void OnGeneratePasswordClicked(object? sender, RoutedEventArgs e)
        => PasswordInput.Text = PasswordGenerator.Generate();

    private void OnTogglePasswordVisibilityClicked(object? sender, RoutedEventArgs e)
        => SetPasswordVisibility(!PasswordInput.RevealPassword);

    private void SetPasswordVisibility(bool visible)
    {
        PasswordInput.RevealPassword = visible;
        PasswordVisibilityButton.Content = visible ? "Hide" : "Show";
        AutomationProperties.SetName(PasswordVisibilityButton, visible ? "Hide password" : "Show password");
    }

    private void OnWebsiteLostFocus(object? sender, RoutedEventArgs e)
    {
        if (!UrlInput.IsReadOnly)
        {
            UrlInput.Text = VaultLoginStore.NormalizeWebsite(UrlInput.Text);
        }
    }

    private async void OnSaveClicked(object? sender, RoutedEventArgs e)
    {
        string title = TitleInput.Text?.Trim() ?? "";
        if (title.Length == 0)
        {
            ShowError("Enter a title.");
            return;
        }

        string? url = UrlInput.Text;
        string? username = OptionalText(UsernameInput.Text);
        string? email = OptionalText(EmailInput.Text);
        string? password = OptionalText(PasswordInput.Text);
        string? notes = OptionalText(NotesInput.Text);
        string? totpSecret = string.IsNullOrWhiteSpace(LoginTotpInput.Text) ? null : LoginTotpInput.Text;

        Guid? loginId = _openLogin?.Id;
        await SaveRecordAsync(database =>
        {
            var store = new VaultLoginStore(database);
            return loginId is { } id
                ? store.Update(_deviceId, id, new VaultLoginEntry(title, url, email, password, notes, username), totpSecret)
                : store.Add(_deviceId, title, url, email, password, notes, username, totpSecret);
        }, "The login could not be saved.");
    }

    private async void OnSaveCardClicked(object? sender, RoutedEventArgs e)
    {
        string title = CardTitleInput.Text?.Trim() ?? "";
        if (title.Length == 0)
        {
            ShowError("Enter a title.");
            return;
        }

        if (!TryReadOptionalInteger(ExpiryMonthInput.Text, out int? month) || month is < 1 or > 12)
        {
            ShowError("Enter an expiry month between 1 and 12, or leave it blank.");
            return;
        }

        if (!TryReadOptionalInteger(ExpiryYearInput.Text, out int? year))
        {
            ShowError("Enter a positive expiry year, or leave it blank.");
            return;
        }

        var card = new VaultCardEntry(title)
        {
            CardholderName = OptionalText(CardholderNameInput.Text),
            CardNumber = OptionalText(CardNumberInput.Text),
            ExpiryMonth = month,
            ExpiryYear = year,
            ValidationCode = OptionalText(ValidationCodeInput.Text),
            Pin = OptionalText(PinInput.Text),
            Notes = OptionalText(CardNotesInput.Text)
        };

        Guid? cardId = _openCard?.Id;
        await SaveRecordAsync(database =>
        {
            var store = new VaultCardStore(database);
            return cardId is { } id ? store.Update(_deviceId, id, card) : store.Add(_deviceId, card);
        }, "The card could not be saved.");
    }

    private async Task SaveRecordAsync(Func<sqlite3, Guid> save, string errorMessage)
    {
        try
        {
            if (await RunStorageActionAsync(save, _ => ShowList(), errorMessage))
            {
                await RefreshRecordsAsync();
            }
        }
        catch (FormatException exception)
        {
            if (_database is not null)
            {
                ShowError(exception.Message);
            }
        }
    }

    private Task RefreshRecordsAsync()
        => RunStorageActionAsync(database => (Logins: new VaultLoginStore(database).List(),
            Cards: new VaultCardStore(database).List(), Otps: new VaultTotpStore(database).List()), records =>
        {
            LoginList.ItemsSource = records.Logins;
            CardList.ItemsSource = records.Cards;
            OtpList.ItemsSource = records.Otps;
            LoginsHeading.IsVisible = records.Logins.Count > 0;
            CardsHeading.IsVisible = records.Cards.Count > 0;
            OtpsHeading.IsVisible = records.Otps.Count > 0;
            EmptyText.IsVisible = !LoginsHeading.IsVisible && !CardsHeading.IsVisible && !OtpsHeading.IsVisible;
        }, "Records could not be loaded.");

    private async Task<bool> RunStorageActionAsync<T>(
        Func<sqlite3, T> operation, Action<T> onSuccess, string errorMessage)
    {
        if (_database is not { } database || _isBusy)
        {
            return false;
        }

        _isBusy = true;
        ContentArea.IsEnabled = false;
        ErrorText.IsVisible = false;

        T result;
        try
        {
            result = await Task.Run(() => operation(database));
        }
        catch (InvalidOperationException)
        {
            if (_database is not null)
            {
                ShowError(errorMessage);
            }

            return false;
        }
        finally
        {
            _isBusy = false;
            if (_database is null)
            {
                database.Dispose();
                _databaseClosed?.TrySetResult();
            }
            else
            {
                ContentArea.IsEnabled = true;
            }
        }

        if (_database is null)
        {
            return false;
        }

        onSuccess(result);
        return true;
    }

    private void SetLoginFields(VaultLoginEntry? entry, VaultLoginSummary? login = null)
    {
        _openLogin = login;
        _hasLinkedLoginOtp = entry?.OtpItemId is not null;
        TitleInput.Text = entry?.Title;
        UrlInput.Text = entry?.Url;
        UsernameInput.Text = entry?.Username;
        EmailInput.Text = entry?.Email;
        SetPasswordVisibility(false);
        PasswordInput.Text = entry?.Password;
        NotesInput.Text = entry?.Notes;
        LoginTotpInput.Clear();
        LoginTotpDetails.IsVisible = false;
        SetLoginEditable(entry is null);
    }

    private void SetLoginEditable(bool editable)
    {
        TitleInput.IsReadOnly = !editable;
        UrlInput.IsReadOnly = !editable;
        UsernameInput.IsReadOnly = !editable;
        EmailInput.IsReadOnly = !editable;
        PasswordInput.IsReadOnly = !editable;
        NotesInput.IsReadOnly = !editable;
        LoginTotpEditor.IsVisible = editable && !_hasLinkedLoginOtp;
        GeneratePasswordButton.IsVisible = editable;
        EditLoginButton.IsVisible = !editable;
        CancelLoginEditButton.IsVisible = editable && _openLogin is not null;
        SaveButton.Content = _openLogin is null ? "Save Login" : "Save Changes";
        SaveButton.IsVisible = editable;
    }

    private void SetCardFields(VaultCardEntry? entry, VaultCardSummary? card = null)
    {
        _openCard = card;
        CardTitleInput.Text = entry?.Title;
        CardholderNameInput.Text = entry?.CardholderName;
        CardNumberInput.Text = entry?.CardNumber;
        ExpiryMonthInput.Text = entry?.ExpiryMonth?.ToString(CultureInfo.InvariantCulture);
        ExpiryYearInput.Text = entry?.ExpiryYear?.ToString(CultureInfo.InvariantCulture);
        ValidationCodeInput.Text = entry?.ValidationCode;
        PinInput.Text = entry?.Pin;
        CardNotesInput.Text = entry?.Notes;
        SetCardEditable(entry is null);
    }

    private void SetCardEditable(bool editable)
    {
        CardTitleInput.IsReadOnly = !editable;
        CardholderNameInput.IsReadOnly = !editable;
        CardNumberInput.IsReadOnly = !editable;
        ExpiryMonthInput.IsReadOnly = !editable;
        ExpiryYearInput.IsReadOnly = !editable;
        ValidationCodeInput.IsReadOnly = !editable;
        PinInput.IsReadOnly = !editable;
        CardNotesInput.IsReadOnly = !editable;
        UpdateCardNumberWarning();
        EditCardButton.IsVisible = !editable;
        CancelCardEditButton.IsVisible = editable && _openCard is not null;
        SaveCardButton.Content = _openCard is null ? "Save Card" : "Save Changes";
        SaveCardButton.IsVisible = editable;
    }

    private void UpdateCardNumberWarning()
    {
        string? number = CardNumberInput.Text;
        CardNumberWarning.IsVisible = !CardNumberInput.IsReadOnly
            && !string.IsNullOrWhiteSpace(number)
            && !CardNumberValidator.PassesLuhn(number);
    }

    private void ShowForm(Panel form)
    {
        ErrorText.IsVisible = false;
        ListPage.IsVisible = false;
        LoginForm.IsVisible = ReferenceEquals(form, LoginForm);
        CardForm.IsVisible = ReferenceEquals(form, CardForm);
        OtpPage.IsVisible = ReferenceEquals(form, OtpPage);
        ContentArea.Offset = default;
    }

    private void ShowRecordDetails(Panel form, Guid id, DateTimeOffset createdAt)
    {
        ShowForm(form);
        string localTime = createdAt.ToLocalTime().ToString("g", CultureInfo.CurrentCulture);
        RecordCreatedText.Text = $"Created {localTime}";
        RecordIdText.Text = $"Item ID {id:D}";
        RecordCreatedText.IsVisible = true;
        RecordIdText.IsVisible = true;
    }

    private void ClearRecordMetadata()
    {
        RecordCreatedText.Text = null;
        RecordIdText.Text = null;
        RecordCreatedText.IsVisible = false;
        RecordIdText.IsVisible = false;
    }

    private void ShowList()
    {
        SetLoginFields(null);
        SetCardFields(null);
        ClearOtpPage();
        ClearRecordMetadata();
        ErrorText.IsVisible = false;
        LoginForm.IsVisible = false;
        CardForm.IsVisible = false;
        OtpPage.IsVisible = false;
        ListPage.IsVisible = true;
        ContentArea.Offset = default;
    }

    private void ShowError(string message)
    {
        ErrorText.Text = message;
        ErrorText.IsVisible = true;
    }

    private static string? OptionalText(string? text)
        => string.IsNullOrEmpty(text) ? null : text;

    private static bool TryReadOptionalInteger(string? text, out int? number)
    {
        number = null;
        if (string.IsNullOrWhiteSpace(text))
        {
            return true;
        }

        if (!int.TryParse(text.Trim(), NumberStyles.None, CultureInfo.InvariantCulture, out int parsed))
        {
            return false;
        }

        number = parsed;
        return true;
    }
}
