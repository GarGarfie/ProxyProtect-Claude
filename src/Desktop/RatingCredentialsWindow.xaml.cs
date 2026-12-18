using System;
using System.ComponentModel;
using System.Windows;
using System.Windows.Controls;
using RouteProtect.Core;
using static RouteProtect.Core.L10n;

namespace RouteProtect.Desktop;

public partial class RatingCredentialsWindow : Window
{
    private readonly RatingCredentials saved = RatingCredentialStore.Current;
    private bool clearScam, clearAbuse;

    public RatingCredentialsWindow()
    {
        InitializeComponent();
        MaxHeight = SystemParameters.WorkArea.Height;
        Title = T("第三方评分密钥", "IP rating API keys", "API-ключи для проверки IP");
        Description.Text = T(
            "可填写一家或两家的个人密钥。保存后，程序会通过专用通道自动向已配置的服务提交出口 IP，获取评分并使用你的查询额度。",
            "Add your own keys for either or both services. The app automatically sends the exit IP through the dedicated tunnel to configured services. These requests use your API quota.",
            "Добавьте личный ключ одного или обоих сервисов. Приложение автоматически отправит им внешний IP через выделенный туннель. Запросы расходуют вашу квоту.");
        StorageHint.Text = T(
            "密钥仅保存在本机当前用户的 Windows 凭据管理器中。留空保留原值，移除操作在保存后生效。",
            "Keys stay in Windows Credential Manager for your user on this PC. Leave fields blank to keep existing values. Removals take effect on save.",
            "Ключи хранятся в диспетчере учётных данных Windows для вашей учётной записи на этом ПК. Пустые поля сохраняют прежние значения. Удаление вступает в силу после сохранения.");
        UserLabel.Text = T("用户名", "Username", "Имя пользователя");
        ScamLabel.Text = AbuseLabel.Text = T("API 密钥", "API key", "API-ключ");
        CancelButton.Content = T("取消", "Cancel", "Отмена");
        SaveButton.Content = T("保存", "Save", "Сохранить");
        UpdateFields();
        if (RatingCredentialStore.ReadFailed)
        {
            SaveButton.IsEnabled = ScamFields.IsEnabled = AbuseFields.IsEnabled = false;
            Error(T("无法读取已有凭据，请检查 Windows 凭据管理器后重启客户端。",
                "Cannot read saved keys. Check Windows Credential Manager and restart the app.",
                "Не удалось прочитать ключи. Проверьте диспетчер учётных данных Windows и перезапустите приложение."));
        }
    }

    private void UpdateFields()
    {
        static void Show(Button remove, TextBlock hint, Panel fields, bool present, bool clearing, string site)
        {
            remove.Visibility = present ? Visibility.Visible : Visibility.Collapsed;
            remove.Content = clearing ? T("撤销移除", "Undo removal", "Отменить удаление") : T("移除密钥", "Remove key", "Удалить ключ");
            fields.Visibility = clearing ? Visibility.Collapsed : Visibility.Visible;
            hint.Text = clearing ? T("保存后将移除", "Will be removed on save", "Будет удалён после сохранения")
                : present ? T("已保存密钥", "Key saved", "Ключ сохранён") + "  ·  " + site
                : T("申请密钥", "Get a key", "Получить ключ") + "  ·  " + site;
        }
        Show(RemoveScam, ScamHint, ScamFields, saved.HasScamalytics, clearScam, "scamalytics.com");
        Show(RemoveAbuse, AbuseHint, AbuseFields, saved.HasAbuseIpDb, clearAbuse, "abuseipdb.com");
    }

    private void RemoveClicked(object sender, RoutedEventArgs e)
    {
        if (sender == RemoveScam) clearScam = !clearScam;
        else clearAbuse = !clearAbuse;
        ErrorText.Visibility = Visibility.Collapsed;
        UpdateFields();
    }

    private void SaveClicked(object sender, RoutedEventArgs e)
    {
        try
        {
            var value = saved.Edited(ScamUser.Text, ScamKey.Password, AbuseKey.Password, clearScam, clearAbuse);
            if (value != saved) RatingCredentialStore.Save(value);
            DialogResult = value != saved;
        }
        catch (ArgumentException)
        {
            Error(T("请检查密钥格式。首次配置或更换 Scamalytics 用户名时，请同时填写对应的密钥。",
                "Check the key format. Enter both the Scamalytics username and key when adding or changing accounts.",
                "Проверьте формат ключей. При добавлении или смене аккаунта Scamalytics укажите имя пользователя и ключ."));
        }
        catch (Exception ex) when (ex is Win32Exception or InvalidOperationException)
        {
            Error(T("保存失败，请检查 Windows 凭据管理器。", "Could not save keys. Check Windows Credential Manager.",
                "Не удалось сохранить ключи. Проверьте диспетчер учётных данных Windows."));
        }
    }

    private void Error(string message)
    {
        ErrorText.Text = message;
        ErrorText.Visibility = Visibility.Visible;
    }

    protected override void OnClosed(EventArgs e)
    {
        ScamKey.Clear();
        AbuseKey.Clear();
        base.OnClosed(e);
    }
}
