using System;
using System.Windows;

namespace RouteProtect.Desktop;

public partial class TextPreview : Window
{
    public TextPreview(string title, string description, string content, bool canSave)
    {
        InitializeComponent();
        Height = Math.Min(Height, SystemParameters.WorkArea.Height);
        Width = Math.Min(Width, SystemParameters.WorkArea.Width);
        Title = title;
        Description.Text = description;
        TextContent.Text = content;
        System.Windows.Automation.AutomationProperties.SetName(TextContent, title);
        SaveButton.Visibility = canSave ? Visibility.Visible : Visibility.Collapsed;
    }

    private void SaveClicked(object sender, RoutedEventArgs e) => DialogResult = true;
}
