namespace AndroidSecurityAdvisor;

sealed class TermsDialog : Form
{
    readonly ComboBox language = new() { DropDownStyle = ComboBoxStyle.DropDownList, Width = 150 };
    readonly Label heading = new() { Dock = DockStyle.Fill, Font = new Font("Segoe UI", 16, FontStyle.Bold) };
    readonly RichTextBox terms = new() { Dock = DockStyle.Fill, ReadOnly = true, DetectUrls = false, BorderStyle = BorderStyle.None, BackColor = Color.FromArgb(30, 42, 56), ForeColor = Color.White };
    readonly CheckBox consent = new() { Dock = DockStyle.Fill, AutoSize = false };
    readonly Button accept = new() { AutoSize = true, Enabled = false };
    readonly Button decline = new() { AutoSize = true, DialogResult = DialogResult.Cancel };
    readonly FlowLayoutPanel actions = new() { Dock = DockStyle.Fill, WrapContents = false };
    public int LanguageIndex => language.SelectedIndex;
    public TermsDialog(int initialLanguage = 1)
    {
        StartPosition = FormStartPosition.CenterScreen;
        ClientSize = new Size(800, 680); MinimumSize = new Size(580, 500);
        Font = new Font("Segoe UI", 10); BackColor = Color.FromArgb(16, 23, 34); ForeColor = Color.White;
        var layout = new TableLayoutPanel { Dock = DockStyle.Fill, ColumnCount = 1, RowCount = 5, Padding = new Padding(18) };
        layout.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        foreach (int h in new[] { 48, 48, -1, 84, 58 }) layout.RowStyles.Add(new RowStyle(h < 0 ? SizeType.Percent : SizeType.Absolute, h < 0 ? 100 : h));
        language.Items.AddRange(new object[] { "English", "العربية" });
        layout.Controls.Add(language, 0, 0); layout.Controls.Add(heading, 0, 1); layout.Controls.Add(terms, 0, 2); layout.Controls.Add(consent, 0, 3); layout.Controls.Add(actions, 0, 4);
        accept.Margin = decline.Margin = new Padding(6);
        accept.Padding = decline.Padding = new Padding(12, 6, 12, 6);
        actions.Controls.AddRange(new Control[] { accept, decline }); Controls.Add(layout);
        accept.BackColor = Color.FromArgb(20, 110, 100); decline.BackColor = Color.FromArgb(45, 58, 73);
        accept.FlatStyle = decline.FlatStyle = FlatStyle.Flat;
        consent.CheckedChanged += (_, _) => accept.Enabled = consent.Checked;
        accept.Click += (_, _) => { if (consent.Checked) DialogResult = DialogResult.OK; };
        CancelButton = decline;
        language.SelectedIndexChanged += (_, _) => Translate();
        language.SelectedIndex = initialLanguage == 1 ? 1 : 0;
    }
    void Translate()
    {
        bool ar = LanguageIndex == 1;
        string T(string en, string arabic) => ar ? arabic : en;
        Text = heading.Text = T("Terms of use and privacy", "شروط الاستخدام والخصوصية");
        RightToLeft = ar ? RightToLeft.Yes : RightToLeft.No;
        RightToLeftLayout = false;
        language.Anchor = ar ? AnchorStyles.Right : AnchorStyles.Left;
        language.RightToLeft = RightToLeft;
        heading.TextAlign = ar ? ContentAlignment.MiddleRight : ContentAlignment.MiddleLeft;
        terms.RightToLeft = RightToLeft;
        terms.Text = T(
            "Android Security Advisor — Mohamed Salah\n\nThis free tool is intended for defensive security analysis, privacy awareness and authorized device inspection.\n\nUse it only on devices you own or have explicit lawful authorization to inspect. Unauthorized monitoring and privacy violations may be unlawful. This safety guidance does not restrict the rights granted by the GPL-3.0 license.\n\nYour privacy comes first.\n\n• Scanning and analysis take place locally on your computer.\n• Scan reports are not sent to the developer.\n• The application does not read conversation contents or personal photos.\n• No account or personal registration is required.\n• The app does not automatically upload files; optional Defender scanning follows Windows cloud and sample submission settings.\n• Online verification services are optional and subject to your consent.\n\nYour data is under your control.\n\nReports may contain sensitive technical information; protect them and share only with authorization. Optional IP lookup sends the selected address to an external service.\n\nOptional database updates and manual VirusTotal actions require internet access. External services have their own privacy policies; do not upload confidential files without permission.\n\nResults are advisory, not a guarantee of security or conclusive forensic evidence. You are responsible for lawful use. Third-party tools retain their respective licenses.",
            "مستشار أمان أندرويد — محمد صلاح\n\nبرنامج مجاني للتحليل الأمني الدفاعي والتوعية بالخصوصية وفحص الأجهزة المصرح بها.\n\nاستخدم البرنامج فقط على الأجهزة التي تمتلكها أو لديك تفويض قانوني صريح بفحصها. قد تكون المراقبة غير المصرح بها وانتهاكات الخصوصية مخالفة للقانون. لا تقيد هذه الإرشادات الحقوق التي يمنحها ترخيص GPL-3.0.\n\nخصوصيتك أولويتنا.\n\n• تتم عمليات الفحص والتحليل محليًا على جهاز الكمبيوتر.\n• لا يتم إرسال تقارير الفحص إلى المطور.\n• لا يقرأ البرنامج محتوى المحادثات أو الصور الشخصية.\n• لا يتطلب إنشاء حساب أو تسجيل بيانات شخصية.\n• لا يرفع البرنامج الملفات تلقائيًا؛ يخضع فحص Defender الاختياري لإعدادات السحابة وإرسال العينات في ويندوز.\n• استخدام خدمات التحقق عبر الإنترنت اختياري ويخضع لموافقتك.\n\nبياناتك تحت سيطرتك.\n\nقد تحتوي التقارير على معلومات تقنية حساسة؛ احمها ولا تشاركها دون تفويض. يرسل الاستعلام الاختياري عن IP العنوان المحدد إلى خدمة خارجية.\n\nيتطلب تحديث قواعد الكشف واستخدام VirusTotal اليدوي اتصالًا بالإنترنت. للخدمات الخارجية سياسات خصوصية مستقلة؛ لا ترفع ملفات سرية دون إذن.\n\nالنتائج استرشادية ولا تضمن الأمان ولا تمثل دليلًا جنائيًا قاطعًا. يتحمل المستخدم مسؤولية الاستخدام القانوني. تخضع الأدوات الخارجية لتراخيصها الخاصة.");
        terms.SelectAll(); terms.SelectionAlignment = ar ? HorizontalAlignment.Right : HorizontalAlignment.Left; terms.Select(0, 0);
        consent.Text = T("I own the device or have explicit lawful authorization to inspect it, and I accept these terms.", "أقر بأنني أمتلك الجهاز أو لدي تفويض قانوني صريح بفحصه، وأوافق على هذه الشروط.");
        accept.Text = T("Accept and continue", "أوافق وأتابع"); decline.Text = T("Decline and exit", "رفض وخروج");
        actions.FlowDirection = ar ? FlowDirection.RightToLeft : FlowDirection.LeftToRight;
        consent.Checked = false;
    }
}
