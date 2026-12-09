namespace AndroidSecurityAdvisor;
sealed partial class MainForm
{
 void ShowAbout()
 {
  MessageBox.Show(this, ProductTitle + "\n" + ProductVersion + "\n" + ProductSlogan + "\n\n" + T(
   "Free security and privacy analysis.\nDesigned & Developed by Mohamed Salah.\n\nAnalysis is local; optional database updates and manual VirusTotal actions require internet access. Scan results are not a guarantee of device security.\n\nThird-party tools: Android SDK Platform-Tools, APKSigner, ClamAV and YARA (when installed). Their respective licenses apply.",
   "برنامج مجاني لتحليل الأمان والخصوصية.\nتصميم وتطوير محمد صلاح.\n\nالتحليل محلي؛ تحديث القواعد واستخدام VirusTotal اليدوي يتطلبان الإنترنت. نتائج الفحص لا تضمن خلو الجهاز من التهديدات.\n\nتخضع أدوات ADB وAPKSigner وClamAV وYARA لتراخيصها الخاصة."),
   T("About Android Security Advisor","عن مستشار أمان أندرويد"), MessageBoxButtons.OK, MessageBoxIcon.Information, MessageBoxDefaultButton.Button1, Arabic ? MessageBoxOptions.RtlReading | MessageBoxOptions.RightAlign : (MessageBoxOptions)0);
 }
}
