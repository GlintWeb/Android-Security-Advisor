namespace AndroidSecurityAdvisor;
sealed partial class MainForm
{
 void OpenReferences(){if(cts!=null)return;try{if(!File.Exists(IntegrityEngine.ReferencePath))IntegrityEngine.Save(IntegrityEngine.ReferencePath,new List<TrustedReference>());System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo("notepad.exe", "\""+IntegrityEngine.ReferencePath+"\""){UseShellExecute=true});deepStatus.Text=T("Edit trusted references, save and rescan. Never trust a sample solely because VirusTotal has no detections.","عدل المراجع الموثوقة واحفظ ثم أعد الفحص. عدم اكتشاف الفيروسات لا يجعل العينة مرجعًا موثوقًا.");}catch(Exception ex){deepStatus.Text=ex.Message;}}
}
