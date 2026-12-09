using System.Diagnostics;
using System.Security.Cryptography;
using System.Text.RegularExpressions;
namespace AndroidSecurityAdvisor;
sealed partial class MainForm
{
 ApkFinding? SelectedApk() => deepGrid.CurrentRow?.DataBoundItem is ApkFinding row && Regex.IsMatch(row.SHA256, "^[a-fA-F0-9]{64}$") ? row : null;
 static void OpenWeb(string url) => Process.Start(new ProcessStartInfo(url){UseShellExecute=true});
 void OpenDeepHash()
 {
  if(SelectedApk() is not ApkFinding row)return;
  try{OpenWeb("https://www.virustotal.com/gui/file/"+row.SHA256);}catch(Exception ex){deepStatus.Text=ex.Message;}
 }
 void CopyDeepHash(){if(SelectedApk() is not ApkFinding row)return;try{Clipboard.SetText(row.SHA256);deepStatus.Text=T("SHA-256 copied","تم نسخ البصمة");}catch(Exception ex){deepStatus.Text=ex.Message;}}
 void RecordManual()
 {
  if(cts!=null||SelectedApk() is not ApkFinding row)return;
  using var dialog=new Form{Text=T("Manual VirusTotal result","نتيجة VirusTotal اليدوية"),Width=450,Height=230,StartPosition=FormStartPosition.CenterParent};
  var panel=new FlowLayoutPanel{Dock=DockStyle.Fill,FlowDirection=FlowDirection.TopDown,WrapContents=false,Padding=new Padding(12)};
  var choice=new ComboBox{DropDownStyle=ComboBoxStyle.DropDownList,Width=380};choice.Items.AddRange(new object[]{"No detections","Malicious","Suspicious","Unknown hash","Not checked"});choice.SelectedIndex=4;
  var save=new Button{Text=T("Save","حفظ"),DialogResult=DialogResult.OK,AutoSize=true};panel.Controls.Add(new Label{Text=T("Record the result you observed on the website","سجل النتيجة التي شاهدتها على الموقع"),AutoSize=true});panel.Controls.Add(choice);panel.Controls.Add(save);dialog.Controls.Add(panel);dialog.AcceptButton=save;
  if(dialog.ShowDialog(this)!=DialogResult.OK)return;
  for(int i=0;i<deepRows.Count;i++)if(deepRows[i].SHA256==row.SHA256)deepRows[i]=deepRows[i] with{Reputation="Manual: "+choice.Text+" | "+DateTimeOffset.UtcNow.ToString("u")};RefreshDeep();
 }
 async Task SaveSelectedApk(bool web)
 {
  if(cts!=null||detecting||loading||SelectedApk() is not ApkFinding row)return;
  if(devices.SelectedItem is not string serial||!deviceStates.TryGetValue(serial,out var state)||state!="device"){deepStatus.Text=T("Connect authorized device","وصل الهاتف المصرح به");return;}
  if(web&&MessageBox.Show(this,T("Save the APK and open VirusTotal? You must choose the file on the website yourself. Uploaded samples may be shared.","حفظ التطبيق وفتح VirusTotal؟ اختر الملف بنفسك على الموقع. قد تتم مشاركة العينات المرفوعة."),"VirusTotal",MessageBoxButtons.YesNo)!=DialogResult.Yes)return;
  using var save=new SaveFileDialog{Filter="APK|*.apk",FileName=row.Package+"_"+row.File,OverwritePrompt=true};if(save.ShowDialog(this)!=DialogResult.OK)return;
  cts=new();var ct=cts.Token;UpdateDeviceActions();stop.Enabled=true;deepStart.Enabled=deepSave.Enabled=deepUpload.Enabled=deepDatabase.Enabled=false;
  var dir=Path.Combine(Path.GetTempPath(),"GWExport_"+Guid.NewGuid().ToString("N"));
  try{
   Directory.CreateDirectory(dir);var adb=new Adb(path.Text,serial);var paths=await adb.Run(ct,"shell","pm path "+row.Package);if(paths.Code!=0)throw new IOException("APK path unavailable");
   var local=Path.Combine(dir,"sample.apk");bool matched=false;
   foreach(var remote in paths.Output.Split('\n').Select(x=>x.Trim()).Where(x=>x.StartsWith("package:/")&&Path.GetFileName(x[8..])==row.File)){
    File.Delete(local);var pull=await adb.Run(ct,"pull",remote[8..],local);if(pull.Code!=0||!File.Exists(local))continue;
    using var stream=File.OpenRead(local);var hash=Convert.ToHexString(await SHA256.HashDataAsync(stream,ct));if(hash.Equals(row.SHA256,StringComparison.OrdinalIgnoreCase)){matched=true;break;}
   }
   if(!matched)throw new IOException("APK changed or extraction failed; rescan");ct.ThrowIfCancellationRequested();File.Copy(local,save.FileName,true);deepStatus.Text=T("APK saved and hash verified: ","تم الحفظ والتحقق من البصمة: ")+save.FileName;
   if(web){OpenWeb("https://www.virustotal.com/gui/home/upload");MessageBox.Show(this,T("Choose this saved file on VirusTotal:\n","اختر الملف المحفوظ على VirusTotal:\n")+save.FileName,"VirusTotal");}
  }catch(OperationCanceledException){deepStatus.Text=T("Cancelled","تم الإلغاء");}catch(Exception ex){deepStatus.Text=ex.Message;}finally{TryDelete(dir);cts.Dispose();cts=null;stop.Enabled=false;deepStart.Enabled=deepSave.Enabled=deepUpload.Enabled=deepDatabase.Enabled=true;UpdateDeviceActions();}
 }
}
