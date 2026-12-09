namespace AndroidSecurityAdvisor;
sealed partial class MainForm
{
 readonly Label securityProgress=new(){Dock=DockStyle.Fill,AutoEllipsis=true};
 readonly Button securityStop=new(){AutoSize=true};
 readonly Label securitySummary=new(){Dock=DockStyle.Top,Height=105};
 readonly DataGridView securityGrid=Grid();
 readonly Button securityScan=new(){AutoSize=true},securityDatabase=new(){AutoSize=true},securitySetup=new(){AutoSize=true},securityUpdate=new(){AutoSize=true};
 bool updatingDefinitions;
 void BuildSecurityCenter()
 {
  var p=Stack(90,105,32,-100);
  var bar=new FlowLayoutPanel{Dock=DockStyle.Fill,AutoScroll=true,WrapContents=true};
  bar.Controls.AddRange(new Control[]{securityScan,securityStop,securityDatabase,securitySetup,securityUpdate});
  p.Controls.Add(bar,0,0);p.Controls.Add(securitySummary,0,1);p.Controls.Add(securityProgress,0,2);p.Controls.Add(securityGrid,0,3);
  AddTab(p);Theme(bar);securityScan.BackColor=Accent;
  securityScan.Click+=async(_,_)=>await DeepRun();
  securityStop.Click+=(_,_)=>cts?.Cancel();
  securityDatabase.Click+=(_,_)=>{ManageDatabase();RefreshSecurity();};
  securitySetup.Click+=(_,_)=>ShowEngineManager();
  securityUpdate.Click+=async(_,_)=>await UpdateClamDefinitions();
 }
 void UpdateSecurityActions()
 {
  bool idle=cts==null&&!detecting&&!loading&&!updatingDefinitions;
  securityUpdate.Enabled=securitySetup.Enabled=idle;
  securityScan.Enabled=deepStart.Enabled=idle;
  securityStop.Enabled=cts!=null;
  securityDatabase.Enabled=deepDatabase.Enabled=deepSystem.Enabled=idle;
 }
 async Task UpdateClamDefinitions()
 {
  if(cts!=null||detecting||loading||updatingDefinitions)return;
  if(!File.Exists(LocalMalware.FreshExe)){MessageBox.Show(this,LocalMalware.FreshExe);return;}
  updatingDefinitions=true;UpdateSecurityActions();
  try{
   Directory.CreateDirectory(LocalMalware.ClamDatabase);
   var config=Path.Combine(LocalMalware.ClamDatabase,"freshclam.conf");
   File.WriteAllText(config,"DatabaseMirror database.clamav.net\n");
   securityProgress.Text=T("Updating definitions...","جاري تحديث القواعد...");
   var result=await LocalMalware.Run(LocalMalware.FreshExe,new[]{"--config-file="+config,"--datadir="+LocalMalware.ClamDatabase},CancellationToken.None);
   securityProgress.Text=result.Code==0?T("Update completed","اكتمل التحديث"):T("Update failed","فشل التحديث");
   MessageBox.Show(this,result.Output,securityProgress.Text);
  }catch(Exception ex){securityProgress.Text=ex.Message;MessageBox.Show(this,ex.Message);}
  finally{updatingDefinitions=false;UpdateSecurityActions();RefreshSecurity();}
 }
 void RefreshSecurity(){securityScan.Text=T("Start antivirus scan","بدء فحص الفيروسات");securityStop.Text=T("Stop scan","إيقاف الفحص");securityDatabase.Text=T("Manage definitions","إدارة قواعد الكشف");securitySetup.Text=T("Engine manager","إدارة المحركات");securityUpdate.Text=T("Update ClamAV database","تحديث قاعدة ClamAV");var clam=File.Exists(LocalMalware.ClamExe);var yara=File.Exists(Path.Combine(AppContext.BaseDirectory,"Tools","YARA","yara64.exe"));var db=LocalMalware.ClamDatabase;var definitions=Directory.Exists(db)&&Directory.EnumerateFiles(db).Any(f=>new[]{".cvd",".cld"}.Contains(Path.GetExtension(f),StringComparer.OrdinalIgnoreCase));int count=0;try{count=LocalMalware.Load().Count;}catch(IOException){}catch(UnauthorizedAccessException){}securitySummary.Text=$"ClamAV: {T(clam&&definitions?"Files present":"Not configured",clam&&definitions?"الملفات موجودة":"غير مجهز")} | YARA: {T(yara&&File.Exists(Path.Combine(LocalMalware.Root,"android.yar"))?"Files present":"Not configured",yara&&File.Exists(Path.Combine(LocalMalware.Root,"android.yar"))?"الملفات موجودة":"غير مجهز")} | SHA-256: {count}\n"+T("Scanned / Detected / Review / Incomplete","المفحوص / المكتشف / المراجعة / غير المكتمل")+$": {deepRows.Count} / {deepRows.Count(x=>x.LocalDetection=="Detected")} / {deepRows.Count(x=>x.LocalDetection=="Review")} / {deepRows.Count(x=>x.LocalDetection is "Incomplete" or "Not checked")} ";securityGrid.DataSource=deepRows.Select(x=>new{x.Package,x.File,Detection=x.LocalDetection,Evidence=x.LocalEvidence}).ToArray();Headers(securityGrid,new[]{"Package","APK","Detection","Evidence"},new[]{"التطبيق","الملف","الكشف","الأدلة"});}
}
