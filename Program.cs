using System.Diagnostics;
using System.IO.Compression;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace AndroidSecurityAdvisor;
static class Program
{
    [STAThread] static void Main() { ApplicationConfiguration.Initialize(); using var terms = new TermsDialog(); if (terms.ShowDialog() != DialogResult.OK) return; Application.Run(new MainForm(terms.LanguageIndex)); }
}
record Check(string Name, string Command);
record Result(string Name, string Command, int ExitCode, string Status, string StartedUtc, string EndedUtc);
static class Catalog
{
    public static readonly Check[] All = new[] {
        new Check("Properties", "getprop"), new("DeviceTime", "date"), new("Users", "pm list users"),
        new("SELinux", "getenforce"), new("RootIndicators", "command -v su"),
        new("Mounts", "cat /proc/mounts"), new("Packages", "pm list packages -f -i -U"),
        new("ThirdParty", "pm list packages -3 -i -U"), new("DisabledPackages", "pm list packages -d"),
        new("PackageDetails", "dumpsys package"), new("Instrumentation", "pm list instrumentation -f"),
        new("Libraries", "pm list libraries"), new("Processes", "ps -A -o USER,PID,PPID,VSZ,RSS,NAME"),
        new("Threads", "ps -AT"), new("ActivityProcesses", "dumpsys activity processes"),
        new("Memory", "dumpsys meminfo"), new("CPU", "dumpsys cpuinfo"), new("NativeServices", "service list"),
        new("SystemServices", "dumpsys -l"), new("AppOps", "dumpsys appops"),
        new("Camera", "dumpsys media.camera"), new("CameraAppOps", "dumpsys appops --op CAMERA"),
        new("Audio", "dumpsys audio"), new("MicrophoneAppOps", "dumpsys appops --op RECORD_AUDIO"),
        new("Location", "dumpsys location"), new("ScreenCapture", "dumpsys media_projection"),
        new("Providers", "dumpsys activity providers"), new("Clipboard", "dumpsys clipboard"),
        new("DevicePolicy", "dumpsys device_policy"), new("Accessibility", "dumpsys accessibility"),
        new("RunningServices", "dumpsys activity services"), new("Jobs", "dumpsys jobscheduler"),
        new("Alarms", "dumpsys alarm"), new("Broadcasts", "dumpsys activity broadcasts"),
        new("Sockets", "ss -tunape"), new("NetworkStats", "dumpsys netstats detail"),
        new("Connectivity", "dumpsys connectivity"), 
        new("VPN", "dumpsys vpn_management"), new("Routes", "ip route show table all"),
         new("CrashLog", "logcat -b crash -d"),
        new("DropBox", "dumpsys dropbox"), new("Battery", "dumpsys battery"),
        new("BatteryStats", "dumpsys batterystats"), new("Power", "dumpsys power"),
        new("UsageStats", "dumpsys usagestats"), new("WindowPolicy", "dumpsys window policy"),
        new("Foreground", "dumpsys activity activities"), new("InputMethods", "ime list -a"),
        new("Notification", "dumpsys notification"), new("SettingsGlobal", "settings list global"),
         new("WhatsApp", "cmd appops get com.whatsapp"),
        new("WhatsAppBusiness", "cmd appops get com.whatsapp.w4b"),
        new("Overlay", "dumpsys appops --op SYSTEM_ALERT_WINDOW"), new("InstallPermissions", "dumpsys appops --op REQUEST_INSTALL_PACKAGES")
    };
    public static readonly Check[] Live = {
        new("Time", "date"), new("Screen", "dumpsys power | grep -E 'mWakefulness=|Display Power: state='"),
        new("Foreground", "dumpsys activity activities | grep -E 'topResumedActivity|mResumedActivity'"),
        new("Lock", "dumpsys window policy | grep -iE 'keyguard|showing='"),
        new("Camera", "dumpsys media.camera"), new("MicrophoneAppOps", "dumpsys appops --op RECORD_AUDIO"),
        new("Sockets", "ss -tunape")
    };
}
sealed class Adb(string path, string serial)
{
    public Process Start(params string[] args)
    {
        var info = new ProcessStartInfo(path) { UseShellExecute=false, CreateNoWindow=true, RedirectStandardOutput=true, RedirectStandardError=true };
        if(serial.Length>0) { info.ArgumentList.Add("-s"); info.ArgumentList.Add(serial); }
        foreach(var arg in args) info.ArgumentList.Add(arg);
        return Process.Start(info) ?? throw new InvalidOperationException("ADB failed to start");
    }
    public async Task<(string Output,string Error,int Code)> Run(CancellationToken token, params string[] args)
    {
        using var p=Start(args);
        var output=p.StandardOutput.ReadToEndAsync(); var error=p.StandardError.ReadToEndAsync();
        using var timeout=CancellationTokenSource.CreateLinkedTokenSource(token); timeout.CancelAfter(TimeSpan.FromSeconds(90));
        try { await p.WaitForExitAsync(timeout.Token); }
        catch { if(!p.HasExited) p.Kill(true); await p.WaitForExitAsync(); throw; }
        return (await output,await error,p.ExitCode);
    }
    public async Task<Result> Collect(Check check,string file,CancellationToken token)
    {
        var start=DateTime.UtcNow.ToString("O"); int code=-1; string status;
        try {
            var r=await Run(token,"shell",check.Command); code=r.Code;
            var filtered=Privacy.Filter(check.Name,r.Output);
            await File.WriteAllTextAsync(file,filtered);
            status=filtered.StartsWith("[No supported evidence") || code!=0 || Regex.IsMatch(r.Output+"\n"+r.Error,@"permission denied|securityexception|can't find service|not found|unknown option",RegexOptions.IgnoreCase)?"Review / partial":"Collected";
        } catch(OperationCanceledException) when(!token.IsCancellationRequested) { status="Timeout"; await File.WriteAllTextAsync(file,status); }
        catch(Exception e) when(e is not OperationCanceledException) { status="Error"; await File.WriteAllTextAsync(file,"Collection failed"); }
        return new(check.Name,check.Command,code,status,start,DateTime.UtcNow.ToString("O"));
    }
}
sealed partial class MainForm : Form
{
    readonly TextBox path=new(){Width=410}, console=new(){Multiline=true,ReadOnly=true,ScrollBars=ScrollBars.Both,Dock=DockStyle.Fill,BackColor=Color.FromArgb(20,30,42),ForeColor=Color.LightGreen,Font=new Font("Consolas",10)};
    readonly ComboBox devices=new(){Width=230,DropDownStyle=ComboBoxStyle.DropDownList};
    readonly Button connect=new(){Text="Detect devices",AutoSize=true}, scan=new(){Text="Full scan",AutoSize=true}, live=new(){Text="Live monitor",AutoSize=true}, stop=new(){Text="Stop",Enabled=false,AutoSize=true}, open=new(){Text="Open reports",AutoSize=true};
    readonly ProgressBar progress=new(){Dock=DockStyle.Bottom};
    readonly string root=Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments),"AndroidSecurityAdvisor","Reports");
    CancellationTokenSource? cts;
    readonly Button browse=new(){AutoSize=true};
    readonly Label pathLabel=new(){AutoSize=true};
    readonly Label languageLabel=new(){AutoSize=true};
    readonly ComboBox language=new(){Width=120,DropDownStyle=ComboBoxStyle.DropDownList};
    bool Arabic => language.SelectedIndex == 1;
    string T(string en,string ar) => Arabic ? ar : en;
    bool applyingLanguage;
    void ApplyLanguage()
    {
        if(applyingLanguage || IsDisposed) return;
        applyingLanguage=true;
        SuspendLayout(); tabs.SuspendLayout();
        try {
        RightToLeft=RightToLeft.No;
        RightToLeftLayout=false; // avoid recreating native form handles

        ApplyDirection(this);
        console.RightToLeft=path.RightToLeft=devices.RightToLeft=RightToLeft.No;
        RefreshBranding();
        TranslateStudio();
        pathLabel.Text=T("ADB path","مسار ADB");
        languageLabel.Text=T("Language","اللغة");
        browse.Text=T("Browse ADB","اختيار ADB");
        connect.Text=T("Detect devices","اكتشاف الأجهزة");
        scan.Text=T("Full scan","فحص شامل");
        live.Text=T("Live monitor","مراقبة مباشرة");
        stop.Text=T("Stop","إيقاف");
        open.Text=T("Open reports","فتح التقارير");
        RefreshNavigation();
        FitToolbar();
        } finally { tabs.ResumeLayout(true); ResumeLayout(true); applyingLanguage=false; }
    }
    void ApplyDirection(Control parent)
    {
        foreach(Control c in parent.Controls) {
            if(c is DataGridView grid) grid.RightToLeft=Arabic?RightToLeft.Yes:RightToLeft.No;
            else if(c is RichTextBox || c==console || c==path || c==devices) c.RightToLeft=RightToLeft.No;
            else if(c is FlowLayoutPanel flow) flow.FlowDirection=Arabic?FlowDirection.RightToLeft:FlowDirection.LeftToRight;
            else if(c is Label label) {
                label.RightToLeft=Arabic?RightToLeft.Yes:RightToLeft.No;
                label.TextAlign=label.TextAlign switch {
                    ContentAlignment.TopLeft or ContentAlignment.TopRight => Arabic?ContentAlignment.TopRight:ContentAlignment.TopLeft,
                    ContentAlignment.BottomLeft or ContentAlignment.BottomRight => Arabic?ContentAlignment.BottomRight:ContentAlignment.BottomLeft,
                    ContentAlignment.MiddleLeft or ContentAlignment.MiddleRight => Arabic?ContentAlignment.MiddleRight:ContentAlignment.MiddleLeft,
                    _ => label.TextAlign
                };
            }
            else if(c is Button || c is GroupBox || c is CheckBox || c is TextBox || c is ListBox || c is ComboBox) c.RightToLeft=Arabic?RightToLeft.Yes:RightToLeft.No;
            ApplyDirection(c);
        }
    }
    string StatusText(string status) => status switch
    {
        "Collected" => T(status,"تم الجمع"),
        "Review / partial" => T(status,"جزئي / يحتاج مراجعة"),
        "Timeout" => T(status,"انتهت المهلة"),
        "Error" => T(status,"خطأ"),
        _ => status
    };
    public MainForm(int initialLanguage = 1)
    {
        Text=ProductTitle+" - "+ProductSlogan; Width=1080; Height=720; MinimumSize=new Size(760,480);
        Font=new Font("Segoe UI",10); BackColor=Color.FromArgb(235,240,247);
        path.Text=Path.Combine(AppContext.BaseDirectory,"platform-tools","adb.exe");
        var top=new FlowLayoutPanel{Dock=DockStyle.Top,AutoSize=true,WrapContents=true};
        BuildStudio(top);
        language.Items.AddRange(new object[]{"English","العربية"});
        language.SelectedIndexChanged+=(_,_)=>{if(IsHandleCreated) BeginInvoke((Action)ApplyLanguage); else ApplyLanguage();};
        language.SelectedIndex=initialLanguage == 1 ? 1 : 0;
        devices.SelectedIndexChanged+=(_,_)=>UpdateDeviceActions();
        UpdateDeviceActions();
        Shown+=async(_,_)=>await Detect();
        connect.Click+=async(_,_)=>await Detect(); scan.Click+=async(_,_)=>await Execute(false); live.Click+=async(_,_)=>await Execute(true); stop.Click+=(_,_)=>cts?.Cancel();
        open.Click+=(_,_)=>{Directory.CreateDirectory(root);Process.Start(new ProcessStartInfo(root){UseShellExecute=true});};
        FormClosing+=(_,e)=>{if(cts!=null){e.Cancel=true;cts.Cancel();Log(T("Stopping. Close again after report is saved.","جارٍ الإيقاف. أغلق النافذة مرة أخرى بعد حفظ التقرير."));}};
    }
    void Log(string s)=>console.AppendText($"[{DateTime.Now:HH:mm:ss}] {s}\r\n");
    readonly Dictionary<string,string> deviceStates = new(StringComparer.Ordinal);
    bool detecting;
    async Task Detect()
    {
        if (detecting || cts != null) return;
        detecting=true;
        connect.Enabled=scan.Enabled=live.Enabled=browse.Enabled=path.Enabled=false;
        devices.Items.Clear(); deviceStates.Clear();
        tabs.SelectedIndex=0;
        try
        {
            var executable=path.Text.Trim().Trim('"');
            if (string.IsNullOrWhiteSpace(executable)) throw new InvalidOperationException(T("Bundled ADB is missing.","ملف ADB المرفق غير موجود."));
            if (File.Exists(executable)) executable=Path.GetFullPath(executable);
            else if (executable.Contains('\\') || executable.Contains('/')) throw new FileNotFoundException(T("ADB file not found.","ملف ADB غير موجود."),executable);
            path.Text=executable;
            var adb=new Adb(executable, "");
            var version=await adb.Run(CancellationToken.None,"version");
            Log(version.Output+version.Error);
            if(version.Code!=0) throw new InvalidOperationException(T("ADB version check failed.","فشل اختبار ADB."));
            var server=await adb.Run(CancellationToken.None,"start-server");
            Log(server.Output+server.Error);
            if(server.Code!=0) throw new InvalidOperationException(T("ADB server failed.","فشل تشغيل خادم ADB."));
            var r=await adb.Run(CancellationToken.None,"devices","-l");
            Log(r.Output+r.Error);
            if(r.Code!=0) throw new InvalidOperationException(T("ADB device enumeration failed.","فشل اكتشاف الأجهزة عبر ADB."));
            foreach(var line in r.Output.Split('\n'))
            {
                var m=Regex.Match(line.Trim(),@"^(\S+)\s+(device|unauthorized|offline|recovery|sideload|bootloader|no permissions|authorizing|connecting|rescue|host)(?:\s|$)");
                if(!m.Success) continue;
                var serial=m.Groups[1].Value; var state=m.Groups[2].Value;
                if(!deviceStates.TryAdd(serial,state)) continue;
                devices.Items.Add(serial);
                Log(serial+": "+(state switch {
                    "device" => T("Ready","جاهز للفحص"),
                    "unauthorized" => T("Unlock phone and allow USB debugging, then detect again.","افتح الهاتف ووافق على تصحيح USB ثم أعد الاكتشاف."),
                    "offline" => T("Offline: reconnect USB and detect again.","غير متصل: أعد توصيل USB ثم أعد الاكتشاف."),
                    _ => state
                }));
            }
            if(devices.Items.Count==0) Log(T("No ADB devices. Check USB data cable, USB debugging, Windows driver.","لا توجد أجهزة ADB. تحقق من كابل البيانات وتصحيح USB وتعريف ويندوز."));
            else { var ready=deviceStates.FirstOrDefault(x=>x.Value=="device").Key; devices.SelectedItem=ready??devices.Items[0]; }
        }
        catch(Exception e){Log(e.Message);}
        finally{detecting=false;connect.Enabled=browse.Enabled=path.Enabled=true;UpdateDeviceActions();}
    }
    void UpdateDeviceActions()
    {
        UpdateSecurityActions();
        UpdateMonitorActions();
        language.Enabled=!detecting && cts==null && !loading;
        scan.Enabled=live.Enabled=!detecting && cts==null && devices.SelectedItem is string serial && deviceStates.TryGetValue(serial,out var state) && state=="device";
    }
    async Task Execute(bool monitoring)
    {
        if(cts!=null || detecting || loading)return; if(devices.SelectedItem is not string serial || !deviceStates.TryGetValue(serial,out var state) || state!="device"){Log(T("Detect and authorize a device first.","اكتشف الجهاز واسمح باتصال ADB أولاً."));return;}
        cts=new();UpdateDeviceActions();language.Enabled=false;var token=cts.Token;var adb=new Adb(path.Text,serial);var folder=Path.Combine(root,DateTime.Now.ToString("yyyyMMdd_HHmmss_fff")+(monitoring?"_Live":"_Scan"));
        var results=new List<Result>(); scan.Enabled=live.Enabled=connect.Enabled=path.Enabled=devices.Enabled=browse.Enabled=false;stop.Enabled=true;progress.Value=0;
        try {
            Directory.CreateDirectory(folder); Log(folder);
            var checks=Catalog.All.Where(c=>Privacy.Allowed(c.Name)).ToList();
            checks.Add(new("SettingsSecure","settings get secure accessibility_enabled | sed 's/^/accessibility_enabled=/'"));
            var users=await adb.Run(token,"shell","pm list users");
            foreach(Match m in Regex.Matches(users.Output,@"UserInfo\{(\d+):")) {var id=m.Groups[1].Value;checks.Add(new($"UID_User{id}",$"pm list packages -U --user {id}"));}
            if(monitoring) {
                progress.Style=ProgressBarStyle.Marquee;
                try {int n=0;while(!token.IsCancellationRequested){var snap=Path.Combine(folder,$"Snapshot_{++n:D5}");Directory.CreateDirectory(snap);foreach(var c in Catalog.Live){token.ThrowIfCancellationRequested();results.Add(await adb.Collect(c,Path.Combine(snap,c.Name+".txt"),token));}Log(T($"Snapshot {n} saved",$"تم حفظ اللقطة {n}"));await Task.Delay(10000,token);}}
                catch(OperationCanceledException) when(token.IsCancellationRequested){}
                checks=checks.Where(c=>new[]{"Properties","Camera","CameraAppOps","MicrophoneAppOps","UsageStats","SELinux","Accessibility","Battery","DeviceTime"}.Contains(c.Name)||c.Name.StartsWith("UID_")||c.Name.StartsWith("WhatsApp")).ToList();
                Log(T("Collecting final reports...","جارٍ جمع التقارير النهائية..."));
            }
            progress.Style=ProgressBarStyle.Blocks;progress.Maximum=checks.Count;progress.Value=0;
            foreach(var c in checks){if(!monitoring)token.ThrowIfCancellationRequested();var r=await adb.Collect(c,Path.Combine(folder,c.Name+".txt"),monitoring?CancellationToken.None:token);results.Add(r);progress.Value++;Log($"{c.Name}: {StatusText(r.Status)}");}
        }catch(OperationCanceledException){Log(T("Scan cancelled; partial reports retained.","تم إلغاء الفحص والاحتفاظ بالتقارير الجزئية."));}catch(Exception e){Log(e.ToString());}
        finally{
            try {if(Directory.Exists(folder)){await File.WriteAllTextAsync(Path.Combine(folder,"Manifest.json"),JsonSerializer.Serialize(results,new JsonSerializerOptions{WriteIndented=true}));await Task.Run(()=>ZipFile.CreateFromDirectory(folder,folder+".zip"));Log(T("ZIP: ","التقرير المضغوط: ")+folder+".zip");}}catch(Exception e){Log(T("Export error: ","خطأ في التصدير: ")+e.Message);}
            if(Directory.Exists(folder)) await LoadReports(folder,!monitoring && !token.IsCancellationRequested && results.Count>0);
            cts.Dispose();cts=null;scan.Enabled=live.Enabled=connect.Enabled=path.Enabled=devices.Enabled=browse.Enabled=true;stop.Enabled=false;progress.Style=ProgressBarStyle.Blocks;UpdateDeviceActions();
        }
    }
}
