using System.Text.RegularExpressions;
using System.Globalization;
using System.Net;
using System.Text.Json;
namespace AndroidSecurityAdvisor;
record SensorEvent(string App,string Sensor,string Start,string End,string Duration,string State,string UID,string PID,string Source);
record Finding(string Level,string English,string Arabic,string Source);
sealed class Intelligence
{
 public SensorContext? Context {get;private set;}
 public List<SensorEvent> Sensors {get;}=new();
 public List<Finding> Findings {get;}=new();
 public int Checks {get;private set;}
 public int Expected=>5;
 public string Risk=>Findings.Any(f=>f.Level=="High")?"High":Findings.Any(f=>f.Level=="Review")?"Review":Checks<Expected?"Incomplete":"No high-risk indicator in evaluated rules";
 public static Intelligence Read(ReportModel model)
 {
  var r=new Intelligence{Context=new SensorContext(model)}; var seen=new HashSet<string>();
  void Add(SensorEvent e){if(seen.Add($"{e.App}|{e.Sensor}|{e.Start}|{e.End}|{e.UID}|{e.PID}"))r.Sensors.Add(e);}
  foreach(var file in model.Files){
   var name=Path.GetFileName(file); var rel=Path.GetRelativePath(model.Folder,file);
   if(name.Contains("Camera",StringComparison.OrdinalIgnoreCase)&&!name.Contains("AppOps",StringComparison.OrdinalIgnoreCase)){
    var lines=File.ReadAllLines(file); var facing=new Dictionary<string,string>(); string id="";
    for(int i=0;i<lines.Length;i++){
     var h=Regex.Match(lines[i],@"Camera HAL device .*?/(\w+) \(v[^)]+\) static information"); if(h.Success)id=h.Groups[1].Value;
     if(id!=""&&lines[i].Contains("android.lens.facing")&&i+1<lines.Length){var f=Regex.Match(lines[i+1],@"\b(BACK|FRONT|EXTERNAL)\b");if(f.Success)facing[id]=f.Value;}
    }
    var pending=new Dictionary<string,(string Time,int Line)>();
    for(int i=lines.Length-1;i>=0;i--){
     var c=Regex.Match(lines[i],@"^\s*(\d\d-\d\d \d\d:\d\d:\d\d)\s*:\s*(CONNECT|DISCONNECT) device (\S+) client for package (\S+) \(PID (\d+)");
     var t=Regex.Match(lines[i],@"^\s*(\d\d-\d\d \d\d:\d\d:\d\d)\s*:\s*Torch for camera id (\S+) turned (on|off) for client PID (\d+)");
     if(!c.Success&&!t.Success)continue;
     string time=c.Success?c.Groups[1].Value:t.Groups[1].Value, camera=c.Success?c.Groups[3].Value:t.Groups[2].Value, app=c.Success?c.Groups[4].Value:"Unknown",pid=c.Success?c.Groups[5].Value:t.Groups[4].Value;
     string sensor=t.Success?"Flashlight":"Camera "+facing.GetValueOrDefault(camera,"Unknown")+" #"+camera;
     string key=sensor+"|"+app+"|"+pid; bool start=c.Success?c.Groups[2].Value=="CONNECT":t.Groups[3].Value=="on";
     if(start){if(pending.TryGetValue(key,out var old))Add(new(app,sensor,old.Time,"","Unknown","Unknown","",pid,rel+":"+old.Line));pending[key]=(time,i+1);}
     else if(pending.Remove(key,out var p))Add(new(app,sensor,p.Time,time,Elapsed(p.Time,time),"Unknown","",pid,rel+":"+p.Line+","+(i+1)));
     else Add(new(app,sensor,"",time,"Unknown","Unknown","",pid,rel+":"+(i+1)));
    }
    foreach(var p in pending){var k=p.Key.Split('|');Add(new(k[1],k[0],p.Value.Time,"","Unknown","Unknown","",k[2],rel+":"+p.Value.Line));}
   }
   if(name.Contains("AppOps",StringComparison.OrdinalIgnoreCase)||name.Contains("Camera_Access",StringComparison.OrdinalIgnoreCase)){
    string uid="",app="",op="";int i=0;
    foreach(var line in File.ReadLines(file)){i++;
     var u=Regex.Match(line,@"^\s*Uid (\S+):");if(u.Success){uid=u.Groups[1].Value;app=op="";continue;}
     var p=Regex.Match(line,@"^\s*Package (\S+):");if(p.Success){app=p.Groups[1].Value;op="";continue;}
     var o=Regex.Match(line,@"^\s*([A-Z][A-Z_0-9]+) \(");if(o.Success){op=o.Groups[1].Value;continue;}
     if(app==""||op is not ("CAMERA" or "RECORD_AUDIO"))continue;
     var a=Regex.Match(line,@"Access: \[([^\]]+)\]\s*(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d(?:\.\d+)?).*?(?:duration=\+(\S+)|$)");if(!a.Success)continue;
     var duration=Regex.Match(line,@"duration=\+(\S+)").Groups[1].Value;
     string state=a.Groups[1].Value; string start=a.Groups[2].Value;
     Add(new(app,op=="CAMERA"?"Camera AppOps":"Microphone",start,End(start,duration),duration==""?"Unknown":duration,state,uid,"",rel+":"+i));
    }
   }
  }
  foreach(var (key,good,en,ar) in new (string, string, string, string)[]{("ro.boot.verifiedbootstate","green","Verified Boot","الإقلاع الموثوق"),("ro.boot.flash.locked","1","Bootloader lock","قفل محمل الإقلاع"),("SELinux","Enforcing","SELinux enforcement","فرض سياسات SELinux"),("ro.debuggable","0","Debuggable build","قابلية تصحيح النظام"),("ro.secure","1","Secure build","بناء النظام الآمن")}){
   if(!model.Facts.TryGetValue(key,out var value)){r.Findings.Add(new("Unknown",en+": unavailable",ar+": غير متاح",key));continue;}
   r.Checks++; bool ok=value.Equals(good,StringComparison.OrdinalIgnoreCase);r.Findings.Add(new(ok?"Info":"High",en+": "+value,ar+": "+value,key));
  }
  foreach(var e in r.Sensors.Where(e=>e.State.StartsWith("bg-")||e.State.StartsWith("cch-")).DistinctBy(e=>(e.App,e.Sensor,e.UID)))r.Findings.Add(new("Info",$"Background/cached access (context review, not a risk finding): {e.App} ({e.Sensor}); not proof of spying",$"وصول تاريخي في الخلفية أو حالة التخزين المؤقت: {e.App} ({Translate(e.Sensor,true)})؛ ليس دليل تجسس",e.Source));
  foreach(var file in model.Files.Where(f=>Path.GetFileName(f)=="Accessibility.txt")) {
   var lines=File.ReadLines(file).Where(l=>l.TrimStart().StartsWith("Enabled services:")).ToArray();
   if(lines.Length>0&&lines.Any(l=>!l.TrimEnd().EndsWith("{}")))r.Findings.Add(new("Review","Enabled accessibility service reported; verify authorization","توجد خدمة إمكانية وصول مفعلة؛ تحقق من السماح بها",Path.GetFileName(file)));
  }
  if(model.Facts.TryGetValue("battery IcAuthenticationResults",out var auth)&&auth=="false")r.Findings.Add(new("Unknown","Battery authentication false; hardware issue possible, not a compromise indicator","مصادقة البطارية غير ناجحة؛ قد تكون مشكلة عتاد وليست دليل اختراق","Battery.txt"));
  r.Findings.Add(new("Unknown","Protected process memory and encrypted payloads not evaluated","لم يتم تقييم ذاكرة العمليات المحمية أو محتوى الاتصالات المشفرة","ADB limitations"));
  return r;
 }
 static string Elapsed(string a,string b)=>DateTime.TryParseExact(a,"MM-dd HH:mm:ss",CultureInfo.InvariantCulture,DateTimeStyles.None,out var x)&&DateTime.TryParseExact(b,"MM-dd HH:mm:ss",CultureInfo.InvariantCulture,DateTimeStyles.None,out var y)&&y>=x?(y-x).TotalSeconds.ToString(CultureInfo.InvariantCulture)+" s":"Unknown";
 static string End(string start,string duration){if(duration==""||!DateTime.TryParse(start,CultureInfo.InvariantCulture,DateTimeStyles.None,out var t))return "";double ms=0;var matches=Regex.Matches(duration,@"(\d+)(ms|d|h|m|s)");if(string.Concat(matches.Cast<Match>().Select(m=>m.Value))!=duration)return "";foreach(Match m in matches)ms+=double.Parse(m.Groups[1].Value,CultureInfo.InvariantCulture)*(m.Groups[2].Value switch{"d"=>86400000,"h"=>3600000,"m"=>60000,"s"=>1000,_=>1});try{return t.AddMilliseconds(ms).ToString("yyyy-MM-dd HH:mm:ss.fff");}catch{return "";}}
 public static string Translate(string s,bool ar){if(!ar)return s; s=ExtraTranslation.Apply(s);foreach(var (a,b) in new[]{("ACCESSIBILITY MANAGER","مدير إمكانية الوصول"),("installed services:","الخدمات المثبتة:"),("Bound services:","الخدمات المرتبطة:"),("Enabled services:","الخدمات المفعلة:"),("Binding services:","الخدمات قيد الربط:"),("Crashed services:","الخدمات المتوقفة بسبب خطأ:"),("currentUserId=","معرف المستخدم الحالي="),("Client list info:","معلومات قائمة العملاء:"),("Registered clients:","العملاء المسجلون:"),("WindowMagnificationConnectionState=","حالة اتصال تكبير النافذة="),("DISCONNECTED","غير متصل"),("installedServiceCount=","عدد الخدمات المثبتة="),("User state[","حالة المستخدم["),("Magnifier on display","مكبر الشاشة"),("ro.boot.verifiedbootstate","حالة الإقلاع الموثوق"),("ro.boot.flash.locked","قفل محمل الإقلاع"),("ro.product.model","طراز الهاتف"),("ro.build.version.release","إصدار أندرويد"),("ro.build.version.security_patch","التحديث الأمني"),("ro.boot.serialno","سيريال الإقلاع"),("ro.serialno","سيريال الجهاز"),("Unknown UID","معرف تطبيق غير معروف"),("SCREEN_NON_INTERACTIVE","الشاشة غير تفاعلية"),("SCREEN_INTERACTIVE","الشاشة تفاعلية"),("KEYGUARD_SHOWN","ظهور شاشة القفل"),("KEYGUARD_HIDDEN","إخفاء شاشة القفل"),("DISCONNECT","إغلاق الاتصال"),("CONNECT","فتح الاتصال"),("TORCH on","تشغيل الفلاش"),("TORCH off","إطفاء الفلاش"),("CLOSE-WAIT","انتظار الإغلاق"),("LISTEN","استماع"),("UNCONN","غير متصل"),("SYN-SENT","طلب اتصال"),("RECORD_AUDIO","تسجيل الصوت"),("CAMERA","الكاميرا"),("Camera AppOps","سجل صلاحية الكاميرا"),("Camera BACK","كاميرا خلفية"),("Camera FRONT","كاميرا أمامية"),("Camera EXTERNAL","كاميرا خارجية"),("Camera Unknown","كاميرا غير محددة"),("Microphone","الميكروفون"),("Flashlight","الفلاش فقط"),("Unknown","غير معروف"),("High","مرتفع"),("Review","يحتاج مراجعة"),("Info","معلومات"),("Incomplete","غير مكتمل"),("No high-risk indicator in evaluated rules","لا مؤشر مرتفع ضمن القواعد المفحوصة"),("Enforcing","فرض الحماية نشط"),("Permissive","فرض الحماية غير نشط"),("Permission denied","تم رفض الوصول"),("SHORTCUT_INVOCATION","حدث استخدام اختصار"),("ESTAB","اتصال قائم"),("top-s","في الواجهة"),("bg-s","في الخلفية"),("fgsvc-s","خدمة أمامية"),("cch-s","عملية مخزنة مؤقتًا")})s=s.Replace(a,b,StringComparison.Ordinal);return s;}
 public string Summary(bool ar)=> (ar?$"التقييم: {Translate(Risk,true)} | قواعد سلامة النظام المتاحة: {Checks}/{Expected}\nسجلات المستشعرات: {Sensors.Count} (قد تتداخل مصادر AppOps والكاميرا)\n":"Assessment: "+Risk+$" | Integrity rules available: {Checks}/{Expected}\nSensor records: {Sensors.Count} (AppOps and camera service may overlap)\n")+string.Join("\n",Findings.Select(f=>$"[{Translate(f.Level,ar)}] {(ar?f.Arabic:f.English)} — {f.Source}"));
}
