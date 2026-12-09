using System.Globalization;
using System.Text.RegularExpressions;
using System.Text.Json;
namespace AndroidSecurityAdvisor;
sealed record SensorAssessment(string Context,string Confidence,string Explanation,string Evidence);
sealed class SensorContext
{
 readonly (DateTime Time,string Kind,string App,string Source)[] events;
 readonly DateTime? capture;
 public SensorContext(ReportModel model)
 {
  var list=new List<(DateTime,string,string,string)>();
  foreach(var file in model.Files.Where(f=>Path.GetFileName(f)=="UsageStats.txt")){
   int n=0;foreach(var line in File.ReadLines(file)){n++;var m=Regex.Match(line,"time=\"([^\"]+)\" type=(\\S+) package=([\\w.]+)");if(m.Success&&DateTime.TryParse(m.Groups[1].Value,CultureInfo.InvariantCulture,DateTimeStyles.None,out var t))list.Add((t,m.Groups[2].Value,m.Groups[3].Value,Path.GetRelativePath(model.Folder,file)+":"+n));}
  }
  events=list.Distinct().OrderBy(x=>x.Item1).ToArray();
  var clock=Path.Combine(model.Folder,"DeviceTime.txt");
  if(File.Exists(clock)){var m=Regex.Match(File.ReadAllText(clock),@"\b([A-Za-z]{3})\s+(\d{1,2})\s+(\d\d:\d\d:\d\d)\s+\S+\s+(\d{4})");if(m.Success&&DateTime.TryParseExact($"{m.Groups[1]} {m.Groups[2]} {m.Groups[3]} {m.Groups[4]}","MMM d HH:mm:ss yyyy",CultureInfo.InvariantCulture,DateTimeStyles.None,out var t))capture=t;}
 }
 public SensorAssessment Assess(SensorEvent e,bool ar)
 {
  string T(string en,string a)=>ar?a:en;
  if(e.Sensor=="Flashlight")return new(T("Flashlight only","إضاءة الفلاش فقط"),T("Direct record","سجل مباشر"),T("Torch event does not establish image capture.","تشغيل الفلاش لا يثبت التقاط صورة."),e.Source);
  if(!DateTime.TryParseExact(e.Start,new[]{"yyyy-MM-dd HH:mm:ss","yyyy-MM-dd HH:mm:ss.FFF"},CultureInfo.InvariantCulture,DateTimeStyles.None,out var start))return new(T("Context unavailable","السياق غير متاح"),T("Limited","محدودة"),T("Session date or start is incomplete; purpose unknown. For camera sessions, photo capture and video recording are unverified.","تاريخ الجلسة أو بدايتها غير مكتمل؛ الغرض غير معروف. في جلسات الكاميرا لا يمكن تأكيد التقاط صورة أو تسجيل فيديو."),e.Source);
  var prior=events.Where(x=>x.Time<=start&&x.Time>=start.AddMinutes(-5)).ToArray();
  var screen=prior.LastOrDefault(x=>x.Kind is "SCREEN_INTERACTIVE" or "SCREEN_NON_INTERACTIVE");
  var key=prior.LastOrDefault(x=>x.Kind is "KEYGUARD_SHOWN" or "KEYGUARD_HIDDEN");
  var activity=prior.LastOrDefault(x=>x.App==e.App&&(x.Kind is "ACTIVITY_RESUMED" or "ACTIVITY_PAUSED"));
  bool foreground=e.State.StartsWith("top-"); bool background=e.State.StartsWith("bg-")||e.State.StartsWith("cch-");
  string context=foreground?T("Foreground access","وصول في المقدمة"):background?T("Background access — review context","وصول بالخلفية — راجع السياق"):T("Purpose unknown","الغرض غير معروف");
  string details=e.Sensor.StartsWith("Camera")?T("Camera access recorded. Photo capture: unverified. Video recording: unverified. Preview and QR scanning are also possible.","تم تسجيل الوصول للكاميرا. التقاط صورة: غير مؤكد. تسجيل فيديو: غير مؤكد. المعاينة ومسح QR محتملان أيضًا."):T("Microphone access does not distinguish calls, voice messages or other recording.","الوصول للميكروفون لا يحدد المكالمات أو الرسائل الصوتية أو التسجيل الآخر.");
  if(screen.Kind!=null)details+=" "+T("Last screen event: ","آخر حدث للشاشة: ")+Intelligence.Translate(screen.Kind,ar);
  if(key.Kind!=null)details+=" "+T("Last lock event: ","آخر حدث للقفل: ")+Intelligence.Translate(key.Kind,ar);
  if(activity.Kind!=null)details+=" "+T("Last app event: ","آخر حدث للتطبيق: ")+activity.Kind;
  if(capture.HasValue&&start.Date<capture.Value.Date)details+=" "+T("Historical record.","سجل تاريخي.");
  return new(context,T("Access recorded; purpose unverified","الوصول مسجل؛ الغرض غير مؤكد"),details,string.Join("; ",new[]{e.Source,screen.Source,key.Source,activity.Source}.Where(x=>!string.IsNullOrEmpty(x))));
 }
}
