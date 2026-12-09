using System.IO.Compression;
using System.Text.RegularExpressions;
using System.Text.Json;
namespace AndroidSecurityAdvisor;
record Evidence(string Time,string Kind,string Subject,string Detail,string Source);
record LinkInfo(string App,string Remote,string State,string Uid);
sealed class ReportModel
{
 public List<Evidence> Events {get;}=new();
 public List<LinkInfo> Links {get;}=new();
 public Dictionary<string,string> Facts {get;}=new();
 public List<string> Files {get;}=new();
 public string Folder {get;set;}="";
 public static ReportModel Read(string folder)
 {
  var m=new ReportModel{Folder=folder}; var uids=new Dictionary<string,HashSet<string>>();
  var files=Directory.EnumerateFiles(folder,"*.txt",SearchOption.AllDirectories).ToArray();
  m.Files.AddRange(files); var seen=new HashSet<string>();
  foreach(var f in files.Where(f=>Path.GetFileName(f).Contains("UID",StringComparison.OrdinalIgnoreCase)||Path.GetFileName(f).Contains("Packages",StringComparison.OrdinalIgnoreCase)))
   foreach(var line in File.ReadLines(f)) {var x=Regex.Match(line,@"package:(?:\S+=)?([^\s]+).*?uid:(\d+)");if(x.Success){var id=x.Groups[2].Value;if(!uids.TryGetValue(id,out var names))uids[id]=names=new();names.Add(x.Groups[1].Value);}}
  foreach(var f in files)
  {
   var name=Path.GetFileName(f); var relative=Path.GetRelativePath(folder,f);
   foreach(var line in File.ReadLines(f))
   {
    var p=Regex.Match(line,@"^\[(ro\.serialno|ro\.boot\.serialno|ro\.product\.model|ro\.build\.version\.release|ro\.build\.version\.security_patch|ro\.debuggable|ro\.secure|ro\.product\.manufacturer|ro\.boot\.verifiedbootstate|ro\.boot\.flash\.locked)\]: \[(.*?)\]");
    if(p.Success)m.Facts[p.Groups[1].Value]=p.Groups[2].Value;
    if(name.Contains("SELinux",StringComparison.OrdinalIgnoreCase)&&(line.Trim() is "Enforcing" or "Permissive"))m.Facts["SELinux"]=line.Trim();
    var b=Regex.Match(line,@"\b(ASOC|BSOH|level|temperature|voltage)\s*[:=]\s*(\d+)",RegexOptions.IgnoreCase);if(name.Equals("Battery.txt",StringComparison.OrdinalIgnoreCase)&&b.Success)m.Facts.TryAdd(b.Groups[1].Value,b.Groups[2].Value);
    if(name=="Battery.txt"){var health=Regex.Match(line,@"^\s*(mSavedBatteryAsoc|mSavedBatteryBsoh|battery IcAuthenticationResults):\s*\[([^\]]+)\]");if(health.Success)m.Facts[health.Groups[1].Value]=health.Groups[2].Value;}
    var c=Regex.Match(line,@"^\s*(\d\d-\d\d \d\d:\d\d:\d\d)\s*:\s*(CONNECT|DISCONNECT) device (\S+) client for package (\S+).*?PID (\d+)");
    if(c.Success){Add(new(c.Groups[1].Value,c.Groups[2].Value,c.Groups[4].Value,$"Camera {c.Groups[3].Value}; PID {c.Groups[5].Value}",relative));continue;}
    var t=Regex.Match(line,@"^\s*(\d\d-\d\d \d\d:\d\d:\d\d)\s*:\s*Torch .*turned (on|off).*PID (\d+)");if(t.Success)Add(new(t.Groups[1].Value,"TORCH "+t.Groups[2].Value,"PID "+t.Groups[3].Value,"Flashlight",relative));
    var a=Regex.Match(line,"time=\"([^\"]+)\".*?type=(\\S+)(?:.*?package=(\\S+))?");if(a.Success&&(a.Groups[2].Value is "SCREEN_INTERACTIVE" or "SCREEN_NON_INTERACTIVE" or "KEYGUARD_SHOWN" or "KEYGUARD_HIDDEN" || line.Contains("shortcutId=open_camera")))Add(new(a.Groups[1].Value,a.Groups[2].Value,a.Groups[3].Value,a.Groups[2].Value,relative));
    if(name.Contains("Socket",StringComparison.OrdinalIgnoreCase)||name.Contains("Network_Sockets",StringComparison.OrdinalIgnoreCase)){
     var n=Regex.Match(line,@"^\s*(tcp|udp)\s+(\S+)\s+\d+\s+\d+\s+(\S+)\s+(\S+)");if(n.Success){var id=Regex.Match(line,@"uid:(\d+)").Groups[1].Value;var app=uids.TryGetValue(id,out var names)?string.Join(" / ",names.OrderBy(x=>x)):"Unknown UID";var link=new LinkInfo(app,n.Groups[4].Value,n.Groups[2].Value,id);if(!m.Links.Contains(link))m.Links.Add(link);}}
   }
  }
  m.Events.Sort((a,b)=>string.CompareOrdinal(Normal(a.Time),Normal(b.Time)));return m;
  void Add(Evidence e){if(seen.Add(e.Time+"|"+e.Kind+"|"+e.Subject+"|"+e.Detail))m.Events.Add(e);}
  static string Normal(string s)=>s.Length==19?s[5..]:s;
 }
}
