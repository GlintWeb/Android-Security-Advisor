using System.Text.RegularExpressions;
using System.Security.Cryptography;
using System.Text;
namespace AndroidSecurityAdvisor;
// Allow-list collection: unknown report types are not persisted.
static class Privacy
{
 static readonly Regex Package = new(@"^[A-Za-z0-9_]+(?:\.[A-Za-z0-9_]+)+$");
 public static string DeviceKey(string value)=>"sha256:"+Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(value.Trim())));
 public static bool Allowed(string name)=>new[]{"Properties","DeviceTime","SELinux","RootIndicators","Packages","ThirdParty","DisabledPackages","Processes","Camera","CameraAppOps","MicrophoneAppOps","UsageStats","Battery","Accessibility","ScreenCapture","Sockets","Screen","Lock","Power","WindowPolicy","Time","Foreground","SettingsSecure","SystemLog","DNS"}.Contains(name)||name.StartsWith("UID_User",StringComparison.Ordinal);
 public static string Filter(string name,string text)
 {
  var output=new StringBuilder(); bool facing=false; string uid="",app="",op="";
  foreach(var raw in text.Split('\n')) {
   var line=raw.TrimEnd('\r'); var s=line.Trim(); string? keep=null;
   if(name=="Properties") {var m=Regex.Match(s,@"^\[(ro\.(?:serialno|boot\.serialno|product\.(?:model|manufacturer)|build\.version\.(?:release|security_patch)|boot\.(?:verifiedbootstate|flash\.locked)|debuggable|secure))\]: \[([A-Za-z0-9 ._:+-]{1,100})\]$");if(m.Success){var k=m.Groups[1].Value;var v=m.Groups[2].Value;if(k.EndsWith("serialno")&&v!="unknown"&&!v.All(c=>c=='0')&&!v.StartsWith("sha256:"))v=DeviceKey(v);keep=$"[{k}]: [{v}]";}}
   else if(name=="UsageStats") {var m=Regex.Match(s,"^time=\"(\\d{4}-\\d\\d-\\d\\d \\d\\d:\\d\\d:\\d\\d)\" type=(SCREEN_INTERACTIVE|SCREEN_NON_INTERACTIVE|KEYGUARD_SHOWN|KEYGUARD_HIDDEN|ACTIVITY_RESUMED|ACTIVITY_PAUSED|SHORTCUT_INVOCATION) package=([A-Za-z0-9_.]+)");if(m.Success&&(m.Groups[2].Value!="SHORTCUT_INVOCATION"||s.Contains("shortcutId=open_camera")))keep=m.Value+(m.Groups[2].Value=="SHORTCUT_INVOCATION"?" shortcutId=open_camera":"");}
   else if(name=="Camera") {if(facing){var m=Regex.Match(s,@"^\[?\s*(BACK|FRONT|EXTERNAL)\s*\]?$");if(m.Success)keep=line;facing=false;}if(Regex.IsMatch(s,@"^== Camera HAL device [\w@./-]+ \(v[\d.]+\) static information: ==$"))keep=line;else if(Regex.IsMatch(s,@"^android\.lens\.facing \([0-9a-f]+\): byte\[1\]$")){keep=line;facing=true;}else if(Regex.IsMatch(s,@"^\d\d-\d\d \d\d:\d\d:\d\d : (?:CONNECT|DISCONNECT) device \w+ client for package [\w.]+ \(PID \d+(?:, priority -?\d+)?\)$|^\d\d-\d\d \d\d:\d\d:\d\d : Torch for camera id \w+ turned (?:on|off) for client PID \d+$|^Active Camera Clients: \[\]$"))keep=line;}
   else if(name.EndsWith("AppOps")){var u=Regex.Match(s,@"^Uid ([\w]+):$");var p=Regex.Match(s,@"^Package ([\w.]+):$");var o=Regex.Match(s,@"^([A-Z_0-9]+) \((\w+)\):\s*$");if(u.Success){uid=u.Value;app=op="";}else if(p.Success){app=p.Value;op="";}else if(o.Success)op=o.Groups[1].Value is "CAMERA" or "RECORD_AUDIO"?o.Value:"";else if(uid!=""&&app!=""&&op!=""){var a=Regex.Match(s,@"^Access: \[[\w-]+\] \d{4}-\d\d-\d\d \d\d:\d\d:\d\d(?:\.\d+)?(?: \([-+\w]+\))?(?: duration=\+[\d dhms]+)?");if(a.Success){output.AppendLine(uid).AppendLine(app).AppendLine(op);keep=a.Value;}}}
   else if(name=="Battery"){var m=Regex.Match(s,@"^(level|voltage|temperature|health|status|mSavedBatteryAsoc|mSavedBatteryBsoh|battery IcAuthenticationResults)\s*:\s*(\[?(?:-?\d+|true|false)\]?)$");if(m.Success)keep=m.Value;}
   else if(name=="Accessibility"){var m=Regex.Match(s,@"^(Enabled services|Bound services):\s*\{([^}]*)\}$");if(m.Success)keep=m.Groups[1].Value+": "+(m.Groups[2].Value.Length==0?"{}":"{present}");}
   else if(name=="ScreenCapture"&&Regex.IsMatch(s,@"^(?:null|Media Projection:|MediaProjectionManagerService|mProjectionGrant=null)$"))keep=s;
   else if(name=="SELinux"&&(s is "Enforcing" or "Permissive" or "Disabled"))keep=s;
   else if(name=="SettingsSecure"&&Regex.IsMatch(s,@"^(accessibility_enabled|adb_wifi_enabled)=[01]$"))keep=s;
   else if(name=="RootIndicators"&&Regex.IsMatch(s,@"^/(?:system|vendor|sbin|su)/[\w/.-]*su$"))keep=s;
   else if(name=="Packages"||name=="ThirdParty"||name=="DisabledPackages"||name.StartsWith("UID_User")){var m=Regex.Match(s,@"^package:(?:\S+=)?([\w.]+)(?:\s+installer=([\w.]+))?(?:\s+uid:(\d+))?$");if(m.Success&&Package.IsMatch(m.Groups[1].Value))keep="package:"+m.Groups[1].Value+(m.Groups[2].Success?" installer="+m.Groups[2].Value:"")+(m.Groups[3].Success?" uid:"+m.Groups[3].Value:"");}
   else if(name=="Processes"){var m=Regex.Match(s,@"^([\w]+)\s+(\d+)\s+(\d+)\s+\d+\s+\d+\s+([\w.:/-]+)");if(m.Success)keep=m.Value;}
   else if(name=="Sockets"){var m=Regex.Match(s,@"^(tcp|udp)\s+(\S+)\s+\d+\s+\d+\s+([\[\]0-9a-fA-F:.%*]+)\s+([\[\]0-9a-fA-F:.%*]+)");if(m.Success){var id=Regex.Match(s,@"\buid:\d+");keep=m.Groups[1].Value+" "+m.Groups[2].Value+" 0 0 *:* "+m.Groups[4].Value+(id.Success?" "+id.Value:"");}}
   else if(name is "DeviceTime" or "Time"){if(Regex.IsMatch(s,@"^[A-Za-z]{3} [A-Za-z]{3}\s+\d{1,2} \d\d:\d\d:\d\d [A-Za-z0-9+-]+ \d{4}$"))keep=s;}
   else if(name is "Screen" or "Lock" or "Power" or "WindowPolicy"){var m=Regex.Match(s,@"(?:mWakefulness=(?:Awake|Asleep|Dozing|Dreaming)|Display Power: state=(?:ON|OFF|DOZE)|\b(?:showing|mShowingLockscreen)=(?:true|false))");if(m.Success)keep=m.Value;}
   else if(name=="Foreground"){var m=Regex.Match(s,@"(?:topResumedActivity|mResumedActivity).*?\bu\d+ ([\w.]+)/[\w.$]+");if(m.Success)keep="Foreground: "+m.Groups[1].Value;}
   if(keep!=null)output.AppendLine(keep);
  }
  return output.Length==0?"[No supported evidence retained / privacy filter]\n":output.ToString();
 }
}
