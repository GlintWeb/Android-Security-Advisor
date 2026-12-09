using System.Globalization;
using System.Text.RegularExpressions;
namespace AndroidSecurityAdvisor;
static class DurationDisplay
{
 public static string Seconds(string value,bool ar)
 {
  var input=Regex.Replace(value.Trim().TrimStart('+'),@"\s+", "");
  var matches=Regex.Matches(input,@"(\d+(?:\.\d+)?)(ms|d|h|m|s)");
  if(matches.Count==0||string.Concat(matches.Cast<Match>().Select(m=>m.Value))!=input)return ar&&value=="Unknown"?"غير معروف":value;
  double seconds=0;
  foreach(Match m in matches)seconds+=double.Parse(m.Groups[1].Value,CultureInfo.InvariantCulture)*(m.Groups[2].Value switch{"d"=>86400,"h"=>3600,"m"=>60,"ms"=>0.001,_=>1});
  return (seconds>0&&seconds<1?(ar?"أقل من 1":"< 1"):Math.Round(seconds,MidpointRounding.AwayFromZero).ToString("0",CultureInfo.InvariantCulture))+(ar?" ثانية":" s");
 }
}
