namespace AndroidSecurityAdvisor;
static class SupplementalEngines
{
 public static string Root=>Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),"AndroidSecurityAdvisor","Engines");
 public static string Executable(string name)=>Path.Combine(Root,"Python","Scripts",name+".exe");
 public static async Task<(bool Review,bool Complete,string Evidence)> Analyze(string apk,CancellationToken ct)
 {
  var evidence=new List<string>();bool complete=true,review=false;
  foreach(var name in new[]{"apkid","quark"})
  {
   ct.ThrowIfCancellationRequested();var exe=Executable(name);
   if(!File.Exists(exe)){complete=false;evidence.Add(name+": unavailable");continue;}
   var args=name=="apkid"?new[]{"-j",apk}:new[]{"-a",apk,"-s"};
   var r=await LocalMalware.Run(exe,args,ct);complete&=r.Code==0;
   evidence.Add($"{name} exit {r.Code}: {r.Output}");
   // Raw output is not a verified malware verdict. Do not infer a detection from exit code alone.
  }
  var jar=Path.Combine(Root,"FlowDroid","flowdroid.jar");var platforms=Path.Combine(Root,"FlowDroid","platforms");var rules=Path.Combine(Root,"FlowDroid","SourcesAndSinks.txt");
  if(File.Exists(jar)&&Directory.Exists(platforms)&&File.Exists(rules))
  {
   var r=await LocalMalware.Run("java",new[]{"-jar",jar,"-a",apk,"-p",platforms,"-s",rules},ct);complete&=r.Code==0;evidence.Add($"FlowDroid exit {r.Code}: {r.Output}");
  }else{complete=false;evidence.Add("FlowDroid unavailable: CLI jar, Android platforms and source/sink rules required");}
  return(review,complete,string.Join("\n",evidence));
 }
}
