using System.Diagnostics;
using System.Text.Json;
using System.Text.RegularExpressions;
namespace AndroidSecurityAdvisor;
record TrustedReference(string Package,string VersionCode,string File,string SHA256,string Certificate,string Source);
static class IntegrityEngine
{
 public static string Root => Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),"AndroidSecurityAdvisor","Integrity");
 public static string ReferencePath => Path.Combine(Root,"trusted.json");
 public static List<TrustedReference> References()=>Read<List<TrustedReference>>(ReferencePath)??new();
 public static T? Read<T>(string path) where T:class => File.Exists(path)?JsonSerializer.Deserialize<T>(File.ReadAllText(path)):null;
 public static void Save<T>(string path,T data){Directory.CreateDirectory(Root);var tmp=path+".tmp";File.WriteAllText(tmp,JsonSerializer.Serialize(data,new JsonSerializerOptions{WriteIndented=true}));File.Move(tmp,path,true);}
 public static async Task<(string State,string Certificate,string Details)> Verify(string apk,CancellationToken ct,int? sdk)
 {
  var original=await VerifyCore(apk,ct,null);
  if(sdk is null)return (original.State,original.Certificate,"Device SDK unavailable; default verification only\n"+original.Details);
  // Always verify the actual device API, including when default verification succeeds.
  var actual=await VerifyCore(apk,ct,sdk);
  var details=$"Device API {sdk}: {actual.State}\n{actual.Details}\nDefault verification: {original.State}\n{original.Details}";
  return (actual.State,actual.Certificate,details);
 }
 static async Task<(string State,string Certificate,string Details)> VerifyCore(string apk,CancellationToken ct,int? sdk)
 {
  // Use the official apksigner JAR; never execute the APK.
  var jar=Path.Combine(AppContext.BaseDirectory,"Tools","apksigner.jar");
  if(!File.Exists(jar))return ("Verifier unavailable","","APKSigner JAR missing");
  try{
   var psi=new ProcessStartInfo("java"){UseShellExecute=false,CreateNoWindow=true,RedirectStandardOutput=true,RedirectStandardError=true};
   foreach(var arg in new[]{"-jar",jar,"verify","--verbose","--print-certs"})psi.ArgumentList.Add(arg);
   if(sdk is int api){foreach(var arg in new[]{"--min-sdk-version",api.ToString(),"--max-sdk-version",api.ToString()})psi.ArgumentList.Add(arg);}
   psi.ArgumentList.Add(apk);
   using var p=Process.Start(psi)!;using var timeout=CancellationTokenSource.CreateLinkedTokenSource(ct);timeout.CancelAfter(TimeSpan.FromSeconds(60));
   using var registration=timeout.Token.Register(()=>{try{if(!p.HasExited)p.Kill(true);}catch{}});
   var stdout=p.StandardOutput.ReadToEndAsync(timeout.Token);var stderr=p.StandardError.ReadToEndAsync(timeout.Token);
   await p.WaitForExitAsync(timeout.Token);var output=await stdout;var error=await stderr;var details=$"ExitCode: {p.ExitCode}\n{output}\n{error}";
   if(p.ExitCode!=0)return ((output+"\n"+error).Contains("DOES NOT VERIFY",StringComparison.OrdinalIgnoreCase)?"Verification failed":"Verifier error","",details);
   var certs=Regex.Matches(output+"\n"+error,@"Signer #\d+ certificate SHA-256 digest:\s*([a-fA-F0-9]{64})").Select(m=>m.Groups[1].Value.ToLowerInvariant()).Distinct().OrderBy(x=>x).ToArray();
   return certs.Length==0?("Certificate unavailable","",details):("Verified",string.Join(";",certs),details);
  }catch(OperationCanceledException) when(!ct.IsCancellationRequested){return ("Verifier timeout","","APKSigner timed out");}catch(System.ComponentModel.Win32Exception){return ("Java unavailable","","Java could not start");}
 }
 public static string Compare(ApkFinding row,IEnumerable<TrustedReference> refs)
 {
  if(row.Status!="Inspected")return "Unavailable";
  if(row.Signature=="Verification failed")return "Signature verification failed";
  if(row.Signature!="Verified")return "Signature verification unavailable";
  var candidates=refs.Where(r=>r.Package==row.Package&&!string.IsNullOrWhiteSpace(r.Source)).ToArray();
  if(candidates.Length==0)return "Unknown reference";
  var certs=candidates.Where(r=>!string.IsNullOrWhiteSpace(r.Certificate)).ToArray();
  bool signed=row.Signature=="Verified"&&row.Certificate.Length>0;
  bool certMatch=signed&&certs.Any(r=>string.Equals(r.Certificate,row.Certificate,StringComparison.OrdinalIgnoreCase));
  if(signed&&certs.Length>0&&!certMatch)return "Signature mismatch - review rotation";
  // Exact hash match is meaningful; a different hash can be a legitimate delivery variant.
  var exact=candidates.Any(r=>row.VersionCode.Length>0&&r.VersionCode==row.VersionCode&&r.File==row.File&&string.Equals(r.SHA256,row.SHA256,StringComparison.OrdinalIgnoreCase));
  if(exact)return certMatch?"Verified reference":"Hash match";
  if(candidates.Any(r=>row.VersionCode.Length>0&&r.VersionCode==row.VersionCode&&r.File==row.File&&Regex.IsMatch(r.SHA256??"",@"\A[0-9a-fA-F]{64}\z")))return "Hash mismatch - integrity violation";
  return certMatch?"Signature match":"Unknown reference";
 }
}
