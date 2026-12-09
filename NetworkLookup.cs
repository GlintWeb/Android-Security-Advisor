using System.Net;
using System.Net.Http;
using System.Text.Json;
namespace AndroidSecurityAdvisor;
sealed partial class MainForm
{
 static readonly HttpClient ipClient=new(){Timeout=TimeSpan.FromSeconds(15)};
 readonly Dictionary<string,string> ipCache=new();
 async Task LookupSelectedIp(Button button)
 {
  var row=network.CurrentRow; if(row==null)return;
  var col=network.Columns.Cast<DataGridViewColumn>().FirstOrDefault(c=>c.DataPropertyName=="Remote");
  if(col==null)return;
  string endpoint=Convert.ToString(row.Cells[col.Index].Value)??"";
  int split=endpoint.LastIndexOf(':');
  if(split<0||!IPAddress.TryParse(endpoint[..split].Trim('[',']'),out var ip)){MessageBox.Show(this,T("No valid remote IP.","لا يوجد عنوان IP بعيد صالح."));return;}
  if(ip.IsIPv4MappedToIPv6)ip=ip.MapToIPv4();
  var b=ip.GetAddressBytes();
  bool local=IPAddress.IsLoopback(ip)||ip.Equals(IPAddress.Any)||ip.Equals(IPAddress.IPv6Any)||ip.IsIPv6LinkLocal||ip.IsIPv6Multicast||ip.IsIPv6SiteLocal||(b.Length==16&&(b[0]&254)==252)||(b.Length==4&&(b[0]==0||b[0]==10||b[0]==127||b[0]>=224||(b[0]==192&&b[1]==168)||(b[0]==172&&b[1]>=16&&b[1]<=31)||(b[0]==169&&b[1]==254)||(b[0]==100&&b[1]>=64&&b[1]<=127)));
  if(local){MessageBox.Show(this,T("Local or non-public address; no online lookup.","عنوان محلي أو غير عام؛ لن يتم الاستعلام عبر الإنترنت."));return;}
  string key=ip.ToString();
  if(!ipCache.TryGetValue(key,out var result)){
   if(MessageBox.Show(this,T($"Send only {key} to ipwho.is for network ownership information? The provider can see your connection IP.",$"إرسال العنوان {key} فقط إلى ipwho.is لمعرفة مالك الشبكة؟ يمكن للمزود رؤية عنوان اتصالك."),T("Online lookup","استعلام عبر الإنترنت"),MessageBoxButtons.YesNo,MessageBoxIcon.Question)!=DialogResult.Yes)return;
   button.Enabled=false;
   try{using var doc=JsonDocument.Parse(await ipClient.GetStringAsync("https://ipwho.is/"+Uri.EscapeDataString(key)));var root=doc.RootElement;
    if(!root.TryGetProperty("success",out var ok)||ok.ValueKind!=JsonValueKind.True)throw new InvalidOperationException("Lookup unavailable");
    string Read(JsonElement e,string n)=>e.TryGetProperty(n,out var v)?v.ToString():"—";
    var connection=root.TryGetProperty("connection",out var c)?c:default;
    string C(string n)=>connection.ValueKind==JsonValueKind.Object?Read(connection,n):"—";
    result=$"IP: {key}\nOrganization / المؤسسة: {C("org")}\nISP / المزود: {C("isp")}\nASN: {C("asn")}\nDomain / النطاق: {C("domain")}\nCountry / الدولة: {Read(root,"country")}\nCity / المدينة: {Read(root,"city")}";
    ipCache[key]=result;
   }catch(Exception){if(!IsDisposed)MessageBox.Show(this,T("Online lookup failed or is unavailable.","تعذر الاستعلام عبر الإنترنت."));return;}finally{if(!button.IsDisposed)button.Enabled=true;}
  }
  if(!IsDisposed)MessageBox.Show(this,result+"\n\n"+T("Approximate network registration; not proof of identity or physical location.","بيانات تقريبية للشبكة؛ لا تثبت هوية الشخص أو موقعه الفعلي."),T("IP information","معلومات عنوان IP"));
 }
}
