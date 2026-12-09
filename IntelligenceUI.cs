using System.Text;
using System.Net;
namespace AndroidSecurityAdvisor;
sealed partial class MainForm
{
 readonly DataGridView sensors=Grid(), findings=Grid();
 readonly RichTextBox explanation=new(){Dock=DockStyle.Fill,ReadOnly=true,BackColor=Ink,ForeColor=Fore,Font=new Font("Segoe UI",12)};
 readonly TextBox sensorFilter=new(){Dock=DockStyle.Top};
 readonly Button htmlExport=new(){AutoSize=true}, translateRaw=new(){AutoSize=true};
 Intelligence? intelligence;
 void BuildIntelligence(FlowLayoutPanel top){
  top.Controls.AddRange(new Control[]{htmlExport,translateRaw});
  var panel=new Panel{Dock=DockStyle.Fill};panel.Controls.Add(sensors);panel.Controls.Add(sensorFilter);AddTab(panel);AddTab(findings);AddTab(explanation);
  sensorFilter.TextChanged+=(_,_)=>RefreshIntelligence();
  translateRaw.Click+=(_,_)=>{if(model==null||reportFiles.SelectedItem is not string item)return;try{using var reader=new StreamReader(Path.Combine(model.Folder,item));var buffer=new char[200000];int n=reader.ReadBlock(buffer,0,buffer.Length);viewer.Text=Intelligence.Translate(new string(buffer,0,n),Arabic)+"\n[Known terms only / ترجمة المصطلحات المعروفة فقط]";}catch(Exception ex){Log(ex.Message);}};
  htmlExport.Click+=(_,_)=>{if(intelligence==null)return;using var d=new SaveFileDialog{Filter="HTML|*.html",FileName="SecurityReport.html"};if(d.ShowDialog()!=DialogResult.OK)return;try{var b=new StringBuilder("<!doctype html><meta charset='utf-8'><style>body{font:16px Segoe UI,sans-serif;margin:32px;color:#182038}table{border-collapse:collapse;width:100%}td,th{border:1px solid #bbb;padding:7px}pre{white-space:pre-wrap}@media print{body{margin:0}}</style>");foreach(bool ar in new[]{false,true}){b.Append($"<section dir='{(ar?"rtl":"ltr")}'><h1>{(ar?"مستشار أمان أندرويد — محمد صلاح":"Android Security Advisor — By Mohamed Salah")}</h1><p>{(ar?"افهم. اكتشف. احمِ نفسك.":"Understand. Detect. Protect Yourself.")}</p><pre>{WebUtility.HtmlEncode(intelligence.Summary(ar))}</pre><table><tr>");foreach(var h in ar?new[]{"التطبيق","المستشعر","البداية","النهاية","المدة","الحالة","UID","PID","السياق","الثقة","التفسير","المصدر"}:new[]{"App","Sensor","Start","End","Duration","State","UID","PID","Context","Confidence","Explanation","Source"})b.Append("<th>"+h+"</th>");b.Append("</tr>");foreach(var e in intelligence.Sensors){var a=intelligence.Context!.Assess(e,ar);b.Append("<tr>");foreach(var v in new[]{e.App,Intelligence.Translate(e.Sensor,ar),e.Start,e.End,DurationDisplay.Seconds(e.Duration,ar),Intelligence.Translate(e.State,ar),e.UID,e.PID,a.Context,a.Confidence,a.Explanation,a.Evidence})b.Append("<td>"+WebUtility.HtmlEncode(v)+"</td>");b.Append("</tr>");}b.Append("</table></section>");}File.WriteAllText(d.FileName,b.ToString());}catch(Exception ex){Log(ex.Message);}};
 }
 void RefreshIntelligence(){
  htmlExport.Text=T("Bilingual HTML / Print PDF","تقرير ثنائي اللغة / طباعة PDF");translateRaw.Text=T("Translate raw preview","ترجمة معاينة التقرير");sensorFilter.PlaceholderText=T("Filter app / sensor / date","بحث بالتطبيق أو المستشعر أو التاريخ");
  if(intelligence==null)return;
  sensors.DataSource=intelligence.Sensors.Where(e=>e.ToString().Contains(sensorFilter.Text,StringComparison.OrdinalIgnoreCase)||Intelligence.Translate(e.Sensor,Arabic).Contains(sensorFilter.Text,StringComparison.OrdinalIgnoreCase)).OrderByDescending(e=>e.Start).Select(e=>{var a=intelligence.Context!.Assess(e,Arabic);return new{e.App,Sensor=Intelligence.Translate(e.Sensor,Arabic),e.Start,e.End,Duration=DurationDisplay.Seconds(e.Duration,Arabic),State=Intelligence.Translate(e.State,Arabic),e.UID,e.PID,Context=a.Context,Confidence=a.Confidence,Explanation=a.Explanation,Source=a.Evidence};}).ToArray();
  findings.DataSource=intelligence.Findings.Select(f=>new{Level=Intelligence.Translate(f.Level,Arabic),Explanation=Arabic?f.Arabic:f.English,f.Source}).ToArray();
  string[] headers=Arabic?new[]{"التطبيق","المستشعر","البداية","النهاية","المدة","الحالة","UID","PID","السياق","الثقة","التفسير","المصدر"}:new[]{"App","Sensor","Start","End","Duration","State","UID","PID","Context","Confidence","Explanation","Source"};for(int i=0;i<sensors.Columns.Count;i++)sensors.Columns[i].HeaderText=headers[i];ApplyGridView(sensors);
  Headers(findings,new[]{"Level","Explanation","Source"},new[]{"المستوى","التفسير","المصدر"});explanation.Text=intelligence.Summary(Arabic);explanation.RightToLeft=Arabic?RightToLeft.Yes:RightToLeft.No;
 }
}
