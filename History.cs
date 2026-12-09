using System.Text.Json;
using System.Security.Cryptography;
using System.Text;
namespace AndroidSecurityAdvisor;
record ScanMemory(DateTime Time,string[] Events,string[] Links,string[] Findings);
static class History
{
 static readonly string Root=Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),"AndroidSecurityAdvisor","History");
 public static string? Key(ReportModel m){var serial=m.Facts.GetValueOrDefault("ro.serialno","");if(string.IsNullOrWhiteSpace(serial)||serial.Equals("unknown",StringComparison.OrdinalIgnoreCase))serial=m.Facts.GetValueOrDefault("ro.boot.serialno","");if(string.IsNullOrWhiteSpace(serial)||serial.Equals("unknown",StringComparison.OrdinalIgnoreCase)||serial.All(c=>c=='0'))return null;return serial.StartsWith("sha256:")?serial[7..]:Privacy.DeviceKey(serial)[7..];}
 public static ScanMemory? CompareAndSave(ReportModel m,Intelligence i,bool save){var key=Key(m);if(key==null)return null;Directory.CreateDirectory(Root);var file=Path.Combine(Root,key+".json");var history=File.Exists(file)?JsonSerializer.Deserialize<List<ScanMemory>>(File.ReadAllText(file))??new():new List<ScanMemory>();var previous=history.Count==0?null:new ScanMemory(history.Last().Time,history.SelectMany(x=>x.Events).Distinct().ToArray(),history.SelectMany(x=>x.Links).Distinct().ToArray(),history.Last().Findings);if(save){history.Add(new(DateTime.UtcNow,Events(m,i),m.Links.Select(x=>$"{x.App}|{x.Remote}|{x.State}").Distinct().ToArray(),i.Findings.Select(x=>x.English).ToArray()));var tmp=file+".tmp";File.WriteAllText(tmp,JsonSerializer.Serialize(history));File.Move(tmp,file,true);}return previous;}
 public static string[] Events(ReportModel m,Intelligence i)=>i.Sensors.Select(x=>$"{x.App}|{x.Sensor}|{x.Start}|{x.End}|{x.UID}|{x.PID}").Distinct().ToArray();
 public static void Reset(){if(Directory.Exists(Root))Directory.Delete(Root,true);}
}
sealed partial class MainForm
{
 readonly Button resetMemory=new(){AutoSize=true};
 readonly RichTextBox comparison=new(){Dock=DockStyle.Fill,ReadOnly=true,BackColor=Ink,ForeColor=Fore};
 readonly SecurityChart chart=new(){Dock=DockStyle.Top,Height=170};
 ScanMemory? previous;
 void BuildHistory(FlowLayoutPanel top,Panel dashboard){top.Controls.Add(resetMemory);BuildStatusPanel(dashboard);AddTab(comparison);resetMemory.Click+=(_,_)=>{if(cts!=null||loading)return;if(MessageBox.Show(this,T("Delete all saved comparison history? Raw reports will be retained.","حذف سجل المقارنات لكل الأجهزة؟ سيتم الاحتفاظ بالتقارير الخام."),T("Confirm deletion","تأكيد الحذف"),MessageBoxButtons.YesNo,MessageBoxIcon.Warning,MessageBoxDefaultButton.Button2)!=DialogResult.Yes)return;try{History.Reset();previous=null;RefreshHistory();MessageBox.Show(T("Memory cleared; raw reports retained.","تم مسح الذاكرة مع الاحتفاظ بالتقارير الخام."));}catch(Exception ex){Log(ex.Message);}};}
 void RefreshHistory(){resetMemory.Text=T("Reset memory","إعادة ضبط الذاكرة");chart.Arabic=Arabic;chart.Data=intelligence;chart.Invalidate();RefreshStatusAdvice();if(model==null||intelligence==null)return;var key=History.Key(model);var advice=T("Repeat scans at different times. Record when the phone is locked, idle or in use. Unexpected sensor activity during a verified idle interval merits investigation; a powered-off phone cannot normally produce Android activity. Historical records alone do not prove compromise.","كرر الفحص في أوقات مختلفة وسجل أوقات قفل الشاشة والخمول والاستخدام. نشاط المستشعرات غير المتوقع أثناء فترة خمول مؤكدة يستحق التحقيق. الهاتف المغلق بالكامل لا ينتج عادة أحداث أندرويد؛ السجلات التاريخية وحدها لا تثبت الاختراق.");comparison.Text=(key==null?T("Hardware serial unavailable; history not saved.","السيريال غير متاح؛ لم يتم حفظ المقارنة."):previous==null?T("No previous saved scan for this serial.","لا يوجد فحص سابق لهذا السيريال."):T("History through: ","السجل حتى: ")+previous.Time.ToLocalTime()+"\n"+T("Newly observed sensor records (not necessarily new activity):","سجلات مستشعرات ظهرت حديثًا (ليست بالضرورة نشاطًا جديدًا):")+"\n"+string.Join("\n",History.Events(model,intelligence).Except(previous.Events).Select(x=>Intelligence.Translate(x,Arabic)))+"\n"+T("Newly observed connections:","اتصالات ظهرت حديثًا:")+"\n"+string.Join("\n",model.Links.Select(x=>$"{x.App}|{x.Remote}|{x.State}").Distinct().Except(previous.Links).Select(x=>Intelligence.Translate(x,Arabic))))+"\n\n"+advice;}
}
sealed class SecurityChart:Control
{
 public Intelligence? Data;public bool Arabic;
 public SecurityChart(){DoubleBuffered=true;BackColor=Color.FromArgb(29,41,54);ForeColor=Color.White;}
 protected override void OnPaint(PaintEventArgs e)
 {
  base.OnPaint(e); var g=e.Graphics; g.SmoothingMode=System.Drawing.Drawing2D.SmoothingMode.AntiAlias;
  using var font=new Font("Segoe UI",10); using var brush=new SolidBrush(ForeColor);
  if(Data==null){g.DrawString(Arabic?"في انتظار نتائج الفحص":"Waiting for scan results",font,brush,12,12);return;}
  var groups=new[]{(Arabic?"مؤشرات السلامة":"Integrity OK",Data.Findings.Count(x=>x.Level=="Info"),Color.FromArgb(65,190,151)),(Arabic?"مؤشرات الخطورة":"High risk",Data.Findings.Count(x=>x.Level=="High"),Color.FromArgb(224,111,119)),(Arabic?"تحتاج مراجعة":"Review",Data.Findings.Count(x=>x.Level=="Review"),Color.FromArgb(225,179,91)),(Arabic?"غير متاح":"Unknown",Data.Findings.Count(x=>x.Level=="Unknown"),Color.Gray)};
  int total=groups.Sum(x=>x.Item2); int size=Math.Min(170,Math.Max(30,Height-20)); var ring=new Rectangle(14,10,size,size); float angle=-90;
  using(var track=new Pen(Color.FromArgb(45,55,75),16))g.DrawEllipse(track,ring.X+9,ring.Y+9,ring.Width-18,ring.Height-18);
  foreach(var (label,count,color) in groups){if(total==0||count==0)continue;float sweep=360f*count/total;using var pen=new Pen(color,16);g.DrawArc(pen,ring.X+9,ring.Y+9,ring.Width-18,ring.Height-18,angle,sweep);angle+=sweep;}
  using var center=new StringFormat{Alignment=StringAlignment.Center,LineAlignment=StringAlignment.Center};using var big=new Font("Segoe UI",25,FontStyle.Bold);g.DrawString(total.ToString(),big,brush,new RectangleF(ring.X,ring.Y-10,ring.Width,ring.Height),center);g.DrawString(Arabic?"مؤشرات":"Indicators",font,brush,new RectangleF(ring.X,ring.Y+30,ring.Width,ring.Height),center);
  int x=size+32,y=8;foreach(var (label,count,color) in groups){using var b=new SolidBrush(color);g.FillEllipse(b,x,y+4,12,12);g.DrawString(label+"  "+count,font,brush,x+20,y);y+=25;}
  g.DrawString(Intelligence.Translate(Data.Risk,Arabic),font,brush,new RectangleF(x,y+4,Math.Max(1,Width-x-8),45));
 }
}
