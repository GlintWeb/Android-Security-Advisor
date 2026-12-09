using System.Diagnostics;
using System.IO.Compression;
using System.Text.Json;
namespace AndroidSecurityAdvisor;
sealed partial class MainForm
{
 static readonly Color Ink=Color.FromArgb(18,27,38), Surface=Color.FromArgb(29,41,54), Accent=Color.FromArgb(42,110,124), Fore=Color.FromArgb(229,238,243);
 readonly NavigationHost tabs=new(){Dock=DockStyle.Fill};
 readonly DataGridView timeline=Grid(), network=Grid(), facts=Grid();
 readonly ListBox reportFiles=new(){Dock=DockStyle.Left,Width=270};
 readonly RichTextBox viewer=new(){Dock=DockStyle.Fill,ReadOnly=true,WordWrap=false,Font=new Font("Consolas",10)};
 readonly Label overview=new(){Dock=DockStyle.Top,Height=52,Font=new Font("Segoe UI",15,FontStyle.Bold),Padding=new Padding(15)};
 readonly EvidenceMap map=new(){Dock=DockStyle.Fill};
 readonly TextBox filter=new(){Dock=DockStyle.Top,PlaceholderText="Filter timeline"};
 readonly Button import=new(){AutoSize=true}, importFolder=new(){AutoSize=true}, export=new(){AutoSize=true};
 ReportModel? model; bool loading; string? tempFolder;
 static DataGridView Grid()=>new(){Dock=DockStyle.Fill,ReadOnly=true,AllowUserToAddRows=false,AllowUserToDeleteRows=false,AutoSizeColumnsMode=DataGridViewAutoSizeColumnsMode.Fill,RowHeadersVisible=false,RowTemplate=new DataGridViewRow{Height=30},ColumnHeadersHeight=34,ColumnHeadersHeightSizeMode=DataGridViewColumnHeadersHeightSizeMode.DisableResizing,CellBorderStyle=DataGridViewCellBorderStyle.SingleHorizontal,GridColor=Color.FromArgb(45,60,73),SelectionMode=DataGridViewSelectionMode.FullRowSelect,BackgroundColor=Ink,BorderStyle=BorderStyle.None,EnableHeadersVisualStyles=false,ColumnHeadersDefaultCellStyle=new(){BackColor=Surface,ForeColor=Fore},DefaultCellStyle=new(){BackColor=Ink,ForeColor=Fore,SelectionBackColor=Color.FromArgb(42,80,94),SelectionForeColor=Fore},AlternatingRowsDefaultCellStyle=new(){BackColor=Surface,ForeColor=Fore}};
 void BuildStudio(FlowLayoutPanel top)
 {
  Width=1320;Height=850;MinimumSize=new Size(900,650);BackColor=Ink;ForeColor=Fore;
  top.Height=165;top.Controls.AddRange(new Control[]{import,importFolder,export});
  var header=new Label{Text=ProductTitle,Dock=DockStyle.Top,Height=52,Font=new Font("Segoe UI",17,FontStyle.Bold),Padding=new Padding(14,10,0,0),BackColor=Surface,ForeColor=Fore};
  AddTab(console);var dashboard=new Panel{Dock=DockStyle.Fill};dashboard.Controls.Add(facts);dashboard.Controls.Add(overview);AddTab(dashboard);
  var timePanel=new Panel{Dock=DockStyle.Fill};timePanel.Controls.Add(timeline);timePanel.Controls.Add(filter);AddTab(timePanel);AddTab(network);AddTab(map);
  var browser=new Panel{Dock=DockStyle.Fill};browser.Controls.Add(viewer);browser.Controls.Add(reportFiles);AddTab(browser);
  BuildIntelligence(top);BuildHistory(top,dashboard);BuildDeep();BuildSecurityCenter();BuildAppMonitor();BuildGroupedLayout(top,header);BuildGridViews();
  Theme(top);Theme(viewer);Theme(reportFiles);Theme(filter);Theme(overview);
  import.Click+=async(_,_)=>{using var d=new OpenFileDialog{Filter="ZIP reports|*.zip"};if(d.ShowDialog()!=DialogResult.OK)return;try{var dest=Path.Combine(Path.GetTempPath(),"GWForensic_"+Guid.NewGuid().ToString("N"));await Task.Run(()=>Extract(d.FileName,dest));await LoadReports(dest);if(model?.Folder==dest){if(tempFolder!=null)TryDelete(tempFolder);tempFolder=dest;}else TryDelete(dest);}catch(Exception ex){Log(ex.Message);}};
  importFolder.Click+=async(_,_)=>{using var d=new FolderBrowserDialog();if(d.ShowDialog()==DialogResult.OK)await LoadReports(d.SelectedPath);};
  export.Click+=async(_,_)=>{if(model==null)return;using var d=new SaveFileDialog{Filter="JSON|*.json",FileName="Analysis.json"};if(d.ShowDialog()==DialogResult.OK)try{await File.WriteAllTextAsync(d.FileName,JsonSerializer.Serialize(new { Facts=model.Facts.Where(x=>!x.Key.EndsWith("serialno")).ToDictionary(x=>x.Key,x=>x.Value), model.Events, model.Links, Intelligence=intelligence },new JsonSerializerOptions{WriteIndented=true}));}catch(Exception ex){Log(ex.Message);}};
  filter.TextChanged+=(_,_)=>RefreshTimeline();
  reportFiles.SelectedIndexChanged+=async(_,_)=>{if(model==null||reportFiles.SelectedItem is not string item)return;try{using var reader=new StreamReader(Path.Combine(model.Folder,item));var buffer=new char[200000];int n=await reader.ReadBlockAsync(buffer,0,buffer.Length);if(reportFiles.SelectedItem as string==item)viewer.Text=Intelligence.Translate(new string(buffer,0,n),Arabic)+(reader.EndOfStream?"":T("\n[Preview truncated]","\n[المعاينة مختصرة]"));}catch(Exception ex){viewer.Text=ex.Message;}};
  FormClosed+=(_,_)=>{if(tempFolder!=null)TryDelete(tempFolder);};
 }
 void AddTab(Control c){var page=new Panel{BackColor=Ink,ForeColor=Fore,Padding=new Padding(8)};var group=Card();group.Margin=new Padding(0);group.Controls.Add(c);page.Controls.Add(group);tabs.AddPage(page);}
 void Theme(Control c){c.BackColor=Surface;c.ForeColor=Fore;if(c is Button b){b.FlatStyle=FlatStyle.Flat;b.FlatAppearance.BorderColor=Color.FromArgb(62,82,96);b.FlatAppearance.MouseOverBackColor=Color.FromArgb(48,70,82);b.Padding=new Padding(10,4,10,4);b.BackColor=b==scan?Accent:Color.FromArgb(36,51,65);}foreach(Control child in c.Controls)Theme(child);}
 void TranslateStudio(){string[] names=Arabic?new[]{"الفحص المباشر","حالة النظام","الجدول الزمني","الشبكة","خريطة الأدلة","التقارير الخام","المستشعرات","المؤشرات الأمنية","التقرير المفسر","ذاكرة الفحوصات","الفحص العميق","مركز الحماية","مراقبة التطبيقات"}:new[]{"Scan console","System status","Timeline","Network","Evidence map","Raw reports","Sensors","Security findings","Explained report","Scan history","Deep scan","Antivirus & Malware","App activity monitor"};for(int i=0;i<tabs.TabCount;i++)tabs.TabPages[i].Text=names[i];import.Text=T("Import ZIP","استيراد ZIP");importFolder.Text=T("Import folder","استيراد مجلد");export.Text=T("Export analysis","تصدير التحليل");filter.PlaceholderText=T("Filter timeline","بحث في الأحداث");TranslateGroups();map.Arabic=Arabic;map.Invalidate();RefreshOverview();RefreshIntelligence();LocalizeTables();RefreshHistory();TranslateDeep();RefreshSecurity();RefreshGridViews();TranslateAppMonitor();}
 void RefreshOverview(){overview.Text=model==null?T("Import or scan a device to begin","استورد تقريرًا أو افحص جهازًا"):T($"{model.Files.Count} reports   •   {model.Events.Count} events   •   {model.Links.Count} socket records",$"{model.Files.Count} تقرير   •   {model.Events.Count} حدث   •   {model.Links.Count} سجل اتصال");}
 void RefreshTimeline(){if(model==null)return;var q=filter.Text;timeline.DataSource=model.Events.Where(e=>($"{e.Time} {e.Kind} {e.Subject} {e.Detail}").Contains(q,StringComparison.OrdinalIgnoreCase)).Select(e=>new{e.Time,Kind=Intelligence.Translate(e.Kind,Arabic),e.Subject,Detail=Intelligence.Translate(e.Detail,Arabic),e.Source}).ToArray();Headers(timeline,new[]{"Time","Event","Subject","Detail","Source"},new[]{"الوقت","الحدث","التطبيق أو العملية","التفاصيل","المصدر"});}
 async Task LoadReports(string folder,bool saveHistory=false){if(loading)return;loading=true;language.Enabled=false;import.Enabled=importFolder.Enabled=false;try{var loaded=await Task.Run(()=>{var m=ReportModel.Read(folder);return (m,Intelligence.Read(m));});model=loaded.Item1;intelligence=loaded.Item2;RefreshIntelligence();facts.DataSource=model.Facts.Select(x=>new{Indicator=x.Key,Observed=x.Value}).ToArray();network.DataSource=model.Links.ToArray();RefreshTimeline();RefreshOverview();map.Model=model;map.Invalidate();reportFiles.Items.Clear();reportFiles.Items.AddRange(model.Files.Select(f=>Path.GetRelativePath(folder,f)).Cast<object>().ToArray());previous=await Task.Run(()=>History.CompareAndSave(model,intelligence,saveHistory));LocalizeTables();RefreshHistory();tabs.SelectedIndex=1;}catch(Exception ex){Log(ex.Message);}finally{loading=false;import.Enabled=importFolder.Enabled=true;UpdateDeviceActions();}}
 static void TryDelete(string p){try{Directory.Delete(p,true);}catch{}}
 static void Extract(string zip,string dest){Directory.CreateDirectory(dest);try{using var z=ZipFile.OpenRead(zip);if(z.Entries.Count>10000||z.Entries.Sum(e=>e.Length)>1024L*1024*1024)throw new InvalidDataException("Archive exceeds limits");z.ExtractToDirectory(dest);}catch{TryDelete(dest);throw;}}
}
sealed class EvidenceMap:Control
{
 public ReportModel? Model;public bool Arabic;
 public EvidenceMap(){DoubleBuffered=true;BackColor=Color.FromArgb(18,27,38);ForeColor=Color.White;}
 protected override void OnPaint(PaintEventArgs e){base.OnPaint(e);var g=e.Graphics;g.SmoothingMode=System.Drawing.Drawing2D.SmoothingMode.AntiAlias;using var font=new Font("Segoe UI",10);using var brush=new SolidBrush(ForeColor);using var node=new SolidBrush(Color.FromArgb(44,55,83));using var pen=new Pen(Color.FromArgb(42,110,124),2);var links=Model?.Links.Where(l=>l.State=="ESTAB").Take(12).ToArray()??Array.Empty<LinkInfo>();g.DrawString(Arabic?"خريطة الاتصالات المرصودة":"Observed socket relationships",font,brush,12,12);if(links.Length==0){g.DrawString(Arabic?"لا توجد اتصالات ESTAB قابلة للرسم":"No ESTAB records to plot",font,brush,12,55);return;}int w=Math.Max(80,(Width-100)/2);int h=Math.Max(25,Math.Min(44,(Height-70)/links.Length));for(int i=0;i<links.Length;i++){int y=50+i*h;var left=new Rectangle(12,y,w,h-5);var right=new Rectangle(Width-w-12,y,w,h-5);g.DrawLine(pen,left.Right,y+h/2,right.Left,y+h/2);g.FillRectangle(node,left);g.FillRectangle(node,right);TextRenderer.DrawText(g,Intelligence.Translate(links[i].App,Arabic),font,left,ForeColor,TextFormatFlags.EndEllipsis|TextFormatFlags.VerticalCenter);TextRenderer.DrawText(g,links[i].Remote,font,right,ForeColor,TextFormatFlags.EndEllipsis|TextFormatFlags.VerticalCenter);}}
}
