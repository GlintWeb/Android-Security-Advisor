namespace AndroidSecurityAdvisor;
sealed partial class MainForm
{
 readonly Dictionary<DataGridView, GridDetails> gridDetails = new();
 sealed record GridDetails(Label Title, RichTextBox Body, Button Technical, Button Evidence, CheckBox Advanced, FlowLayoutPanel Actions);
 void BuildGridViews()
 {
  foreach(var grid in new[]{sensors,findings,timeline,network,facts,deepGrid,securityGrid})
  {
   var parent=grid.Parent!; int index=parent.Controls.GetChildIndex(grid);
   var cell=parent is TableLayoutPanel table?table.GetCellPosition(grid):new TableLayoutPanelCellPosition(-1,-1);
   parent.SuspendLayout(); parent.Controls.Remove(grid);
   var host=new TableLayoutPanel{Dock=DockStyle.Fill,ColumnCount=1,RowCount=2,BackColor=Ink,Margin=new Padding(0)};
   host.ColumnStyles.Add(new ColumnStyle(SizeType.Percent,100));host.RowStyles.Add(new RowStyle(SizeType.Percent,58));host.RowStyles.Add(new RowStyle(SizeType.Percent,42));
   var detail=Stack(32,-100,44);detail.BackColor=Surface;detail.Padding=new Padding(12);detail.Margin=new Padding(0,10,0,0);
   var title=new Label{Dock=DockStyle.Fill,Font=new Font("Segoe UI",12,FontStyle.Bold),ForeColor=Fore};
   var body=new RichTextBox{Dock=DockStyle.Fill,ReadOnly=true,BorderStyle=BorderStyle.None,BackColor=Surface,ForeColor=Fore,Font=new Font("Segoe UI",10),DetectUrls=false};
   var actions=new FlowLayoutPanel{Dock=DockStyle.Fill,WrapContents=true,AutoScroll=true};
   var technical=new Button{AutoSize=true};var evidence=new Button{AutoSize=true};var advanced=new CheckBox{AutoSize=true,Padding=new Padding(4,8,4,0)};
   actions.Controls.AddRange(new Control[]{technical,evidence,advanced});
   if(grid==network){var lookup=new Button{Name="IpLookup",AutoSize=true};lookup.Click+=async(_,_)=>await LookupSelectedIp(lookup);actions.Controls.Add(lookup);}
   Theme(actions);
   detail.Controls.Add(title,0,0);detail.Controls.Add(body,0,1);detail.Controls.Add(actions,0,2);host.Controls.Add(grid,0,0);host.Controls.Add(detail,0,1);
   if(parent is TableLayoutPanel p && cell.Column>=0 && cell.Row>=0)p.Controls.Add(host,cell.Column,cell.Row);else parent.Controls.Add(host);
   parent.Controls.SetChildIndex(host,index);parent.ResumeLayout(true);
   grid.MultiSelect=false;grid.ColumnHeadersHeightSizeMode=DataGridViewColumnHeadersHeightSizeMode.AutoSize;grid.ColumnHeadersDefaultCellStyle.WrapMode=DataGridViewTriState.True;grid.DefaultCellStyle.Padding=new Padding(5,0,5,0);grid.RowTemplate.Height=34;
   gridDetails.Add(grid,new(title,body,technical,evidence,advanced,actions));
   grid.SelectionChanged+=(_,_)=>ShowGridDetails(grid);grid.DataBindingComplete+=(_,_)=>ApplyGridView(grid);
   advanced.CheckedChanged+=(_,_)=>ApplyGridView(grid);
   technical.Click+=(_,_)=>ShowGridDialog(grid,false);evidence.Click+=(_,_)=>ShowGridDialog(grid,true);
   ApplyGridView(grid);
  }
 }
 string[] PrimaryColumns(DataGridView g)=>g==sensors?new[]{"App","Sensor","Start","Duration","Context"}:g==timeline?new[]{"Time","Kind","Subject"}:g==network?new[]{"App","Remote","State"}:g==findings?new[]{"Level","Explanation"}:g==deepGrid?new[]{"Package","File","Signature","Integrity","LocalDetection"}:g==securityGrid?new[]{"Package","File","Detection"}:new[]{"Indicator","Observed"};
 string[] AdvancedColumns(DataGridView g)=>g==sensors?new[]{"UID","PID","State","Confidence"}:g==network?new[]{"Uid"}:g==deepGrid?new[]{"VersionCode","PackageSignerCheck","Reputation"}:Array.Empty<string>();
 void ApplyGridView(DataGridView grid)
 {
  if(!gridDetails.TryGetValue(grid,out var d))return;
  d.Technical.Text=T("Technical details","التفاصيل التقنية");d.Evidence.Text=T("Raw evidence","الأدلة الخام");d.Advanced.Text=T("Advanced","متقدم");
  var direction=Arabic?RightToLeft.Yes:RightToLeft.No;
  grid.RightToLeft=direction;
  d.Title.RightToLeft=direction;
  d.Title.TextAlign=Arabic?ContentAlignment.MiddleRight:ContentAlignment.MiddleLeft;
  d.Actions.FlowDirection=Arabic?FlowDirection.RightToLeft:FlowDirection.LeftToRight;
  d.Advanced.RightToLeft=direction;
  if(d.Actions.Controls["IpLookup"] is Button lookup)lookup.Text=T("IP lookup","معلومات IP");
  grid.ColumnHeadersDefaultCellStyle.Alignment=Arabic?DataGridViewContentAlignment.MiddleRight:DataGridViewContentAlignment.MiddleLeft;
  var visible=PrimaryColumns(grid).Concat(d.Advanced.Checked?AdvancedColumns(grid):Array.Empty<string>()).ToHashSet(StringComparer.OrdinalIgnoreCase);
  foreach(DataGridViewColumn c in grid.Columns){c.Visible=visible.Contains(c.DataPropertyName);c.MinimumWidth=65;c.DefaultCellStyle.Alignment=TechnicalField(c.DataPropertyName)?DataGridViewContentAlignment.MiddleLeft:Arabic?DataGridViewContentAlignment.MiddleRight:DataGridViewContentAlignment.MiddleLeft;c.FillWeight=c.DataPropertyName is "App" or "Package" or "Explanation" or "Observed"?180:100;}
  ShowGridDetails(grid);
 }
 static bool TechnicalField(string name)=>name is "UID" or "Uid" or "PID" or "Remote" or "Package" or "File" or "Sha256" or "SHA256" or "Start" or "End" or "Time" or "Duration" or "VersionCode" or "Source" or "Certificate";
 void RefreshGridViews(){foreach(var g in gridDetails.Keys)ApplyGridView(g);}
 void ShowGridDetails(DataGridView grid)
 {
  if(!gridDetails.TryGetValue(grid,out var d))return;
  var row=grid.CurrentRow;d.Technical.Enabled=d.Evidence.Enabled=row!=null;
  d.Title.Text=row==null?T("Select a record","اختر سجلًا"):T("Selected record details","تفاصيل السجل المحدد");
  if(row==null){d.Body.Clear();return;}
  var fields=PrimaryColumns(grid).Concat(grid==sensors?new[]{"Explanation"}:grid==timeline?new[]{"Detail"}:Array.Empty<string>()).ToHashSet(StringComparer.OrdinalIgnoreCase);
  d.Body.RightToLeft=Arabic?RightToLeft.Yes:RightToLeft.No;
  d.Body.Clear();
  foreach(var c in grid.Columns.Cast<DataGridViewColumn>().Where(c=>fields.Contains(c.DataPropertyName)))
  {
   d.Body.SelectionAlignment=Arabic?HorizontalAlignment.Right:HorizontalAlignment.Left;
   d.Body.AppendText(c.HeaderText+": ");
   var value=Convert.ToString(row.Cells[c.Index].Value)??"";
   d.Body.AppendText((Arabic&&TechnicalField(c.DataPropertyName)?"\u2066"+value+"\u2069":value)+"\n\n");
  }
  d.Body.Select(0,0);
 }
 void ShowGridDialog(DataGridView grid,bool evidenceOnly)
 {
  if(grid.CurrentRow is not DataGridViewRow row)return;
  var cols=grid.Columns.Cast<DataGridViewColumn>().ToArray();
  var evidence=cols.Where(c=>c.DataPropertyName is "Source" or "Evidence" or "LocalEvidence" or "VerificationDetails" or "Indicators").ToArray();
  var selected=evidenceOnly?evidence:cols;
  var text=string.Join("\r\n\r\n",selected.Select(c=>$"{c.HeaderText}: {row.Cells[c.Index].Value}"));
  if(evidenceOnly&&model!=null){var lines=new List<string>();foreach(var c in evidence){foreach(var item in Convert.ToString(row.Cells[c.Index].Value)?.Split(';')??Array.Empty<string>()){var m=System.Text.RegularExpressions.Regex.Match(item.Trim(),@"^(.+):(\d+)$");if(!m.Success||!int.TryParse(m.Groups[2].Value,out int n)||n<1)continue;var file=model.Files.FirstOrDefault(f=>Path.GetRelativePath(model.Folder,f)==m.Groups[1].Value);if(file==null)continue;try{var line=File.ReadLines(file).Skip(n-1).FirstOrDefault();if(line!=null)lines.Add(item.Trim()+"\r\n"+line);}catch(IOException){}catch(UnauthorizedAccessException){}}}if(lines.Count>0)text+="\r\n\r\n"+string.Join("\r\n\r\n",lines);}
  using var dialog=new Form{Text=evidenceOnly?T("Raw evidence / source","الأدلة الخام / المصدر"):T("Technical details","التفاصيل التقنية"),Size=new Size(850,560),StartPosition=FormStartPosition.CenterParent,BackColor=Ink,ForeColor=Fore};
  var content=new RichTextBox{Dock=DockStyle.Fill,ReadOnly=true,BackColor=Surface,ForeColor=Fore,BorderStyle=BorderStyle.None,Font=new Font("Segoe UI",10),RightToLeft=RightToLeft.No,Text=string.IsNullOrWhiteSpace(text)?T("No evidence field available for this record.","لا يوجد حقل أدلة لهذا السجل."):text};dialog.Controls.Add(content);dialog.ShowDialog(this);
 }
}
