namespace AndroidSecurityAdvisor;
sealed partial class MainForm
{
 string ProductTitle => T("Android Security Advisor", "مستشار أمان أندرويد");
 string ProductSlogan => T("Understand. Detect. Protect Yourself.", "افهم. اكتشف. احمِ نفسك.");
 const string ProductVersion="V0.6.8.5";
 Label? productHeader;
 TableLayoutPanel? brandingLayout;
 readonly Label productSubtitle=new(){Dock=DockStyle.Fill,Font=new Font("Segoe UI",10),ForeColor=Color.FromArgb(69,214,181),Margin=new Padding(0),TextAlign=ContentAlignment.MiddleLeft};
 readonly Button aboutButton=new(){AutoSize=true};
 readonly GroupBox controlGroup=MakeGroup(), progressGroup=MakeGroup(), statusGroup=MakeGroup();
 readonly Label statusAdvice=new(){AutoSize=false,Dock=DockStyle.Fill,BackColor=Surface,ForeColor=Fore,Font=new Font("Segoe UI",10),Padding=new Padding(12)};
 Panel? statusScroll;
 TableLayoutPanel? statusLayout;
 static GroupBox MakeGroup()=>new(){Dock=DockStyle.Fill,ForeColor=Color.FromArgb(153,190,210),BackColor=Surface,Padding=new Padding(12,8,12,12),Font=new Font("Segoe UI",10)};
 readonly Label deviceCaption=new(){Dock=DockStyle.Fill,TextAlign=ContentAlignment.MiddleLeft,Font=new Font("Segoe UI",12,FontStyle.Bold),ForeColor=Fore};
 readonly Label connectionCaption=new(){Dock=DockStyle.Fill,TextAlign=ContentAlignment.MiddleLeft,ForeColor=Color.FromArgb(65,190,151)};
 readonly Label progressCaption=new(){Dock=DockStyle.Fill,TextAlign=ContentAlignment.MiddleLeft,ForeColor=Fore};
 readonly Label[] metricValues=Enumerable.Range(0,3).Select(_=>new Label{Dock=DockStyle.Fill,TextAlign=ContentAlignment.MiddleCenter,Font=new Font("Segoe UI",23,FontStyle.Bold),ForeColor=Color.FromArgb(114,199,201)}).ToArray();
 readonly Label[] metricTitles=Enumerable.Range(0,3).Select(_=>new Label{Dock=DockStyle.Fill,TextAlign=ContentAlignment.MiddleCenter,ForeColor=Fore}).ToArray();
 static Panel Card()=>new(){Dock=DockStyle.Fill,BackColor=Surface,Padding=new Padding(14),Margin=new Padding(0,0,0,12)};
 static TableLayoutPanel Stack(params float[] heights){var t=new TableLayoutPanel{Dock=DockStyle.Fill,ColumnCount=1,RowCount=heights.Length,Margin=new Padding(0),Padding=new Padding(0)};t.ColumnStyles.Add(new ColumnStyle(SizeType.Percent,100));foreach(float h in heights)t.RowStyles.Add(new RowStyle(h<0?SizeType.Percent:SizeType.Absolute,h<0?-h:h));return t;}
 readonly FlowLayoutPanel nav=new(){Dock=DockStyle.Fill,FlowDirection=FlowDirection.TopDown,WrapContents=false,AutoScroll=true,Padding=new Padding(8)};
 readonly TableLayoutPanel workspace=new(){Dock=DockStyle.Fill,ColumnCount=2,RowCount=1,Margin=new Padding(0),Padding=new Padding(0)};
 Panel? mainWorkspace;
 readonly Panel sidebar=new(){Dock=DockStyle.Fill,Margin=new Padding(0)};
 readonly Label pageTitle=new(){Dock=DockStyle.Fill,Font=new Font("Segoe UI",15,FontStyle.Bold),ForeColor=Fore,TextAlign=ContentAlignment.MiddleLeft};
 readonly Label privacyFooter=new(){Dock=DockStyle.Fill,ForeColor=Color.FromArgb(150,170,185),TextAlign=ContentAlignment.MiddleLeft};
 readonly Label readyLabel=new(){Dock=DockStyle.Fill,Font=new Font("Segoe UI",12,FontStyle.Bold),ForeColor=Color.FromArgb(65,190,151),TextAlign=ContentAlignment.MiddleLeft};
 readonly List<Button> navButtons=new();
 FlowLayoutPanel? toolbar, reportToolbar;
 TableLayoutPanel? consoleLayout, reportLayout;
 bool fittingToolbar;
 void BuildGroupedLayout(FlowLayoutPanel top,Label header)
 {
  var shell=Stack(82,-100,38);shell.Padding=new Padding(12);shell.BackColor=Ink;
  productHeader=header;header.Text=ProductTitle;header.Font=new Font("Segoe UI",18,FontStyle.Bold);header.Dock=DockStyle.None;header.AutoSize=true;header.BackColor=Ink;header.TextAlign=ContentAlignment.MiddleLeft;header.Padding=new Padding(0);header.Margin=new Padding(0);
  var branding=Stack(42,28);brandingLayout=branding;branding.Padding=new Padding(10,2,10,2);branding.Controls.Add(header,0,0);branding.Controls.Add(productSubtitle,0,1);productSubtitle.Text=ProductSlogan; shell.Controls.Add(branding,0,0);shell.Controls.Add(workspace,0,1);shell.Controls.Add(privacyFooter,0,2);
  sidebar.BackColor=Ink;nav.BackColor=Ink;sidebar.Controls.Add(nav);
  var main=Stack(48,-100,48);main.Padding=new Padding(10,0,10,0);main.Controls.Add(pageTitle,0,0);main.Controls.Add(tabs,0,1);
  var footer=Card();footer.Margin=new Padding(0,5,0,0);footer.Padding=new Padding(10,3,10,5);var footerRows=Stack(22,-100);footerRows.Controls.Add(progressCaption,0,0);footerRows.Controls.Add(progress,0,1);footer.Controls.Add(footerRows);main.Controls.Add(footer,0,2);
  mainWorkspace=main;
  workspace.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute,250));
  workspace.ColumnStyles.Add(new ColumnStyle(SizeType.Percent,100));
  workspace.RowStyles.Add(new RowStyle(SizeType.Percent,100));
  workspace.Controls.Add(sidebar,0,0);workspace.Controls.Add(main,1,0);
  top.Controls.Clear();top.Dock=DockStyle.Fill;top.AutoSize=false;top.AutoScroll=false;top.WrapContents=true;top.Padding=new Padding(6);top.Margin=new Padding(0);
  language.Width=120;devices.Width=210;languageLabel.AutoSize=true;deviceCaption.AutoSize=true;deviceCaption.Font=new Font("Segoe UI",10,FontStyle.Bold);
  top.Controls.AddRange(new Control[]{languageLabel,language,deviceCaption,devices,connect,scan,live,stop});toolbar=top;
  var first=tabs.TabPages[0];var old=first.Controls[0];first.Controls.Remove(old);consoleLayout=Stack(48,100,-100);consoleLayout.Controls.Add(readyLabel,0,0);consoleLayout.Controls.Add(top,0,1);consoleLayout.Controls.Add(old,0,2);first.Controls.Add(consoleLayout);console.BorderStyle=BorderStyle.None;
  var reports=tabs.TabPages[5];var raw=reports.Controls[0];reports.Controls.Remove(raw);reportLayout=Stack(100,-100);reportToolbar=new FlowLayoutPanel{Dock=DockStyle.Fill,WrapContents=true,Padding=new Padding(6)};reportToolbar.Controls.AddRange(new Control[]{open,import,importFolder,export,htmlExport,translateRaw});reportLayout.Controls.Add(reportToolbar,0,0);reportLayout.Controls.Add(raw,0,1);reports.Controls.Add(reportLayout);
  var history=tabs.TabPages[9];var historyBody=history.Controls[0];history.Controls.Remove(historyBody);var historyLayout=Stack(48,-100);var historyActions=new FlowLayoutPanel{Dock=DockStyle.Fill};historyActions.Controls.Add(resetMemory);historyLayout.Controls.Add(historyActions,0,0);historyLayout.Controls.Add(historyBody,0,1);history.Controls.Add(historyLayout);
  aboutButton.Click+=(_,_)=>ShowAbout();Theme(top);Theme(reportToolbar);Theme(historyActions);Theme(aboutButton);scan.BackColor=Accent;
  top.SizeChanged+=(_,_)=>FitToolbar();reportToolbar.SizeChanged+=(_,_)=>FitToolbar();
  tabs.SelectedIndexChanged+=(_,_)=>{UpdateNavigationSelection();FitToolbar();};
  Controls.Add(shell);devices.SelectedIndexChanged+=(_,_)=>RefreshModernCards();var timer=new System.Windows.Forms.Timer{Interval=300};timer.Tick+=(_,_)=>RefreshModernCards();timer.Start();FormClosed+=(_,_)=>timer.Dispose();
  nav.SizeChanged+=(_,_)=>FitNavigation();
 }
 void RefreshBranding()
 {
  Text=ProductTitle+" - "+ProductSlogan;
  var direction=Arabic?RightToLeft.Yes:RightToLeft.No;
  var alignment=Arabic?ContentAlignment.MiddleRight:ContentAlignment.MiddleLeft;
  brandingLayout?.SuspendLayout();
  try {
   // Physical anchors control placement; RTL only controls text reading order.
   var anchor=Arabic?AnchorStyles.Right:AnchorStyles.Left;
   if(productHeader!=null){productHeader.Text=ProductTitle;productHeader.RightToLeft=direction;productHeader.TextAlign=alignment;productHeader.Dock=DockStyle.None;productHeader.AutoSize=true;productHeader.Anchor=anchor;}
   productSubtitle.Text=ProductSlogan;productSubtitle.RightToLeft=direction;productSubtitle.TextAlign=alignment;productSubtitle.Dock=DockStyle.None;productSubtitle.AutoSize=true;productSubtitle.Anchor=anchor;
  } finally {brandingLayout?.ResumeLayout(true);}
 }
 void RefreshNavigation()
 {

  workspace.SuspendLayout();
  try {
   if(mainWorkspace!=null){
    
    int side=Arabic?1:0;int content=1-side;
    workspace.ColumnStyles[side].SizeType=SizeType.Absolute;workspace.ColumnStyles[side].Width=(float)Math.Round(250*DeviceDpi/96.0);
    workspace.ColumnStyles[content].SizeType=SizeType.Percent;workspace.ColumnStyles[content].Width=100;
    workspace.SetCellPosition(sidebar,new TableLayoutPanelCellPosition(side,0));workspace.SetCellPosition(mainWorkspace,new TableLayoutPanelCellPosition(content,0));
   }
  } finally {workspace.ResumeLayout(true); }
  nav.SuspendLayout();try{
   if(navButtons.Count==0){
    foreach(int i in new[]{0,1,6,2,3,4,7,11,10,12,9,5,8}){var button=new Button{Tag=i,Height=36,FlatStyle=FlatStyle.Flat,Margin=new Padding(0,2,0,2),Padding=new Padding(12,0,12,0),ForeColor=Fore};button.FlatAppearance.BorderSize=0;button.Click+=(_,_)=>tabs.SelectedIndex=i;navButtons.Add(button);nav.Controls.Add(button);}nav.Controls.Add(aboutButton);
   }
   foreach(var button in navButtons){button.UseMnemonic=false;button.Text=tabs.TabPages[(int)button.Tag!].Text;button.TextAlign=Arabic?ContentAlignment.MiddleRight:ContentAlignment.MiddleLeft;button.RightToLeft=Arabic?RightToLeft.Yes:RightToLeft.No;}
   nav.FlowDirection=FlowDirection.TopDown;privacyFooter.Text=T("Local analysis · Privacy protected","تحليل محلي · حماية الخصوصية");privacyFooter.TextAlign=Arabic?ContentAlignment.MiddleRight:ContentAlignment.MiddleLeft;
   FitNavigation();UpdateNavigationSelection();
  }finally{nav.ResumeLayout(true);}
 }
 void FitNavigation(){int width=Math.Max(100,nav.ClientSize.Width-nav.Padding.Horizontal-SystemInformation.VerticalScrollBarWidth-8);foreach(var b in navButtons.Append(aboutButton)){b.AutoSize=false;b.Width=width;b.Height=Math.Max((int)Math.Ceiling(42*DeviceDpi/96.0),TextRenderer.MeasureText(b.Text,b.Font,new Size(Math.Max(20,width-28),1000),TextFormatFlags.WordBreak|TextFormatFlags.NoPrefix).Height+16);b.TextAlign=Arabic?ContentAlignment.MiddleRight:ContentAlignment.MiddleLeft;}}
 void UpdateNavigationSelection(){foreach(var b in navButtons)b.BackColor=(int)b.Tag! == tabs.SelectedIndex?Accent:Ink;if(tabs.SelectedIndex>=0)pageTitle.Text=tabs.TabPages[tabs.SelectedIndex].Text;pageTitle.TextAlign=Arabic?ContentAlignment.MiddleRight:ContentAlignment.MiddleLeft;}
 void FitToolbar()
 {
  if(fittingToolbar)return;fittingToolbar=true;
  try{FitActions(toolbar,consoleLayout,1);FitActions(reportToolbar,reportLayout,0);}finally{fittingToolbar=false;}
 }
 void FitActions(FlowLayoutPanel? flow,TableLayoutPanel? layout,int row)
 {
  if(flow==null||layout==null||flow.ClientSize.Width<50)return;
  int Scale(int n)=>Math.Max(1,(int)Math.Round(n*DeviceDpi/96.0));
  int height=Scale(44),gap=Scale(6),width=Math.Max(1,flow.ClientSize.Width-flow.Padding.Horizontal),used=0,rows=1;
  flow.SuspendLayout();try{foreach(Control c in flow.Controls){c.Margin=new Padding(gap);c.Anchor=AnchorStyles.None;c.AutoSize=false;c.Dock=DockStyle.None;if(c is Button b){b.UseMnemonic=false;b.Padding=new Padding(Scale(8),0,Scale(8),0);b.Size=new Size(Math.Min(width-2*gap,TextRenderer.MeasureText(b.Text,b.Font,Size.Empty,TextFormatFlags.NoPrefix).Width+Scale(44)),height);}else if(c is Label l){l.Size=new Size(TextRenderer.MeasureText(l.Text,l.Font).Width+Scale(12),height);l.TextAlign=ContentAlignment.MiddleCenter;}else if(c is ComboBox cb){cb.Width=Math.Min(width-2*gap,Scale(cb==devices?230:145));}int w=c.Width+c.Margin.Horizontal;if(used>0&&used+w>width){rows++;used=0;}used+=w;}layout.RowStyles[row].Height=rows*(height+2*gap)+flow.Padding.Vertical+Scale(6);}finally{flow.ResumeLayout(true);}
 }
 void RefreshModernCards(){readyLabel.Text=devices.SelectedItem is string serial && deviceStates.TryGetValue(serial,out var state)?T("Device: ","الجهاز: ")+serial+" · "+(state=="device"?T("Connected","متصل"):state):T("No device selected","لم يتم اختيار جهاز");deviceCaption.Text=T("Device","الجهاز");connectionCaption.Text=devices.SelectedItem==null?T("No device selected","لم يتم اختيار جهاز"):devices.SelectedItem.ToString();progressCaption.Text=T("Scan progress","تقدم الفحص")+"   "+(progress.Maximum>0?progress.Value*100/progress.Maximum:0)+"%";metricValues[0].Text=(model?.Files.Count??0).ToString();metricValues[1].Text=(model?.Events.Count??0).ToString();metricValues[2].Text=(model?.Links.Count??0).ToString();metricTitles[0].Text=T("Reports","التقارير");metricTitles[1].Text=T("Events","الأحداث");metricTitles[2].Text=T("Connections","الاتصالات");}
 void BuildStatusPanel(Panel dashboard)
 {
  dashboard.Controls.Clear();statusScroll=new Panel{Dock=DockStyle.Fill,AutoScroll=true,Padding=new Padding(12),BackColor=Ink};
  statusLayout=Stack(230,108,220,280);statusLayout.Dock=DockStyle.None;
  var assessment=Card();var assessmentRows=Stack(28,-100);var title=new Label{Dock=DockStyle.Fill,Tag="assessment-title",Font=new Font("Segoe UI",12,FontStyle.Bold),ForeColor=Fore};assessmentRows.Controls.Add(title,0,0);chart.Dock=DockStyle.Fill;assessmentRows.Controls.Add(chart,0,1);assessment.Controls.Add(assessmentRows);statusLayout.Controls.Add(assessment,0,0);
  var metrics=new TableLayoutPanel{Dock=DockStyle.Fill,ColumnCount=3,RowCount=1,Margin=new Padding(0)};for(int i=0;i<3;i++){metrics.ColumnStyles.Add(new ColumnStyle(SizeType.Percent,100f/3));var card=Card();card.Margin=new Padding(i==0?0:6,0,i==2?0:6,12);var m=Stack(-100,24);m.Controls.Add(metricValues[i],0,0);m.Controls.Add(metricTitles[i],0,1);card.Controls.Add(m);metrics.Controls.Add(card,i,0);}statusLayout.Controls.Add(metrics,0,1);
  var advice=Card();statusAdvice.BackColor=Surface;advice.Controls.Add(statusAdvice);statusLayout.Controls.Add(advice,0,2);
  var details=Card();var detailRows=Stack(30,-100);var detailTitle=new Label{Dock=DockStyle.Fill,Tag="details-title",Font=new Font("Segoe UI",12,FontStyle.Bold),ForeColor=Fore};detailRows.Controls.Add(detailTitle,0,0);detailRows.Controls.Add(facts,0,1);details.Controls.Add(detailRows);statusLayout.Controls.Add(details,0,3);
  statusScroll.Controls.Add(statusLayout);dashboard.Controls.Add(statusScroll);statusScroll.SizeChanged+=(_,_)=>FitStatus();Shown+=(_,_)=>FitStatus();
 }
 void FitStatus(){if(statusScroll==null||statusLayout==null)return;int width=Math.Max(200,statusScroll.ClientSize.Width-28-SystemInformation.VerticalScrollBarWidth);int h=TextRenderer.MeasureText(statusAdvice.Text,statusAdvice.Font,new Size(Math.Max(100,width-64),10000),TextFormatFlags.WordBreak|TextFormatFlags.TextBoxControl).Height+76;h=Math.Max(150,h);statusLayout.RowStyles[2].Height=h;statusLayout.Size=new Size(width,230+108+h+280);statusLayout.Location=new Point(12,12);statusScroll.AutoScrollMinSize=new Size(0,statusLayout.Height+24);}
 void TranslateGroups()
 {
  aboutButton.Text=T("About","عن البرنامج");
  controlGroup.Text=T("Device & scan controls","أدوات التحكم والفحص");progressGroup.Text=T("Scan progress","تقدم الفحص");statusGroup.Text=T("Security assessment","التقييم الأمني");
  foreach(Panel page in tabs.TabPages){if(page.Controls.Count>0&&page.Controls[0] is GroupBox group){group.Text=page.Text; }}
  TranslateNested(tabs);RefreshStatusAdvice();RefreshModernCards();
 }
 void TranslateNested(Control parent){foreach(Control c in parent.Controls){if(c is Label l && Equals(l.Tag,"assessment-title"))l.Text=T("Security assessment","التقييم الأمني");if(c is Label d && Equals(d.Tag,"details-title"))d.Text=T("System indicators","مؤشرات النظام");if(c is GroupBox g&&Equals(g.Tag,"system-indicators"))g.Text=T("System indicators","مؤشرات النظام");if(c is GroupBox a&&Equals(a.Tag,"scan-guidance"))a.Text=T("Scan guidance","إرشادات الفحص والمتابعة");TranslateNested(c);}}
 void RefreshStatusAdvice()
 {
  statusAdvice.TextAlign=Arabic?ContentAlignment.TopRight:ContentAlignment.TopLeft;
  statusAdvice.RightToLeft=Arabic?RightToLeft.Yes:RightToLeft.No;
  statusAdvice.Text=T("Repeat the scan at different times. Record when the screen is locked, when the phone is idle, and when you use it. Unexpected sensor activity during a confirmed idle period deserves investigation. A fully powered-off phone normally produces no Android events; historical logs alone do not prove compromise.\n\nNeed help understanding the report? You can share the saved report with an AI assistant for further explanation. Remove personal or sensitive information before uploading. The explanation is not definitive proof of compromise.","كرر الفحص في أوقات مختلفة، وسجّل إمتى قفلت الشاشة وإمتى سبت الموبايل من غير استخدام وإمتى كنت بتستخدمه. لو ظهر نشاط غير متوقع للكاميرا أو المايك في وقت أنت متأكد إنك مكنتش بتستخدم فيه الموبايل، يبقى الموضوع يستاهل المراجعة. لو الموبايل كان مطفي تمامًا، أندرويد عادةً مش بيسجل أحداث جديدة. السجلات القديمة لوحدها مش دليل على الاختراق.\n\nلو في تفاصيل في التقرير مش واضحة ليك، تقدر تستخدم ملف التقرير المحفوظ وترفعه لأداة ذكاء اصطناعي علشان تشرح لك النتائج بشكل أبسط. قبل الرفع، راجع الملف واحذف أي بيانات شخصية أو حساسة. التفسير مش دليل قاطع على الاختراق.");
  FitStatus();
 }
}
