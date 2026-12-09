namespace AndroidSecurityAdvisor;
sealed partial class MainForm
{
 void Headers(DataGridView grid,string[] en,string[] ar){for(int j=0;j<grid.Columns.Count&&j<en.Length;j++)grid.Columns[j].HeaderText=(Arabic?ar:en)[j];ApplyGridView(grid);}
 void LocalizeTables(){if(model==null)return;facts.DataSource=model.Facts.Select(x=>new{Indicator=Intelligence.Translate(x.Key,Arabic),Observed=Intelligence.Translate(x.Value,Arabic)}).ToArray();network.DataSource=model.Links.Select(x=>new{App=Intelligence.Translate(x.App,Arabic),x.Remote,State=Intelligence.Translate(x.State,Arabic),x.Uid}).ToArray();Headers(facts,new[]{"Indicator","Observed"},new[]{"المؤشر","القيمة المرصودة"});Headers(network,new[]{"Application","Remote endpoint","State","UID"},new[]{"التطبيق","العنوان البعيد","حالة الاتصال","معرف المستخدم"});RefreshTimeline();}
 void RefreshRaw(){if(model==null||reportFiles.SelectedItem is not string item)return;try{using var reader=new StreamReader(Path.Combine(model.Folder,item));var buffer=new char[200000];int n=reader.ReadBlock(buffer,0,buffer.Length);viewer.Text=Intelligence.Translate(new string(buffer,0,n),Arabic)+(reader.EndOfStream?"":T("\n[Preview truncated]","\n[المعاينة مختصرة]"));}catch(Exception ex){Log(ex.Message);}}
}
