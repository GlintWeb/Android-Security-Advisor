namespace AndroidSecurityAdvisor;
// Managed page host: no native tab strip or native RTL handle recreation.
sealed class NavigationHost : Panel
{
 public List<Panel> TabPages { get; } = new();
 public int TabCount => TabPages.Count;
 int selected=-1;
 public event EventHandler? SelectedIndexChanged;
 public int SelectedIndex { get=>selected; set { if(value<0||value>=TabCount||value==selected)return; selected=value; for(int i=0;i<TabCount;i++)TabPages[i].Visible=i==value; TabPages[value].BringToFront(); SelectedIndexChanged?.Invoke(this,EventArgs.Empty); } }
 public void AddPage(Panel page){page.Dock=DockStyle.Fill;page.Visible=false;TabPages.Add(page);Controls.Add(page);if(selected<0)SelectedIndex=0;}
}
