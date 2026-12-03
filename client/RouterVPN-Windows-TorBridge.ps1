Set-StrictMode -Version Latest
# Direct controller endpoint: /api/tor-bridge/connect. The unified Windows UI
# connects a selected Tor node through /api/external-profile/connect so the
# shared connection-operation owner can dispatch to torBridgeConnectOwned.

function Add-RouterVPNExternalNodeWindowsShell {
    param([Parameter(Mandatory=$true)][string]$ProductSource)

    $nodeOld = '<StackPanel Orientation="Horizontal"><TextBlock Text="Node" FontWeight="SemiBold" Margin="0,0,8,0" VerticalAlignment="Center"/><ComboBox Name="UnifiedNodeCombo" DisplayMemberPath="display_name" SelectedValuePath="id" MinWidth="260"/><Button Name="UnifiedNodesButton" Content="Add / manage nodes" Margin="8,0,0,0" Padding="10,5"/><Button Name="UnifiedTorButton" Content="Tor bridges…" Margin="6,0,0,0" Padding="10,5"/></StackPanel>'
    $nodeNew = '<StackPanel Orientation="Horizontal"><TextBlock Text="Node" FontWeight="SemiBold" Margin="0,0,8,0" VerticalAlignment="Center"/><ComboBox Name="UnifiedNodeCombo" DisplayMemberPath="display_name" SelectedValuePath="id" MinWidth="260"/><Button Name="UnifiedNodesButton" Content="Add / manage nodes" Margin="8,0,0,0" Padding="10,5"/><Button Name="UnifiedExternalNodeButton" Content="Add external node…" Margin="6,0,0,0" Padding="10,5"/><Button Name="UnifiedTorButton" Content="Tor bridges…" Margin="6,0,0,0" Padding="10,5"/></StackPanel>'
    if(-not $ProductSource.Contains($nodeOld)){throw 'Windows external-node UI: unified node row drifted.'}
    $ProductSource=$ProductSource.Replace($nodeOld,$nodeNew)

    $stateMarker='$script:EventSeq=[uint64]0;$script:Busy=$false;$script:NodeSort=''current'';$script:DnsPolicySummary=''Saved DNS policy not loaded yet.'''
    if(-not $ProductSource.Contains($stateMarker)){throw 'Windows external-node UI: product state marker drifted.'}
    $functions=@'
# Private payloads have dedicated callbacks. They never become ordinary action text.
$script:PrivateCaptureExport=$null
$script:PrivateCaptureWindowHooked=$false
function InitializeUnifiedPrivateCaptureWriter {
    if('RouterVPN.PrivateCaptureDestination' -as [type]){return}
    $code=@"
using System;
using System.IO;
using System.Text;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
namespace RouterVPN {
 public sealed class PrivateCaptureDestination : IDisposable {
  [StructLayout(LayoutKind.Sequential)] struct SecurityAttributes { public uint Length; public IntPtr Descriptor; public int Inherit; }
  [StructLayout(LayoutKind.Sequential)] struct FileInfo {
   public uint Attributes, CreationLow, CreationHigh, AccessLow, AccessHigh, WriteLow, WriteHigh;
   public uint Volume, SizeHigh, SizeLow, Links, IndexHigh, IndexLow;
  }
  sealed class DirectoryOwner { public IntPtr Handle; public string Path; public FileInfo Identity; }
  [DllImport("kernel32.dll", CharSet=CharSet.Unicode, SetLastError=true)] static extern IntPtr CreateFileW(string path,uint access,uint share,IntPtr security,uint creation,uint flags,IntPtr template);
  [DllImport("kernel32.dll", CharSet=CharSet.Unicode, SetLastError=true, EntryPoint="CreateFileW")] static extern IntPtr CreatePrivateFile(string path,uint access,uint share,ref SecurityAttributes security,uint creation,uint flags,IntPtr template);
  [DllImport("kernel32.dll", SetLastError=true)] [return:MarshalAs(UnmanagedType.Bool)] static extern bool GetFileInformationByHandle(IntPtr file,out FileInfo info);
  [DllImport("kernel32.dll", CharSet=CharSet.Unicode, SetLastError=true)] static extern uint GetFinalPathNameByHandleW(IntPtr file,StringBuilder path,uint size,uint flags);
  [DllImport("kernel32.dll", SetLastError=true)] [return:MarshalAs(UnmanagedType.Bool)] static extern bool WriteFile(IntPtr file,IntPtr bytes,uint length,out uint written,IntPtr overlapped);
  [DllImport("kernel32.dll", SetLastError=true)] [return:MarshalAs(UnmanagedType.Bool)] static extern bool FlushFileBuffers(IntPtr file);
  [DllImport("kernel32.dll", SetLastError=true)] [return:MarshalAs(UnmanagedType.Bool)] static extern bool SetFileInformationByHandle(IntPtr file,int kind,IntPtr info,uint size);
  [DllImport("kernel32.dll", SetLastError=true)] [return:MarshalAs(UnmanagedType.Bool)] static extern bool CloseHandle(IntPtr handle);
  [DllImport("kernel32.dll")] static extern IntPtr LocalFree(IntPtr value);
  [DllImport("advapi32.dll", CharSet=CharSet.Unicode, SetLastError=true)] [return:MarshalAs(UnmanagedType.Bool)] static extern bool ConvertStringSecurityDescriptorToSecurityDescriptorW(string text,uint revision,out IntPtr descriptor,out uint size);
  [DllImport("advapi32.dll")] static extern uint GetSecurityInfo(IntPtr handle,int kind,uint security,out IntPtr owner,out IntPtr group,out IntPtr dacl,out IntPtr sacl,out IntPtr descriptor);
  [DllImport("advapi32.dll")] static extern uint GetSecurityDescriptorLength(IntPtr descriptor);
  static readonly IntPtr Invalid=new IntPtr(-1);
  readonly List<DirectoryOwner> directories=new List<DirectoryOwner>();
  readonly string sid, leaf, parent;
  bool consumed, released, closeFailed;
  static Exception Refused(){return new IOException("The original private export destination is unavailable or unsafe.");}
  static bool Same(FileInfo a,FileInfo b){return a.Volume==b.Volume&&a.IndexHigh==b.IndexHigh&&a.IndexLow==b.IndexLow;}
  static FileInfo Info(IntPtr h,bool directory){
   FileInfo i;if(!GetFileInformationByHandle(h,out i)||(i.Attributes&0x400)!=0||((i.Attributes&0x10)!=0)!=directory||(!directory&&i.Links!=1))throw Refused();return i;
  }
  static string FinalPath(IntPtr h){
   var b=new StringBuilder(1024);uint n=GetFinalPathNameByHandleW(h,b,(uint)b.Capacity,1);
   if(n>=b.Capacity&&n<32760){b=new StringBuilder((int)n+1);n=GetFinalPathNameByHandleW(h,b,(uint)b.Capacity,1);}
   if(n==0||n>=b.Capacity)throw Refused();string p=b.ToString();
   if(!p.StartsWith(@"\\?\Volume{",StringComparison.OrdinalIgnoreCase))throw Refused();return p.TrimEnd('\\');
  }
  static string CurrentSID(){using(var identity=WindowsIdentity.GetCurrent()){if(identity.User==null)throw Refused();return identity.User.Value;}}
  public PrivateCaptureDestination(string selected){
   try {
    sid=CurrentSID();string path=Path.GetFullPath(selected);string root=Path.GetPathRoot(path);
    if(root==null||root.Length!=3||root[1]!=':'||root[2]!='\\'||path.Length>32000)throw Refused();
    leaf=Path.GetFileName(path);
    if(String.IsNullOrEmpty(leaf)||leaf.Length>240||leaf=="."||leaf==".."||leaf.IndexOfAny(Path.GetInvalidFileNameChars())>=0||leaf.EndsWith(".")||leaf.EndsWith(" "))throw Refused();
    string stem=leaf.Split('.')[0].ToUpperInvariant();
    if(stem=="CON"||stem=="PRN"||stem=="AUX"||stem=="NUL"||(stem.Length==4&&(stem.StartsWith("COM")||stem.StartsWith("LPT"))&&stem[3]>='1'&&stem[3]<='9'))throw Refused();
    string folder=Path.GetDirectoryName(path);string cursor=root;
    string remainder=folder.Substring(root.Length);
    var parts=new List<string>();parts.Add("");if(remainder.Length!=0)parts.AddRange(remainder.Split('\\'));
    foreach(string part in parts){
     if(part.Length!=0)cursor=Path.Combine(cursor,part);
     IntPtr h=CreateFileW(cursor,0x80,3,IntPtr.Zero,3,0x02200000,IntPtr.Zero);
     if(h==Invalid)throw Refused();var entry=new DirectoryOwner{Handle=h};directories.Add(entry);
     entry.Identity=Info(h,true);entry.Path=FinalPath(h);
    }
    parent=directories[directories.Count-1].Path;Current();
    IntPtr existing=CreateFileW(parent+"\\"+leaf,0x80,7,IntPtr.Zero,3,0x02200000,IntPtr.Zero);
    if(existing!=Invalid){bool closed=CloseHandle(existing);if(!closed)closeFailed=true;throw Refused();}
    if(Marshal.GetLastWin32Error()!=2)throw Refused();
   } catch {Release();throw Refused();}
  }
  void Current(){
   if(released||directories.Count==0||CurrentSID()!=sid)throw Refused();
   foreach(var d in directories)if(!Same(Info(d.Handle,true),d.Identity)||!String.Equals(FinalPath(d.Handle),d.Path,StringComparison.OrdinalIgnoreCase))throw Refused();
  }
  void PrivateACL(IntPtr file){
   IntPtr owner,group,dacl,sacl,descriptor;
   if(GetSecurityInfo(file,1,5,out owner,out group,out dacl,out sacl,out descriptor)!=0||descriptor==IntPtr.Zero)throw Refused();
   try {
    uint size=GetSecurityDescriptorLength(descriptor);if(size<20||size>65536)throw Refused();
    byte[] raw=new byte[size];Marshal.Copy(descriptor,raw,0,raw.Length);var sd=new RawSecurityDescriptor(raw,0);
    if(sd.Owner==null||sd.Owner.Value!=sid||(sd.ControlFlags&ControlFlags.DiscretionaryAclProtected)==0||sd.DiscretionaryAcl==null||sd.DiscretionaryAcl.Count!=1)throw Refused();
    var ace=sd.DiscretionaryAcl[0] as CommonAce;
    if(ace==null||ace.IsCallback||ace.AceFlags!=AceFlags.None||ace.AceQualifier!=AceQualifier.AccessAllowed||ace.SecurityIdentifier.Value!=sid||ace.AccessMask!=0x1f01ff)throw Refused();
   } finally {LocalFree(descriptor);}
  }
  static bool DeleteOriginal(IntPtr h){IntPtr p=Marshal.AllocHGlobal(1);try{Marshal.WriteByte(p,1);return SetFileInformationByHandle(h,4,p,1);}finally{Marshal.FreeHGlobal(p);}}
  void RenameOriginal(IntPtr h){
   // FILE_RENAME_INFO, ReplaceIfExists=false. Absolute captured volume path;
   // every original ancestor handle still excludes delete sharing.
   byte[] name=Encoding.Unicode.GetBytes(parent+"\\"+leaf);int start=IntPtr.Size==8?20:12;int size=start+name.Length+2;
   IntPtr p=Marshal.AllocHGlobal(size);
   try {for(int i=0;i<size;i++)Marshal.WriteByte(p,i,0);Marshal.WriteInt32(p,IntPtr.Size==8?16:8,name.Length);Marshal.Copy(name,0,IntPtr.Add(p,start),name.Length);
    if(!SetFileInformationByHandle(h,3,p,(uint)size))throw Refused();
   } finally {Marshal.FreeHGlobal(p);}
  }
  // 0 saved; 1 refused/cleaned; 2 incomplete private temporary may remain;
  // 3 saved, but final original identity or handle close was unconfirmed.
  public int Save(byte[] data){
   if(consumed||data==null||data.Length==0||data.Length>2097152)throw Refused();consumed=true;
   IntPtr file=Invalid,descriptor=IntPtr.Zero;bool saved=false,cleaned=true,closed=true,verified=false;
   try {
    Current();uint size;if(!ConvertStringSecurityDescriptorToSecurityDescriptorW("O:"+sid+"D:P(A;;FA;;;"+sid+")",1,out descriptor,out size))throw Refused();
    var security=new SecurityAttributes{Length=(uint)Marshal.SizeOf(typeof(SecurityAttributes)),Descriptor=descriptor,Inherit=0};
    string temporary=parent+"\\.routervpn-private-capture-"+Guid.NewGuid().ToString("N")+".tmp";
    file=CreatePrivateFile(temporary,0x40030080,0,ref security,1,0x08200080,IntPtr.Zero);if(file==Invalid)throw Refused();
    FileInfo original=Info(file,false);if(original.Volume!=directories[directories.Count-1].Identity.Volume)throw Refused();PrivateACL(file);Current();
    var pinned=GCHandle.Alloc(data,GCHandleType.Pinned);
    try {int offset=0;while(offset<data.Length){uint written;if(!WriteFile(file,IntPtr.Add(pinned.AddrOfPinnedObject(),offset),(uint)(data.Length-offset),out written,IntPtr.Zero)||written==0||written>(uint)(data.Length-offset))throw Refused();offset+=(int)written;}}
    finally{pinned.Free();}
    if(!FlushFileBuffers(file))throw Refused();FileInfo after=Info(file,false);
    if(!Same(after,original)||after.SizeHigh!=0||after.SizeLow!=data.Length)throw Refused();PrivateACL(file);Current();
    RenameOriginal(file);saved=true;
    if(!Same(Info(file,false),original)||!String.Equals(FinalPath(file),parent+"\\"+leaf,StringComparison.OrdinalIgnoreCase))throw Refused();PrivateACL(file);Current();verified=true;
   } catch {verified=false;}
   finally {
    if(file!=Invalid){if(!saved)cleaned=DeleteOriginal(file);closed=CloseHandle(file);}
    if(descriptor!=IntPtr.Zero)LocalFree(descriptor);
   }
   bool directoriesClosed=Release();
   if(saved)return verified&&closed&&directoriesClosed?0:3;
   return cleaned&&closed&&directoriesClosed?1:2;
  }
  public bool Release(){
   if(!released){released=true;for(int i=directories.Count-1;i>=0;i--){if(!CloseHandle(directories[i].Handle))closeFailed=true;directories[i].Handle=IntPtr.Zero;}directories.Clear();}
   return !closeFailed;
  }
  public void Dispose(){Release();}
 }
}
"@
    Add-Type -TypeDefinition $code -ErrorAction Stop | Out-Null
}
function CloseUnifiedPrivateCapture {
    $State=$script:PrivateCaptureExport;$script:PrivateCaptureExport=$null
    if($null-ne$State-and-not$State.Target.Release()){
        if(-not$script:UnifiedAsyncClosed){Log 'Private export ended with an unconfirmed folder close.'}
    }
}
function CompleteUnifiedPrivateCapture($Value) {
    $State=$script:PrivateCaptureExport
    if($null-eq$State){return}
    $Bytes=$null
    try {
        $Keys=@($Value.PSObject.Properties.Name)
        if($Keys.Count-ne2-or$Keys-cnotcontains'config'-or$Keys-cnotcontains'capture'-or
           $Value.config-isnot[string]-or$Value.capture-isnot[string]-or-not$Value.config-or-not$Value.capture){throw 'Invalid private capture.'}
        # Only the outer JSON is encoded. The original two strings are unchanged.
        $Text=@{config=$Value.config;capture=$Value.capture}|ConvertTo-Json -Depth 3 -Compress
        $Bytes=[Text.UTF8Encoding]::new($false,$true).GetBytes($Text)
        $Result=$State.Target.Save($Bytes)
        switch($Result){
            0 {Log 'Private capture saved. Keep it private; it contains the original node credentials.'}
            2 {Log 'Export did not complete. An incomplete private temporary file may remain in the selected folder.'}
            3 {Log 'The private capture was saved, but its final original identity or handle close could not be confirmed.'}
            default {Log 'Private capture was not saved. Choose a new filename in a private local folder.'}
        }
    } catch {Log 'Private capture was not saved. Refresh the original node and choose a new private filename.'}
    finally {if($null-ne$Bytes){[Array]::Clear($Bytes,0,$Bytes.Length)}}
}
function ShowUnifiedPrivateCaptureExport {
    if(UnifiedAsyncBusy){return}
    if(-not(TestUnifiedExternalMutationIdle)){Log 'Disconnect and finish pending operations before exporting a private capture.';return}
    $Target=$null
    try {
        $Profile=$NodesGrid.SelectedItem;$Opened=$NodesGrid.Tag
        $ID=ExternalPublicValue $Profile 'id' $null;$Token=ExternalPublicValue $Profile 'profile_token' $null
        $Revision=ExternalPublicValue $Opened 'catalog_revision' $null
        $External=ExternalPublicValue $Profile 'external' $null;$Address=$null
        $Matches=@((ExternalPublicValue $Opened 'profiles' @())|Where-Object{(ExternalPublicValue $_ 'id')-ceq$ID})
        if($ID-isnot[string]-or$ID-cnotmatch'\A[A-Za-z0-9_-]{1,64}\z'-or$Token-isnot[string]-or$Token-cnotmatch'\A[a-f0-9]{64}\z'-or
           $Revision-isnot[string]-or$Revision-cnotmatch'\A[1-9][0-9]{0,19}:[a-f0-9]{64}\z'-or$Matches.Count-ne1-or
           (ExternalPublicValue $Matches[0] 'profile_token')-cne$Token-or(ExternalPublicValue $Profile 'node_kind')-cne'external'-or
           (ExternalPublicValue $External 'protocol')-cne'shadowsocks'-or(ExternalPublicValue $External 'ordered_middle_supported' $false)-cne$true-or
           -not[Net.IPAddress]::TryParse([string](ExternalPublicValue $Profile 'endpoint'),[ref]$Address)){
            Log 'Select a saved literal, unlayered SS2022 node and refresh its catalog before exporting a private capture.';return
        }
        $Body=@{profile_id=$ID;expected_profile_token=$Token;expected_catalog_revision=$Revision}
        $Dialog=[Microsoft.Win32.SaveFileDialog]::new();$Dialog.Title='Export private capture — contains credentials; use a new filename'
        $Dialog.Filter='Private capture JSON|*.json';$Dialog.DefaultExt='.json';$Dialog.AddExtension=$true
        $Dialog.FileName='router-vpn-private-capture.json';$Dialog.CheckPathExists=$true;$Dialog.OverwritePrompt=$false
        if($Dialog.ShowDialog($Window)-ne$true){return}
        InitializeUnifiedPrivateCaptureWriter
        $Target=[RouterVPN.PrivateCaptureDestination]::new($Dialog.FileName)
        if(-not$script:PrivateCaptureWindowHooked){$Window.Add_Closed({CloseUnifiedPrivateCapture});$script:PrivateCaptureWindowHooked=$true}
        $script:PrivateCaptureExport=[pscustomobject]@{Target=$Target};$Target=$null
        if(-not(StartUnifiedApiAsync 'Exporting private capture…' '/api/external-profile/export-private-capture' 'POST' $Body 15 `
            {param($Value)CompleteUnifiedPrivateCapture $Value} `
            {param($Ignored)Log 'Private capture was not saved. Disconnect, finish pending operations and refresh the original node before reopening Save.'} `
            {CloseUnifiedPrivateCapture})){CloseUnifiedPrivateCapture}
    } catch {CloseUnifiedPrivateCapture;Log 'Private capture was not saved. Choose a new filename in a private local folder.'}
    finally {if($null-ne$Target){[void]$Target.Release()}}
}
function TestUnifiedExternalMutationIdle{
    try{
        $S=Api '/api/status' -Timeout 4
        $Phase=([string]$S.phase).Trim().ToLowerInvariant()
        return (-not [bool]$S.connected) -and ($Phase -eq '' -or $Phase -eq 'off' -or $Phase -eq 'failed')
    }catch{return $false}
}
function SplitUnifiedExternalCsv([string]$Text){
    return @($Text -split ',' | ForEach-Object{$_.Trim()} | Where-Object{$_})
}
function ParseUnifiedExternalAmneziaParameters([string]$Text){
    if([System.Text.Encoding]::UTF8.GetByteCount($Text) -gt 4096){throw 'AmneziaWG parameters are too long.'}
    $Keys=@('jc','jmin','jmax','s1','s2','s3','s4','h1','h2','h3','h4')
    $Values=@{}
    foreach($Line in ($Text -split '[;\r\n]')){
        if(-not $Line.Trim()){continue}
        $Parts=@($Line -split '=')
        if($Parts.Count -ne 2){throw 'Use one AmneziaWG key=value per line, or separate values with semicolons.'}
        $Key=$Parts[0].Trim().ToLowerInvariant();$Value=$Parts[1].Trim()
        $Pattern='^[0-9]+$';if($Key.StartsWith('h')){$Pattern='^[0-9]+(-[0-9]+)?$'}
        if($Key -notin $Keys -or $Values.ContainsKey($Key) -or $Value -cnotmatch $Pattern){throw 'AmneziaWG parameters contain an unknown, duplicate or malformed value.'}
        $Values[$Key]=$Value
    }
    if($Values.Count -ne $Keys.Count){throw 'Supply all 11 provider values: Jc, Jmin, Jmax, S1-S4 and H1-H4.'}
    return $Values
}
function ExternalPublicValue($Object,[string]$Name,$Default=''){
    if($null-eq$Object){return $Default}
    if($Object -is [System.Collections.IDictionary]){if($Object.Contains($Name)){return $Object[$Name]};return $Default}
    $Property=$Object.PSObject.Properties[$Name];if($null-ne$Property){return $Property.Value};return $Default
}
function GetUnifiedExternalSavedExecution($Profile){
    $Value=[string](ExternalPublicValue $Profile 'multihop_execution' 'local')
    if(-not $Value){return 'local'}
    if($Value -cnotin @('local','server','auto')){throw 'The selected external node has an invalid saved execution choice.'}
    return $Value
}
function AssertUnifiedExternalSourceCapability($Capabilities){
    $Value=ExternalPublicValue $Capabilities 'profile_source_preconditions' $null
    if($Value -isnot [bool] -or -not $Value){throw 'Update the local controller before connecting this captured external path.'}
}
function NewUnifiedExternalCapturedBody($Body,$Opened,$Current=$null){
    $Selected=ExternalPublicValue $Opened 'selected_id' $null
    if($Selected -isnot [string] -or ($Selected -and $Selected -cnotmatch '\A[A-Za-z0-9_-]{1,64}\z')){throw 'The captured node selection is invalid. Refresh the node list.'}
    $Profiles=@(ExternalPublicValue $Opened 'profiles' @())
    $ID=[string]$Body.profile_id
    $Exits=@($Profiles|Where-Object{[string](ExternalPublicValue $_ 'id') -ceq $ID})
    if($ID -cnotmatch '\A[A-Za-z0-9_-]{1,64}\z' -or $Exits.Count -ne 1){throw 'The captured external node is missing or ambiguous.'}
    $IDs=@($ID);if($Selected){$IDs+=@($Selected)}
    $Direct=ExternalPublicValue $Body 'direct' $false
    if(-not $Direct){
        $EntryID=[string](ExternalPublicValue $Body 'entry_id')
        if(-not $EntryID -and (ExternalPublicValue $Exits[0] 'multihop_enabled' $false) -ceq $true){$EntryID=[string](ExternalPublicValue $Exits[0] 'multihop_entry_id')}
        if($EntryID){if($EntryID -ceq $ID){throw 'External entry and exit must be different nodes.'};$IDs+=@($EntryID)}
        $Protocol=[string](ExternalPublicValue (ExternalPublicValue $Exits[0] 'external' $null) 'protocol')
        $Execution=[string](ExternalPublicValue $Body 'execution' (ExternalPublicValue $Exits[0] 'multihop_execution' 'local'))
        if($Protocol-cin@('tor','tor-bridge')-and$Execution-cin@('server','auto')){
            $Entries=@($Profiles|Where-Object{[string](ExternalPublicValue $_ 'id') -ceq $EntryID})
            $Explicit=[string](ExternalPublicValue $Body 'entry_id')
            if(-not$EntryID-or$Entries.Count-ne1-or(ExternalPublicValue $Entries[0] 'node_kind' 'router-vpn') -cnotin@('','router-vpn')-or$null-ne(ExternalPublicValue $Entries[0] 'external' $null)-or
               (-not$Explicit-and((ExternalPublicValue $Exits[0] 'multihop_enabled' $false) -cne $true-or(ExternalPublicValue $Exits[0] 'multihop_exit_id') -cne $ID))){
                throw 'Tor Server / Compare requires the captured private AI-Board-VPN entry. Direct and ordinary entries use Local.'
            }
        }
    }
    $Tokens=[System.Collections.Hashtable]::new([StringComparer]::Ordinal)
    foreach($NodeID in $IDs){
        $NodeMatches=@($Profiles|Where-Object{[string](ExternalPublicValue $_ 'id') -ceq $NodeID})
        if($NodeID -cnotmatch '\A[A-Za-z0-9_-]{1,64}\z' -or $NodeMatches.Count -ne 1){throw 'A captured path node is missing or ambiguous. Reopen the path settings.'}
        $Token=ExternalPublicValue $NodeMatches[0] 'profile_token' $null
        if($Token -isnot [string] -or $Token -cnotmatch '\A[a-f0-9]{64}\z'){throw 'A captured node revision is unavailable. Refresh the node list.'}
        $Tokens[$NodeID]=$Token
    }
    if($null-ne$Current){
        $NowSelected=ExternalPublicValue $Current 'selected_id' $null
        if($NowSelected -isnot [string] -or $NowSelected -cne $Selected){throw 'The selected node changed while this dialog was open. Nothing was connected.'}
        $NowProfiles=@(ExternalPublicValue $Current 'profiles' @())
        foreach($NodeID in $Tokens.Keys){
            $NodeMatches=@($NowProfiles|Where-Object{[string](ExternalPublicValue $_ 'id') -ceq $NodeID})
            if($NodeMatches.Count -ne 1 -or (ExternalPublicValue $NodeMatches[0] 'profile_token' $null) -cne $Tokens[$NodeID]){throw 'A path node was changed or relinked while this dialog was open. Reopen its path settings.'}
        }
    }
    $Result=@{};foreach($Key in $Body.Keys){$Result[$Key]=$Body[$Key]}
    $Result.expected_selected_node_id=$Selected;$Result.expected_profile_tokens=$Tokens
    $ExplicitExecution=ExternalPublicValue $Body 'execution' $null
    $IsTor=(ExternalPublicValue (ExternalPublicValue $Exits[0] 'external' $null) 'protocol') -cin @('tor','tor-bridge')
    $RequestID=ExternalPublicValue $Body 'comparison_request_id' $null
    if(-not$Direct-and$IsTor-and$ExplicitExecution-ceq'auto'){
        if($null-eq$RequestID){$RequestID=[Guid]::NewGuid().ToString('N')}
        if($RequestID-isnot[string]-or$RequestID-cnotmatch'\A[a-f0-9]{32}\z'){throw 'The captured Tor comparison request identity is invalid.'}
        $Result.comparison_request_id=$RequestID
    }elseif($null-ne$RequestID){throw 'A comparison request identity belongs only to a captured Tor Compare connection.'}
    return $Result
}
function NewUnifiedExternalPrimaryBody($Profile,$Opened,[bool]$Direct=$false,[bool]$RequireSelected=$true){
    if($null-eq$Opened){throw 'The displayed node catalog is unavailable. Refresh the node list.'}
    $OpenedStore=$Opened|ConvertTo-Json -Depth 32|ConvertFrom-Json
    $ID=[string](ExternalPublicValue $Profile 'id')
    $Displayed=@($OpenedStore.profiles|Where-Object{[string](ExternalPublicValue $_ 'id') -ceq $ID})
    $Token=ExternalPublicValue $Profile 'profile_token' $null
    if(($RequireSelected -and [string]$OpenedStore.selected_id -cne $ID) -or $Displayed.Count -ne 1 -or $Token -isnot [string] -or $Token -cnotmatch '\A[a-f0-9]{64}\z' -or
       (ExternalPublicValue $Displayed[0] 'profile_token' $null) -cne $Token){throw 'The displayed external node changed before Connect. Refresh the node list.'}
    $Execution=if($Direct){'local'}else{GetUnifiedExternalSavedExecution $Displayed[0]}
    $Body=NewUnifiedExternalConnectBody $Displayed[0] '' $Execution $Direct
    [void](NewUnifiedExternalCapturedBody $Body $OpenedStore)
    AssertUnifiedExternalSourceCapability (Api '/api/external-profile/capabilities' -Timeout 5)
    $Current=Api '/api/nodes' -Timeout 5
    return NewUnifiedExternalCapturedBody $Body $OpenedStore $Current
}
function NewUnifiedExternalConnectBody($Profile,[string]$EntryID,[string]$Execution,[bool]$Direct){
    $ID=[string](ExternalPublicValue $Profile 'id');$Kind=[string](ExternalPublicValue $Profile 'node_kind')
    if(-not $ID -or $Kind -ne 'external'){throw 'Select an external node first.'}
    if($Execution -cnotin @('local','server','auto')){throw 'Choose Local, Server or Compare both.'}
    if($Direct){return @{profile_id=$ID;direct=$true;execution='local'}}
    if($EntryID -eq $ID){throw 'External entry and exit must be different nodes.'}
    $Body=@{profile_id=$ID;execution=$Execution}
    if($EntryID){$Body.entry_id=$EntryID}
    return $Body
}
function GetUnifiedExternalPathIdentity($Profile){
    $External=ExternalPublicValue $Profile 'external' $null
    return (@([string](ExternalPublicValue $Profile 'id'),[string](ExternalPublicValue $Profile 'profile_token'),[string](ExternalPublicValue $Profile 'node_kind'),[string](ExternalPublicValue $Profile 'endpoint'),[string](ExternalPublicValue $Profile 'start_layer'),[string](ExternalPublicValue $Profile 'multihop_entry_mode'),[string](ExternalPublicValue $External 'protocol'),[string](ExternalPublicValue $External 'expected_public_ip'),(ExternalPublicValue $External 'has_response_probe' $false),(ExternalPublicValue $External 'has_server_peer' $false),(ExternalPublicValue $External 'has_openvpn_pairing' $false))|ConvertTo-Json -Compress)
}
function GetUnifiedExternalEntryMode($Captured,$Entry,[string]$Selected,$Modes){
    $Kind=[string](ExternalPublicValue $Entry 'node_kind' 'router-vpn')
    if($null-eq$Entry -or ($Kind -and $Kind -cne 'router-vpn')){
        if($Selected){throw 'An entry mode applies only to a AI-Board-VPN entry.'}
        return ''
    }
    $Mode=$Selected
    if(-not $Mode){
        $Base=[string](ExternalPublicValue $Entry 'base_tunnel')
        if($Base -cnotin @('wg','awg')){$Base=[string](ExternalPublicValue $Captured 'base_tunnel')}
        $Mode=if($Base -ceq 'awg'){'awg2-fast'}else{'wg'}
    }
    $Found=@($Modes|Where-Object{[string](ExternalPublicValue $_ 'id') -ceq $Mode})
    if($Found.Count -ne 1){throw 'Choose an exact Router entry mode from the current native catalog.'}
    return $Mode
}
function GetUnifiedExternalSavedEntryMode($Captured,$Profiles,$Modes){
    $Mode=[string](ExternalPublicValue $Captured 'multihop_entry_mode')
    if(-not $Mode){return ''}
    $EntryID=[string](ExternalPublicValue $Captured 'multihop_entry_id')
    if((ExternalPublicValue $Captured 'multihop_enabled' $false) -ceq $true -and $EntryID){
        $Entries=@($Profiles|Where-Object{[string](ExternalPublicValue $_ 'id') -ceq $EntryID})
        if($Entries.Count -ne 1){throw 'The saved entry is missing or ambiguous. Refresh the node list.'}
        $Entry=$Entries[0];$Kind=[string](ExternalPublicValue $Entry 'node_kind' 'router-vpn')
        $External=ExternalPublicValue $Entry 'external' $null
        if($Kind -ceq 'external'){
            $Protocol=[string](ExternalPublicValue $External 'protocol')
            if((ExternalPublicValue (ExternalPublicValue $Captured 'external' $null) 'protocol') -cnotin @('tor','tor-bridge') -or
               $Protocol -cnotin @('wireguard','amneziawg','socks5','http-connect','https-connect','shadowsocks','hysteria2','openvpn') -or $Mode -cne $Protocol){
                throw 'The saved Tor entry no longer matches its imported protocol. Reopen its path settings after relinking.'
            }
            # The Router-only popup stays disabled. The captured entry token
            # retains the imported protocol; it is never replaced by a base.
            return ''
        }
        if(($Kind -and $Kind -cne 'router-vpn') -or $null-ne$External){throw 'The saved entry has an inconsistent node identity.'}
    }
    if(@($Modes|Where-Object{[string](ExternalPublicValue $_ 'id') -ceq $Mode}).Count -ne 1){throw 'The saved Router entry mode is missing from the current native catalog.'}
    return $Mode
}
function NewUnifiedExternalPathBody($Captured,[string]$EntryID,[string]$Execution,[bool]$Direct,$Current,$EntryMode=$null,$EntryModes=@()){
    $ID=[string](ExternalPublicValue $Captured 'id')
    $Matches=@($Current|Where-Object{[string](ExternalPublicValue $_ 'id') -ceq $ID})
    if($Matches.Count -ne 1 -or (GetUnifiedExternalPathIdentity $Matches[0]) -cne (GetUnifiedExternalPathIdentity $Captured)){throw 'The external node changed while this dialog was open. Reopen its path settings.'}
    if(-not $Direct){
        $Entries=@($Current|Where-Object{[string](ExternalPublicValue $_ 'id') -ceq $EntryID})
        if(-not $EntryID -or $Entries.Count -ne 1){throw 'The selected entry is missing or ambiguous. Choose it again.'}
    }
    if($Execution -cne 'local'){
        $External=ExternalPublicValue $Matches[0] 'external' $null;$Protocol=[string](ExternalPublicValue $External 'protocol')
        $Tor=$Protocol-cin@('tor','tor-bridge')
        if(-not$Tor-and$Protocol -cnotin @('wireguard','amneziawg','shadowsocks','hysteria2','socks5','http-connect','https-connect','openvpn')){throw 'Server / Compare requires a supported authenticated external transport.'}
        if(-not$Tor-and((ExternalPublicValue $External 'has_response_probe' $false) -isnot [bool] -or (ExternalPublicValue $External 'has_response_probe' $false) -cne $true)){throw 'Server / Compare requires this external node HTTPS response probe.'}
        if($Protocol -cin @('wireguard','amneziawg') -and ((ExternalPublicValue $External 'has_server_peer' $false) -isnot [bool] -or (ExternalPublicValue $External 'has_server_peer' $false) -cne $true)){throw 'WireGuard / AmneziaWG Server / Compare requires a separately provisioned server peer.'}
        if($Protocol -ceq 'openvpn' -and ((ExternalPublicValue $External 'has_openvpn_pairing' $false) -isnot [bool] -or (ExternalPublicValue $External 'has_openvpn_pairing' $false) -cne $true)){throw 'OpenVPN Server / Compare requires private pairing with independent provider credentials.'}
        if($Direct-or(ExternalPublicValue $Entries[0] 'node_kind' 'router-vpn') -cnotin@('','router-vpn')-or$null-ne(ExternalPublicValue $Entries[0] 'external' $null)){throw 'Server / Compare requires a private AI-Board-VPN entry.'}
    }
    $Body=NewUnifiedExternalConnectBody $Captured $EntryID $Execution $Direct
    if($null-ne$EntryMode){
        $SelectedEntry=if($Direct){$null}else{$Entries[0]}
        $Mode=GetUnifiedExternalEntryMode $Captured $SelectedEntry ([string]$EntryMode) $EntryModes
        if($Mode){$Body.entry_mode=$Mode}
    }
    return $Body
}
function AddUnifiedExternalServerPeer($Body,[string]$Protocol,[string]$PublicKey,[string]$Addresses,[string]$MTUText,[string]$KeepaliveText){
    $PublicKey=$PublicKey.Trim();$Addresses=$Addresses.Trim();$MTUText=$MTUText.Trim();$KeepaliveText=$KeepaliveText.Trim()
    if(-not ($PublicKey -or $Addresses -or $MTUText -or $KeepaliveText)){return}
    if($Protocol -cnotin @('wireguard','amneziawg')){throw 'Server peer fields apply only to WireGuard or AmneziaWG.'}
    $MTU=0;$Keepalive=0;$IPs=@(SplitUnifiedExternalCsv $Addresses)
    if(-not $PublicKey -or $IPs.Count -lt 1 -or $IPs.Count -gt 2 -or -not [int]::TryParse($MTUText,[ref]$MTU) -or $MTU -lt 1280 -or $MTU -gt 9000){throw 'Supply the separately provisioned server peer public key, one address per IP family, and MTU 1280–9000.'}
    try{$KeyBytes=[Convert]::FromBase64String($PublicKey);if($KeyBytes.Length -ne 32 -or [Convert]::ToBase64String($KeyBytes) -cne $PublicKey){throw 'invalid'}}catch{throw 'Server peer public key must be canonical 32-byte Base64.'}
    $Peer=@{public_key=$PublicKey;addresses=$IPs;mtu=$MTU}
    if($KeepaliveText){if(-not [int]::TryParse($KeepaliveText,[ref]$Keepalive) -or $Keepalive -lt 0 -or $Keepalive -gt 65535){throw 'Server peer keepalive must be 0–65535 seconds.'};$Peer.persistent_keepalive_interval=$Keepalive}
    $Body.server_peer=$Peer
}
function AddUnifiedExternalOpenVPN($Body,[string]$Protocol,[string]$Config,[string]$Pairing,[string]$Username,[string]$Password,[string]$ResponseProbes='',[string]$StartLayers=''){
    if($Protocol -cne 'openvpn'){
        if($Config -or $Pairing.Trim() -or $ResponseProbes.Trim() -or $StartLayers.Trim()){throw 'OpenVPN profile, pairing, response-map, and layer-map fields belong only to OpenVPN.'}
        return
    }
    if(-not $Config -or [Text.Encoding]::UTF8.GetByteCount($Config) -gt 262144 -or $Config.Contains([string][char]0)){throw 'Paste a bounded inline OpenVPN profile (up to 256 KiB).'}
    if([Text.Encoding]::UTF8.GetByteCount($Pairing) -gt 524288){throw 'OpenVPN pairing JSON is too large.'}
    if([Text.Encoding]::UTF8.GetByteCount($ResponseProbes) -gt 40960){throw 'OpenVPN response-map JSON is too large.'}
    if([Text.Encoding]::UTF8.GetByteCount($StartLayers) -gt 131072){throw 'OpenVPN Start Layer map JSON is too large.'}
    if($StartLayers.Trim() -and -not $ResponseProbes.Trim()){throw 'A per-host Start Layer map requires the complete response map for those same OpenVPN hosts.'}
    $Body.openvpn=@{config=$Config;username=$Username;password=$Password}
    if($Pairing.Trim()){$Body.openvpn_pairing_json=$Pairing}
    if($ResponseProbes.Trim()){$Body.openvpn_response_probes_json=$ResponseProbes}
    if($StartLayers.Trim()){$Body.openvpn_start_layers_json=$StartLayers}
}
function ShowUnifiedExternalPath([string]$ProfileID='',[bool]$RequireEntry=$false){
    if(-not(TestUnifiedExternalMutationIdle)){Log 'Disconnect or let the active VPN transition finish before choosing an external path.';return}
    try{
        $Store=Api '/api/nodes' -Timeout 5
        if(-not $ProfileID){$ProfileID=[string]$Store.selected_id}
        $Matches=@($Store.profiles|Where-Object{[string]$_.id -ceq $ProfileID})
        if($Matches.Count -ne 1 -or [string]$Matches[0].node_kind -ne 'external'){throw 'Select an external node first.'}
        $Captured=$Matches[0];$SavedExecution=GetUnifiedExternalSavedExecution $Captured
        $Capabilities=Api '/api/external-profile/capabilities' -Timeout 5
        AssertUnifiedExternalSourceCapability $Capabilities
        $EntryModes=@(ExternalPublicValue $Capabilities 'router_vpn_entry_modes' @())
        $SavedMode=GetUnifiedExternalSavedEntryMode $Captured @($Store.profiles) $EntryModes
        $SavedEntry=if([bool](ExternalPublicValue $Captured 'multihop_enabled' $false)){[string](ExternalPublicValue $Captured 'multihop_entry_id')}else{''}
        [xml]$PathX=@"
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation" Title="External path" Width="650" Height="560" MinHeight="450" WindowStartupLocation="CenterOwner" Background="#0B1020" Foreground="#F5F7FF"><ScrollViewer VerticalScrollBarVisibility="Auto"><StackPanel Margin="22">
<TextBlock Name="PathNode" FontSize="21" FontWeight="Bold" TextWrapping="Wrap"/>
<TextBlock Text="Entry" Margin="0,14,0,4"/><ComboBox Name="PathEntry" DisplayMemberPath="display_name" SelectedValuePath="id"/>
<TextBlock Text="Router entry mode" Margin="0,14,0,4"/><ComboBox Name="PathEntryMode" DisplayMemberPath="name" SelectedValuePath="id"/>
<TextBlock Text="The exact selected mode and the entry node's saved Start Layer are used. Compatibility and path proof are checked before Connected." TextWrapping="Wrap" Foreground="#A8B6D5" Margin="0,6,0,0"/>
<TextBlock Text="External execution" Margin="0,14,0,4"/><ComboBox Name="PathExecution"><ComboBoxItem Content="Local — exit runs on this device" Tag="local"/><ComboBoxItem Content="Server — exit runs on Router entry" Tag="server"/><ComboBoxItem Content="Compare both — lowest valid average" Tag="auto"/></ComboBox>
<TextBlock Text="Server / Compare uses a paired private Router entry. Tor compares last-relay HTTP and the same external-server HTTP response on each path. Other external exits need their saved HTTPS response probe; WireGuard / AmneziaWG also needs a separately provisioned server peer. Direct and ordinary entries use Local. A successful connection saves this node's choice." TextWrapping="Wrap" Foreground="#A8B6D5" Margin="0,12"/>
<TextBlock Name="PathReadiness" TextWrapping="Wrap" Foreground="#A8B6D5"/><TextBlock Name="PathError" TextWrapping="Wrap" Foreground="#FFCC8A" Margin="0,8"/>
<StackPanel Orientation="Horizontal" HorizontalAlignment="Right"><Button Name="PathConnect" Content="Connect selected path" Padding="12,8"/><Button Name="PathCancel" Content="Cancel" Padding="12,8" Margin="8,0,0,0"/></StackPanel>
</StackPanel></ScrollViewer></Window>
"@
        $Reader=New-Object System.Xml.XmlNodeReader $PathX;$Dialog=[Windows.Markup.XamlReader]::Load($Reader);$Dialog.Owner=$Window
        $Entry=$Dialog.FindName('PathEntry');$EntryMode=$Dialog.FindName('PathEntryMode');$Execution=$Dialog.FindName('PathExecution');$ErrorText=$Dialog.FindName('PathError')
        $Dialog.FindName('PathNode').Text=[string]$Captured.name
        $Choices=@([pscustomobject]@{id='';display_name='Direct — no entry'})+@($Store.profiles|Where-Object{[string]$_.id -cne $ProfileID})
        $Entry.ItemsSource=$Choices;$Entry.SelectedIndex=0
        if($SavedEntry){$Entry.SelectedValue=$SavedEntry;if($Entry.SelectedIndex -lt 0){throw 'The saved external entry is missing. Relink it or select Direct explicitly.'}}
        $Execution.SelectedIndex=@('local','server','auto').IndexOf($SavedExecution)
        $EntryMode.ItemsSource=@([pscustomobject]@{id='';name="Use selected entry's saved base"})+$EntryModes
        $EntryMode.SelectedValue=$SavedMode
        $UpdatePathEntry={
            $Direct=-not [string]$Entry.SelectedValue
            $Selected=@($Choices|Where-Object{[string]$_.id -ceq [string]$Entry.SelectedValue})
            $Kind=if($Selected.Count -eq 1){[string](ExternalPublicValue $Selected[0] 'node_kind' 'router-vpn')}else{'external'}
            $RouterEntry=(-not $Direct) -and (-not $Kind -or $Kind -ceq 'router-vpn')
            $EntryMode.IsEnabled=$RouterEntry
            if(-not $RouterEntry){$EntryMode.SelectedValue=''}
            $Execution.IsEnabled=-not $Direct
            if($Direct){$Execution.SelectedIndex=0}
        }
        & $UpdatePathEntry
        if(-not [string]$Entry.SelectedValue){$Execution.SelectedIndex=0;$Execution.IsEnabled=$false}
        $Entry.Add_SelectionChanged($UpdatePathEntry)
        $HasProbe=[bool](ExternalPublicValue (ExternalPublicValue $Captured 'external' $null) 'has_response_probe' $false)
        $IsTor=(ExternalPublicValue (ExternalPublicValue $Captured 'external' $null) 'protocol') -cin@('tor','tor-bridge')
        $Dialog.FindName('PathReadiness').Text=if($IsTor){'Tor uses its native last-relay proof and one shared external target. Private pairing, selected DNS and path proof are checked when connecting.'}elseif($HasProbe){'HTTPS response probe saved; server pairing and native proof remain pending.'}else{'No HTTPS response probe saved. Import or create a provisioned external node before choosing Server / Compare.'}
        $Dialog.FindName('PathCancel').Add_Click({$Dialog.Close()})
        $Dialog.FindName('PathConnect').Add_Click({
            try{
                if(-not(TestUnifiedExternalMutationIdle)){throw 'VPN state changed while the path dialog was open. Nothing was connected.'}
                $EntryID=[string]$Entry.SelectedValue;$Direct=-not $EntryID
                if($RequireEntry -and $Direct){throw 'Choose an entry for this via-entry connection.'}
                $Choice=[string]$Execution.SelectedItem.Tag
                $Current=Api '/api/nodes' -Timeout 5
                $Body=NewUnifiedExternalPathBody $Captured $EntryID $Choice $Direct @($Current.profiles) ([string]$EntryMode.SelectedValue) $EntryModes
                $Body=NewUnifiedExternalCapturedBody $Body $Store $Current
                $Dialog.Tag=$Body;$Dialog.Close()
            }catch{$ErrorText.Text=$_.Exception.Message}
        })
        [void]$Dialog.ShowDialog()
        if($null-ne$Dialog.Tag){$Body=$Dialog.Tag;[void](StartUnifiedApiAsync 'Connecting external path…' '/api/external-profile/connect' 'POST' $Body 180 {param($R)Log 'External selected path passed connection proof.'} {param($E)Log ('External path failed: '+$E)} $null)}
    }catch{Log ('External path: '+$_.Exception.Message)}
}
function AddUnifiedExternalTransportFields($Body,[string]$Protocol,[string]$Server,[string]$ProbeURL,[string]$ProbeName,[string]$Layer,[string]$LayerAPI,[string]$LayerPort,[string]$LayerKey){
    $Proxies=@('wireguard','amneziawg','shadowsocks','hysteria2','socks5','http-connect','https-connect','openvpn')
    $ProbeURL=$ProbeURL.Trim();$ProbeName=$ProbeName.Trim();$LayerAPI=$LayerAPI.Trim();$LayerPort=$LayerPort.Trim()
    if($Layer -cnotin @('off','aes-256-gcm','aes-256-gcm+xor-whitening')){throw 'Choose a supported external Start Layer.'}
    if($Body.ContainsKey('openvpn_start_layers_json')){
        if($Protocol -cne 'openvpn' -or $Layer -ceq 'off' -or $ProbeURL -or $ProbeName -or $LayerAPI -or $LayerPort -or $LayerKey){throw 'Choose the matching active Start Layer for the OpenVPN host map and leave single-server response and layer fields blank.'}
        $Body.start_layer=$Layer
        return
    }
    if(($ProbeURL -or $ProbeName -or $Layer -ne 'off' -or $LayerAPI -or $LayerPort -or $LayerKey) -and $Protocol -cnotin $Proxies){throw 'Response probes and external Start Layers require a supported external transport.'}
    if($ProbeName -and -not $ProbeURL){throw 'Supply the HTTPS response URL with its certificate server name.'}
    if($ProbeURL){$Body.response_probe=@{url=$ProbeURL;server_name=$ProbeName}}
    $Body.start_layer=$Layer
    if($Layer -eq 'off'){
        if($LayerAPI -or $LayerPort -or $LayerKey){throw 'Select a Start Layer before supplying its provisioned credentials.'}
        return
    }
    $Port=0;if(-not [int]::TryParse($LayerPort,[ref]$Port) -or $Port -lt 1 -or $Port -gt 65535 -or -not $LayerAPI -or -not $LayerKey){throw 'An active Start Layer requires its private API, AES port (1–65535), and key.'}
    $Body.start_layer_provision=@{mode=$Layer;api=$LayerAPI;transport=@{type='shadowsocks';tag='provisioned-exit-layer';server=$Server.Trim();server_port=$Port;method='2022-blake3-aes-256-gcm';password=$LayerKey}}
}
function ShowUnifiedExternalNodeBuilder{
    if(-not(TestUnifiedExternalMutationIdle)){Log 'Disconnect or let the active VPN transition finish before adding an external node. Unknown controller state fails closed.';return}
    [xml]$X=@"
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation" Title="Add external node" Width="820" Height="760" MinWidth="680" MinHeight="600" WindowStartupLocation="CenterOwner" Background="#0B1020" Foreground="#F5F7FF">
  <ScrollViewer VerticalScrollBarVisibility="Auto"><StackPanel Margin="22">
    <TextBlock Text="Add external node" FontSize="26" FontWeight="Bold"/>
    <TextBlock Margin="0,8,0,14" Foreground="#A8B6D5" TextWrapping="Wrap" Text="Create a full-device external node. For OpenVPN, paste your private inline profile below. Tor has its own Tor bridges form. Home AdGuard is the default through a Router entry. For Direct, choose a resolver in DNS."/>
    <TextBlock Text="Protocol"/><ComboBox Name="ExtProtocol" Margin="0,4,0,10"><ComboBoxItem Content="WireGuard" Tag="wireguard"/><ComboBoxItem Content="AmneziaWG" Tag="amneziawg"/><ComboBoxItem Content="SOCKS5" Tag="socks5"/><ComboBoxItem Content="HTTP CONNECT" Tag="http-connect"/><ComboBoxItem Content="HTTPS CONNECT" Tag="https-connect"/><ComboBoxItem Content="Shadowsocks" Tag="shadowsocks"/><ComboBoxItem Content="Hysteria2" Tag="hysteria2"/><ComboBoxItem Content="OpenVPN" Tag="openvpn"/></ComboBox>
    <TextBlock Text="Display name"/><TextBox Name="ExtName" Margin="0,4,0,8" Padding="7"/>
    <Grid><Grid.ColumnDefinitions><ColumnDefinition Width="*"/><ColumnDefinition Width="170"/></Grid.ColumnDefinitions><StackPanel Margin="0,0,6,0"><TextBlock Text="Server IP / hostname"/><TextBox Name="ExtServer" Margin="0,4,0,8" Padding="7"/></StackPanel><StackPanel Grid.Column="1" Margin="6,0,0,0"><TextBlock Text="Port"/><TextBox Name="ExtPort" Margin="0,4,0,8" Padding="7"/></StackPanel></Grid>
    <TextBlock Text="Expected public exit IP"/><TextBox Name="ExtExpected" Margin="0,4,0,8" Padding="7"/>
    <Grid><Grid.ColumnDefinitions><ColumnDefinition Width="*"/><ColumnDefinition Width="*"/></Grid.ColumnDefinitions><StackPanel Margin="0,0,6,0"><TextBlock Text="Username (proxy only)"/><TextBox Name="ExtUser" Margin="0,4,0,8" Padding="7"/></StackPanel><StackPanel Grid.Column="1" Margin="6,0,0,0"><TextBlock Text="Password / proxy credential"/><PasswordBox Name="ExtPassword" Margin="0,4,0,8" Padding="7"/></StackPanel></Grid>
    <Grid><Grid.ColumnDefinitions><ColumnDefinition Width="*"/><ColumnDefinition Width="*"/></Grid.ColumnDefinitions><StackPanel Margin="0,0,6,0"><TextBlock Text="Shadowsocks method"/><TextBox Name="ExtMethod" Margin="0,4,0,8" Padding="7"/></StackPanel><StackPanel Grid.Column="1" Margin="6,0,0,0"><TextBlock Text="Shadowsocks / Hysteria2 secret"/><PasswordBox Name="ExtSecret" Margin="0,4,0,8" Padding="7"/></StackPanel></Grid>
    <TextBlock Text="TLS server name / SNI (HTTPS CONNECT or Hysteria2)"/><TextBox Name="ExtTLS" Margin="0,4,0,8" Padding="7"/>
    <Separator Margin="0,8"/>
    <TextBlock Text="External Server / Compare and Start Layer" FontWeight="SemiBold"/>
    <TextBlock Foreground="#A8B6D5" TextWrapping="Wrap" Text="Optional for WireGuard, AmneziaWG, Shadowsocks, Hysteria2 and authenticated SOCKS5 / HTTP(S). Server and Compare require a Router entry plus an HTTPS response probe on this server's public IP. Use only a Start Layer provisioned by that server; AES + XOR keeps authenticated encryption."/>
    <TextBlock Text="HTTPS response URL on this external server"/><TextBox Name="ExtResponseURL" Margin="0,4,0,8" Padding="7"/>
    <TextBlock Text="Response certificate server name (when needed)"/><TextBox Name="ExtResponseName" Margin="0,4,0,8" Padding="7"/>
    <TextBlock Text="External Start Layer"/><ComboBox Name="ExtStartLayer" SelectedIndex="0" Margin="0,4,0,8"><ComboBoxItem Content="Off" Tag="off"/><ComboBoxItem Content="AES-256-GCM" Tag="aes-256-gcm"/><ComboBoxItem Content="AES-256-GCM + XOR whitening" Tag="aes-256-gcm+xor-whitening"/></ComboBox>
    <TextBlock Text="Provisioned layer private API URL"/><TextBox Name="ExtLayerAPI" Margin="0,4,0,8" Padding="7"/>
    <TextBlock Text="Provisioned AES transport port"/><TextBox Name="ExtLayerPort" Margin="0,4,0,8" Padding="7"/>
    <TextBlock Text="Provisioned AES key (32-byte Base64)"/><PasswordBox Name="ExtLayerKey" Margin="0,4,0,8" Padding="7"/>
    <Separator Margin="0,8"/>
    <TextBlock Text="WireGuard / AmneziaWG peer" FontWeight="SemiBold"/>
    <TextBlock Text="Private key"/><PasswordBox Name="ExtWGPrivate" Margin="0,4,0,8" Padding="7"/>
    <TextBlock Text="Peer public key"/><TextBox Name="ExtWGPeer" Margin="0,4,0,8" Padding="7"/>
    <TextBlock Text="Preshared key (optional)"/><PasswordBox Name="ExtWGPSK" Margin="0,4,0,8" Padding="7"/>
    <TextBlock Text="Interface addresses — comma separated CIDRs"/><TextBox Name="ExtWGAddresses" Margin="0,4,0,8" Padding="7"/>
    <TextBlock Text="AllowedIPs — comma separated CIDRs"/><TextBox Name="ExtWGAllowed" Margin="0,4,0,8" Padding="7"/>
    <Grid><Grid.ColumnDefinitions><ColumnDefinition Width="*"/><ColumnDefinition Width="170"/></Grid.ColumnDefinitions><StackPanel Margin="0,0,6,0"><TextBlock Text="DNS IPs — comma separated"/><TextBox Name="ExtWGDNS" Margin="0,4,0,8" Padding="7"/></StackPanel><StackPanel Grid.Column="1" Margin="6,0,0,0"><TextBlock Text="MTU (optional)"/><TextBox Name="ExtWGMTU" Margin="0,4,0,8" Padding="7"/></StackPanel></Grid>
    <TextBlock Text="Keepalive seconds — 0–65535; blank means disabled"/><TextBox Name="ExtWGKeepalive" Margin="0,4,0,8" Padding="7"/>
    <TextBlock Text="AmneziaWG parameters — copy all 11 values from your provider"/>
    <TextBlock Foreground="#A8B6D5" TextWrapping="Wrap" Margin="0,4,0,4" Text="Use Jc=…; Jmin=…; Jmax=…; S1=…; S2=…; S3=…; S4=…; H1=…; H2=…; H3=…; H4=…. You can paste one key=value per line. Header ranges are preserved."/>
    <TextBox Name="ExtAWGParameters" AcceptsReturn="True" VerticalScrollBarVisibility="Auto" Height="100" Margin="0,4,0,8" Padding="7" MaxLength="4096"/>
    <TextBlock Text="Separate server peer — WireGuard / AmneziaWG Server and Compare" FontWeight="SemiBold" Margin="0,8,0,4"/>
    <TextBlock Foreground="#A8B6D5" TextWrapping="Wrap" Text="Optional for Local. Copy the public descriptor of the separate client peer provisioned on the Router entry. Its addresses and public identity must differ from this device. Keep its private key and preshared key on the server; the peer public key above still identifies the remote provider."/>
    <TextBlock Text="Server-side client public key"/><TextBox Name="ExtServerPeerPublic" Margin="0,4,0,8" Padding="7"/>
    <TextBlock Text="Server peer addresses — one CIDR per family, comma separated"/><TextBox Name="ExtServerPeerAddresses" Margin="0,4,0,8" Padding="7"/>
    <TextBlock Text="Server peer MTU — required with descriptor, 1280–9000"/><TextBox Name="ExtServerPeerMTU" Margin="0,4,0,8" Padding="7"/>
    <TextBlock Text="Server peer keepalive seconds — optional, 0–65535"/><TextBox Name="ExtServerPeerKeepalive" Margin="0,4,0,8" Padding="7"/>
    <TextBlock Foreground="#A8B6D5" TextWrapping="Wrap" Margin="0,6,0,8" Text="Plain HTTP CONNECT never accepts TLS metadata. HTTPS CONNECT and Hysteria2 require TLS/SNI. The typed maker never accepts executable paths, arbitrary sing-box JSON, Tor directives, or OpenVPN scripts and file paths."/>
    <TextBlock Text="Private inline OpenVPN profile" FontWeight="Bold" Margin="0,14,0,4"/><TextBox Name="ExtOpenVPNConfig" AcceptsReturn="True" MinHeight="130" MaxHeight="220" VerticalScrollBarVisibility="Auto" FontFamily="Consolas" TextWrapping="NoWrap"/>
    <TextBlock Text="Private OpenVPN pairing JSON — optional for Local" Margin="0,10,0,4"/><TextBox Name="ExtOpenVPNPairing" AcceptsReturn="True" MinHeight="110" MaxHeight="220" VerticalScrollBarVisibility="Auto" FontFamily="Consolas" TextWrapping="NoWrap"/>
    <TextBlock Text="Private OpenVPN response map — optional for multiple remote hosts" Margin="0,10,0,4"/><TextBox Name="ExtOpenVPNResponseProbes" AcceptsReturn="True" MinHeight="110" MaxHeight="220" VerticalScrollBarVisibility="Auto" FontFamily="Consolas" TextWrapping="NoWrap"/>
    <TextBlock Text="Private OpenVPN per-host Start Layer map — optional" Margin="0,10,0,4"/><TextBox Name="ExtOpenVPNStartLayers" AcceptsReturn="True" MinHeight="110" MaxHeight="220" VerticalScrollBarVisibility="Auto" FontFamily="Consolas" TextWrapping="NoWrap"/>
    <TextBlock Text="For multiple OpenVPN remote hosts, supply a response endpoint for every original remote IP. To add encryption or whitening, paste the matching per-host Start Layer map, choose its AES mode above, and leave single-server response and layer fields blank. Every host needs its own provisioned layer; the original OpenVPN fallback order and credentials are preserved." TextWrapping="Wrap" Foreground="#A8B6D5" Margin="0,6,0,8"/>
    <TextBlock Text="Use the original inline profile and username/password above. Server / Compare requires this device's private pairing package and a separate provider identity on the Router entry. Server secrets stay on the entry. The controller validates the original profile and JSON before saving; scripts and file paths are rejected." TextWrapping="Wrap" Foreground="#A8B6D5" Margin="0,6,0,8"/>
    <TextBlock Name="ExtStatus" Foreground="#FFCC8A" TextWrapping="Wrap" Margin="0,0,0,10"/>
    <StackPanel Orientation="Horizontal" HorizontalAlignment="Right"><Button Name="ExtSave" Content="Save node" Padding="14,8"/><Button Name="ExtClose" Content="Close" Margin="8,0,0,0" Padding="14,8"/></StackPanel>
  </StackPanel></ScrollViewer>
</Window>
"@
    $reader=New-Object System.Xml.XmlNodeReader $X;$D=[Windows.Markup.XamlReader]::Load($reader);$D.Owner=$W
    $Protocol=$D.FindName('ExtProtocol');$Protocol.SelectedIndex=0;$Status=$D.FindName('ExtStatus')
    $D.FindName('ExtClose').Add_Click({$D.Close()})
    $D.FindName('ExtSave').Add_Click({
        try{
            if(-not(TestUnifiedExternalMutationIdle)){throw 'VPN state changed while the external-node dialog was open. Nothing was saved.'}
            $ID=[string](($Protocol.SelectedItem).Tag)
            $PortText=[string]$D.FindName('ExtPort').Text;$Port=0;if($PortText.Trim()){$Port=[int]$PortText}
            $Body=@{name=[string]$D.FindName('ExtName').Text;protocol=$ID;server=[string]$D.FindName('ExtServer').Text;port=$Port;expected_public_ip=[string]$D.FindName('ExtExpected').Text}
            if($ID -in @('socks5','http-connect','https-connect')){$Body.username=[string]$D.FindName('ExtUser').Text;$Body.password=[string]$D.FindName('ExtPassword').Password}
            if($ID -eq 'https-connect'){$Body.tls_server_name=[string]$D.FindName('ExtTLS').Text}
            if($ID -eq 'shadowsocks'){$Body.method=[string]$D.FindName('ExtMethod').Text;$Body.secret=[string]$D.FindName('ExtSecret').Password}
            if($ID -eq 'hysteria2'){$Body.secret=[string]$D.FindName('ExtSecret').Password;$Body.tls_server_name=[string]$D.FindName('ExtTLS').Text}
            if($ID -in @('wireguard','amneziawg')){
                $Body.wg_private_key=[string]$D.FindName('ExtWGPrivate').Password
                $Body.wg_peer_public_key=[string]$D.FindName('ExtWGPeer').Text
                $Body.wg_addresses=@(SplitUnifiedExternalCsv ([string]$D.FindName('ExtWGAddresses').Text))
                $Body.wg_allowed_ips=@(SplitUnifiedExternalCsv ([string]$D.FindName('ExtWGAllowed').Text))
                $Body.wg_dns=@(SplitUnifiedExternalCsv ([string]$D.FindName('ExtWGDNS').Text))
                $PSK=[string]$D.FindName('ExtWGPSK').Password;if($PSK.Trim()){$Body.wg_preshared_key=$PSK}
                $MTUText=[string]$D.FindName('ExtWGMTU').Text;if($MTUText.Trim()){$MTU=[int]$MTUText;if($MTU -lt 1280 -or $MTU -gt 9000){throw 'WireGuard / AmneziaWG MTU must be 1280–9000.'};$Body.wg_mtu=$MTU}
                $KeepaliveText=[string]$D.FindName('ExtWGKeepalive').Text;if($KeepaliveText.Trim()){$Keepalive=[int]$KeepaliveText;if($Keepalive -lt 0 -or $Keepalive -gt 65535){throw 'Keepalive must be 0–65535 seconds.'};$Body.wg_keepalive=$Keepalive}
                if($ID -eq 'amneziawg'){$Body.awg_parameters=ParseUnifiedExternalAmneziaParameters ([string]$D.FindName('ExtAWGParameters').Text)}
            }
            AddUnifiedExternalOpenVPN $Body $ID ([string]$D.FindName('ExtOpenVPNConfig').Text) ([string]$D.FindName('ExtOpenVPNPairing').Text) ([string]$D.FindName('ExtUser').Text) ([string]$D.FindName('ExtPassword').Password) ([string]$D.FindName('ExtOpenVPNResponseProbes').Text) ([string]$D.FindName('ExtOpenVPNStartLayers').Text)
            AddUnifiedExternalServerPeer $Body $ID ([string]$D.FindName('ExtServerPeerPublic').Text) ([string]$D.FindName('ExtServerPeerAddresses').Text) ([string]$D.FindName('ExtServerPeerMTU').Text) ([string]$D.FindName('ExtServerPeerKeepalive').Text)
            AddUnifiedExternalTransportFields $Body $ID ([string]$D.FindName('ExtServer').Text) ([string]$D.FindName('ExtResponseURL').Text) ([string]$D.FindName('ExtResponseName').Text) ([string]$D.FindName('ExtStartLayer').SelectedItem.Tag) ([string]$D.FindName('ExtLayerAPI').Text) ([string]$D.FindName('ExtLayerPort').Text) ([string]$D.FindName('ExtLayerKey').Password)
            $R=Api '/api/external-profile/create' 'POST' $Body 25;$Status.Text='External node saved and selected. Use a Router entry for Home AdGuard, or choose a resolver in DNS for Direct.';Log ('External node saved: '+[string]$R.profile.name);RefreshProduct
        }catch{$Status.Text='External node rejected: '+$_.Exception.Message}
    })
    [void]$D.ShowDialog()
}
'@
    $ProductSource=$ProductSource.Replace($stateMarker,$functions+"`r`n"+$stateMarker)
    $importButton='<Button Name="ImportNodeButton" Content="Import node JSON" Margin="4"/>'
    if(-not$ProductSource.Contains($importButton)){throw 'Windows private-export node action seam drifted.'}
    $ProductSource=$ProductSource.Replace($importButton,$importButton+'<Button Name="ExportPrivateCaptureButton" Content="Export private capture…" Margin="4"/>')

    $eventMarker="(Control 'UnifiedNodesButton').Add_Click({OpenUnifiedDetail 1})"
    if(-not $ProductSource.Contains($eventMarker)){throw 'Windows external-node UI: unified node event seam drifted.'}
    $ProductSource=$ProductSource.Replace($eventMarker,$eventMarker+"`r`n(Control 'UnifiedExternalNodeButton').Add_Click({ShowUnifiedExternalNodeBuilder})`r`n(Control 'UnifiedExternalPathButton').Add_Click({ShowUnifiedExternalPath})")
    $ProductSource=$ProductSource.Replace($eventMarker,$eventMarker+"`r`n(Control 'ExportPrivateCaptureButton').Add_Click({ShowUnifiedPrivateCaptureExport})")
    $pathMarker='<TextBlock Name="UnifiedComparisonText"'
    if(-not $ProductSource.Contains($pathMarker)){throw 'Windows external path: comparison row seam drifted.'}
    $ProductSource=$ProductSource.Replace($pathMarker,'<StackPanel Orientation="Horizontal" Margin="76,2,0,6"><Button Name="UnifiedExternalPathButton" Content="External path…" Padding="10,5"/><TextBlock Text="Direct / entry • Local / Server / Compare" VerticalAlignment="Center" Margin="8,0,0,0" Foreground="#A8B6D5"/></StackPanel>'+$pathMarker)
    foreach($marker in @('UnifiedExternalNodeButton','Add external node…','ShowUnifiedExternalNodeBuilder','/api/external-profile/create','wireguard','amneziawg','awg_parameters','socks5','http-connect','https-connect','shadowsocks','hysteria2','TestUnifiedExternalMutationIdle','VPN state changed while the external-node dialog was open','typed maker never accepts executable paths')){if(-not$ProductSource.Contains($marker)){throw "Windows external-node transform missing $marker"}}
    return $ProductSource
}

function Add-RouterVPNTorBridgeWindowsShell {
    param([Parameter(Mandatory=$true)][string]$ProductSource)

    $nodeOld = '<StackPanel Orientation="Horizontal"><TextBlock Text="Node" FontWeight="SemiBold" Margin="0,0,8,0" VerticalAlignment="Center"/><ComboBox Name="UnifiedNodeCombo" DisplayMemberPath="display_name" SelectedValuePath="id" MinWidth="260"/><Button Name="UnifiedNodesButton" Content="Add / manage nodes" Margin="8,0,0,0" Padding="10,5"/></StackPanel>'
    $nodeNew = '<StackPanel Orientation="Horizontal"><TextBlock Text="Node" FontWeight="SemiBold" Margin="0,0,8,0" VerticalAlignment="Center"/><ComboBox Name="UnifiedNodeCombo" DisplayMemberPath="display_name" SelectedValuePath="id" MinWidth="260"/><Button Name="UnifiedNodesButton" Content="Add / manage nodes" Margin="8,0,0,0" Padding="10,5"/><Button Name="UnifiedTorButton" Content="Tor bridges…" Margin="6,0,0,0" Padding="10,5"/></StackPanel>'
    if(-not $ProductSource.Contains($nodeOld)){throw 'Windows Tor bridge UI: unified node row drifted.'}
    $ProductSource=$ProductSource.Replace($nodeOld,$nodeNew)

    $stateMarker='$script:EventSeq=[uint64]0;$script:Busy=$false;$script:NodeSort=''current'';$script:DnsPolicySummary=''Saved DNS policy not loaded yet.'''
    if(-not $ProductSource.Contains($stateMarker)){throw 'Windows Tor bridge UI: product state marker drifted.'}
    $functions=@'
function GetUnifiedTorUpdateProfile($Opened){
    $ID=[string](ExternalPublicValue $Opened 'selected_id')
    $Matches=@((ExternalPublicValue $Opened 'profiles' @())|Where-Object{[string](ExternalPublicValue $_ 'id') -ceq $ID})
    if(-not$ID-or$Matches.Count-ne1){return $null}
    $Profile=$Matches[0];$External=ExternalPublicValue $Profile 'external' $null
    if((ExternalPublicValue $Profile 'node_kind') -cne 'external'-or(ExternalPublicValue $External 'protocol') -cnotin @('tor','tor-bridge')){return $null}
    return $Profile
}
function TestUnifiedTorRouterPath($Opened,$Profile){
    if($null-eq$Profile-or(ExternalPublicValue $Profile 'multihop_enabled' $false) -cne $true){return $false}
    $ID=[string](ExternalPublicValue $Profile 'id');$Entry=[string](ExternalPublicValue $Profile 'multihop_entry_id')
    $Execution=[string](ExternalPublicValue $Profile 'multihop_execution')
    if(-not$Entry-or$Entry-ceq$ID-or(ExternalPublicValue $Profile 'multihop_exit_id') -cne $ID-or$Execution-cnotin@('','local','server','auto')){return $false}
    $Entries=@((ExternalPublicValue $Opened 'profiles' @())|Where-Object{[string](ExternalPublicValue $_ 'id') -ceq $Entry})
    return $Entries.Count-eq1-and(ExternalPublicValue $Entries[0] 'node_kind' 'router-vpn') -cin@('','router-vpn')-and$null-eq(ExternalPublicValue $Entries[0] 'external' $null)
}
function TestUnifiedTorOrdinaryPath($Opened,$Profile,$Body){
    if($null-eq$Profile-or(ExternalPublicValue $Profile 'multihop_enabled' $false) -cne $true){return $false}
    $ID=[string](ExternalPublicValue $Profile 'id');$Entry=[string](ExternalPublicValue $Profile 'multihop_entry_id')
    if(-not$Entry-or$Entry-ceq$ID-or(ExternalPublicValue $Profile 'multihop_exit_id') -cne $ID-or(ExternalPublicValue $Profile 'multihop_execution') -cnotin@('','local')){return $false}
    $Entries=@((ExternalPublicValue $Opened 'profiles' @())|Where-Object{[string](ExternalPublicValue $_ 'id') -ceq $Entry})
    if($Entries.Count-ne1-or(ExternalPublicValue $Entries[0] 'node_kind') -cne 'external'){return $false}
    $External=ExternalPublicValue $Entries[0] 'external' $null;$Protocol=[string](ExternalPublicValue $External 'protocol')
    if($Protocol-cnotin@('wireguard','amneziawg','socks5','http-connect','https-connect','shadowsocks','hysteria2','openvpn')-or(ExternalPublicValue $Profile 'multihop_entry_mode') -cne $Protocol-or-not(ExternalPublicValue $External 'expected_public_ip')){return $false}
    if($Protocol-cin@('socks5','http-connect','https-connect')){
        if([string]$Body.transport-ceq'snowflake'){return $false}
        foreach($Line in @($Body.bridges)){if(([string]$Line)-match'^\s*(?:bridge\s+)?snowflake(?:\s|$)'){return $false}}
    }
    return $true
}
function NewUnifiedTorImportBody($Body,$Opened,[bool]$Update,$Capabilities,$Current=$null){
    if([string]$Body.kill_switch_policy-cnotin@('off','on-connect','always')){throw 'Choose a valid kill-switch policy before saving. The saved policy was not replaced with Off.'}
    $Plain=[string]$Body.transport-ceq'tor';$BridgeCount=@($Body.bridges).Count
    if($Plain-and$BridgeCount-ne0){throw 'Clear the bridge lines before choosing Plain Tor. No bridge configuration was discarded.'}
    if(-not$Plain-and($BridgeCount-lt1-or$BridgeCount-gt8)){throw 'Paste between one and eight Tor bridge lines, or choose Plain Tor with the bridge field empty.'}
    $Result=@{};foreach($Key in $Body.Keys){$Result[$Key]=$Body[$Key]}
    $Profile=$null
    if($Update){
        $Version=ExternalPublicValue $Capabilities 'profile_update_source_preconditions' $null
        if($Version-isnot[bool]-or-not$Version){throw 'Update the local controller before editing this captured Tor node.'}
        $Profile=GetUnifiedTorUpdateProfile $Opened
        if($null-eq$Profile){throw 'Open Tor bridges with the Tor node you want to update selected.'}
        $ID=[string](ExternalPublicValue $Profile 'id')
        $Capture=NewUnifiedExternalCapturedBody @{profile_id=$ID} $Opened $Current
        $Result.id=$ID;$Result.expected_selected_node_id=$Capture.expected_selected_node_id;$Result.expected_profile_tokens=$Capture.expected_profile_tokens
        $Execution=[string](ExternalPublicValue $Profile 'multihop_execution')
        if($Execution-cnotin@('','local','server','auto')-or($Execution-cin@('server','auto')-and-not(TestUnifiedTorRouterPath $Opened $Profile))){throw 'Tor Server / Compare requires the same captured private Router entry. Direct and ordinary entries use Local.'}
    }
    $Rows=@((ExternalPublicValue $Capabilities 'transports' @())|Where-Object{[string](ExternalPublicValue $_ 'id') -ceq [string]$Body.transport})
    if($Rows.Count-ne1){throw 'Refresh Tor transport support before saving.'}
    $Fixed=[string]$Body.transport-cin@('obfs4','custom')-and$BridgeCount-ge1-and$BridgeCount-le8
    foreach($Line in @($Body.bridges)){
        $Words=@(([string]$Line).Trim() -split '\s+')
        $Kind=if($Words.Count-gt1-and$Words[0]-ieq'Bridge'){$Words[1]}elseif($Words.Count-gt0){$Words[0]}else{''}
        if($Kind-ine'obfs4'){$Fixed=$false}
    }
    $DynamicStrict=(ExternalPublicValue $Rows[0] 'supported' $false)-ceq$true-and(ExternalPublicValue $Rows[0] 'strict_dynamic_direct_kill_switch' $false)-ceq$true
    $Direct=(((ExternalPublicValue $Rows[0] 'strict_kill_switch' $false)-ceq$true-and$Fixed)-or$DynamicStrict)-and(-not$Update-or(ExternalPublicValue $Profile 'multihop_enabled' $false)-cne$true)
    $Router=$Update-and(TestUnifiedTorRouterPath $Opened $Profile)-and(ExternalPublicValue $Rows[0] 'strict_router_entry_kill_switch' $false) -ceq $true
    $Ordinary=$Update-and(TestUnifiedTorOrdinaryPath $Opened $Profile $Body)-and(ExternalPublicValue $Rows[0] 'strict_external_entry_kill_switch' $false) -ceq $true
    if([string]$Body.kill_switch_policy-cne'off'-and-not$Direct-and-not$Router-and-not$Ordinary){throw 'Strict Direct protection requires the verified native runtime. An eligible saved entry can also provide strict protection; Snowflake needs UDP support. Server requires a paired Router.'}
    return $Result
}
function ShowUnifiedTorBridgeBuilder{
    if(-not(TestUnifiedExternalMutationIdle)){Log 'Disconnect before adding or updating Tor bridge nodes.';return}
    $Displayed=(Control 'UnifiedNodeCombo').Tag
    $Opened=if($null-ne$Displayed){$Displayed|ConvertTo-Json -Depth 32|ConvertFrom-Json}else{$null}
    if($null-ne$Opened-and[string](ExternalPublicValue $Opened 'selected_id') -cne [string](Control 'UnifiedNodeCombo').SelectedValue){Log 'Refresh the displayed node selection before opening Tor bridge controls.';return}
    $CapturedProfile=GetUnifiedTorUpdateProfile $Opened
    [xml]$X=@"
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation" Title="Tor censorship circumvention" Width="760" Height="690" MinWidth="620" MinHeight="560" WindowStartupLocation="CenterOwner" Background="#0B1020" Foreground="#F5F7FF">
  <ScrollViewer VerticalScrollBarVisibility="Auto"><StackPanel Margin="22">
    <TextBlock Text="Tor and bridges" FontSize="26" FontWeight="Bold"/>
    <TextBlock Margin="0,8,0,14" Foreground="#A8B6D5" TextWrapping="Wrap" Text="Plain Tor connects without bridge lines. For censorship circumvention, obfs4 disguises bridge traffic and resists active probing; meek uses HTTPS/CDN-style fronts; Snowflake uses brokers plus short-lived volunteer WebRTC proxies; WebTunnel resembles ordinary HTTPS web traffic. Auto / Custom accepts validated Tor-issued bridge lines."/>
    <CheckBox Name="TorUpdate" Content="Update the Tor node selected when this dialog opened" Margin="0,0,0,10"/>
    <TextBlock Text="Node name"/><TextBox Name="TorName" Margin="0,4,0,10" Padding="8"/>
    <Grid Margin="0,0,0,10"><Grid.ColumnDefinitions><ColumnDefinition Width="*"/><ColumnDefinition Width="*"/></Grid.ColumnDefinitions>
      <StackPanel Margin="0,0,6,0"><TextBlock Text="Transport"/><ComboBox Name="TorTransport" Margin="0,4,0,0"><ComboBoxItem Content="obfs4" Tag="obfs4"/><ComboBoxItem Content="meek" Tag="meek_lite"/><ComboBoxItem Content="Snowflake" Tag="snowflake"/><ComboBoxItem Content="WebTunnel" Tag="webtunnel"/><ComboBoxItem Content="Auto / Custom" Tag="custom"/><ComboBoxItem Content="Plain Tor — no bridges" Tag="tor"/></ComboBox></StackPanel>
      <StackPanel Grid.Column="1" Margin="6,0,0,0"><TextBlock Text="Kill switch"/><ComboBox Name="TorKill" Margin="0,4,0,0"><ComboBoxItem Content="Off" Tag="off"/><ComboBoxItem Content="On connect" Tag="on-connect"/><ComboBoxItem Content="Always / strict" Tag="always"/></ComboBox></StackPanel>
    </Grid>
    <TextBlock Text="Tor bridge lines — one per line; leave empty for Plain Tor" FontWeight="SemiBold"/>
    <TextBox Name="TorLines" Height="230" Margin="0,4,0,8" Padding="8" AcceptsReturn="True" AcceptsTab="False" VerticalScrollBarVisibility="Auto" TextWrapping="NoWrap" FontFamily="Consolas"/>
    <TextBlock Foreground="#A8B6D5" TextWrapping="Wrap" Text="Paste current lines from Tor or a trusted bridge source. Before connecting a new Tor node, choose Custom TCP, DoT, DoH or Rescue in DNS. Updating a saved node keeps its DNS choice."/>
    <TextBlock Name="TorCapability" Margin="0,10,0,4" Foreground="#A8B6D5" TextWrapping="Wrap" Text="Checking Tor transport support…"/>
    <TextBlock Name="TorStatus" Foreground="#FFCC8A" TextWrapping="Wrap" Margin="0,0,0,10"/>
    <StackPanel Orientation="Horizontal" HorizontalAlignment="Right"><Button Name="TorRefresh" Content="Refresh support" Padding="12,7"/><Button Name="TorSave" Content="Save Tor node" Margin="8,0,0,0" Padding="12,7"/><Button Name="TorClose" Content="Close" Margin="8,0,0,0" Padding="12,7"/></StackPanel>
  </StackPanel></ScrollViewer>
</Window>
"@
    $reader=New-Object System.Xml.XmlNodeReader $X;$D=[Windows.Markup.XamlReader]::Load($reader);$D.Owner=$W
    $Name=$D.FindName('TorName');$Transport=$D.FindName('TorTransport');$Kill=$D.FindName('TorKill');$Lines=$D.FindName('TorLines');$Capability=$D.FindName('TorCapability');$Status=$D.FindName('TorStatus');$Transport.SelectedIndex=0;$Kill.SelectedIndex=0
    $Update=$D.FindName('TorUpdate');$Update.IsEnabled=$null-ne$CapturedProfile
    if($null-ne$CapturedProfile){$Update.Content='Update '+[string](ExternalPublicValue $CapturedProfile 'name')+' (choose Plain Tor or replacement bridge lines)'}
    $Support=@{Root=$null;Transports=@{}}
    $Refresh={
        try{
            $R=Api '/api/tor-bridge/capabilities' -Timeout 8
            $Support.Root=$R;$Support.Transports=@{};foreach($C in @($R.transports)){$Support.Transports[[string]$C.id]=$C}
            $ID=[string](($Transport.SelectedItem).Tag);$C=$Support.Transports[$ID]
            if($C){
                $Availability=if([bool]$C.supported){'Available'}else{'Unavailable'}
                $Strict=if((ExternalPublicValue $C 'strict_dynamic_direct_kill_switch' $false)-ceq$true){'Direct, including dynamic transports'}elseif([bool]$C.strict_kill_switch){'Direct with 1–8 literal obfs4 bridges'}elseif((ExternalPublicValue $C 'strict_external_entry_kill_switch' $false)-ceq$true){'with an eligible Local entry; Server requires a paired Router'}elseif((ExternalPublicValue $C 'strict_router_entry_kill_switch' $false)-ceq$true){'with a saved Router entry using Local or Server execution'}else{'unavailable for this transport'}
                $Capability.Text=$Availability+" • strict protection "+$Strict+"`n"+[string]$C.description
                $Why=[string]$C.reason;if($Why){$Capability.Text+="`nReason: "+$Why}
            }else{$Capability.Text="Support details unavailable for $ID."}
        }catch{$Capability.Text='Tor support check failed: '+$_.Exception.Message}
    }
    $Transport.Add_SelectionChanged({&$Refresh})
    $Kill.Add_SelectionChanged({$Status.Text='The saved path and bridge selection are checked together when you save.'})
    $Update.Add_Checked({
        $SavedProfile=GetUnifiedTorUpdateProfile $Opened
        $SavedPolicy=[string](ExternalPublicValue $SavedProfile 'kill_switch_policy')
        $Kill.SelectedIndex=-1
        for($Index=0;$Index-lt$Kill.Items.Count;$Index++){if([string]$Kill.Items[$Index].Tag-ceq$SavedPolicy){$Kill.SelectedIndex=$Index;break}}
        if($null-ne$SavedProfile){$Name.Text=[string](ExternalPublicValue $SavedProfile 'name')}
        if((ExternalPublicValue (ExternalPublicValue $SavedProfile 'external' $null) 'protocol') -ceq 'tor'){
            for($Index=0;$Index-lt$Transport.Items.Count;$Index++){if([string]$Transport.Items[$Index].Tag-ceq'tor'){$Transport.SelectedIndex=$Index;break}}
        }
        $Status.Text=if($Kill.SelectedIndex-lt0){'The saved kill-switch policy is unavailable. Choose a policy explicitly before saving.'}else{'Loaded the captured node name and kill-switch policy. Choose Plain Tor or replacement bridge lines; the saved path and DNS remain attached to this node.'}
    })
    $Update.Add_Unchecked({$Kill.SelectedIndex=0;$Status.Text='Adding a new Tor node. Choose Plain Tor with no bridge lines, or paste bridge lines for a bridge transport.'})
    $D.FindName('TorRefresh').Add_Click({&$Refresh})
    $D.FindName('TorClose').Add_Click({$D.Close()})
    $D.FindName('TorSave').Add_Click({
        try{
            if(-not(TestUnifiedExternalMutationIdle)){throw 'VPN state changed while the Tor dialog was open. Nothing was saved.'}
            $Rows=@($Lines.Text -split "`r?`n"|ForEach-Object{$_.Trim()}|Where-Object{$_})
            $ID=[string](($Transport.SelectedItem).Tag);$KillID=[string](($Kill.SelectedItem).Tag)
            $Body=@{name=[string]$Name.Text;transport=$ID;bridges=$Rows;kill_switch_policy=$KillID}
            [void](NewUnifiedTorImportBody $Body $Opened ([bool]$Update.IsChecked) $Support.Root)
            $Current=if($Update.IsChecked){Api '/api/nodes' -Timeout 5}else{$null}
            $Body=NewUnifiedTorImportBody $Body $Opened ([bool]$Update.IsChecked) $Support.Root $Current
            $R=Api '/api/tor-bridge/import' 'POST' $Body 25
            $Status.Text=if($Update.IsChecked){'Tor node updated. Its saved path and DNS choice are preserved. Reopen this dialog before making another edit.'}else{'Tor node saved and selected. Before connecting, choose its entry for Home AdGuard or choose Custom TCP, DoT, DoH or Rescue in DNS.'}
            $D.FindName('TorSave').IsEnabled=$false
            Log ('Tor bridge profile saved: '+[string]$R.profile.name);RefreshProduct
        }catch{$Status.Text='Tor node rejected: '+$_.Exception.Message}
    })
    &$Refresh;[void]$D.ShowDialog()
}
'@
    $ProductSource=$ProductSource.Replace($stateMarker,$functions+"`r`n"+$stateMarker)

    $eventMarker="(Control 'UnifiedNodesButton').Add_Click({OpenUnifiedDetail 1})"
    if(-not $ProductSource.Contains($eventMarker)){throw 'Windows Tor bridge UI: unified node event seam drifted.'}
    $ProductSource=$ProductSource.Replace($eventMarker,$eventMarker+"`r`n(Control 'UnifiedTorButton').Add_Click({ShowUnifiedTorBridgeBuilder})")

    foreach($marker in @('UnifiedTorButton','Tor bridges…','ShowUnifiedTorBridgeBuilder','/api/tor-bridge/capabilities','/api/tor-bridge/import','meek_lite','Snowflake','WebTunnel','Auto / Custom','short-lived volunteer WebRTC proxies','choose Custom TCP, DoT, DoH or Rescue in DNS')){if(-not$ProductSource.Contains($marker)){throw "Windows Tor bridge transform missing $marker"}}
    $ProductSource=Add-RouterVPNExternalNodeWindowsShell -ProductSource $ProductSource
    return $ProductSource
}
