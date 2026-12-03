param([string]$BaseUrl='http://127.0.0.1:8788',[switch]$SelfTest,[string]$ControllerPipe,[long]$ControllerParentHandle)
$ErrorActionPreference='Stop'
if(-not(Get-Command New-RouterVPNControllerClient -ErrorAction SilentlyContinue)){
    Import-Module (Join-Path $PSScriptRoot 'RouterVPN-Windows-ControllerTransport.psm1') -Global -ErrorAction Stop
}

$Handoff=@{}
foreach($Name in @('ControllerPipe','ControllerParentHandle')){if($PSBoundParameters.ContainsKey($Name)){$Handoff[$Name]=$PSBoundParameters[$Name]}}
$CapturedBase=Initialize-RouterVPNControllerTransport @Handoff
try{
if(-not$PSBoundParameters.ContainsKey('BaseUrl')){$BaseUrl=$CapturedBase}
$BaseUrl=$BaseUrl.TrimEnd('/')
if($BaseUrl-cne$CapturedBase){throw 'AI-Board-VPN requires the fixed local controller captured by this UI owner.'}
Assert-RouterVPNControllerBaseUrl $BaseUrl
Add-Type -AssemblyName PresentationFramework
Add-Type -AssemblyName PresentationCore
Add-Type -AssemblyName WindowsBase
[xml]$Xaml=@'
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation" xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml" Title="AI-Board-VPN" Height="800" Width="1180" MinHeight="680" MinWidth="980" WindowStartupLocation="CenterScreen" Background="#0B1020" Foreground="#F5F7FF">
<Grid Margin="18"><Grid.RowDefinitions><RowDefinition Height="Auto"/><RowDefinition Height="*"/><RowDefinition Height="Auto"/></Grid.RowDefinitions>
<Grid Grid.Row="0" Margin="4,0,4,14"><Grid.ColumnDefinitions><ColumnDefinition Width="*"/><ColumnDefinition Width="Auto"/></Grid.ColumnDefinitions><StackPanel><TextBlock Text="AI-Board-VPN" FontSize="30" FontWeight="Bold"/><TextBlock Name="HeaderDetail" Text="Native Windows product app" Foreground="#93A4C7"/></StackPanel><Border Grid.Column="1" Background="#152038" CornerRadius="16" Padding="16,8"><StackPanel Orientation="Horizontal"><Ellipse Name="StateDot" Width="10" Height="10" Fill="#6B7280" Margin="0,0,8,0"/><TextBlock Name="StateText" Text="Checking..." FontWeight="SemiBold"/></StackPanel></Border></Grid>
<TabControl Grid.Row="1" Background="#0F172A" BorderBrush="#263452" Foreground="#E8ECF8">
<TabItem Header="Home / Connect"><ScrollViewer><StackPanel Margin="12"><GroupBox Header="Connection" Margin="8" Padding="10"><StackPanel><TextBlock Text="Router"/><ComboBox Name="RouterCombo" DisplayMemberPath="name" SelectedValuePath="id" Margin="4"/><TextBlock Text="Mode" Margin="0,8,0,0"/><ComboBox Name="ModeCombo" DisplayMemberPath="name" SelectedValuePath="id" Margin="4"/><TextBlock Text="Tunnel base" Margin="0,8,0,0"/><ComboBox Name="BaseCombo" Margin="4"><ComboBoxItem Content="Auto" Tag="auto"/><ComboBoxItem Content="WireGuard" Tag="wg"/><ComboBoxItem Content="AmneziaWG" Tag="awg"/></ComboBox><WrapPanel Margin="0,12,0,0"><Button Name="AutoButton" Content="AUTO Connect" Margin="4" Padding="13,8"/><Button Name="ConnectButton" Content="Connect Selected" Margin="4" Padding="13,8"/><Button Name="DisconnectButton" Content="Disconnect" Margin="4" Padding="13,8"/><Button Name="RefreshButton" Content="Refresh" Margin="4" Padding="13,8"/></WrapPanel><TextBlock Name="ConnectionDetail" TextWrapping="Wrap" Margin="4,12,4,0" Foreground="#A8B6D5"/></StackPanel></GroupBox><GroupBox Header="Connection proof" Margin="8" Padding="10"><StackPanel><TextBlock Name="ProofText" Text="Connected requires exact selected-router private path proof." TextWrapping="Wrap"/><TextBlock Name="LastErrorText" Foreground="#FF9CA8" TextWrapping="Wrap"/></StackPanel></GroupBox></StackPanel></ScrollViewer></TabItem>
<TabItem Header="Nodes / Map"><Grid Margin="14"><Grid.RowDefinitions><RowDefinition Height="240"/><RowDefinition Height="Auto"/><RowDefinition Height="*"/><RowDefinition Height="Auto"/></Grid.RowDefinitions><Border Background="#0E182B" BorderBrush="#33415F" BorderThickness="1" CornerRadius="10"><Canvas Name="MapCanvas" ClipToBounds="True"/></Border><WrapPanel Grid.Row="1" Margin="0,8,0,0"><TextBlock Text="Order:" VerticalAlignment="Center" Margin="4"/><Button Name="SortCurrentButton" Content="Current / recent" Margin="4"/><Button Name="SortRecentButton" Content="Last used" Margin="4"/><Button Name="SortUsageButton" Content="Most used" Margin="4"/><Button Name="SortLatencyButton" Content="Lowest latency" Margin="4"/><Button Name="SortNameButton" Content="Name" Margin="4"/><Button Name="SelectLowestLatencyButton" Content="Select lowest measured" Margin="4"/></WrapPanel><DataGrid Grid.Row="2" Name="NodesGrid" AutoGenerateColumns="False" IsReadOnly="True" Margin="0,10,0,0"><DataGrid.Columns><DataGridTextColumn Header="Name" Binding="{Binding name}" Width="2*"/><DataGridTextColumn Header="Location" Binding="{Binding location}" Width="*"/><DataGridTextColumn Header="Endpoint" Binding="{Binding endpoint}" Width="2*"/><DataGridTextColumn Header="Median ms" Binding="{Binding latency_median_ms}" Width="*"/><DataGridTextColumn Header="Last used" Binding="{Binding last_used_at}" Width="2*"/></DataGrid.Columns></DataGrid><WrapPanel Grid.Row="3"><Button Name="PairNodeButton" Content="Pair home node" Margin="4"/><Button Name="ImportNodeButton" Content="Import node JSON" Margin="4"/><Button Name="ExternalDirectButton" Content="Connect external direct" Margin="4"/><Button Name="ExternalViaEntryButton" Content="External via Advanced entry" Margin="4"/><Button Name="SelectNodeButton" Content="Select highlighted node" Margin="4"/><Button Name="DeleteNodeButton" Content="Remove highlighted node" Margin="4"/><Button Name="LatencyButton" Content="Run 50-sample latency" Margin="4"/></WrapPanel></Grid></TabItem>
<TabItem Header="Modes"><Grid Margin="14"><DataGrid Name="ModesGrid" AutoGenerateColumns="False" IsReadOnly="True" HorizontalScrollBarVisibility="Auto"><DataGrid.Columns><DataGridTextColumn Header="Mode" Binding="{Binding name}" Width="180"/><DataGridTextColumn Header="Layers" Binding="{Binding layers_text}" Width="260"/><DataGridTextColumn Header="Added ms" Binding="{Binding ping_text}" Width="120"/><DataGridTextColumn Header="Traffic" Binding="{Binding traffic_text}" Width="120"/><DataGridTextColumn Header="Speed loss" Binding="{Binding speed_text}" Width="120"/><DataGridCheckBoxColumn Header="Available" Binding="{Binding available}" Width="90"/><DataGridTextColumn Header="Ready bases" Binding="{Binding ready_bases_text}" Width="130"/><DataGridTextColumn Header="Exact reason" Binding="{Binding reason_text}" Width="320"/></DataGrid.Columns></DataGrid></Grid></TabItem>
<TabItem Header="DNS"><ScrollViewer><StackPanel Margin="18"><TextBlock Text="DNS" FontSize="20" FontWeight="Bold"/><TextBlock Text="Choose Home, Fastest, Custom UDP/TCP, DoT, DoH, DoH3 or Rescue. Common IPv4/IPv6 presets only fill fields. Disconnect before saving; reconnect and session DNS proof remain authoritative." TextWrapping="Wrap" Foreground="#A8B6D5" Margin="0,4,0,10"/><Grid><Grid.ColumnDefinitions><ColumnDefinition Width="170"/><ColumnDefinition Width="*"/></Grid.ColumnDefinitions><Grid.RowDefinitions><RowDefinition/><RowDefinition/><RowDefinition/><RowDefinition/><RowDefinition/><RowDefinition/><RowDefinition/></Grid.RowDefinitions><TextBlock Text="DNS mode" Grid.Row="0" Margin="4"/><ComboBox Name="DnsModeCombo" Grid.Row="0" Grid.Column="1" Margin="4"><ComboBoxItem Content="Home AdGuard" Tag="home"/><ComboBoxItem Content="Fastest measured" Tag="fastest"/><ComboBoxItem Content="Custom UDP/TCP" Tag="custom"/><ComboBoxItem Content="DNS-over-TLS" Tag="dot"/><ComboBoxItem Content="DNS-over-HTTPS" Tag="doh"/><ComboBoxItem Content="DNS-over-HTTP/3" Tag="doh3"/><ComboBoxItem Content="DNS Rescue" Tag="rescue"/></ComboBox><TextBlock Text="Home / Custom transport" Grid.Row="1" Margin="4"/><ComboBox Name="DnsProtocolCombo" Grid.Row="1" Grid.Column="1" Margin="4"><ComboBoxItem Content="UDP" Tag="udp"/><ComboBoxItem Content="TCP" Tag="tcp"/><ComboBoxItem Content="TLS" Tag="tls"/><ComboBoxItem Content="HTTPS" Tag="https"/><ComboBoxItem Content="HTTP/3" Tag="h3"/></ComboBox><TextBlock Text="Common resolver" Grid.Row="2" Margin="4"/><ComboBox Name="DnsPresetCombo" Grid.Row="2" Grid.Column="1" Margin="4"><ComboBoxItem Content="Manual/current" Tag="manual"/><ComboBoxItem Content="Cloudflare IPv4 — 1.1.1.1" Tag="cf4"/><ComboBoxItem Content="Cloudflare IPv4 secondary — 1.0.0.1" Tag="cf4b"/><ComboBoxItem Content="Cloudflare IPv6 — 2606:4700:4700::1111" Tag="cf6"/><ComboBoxItem Content="Cloudflare IPv6 secondary — 2606:4700:4700::1001" Tag="cf6b"/><ComboBoxItem Content="Google IPv4 — 8.8.8.8" Tag="g4"/><ComboBoxItem Content="Google IPv4 secondary — 8.8.4.4" Tag="g4b"/><ComboBoxItem Content="Google IPv6 — 2001:4860:4860::8888" Tag="g6"/><ComboBoxItem Content="Google IPv6 secondary — 2001:4860:4860::8844" Tag="g6b"/><ComboBoxItem Content="Quad9 IPv4 — 9.9.9.9" Tag="q4"/><ComboBoxItem Content="Quad9 IPv4 secondary — 149.112.112.112" Tag="q4b"/><ComboBoxItem Content="Quad9 IPv6 — 2620:fe::fe" Tag="q6"/><ComboBoxItem Content="Quad9 IPv6 secondary — 2620:fe::9" Tag="q6b"/></ComboBox><TextBlock Text="Host / IP" Grid.Row="3" Margin="4"/><TextBox Name="DnsHostBox" Grid.Row="3" Grid.Column="1" Margin="4"/><TextBlock Text="Port" Grid.Row="4" Margin="4"/><TextBox Name="DnsPortBox" Grid.Row="4" Grid.Column="1" Margin="4"/><TextBlock Text="TLS server name" Grid.Row="5" Margin="4"/><TextBox Name="DnsServerBox" Grid.Row="5" Grid.Column="1" Margin="4"/><TextBlock Text="HTTPS path" Grid.Row="6" Margin="4"/><TextBox Name="DnsPathBox" Grid.Row="6" Grid.Column="1" Margin="4"/></Grid><WrapPanel Margin="0,10,0,4"><Button Name="DnsSaveButton" Content="Save DNS policy" Margin="4" Padding="12,7"/><Button Name="DnsButton" Content="Retest DNS on selected path" Margin="4" Padding="12,7"/><Button Name="DnsRefreshButton" Content="Refresh DNS" Margin="4" Padding="12,7"/></WrapPanel><TextBlock Name="DnsSummary" TextWrapping="Wrap" Margin="0,8,0,12"/><TextBlock Text="DNS samples describe the path that measured them. Saving policy is not proof; the next native connection must prove its selected resolver and route." TextWrapping="Wrap" Margin="0,8,0,0" Foreground="#A8B6D5"/></StackPanel></ScrollViewer></TabItem>
<TabItem Header="Advanced"><ScrollViewer><StackPanel Margin="18"><TextBlock Text="Advanced" FontSize="20" FontWeight="Bold"/><TextBlock Name="AdvancedSummary" TextWrapping="Wrap" Margin="0,8,0,12"/><WrapPanel Margin="0,0,0,10"><Button Name="MtuRetestButton" Content="Retest MTU" Margin="4" Padding="13,8"/><TextBlock Text="Connected single AI-Board-VPN node + Auto MTU only. Uses bounded private-node loss/RTT/throughput tests and network/path-specific caching; it does not claim MTU caused an earlier cellular regression." TextWrapping="Wrap" Width="760" Margin="8,4,0,0" Foreground="#A8B6D5"/></WrapPanel><GroupBox Header="Real multihop" Padding="10"><StackPanel><TextBlock Text="Imported entry to paired Router final: select the final as the main node, choose Local and the original entry protocol (or Use saved entry mode). Compatible imported WireGuard, AmneziaWG, single-remote TCP/UDP OpenVPN, SOCKS5, SS2022, Hysteria2 and HTTP(S) CONNECT paths retain the final DNS and identity. Unsupported graphs remain unavailable." TextWrapping="Wrap"/><TextBlock Text="Entry node" Margin="0,10,0,0"/><ComboBox Name="MultihopEntryCombo" DisplayMemberPath="name" SelectedValuePath="id" Margin="4"/><TextBlock Text="Entry mode" Margin="0,8,0,0"/><ComboBox Name="MultihopEntryModeCombo"><ComboBoxItem Content="Use saved entry mode / base" Tag=""/><ComboBoxItem Content="WireGuard" Tag="wg"/><ComboBoxItem Content="AWG Fast" Tag="awg2-fast"/><ComboBoxItem Content="AWG Strong" Tag="awg2-strong"/><ComboBoxItem Content="WG + PQ" Tag="wg-pq"/><ComboBoxItem Content="AWG + PQ" Tag="awg2-pq"/><ComboBoxItem Content="Shadowsocks" Tag="shadowsocks"/><ComboBoxItem Content="Hysteria2" Tag="hysteria2"/><ComboBoxItem Content="REALITY Vision" Tag="reality-vision"/><ComboBoxItem Content="PQ REALITY Vision" Tag="reality-pq-vision"/><ComboBoxItem Content="REALITY XHTTP" Tag="reality-xhttp"/><ComboBoxItem Content="Naive H2" Tag="naive-h2"/><ComboBoxItem Content="Naive H3" Tag="naive-h3"/><ComboBoxItem Content="SS/V2Ray" Tag="ss-v2ray"/><ComboBoxItem Content="Split" Tag="split"/><ComboBoxItem Content="MAX TCP/UDP" Tag="max"/><ComboBoxItem Content="MAX TLS / WG + PQ" Tag="max-tls-wg"/><ComboBoxItem Content="MAX TLS / AWG + PQ" Tag="max-tls-awg"/><ComboBoxItem Content="MAX QUIC / WG + PQ" Tag="max-quic-wg"/><ComboBoxItem Content="MAX QUIC / AWG + PQ" Tag="max-quic-awg"/><ComboBoxItem Content="Imported WireGuard - Local only" Tag="wireguard"/><ComboBoxItem Content="Imported AmneziaWG - Local only" Tag="amneziawg"/><ComboBoxItem Content="Imported SOCKS5 - Local only" Tag="socks5"/><ComboBoxItem Content="Imported HTTP CONNECT - Local only" Tag="http-connect"/><ComboBoxItem Content="Imported HTTPS CONNECT - Local only" Tag="https-connect"/><ComboBoxItem Content="Imported OpenVPN - Local only" Tag="openvpn"/></ComboBox><TextBlock Text="Exit node" Margin="0,8,0,0"/><ComboBox Name="MultihopExitCombo" DisplayMemberPath="name" SelectedValuePath="id" Margin="4"/><TextBlock Text="Exit transport" Margin="0,8,0,0"/><ComboBox Name="MultihopExitModeCombo" Margin="4"><ComboBoxItem Content="Shadowsocks" Tag="shadowsocks"/><ComboBoxItem Content="Hysteria2" Tag="hysteria2"/></ComboBox><WrapPanel Margin="0,10,0,0"><Button Name="MultihopConnectButton" Content="Connect real multihop" Margin="4" Padding="13,8"/><Button Name="MultihopRefreshButton" Content="Refresh multihop" Margin="4" Padding="13,8"/></WrapPanel><TextBlock Name="MultihopSummary" TextWrapping="Wrap" Margin="4,10,4,0" Foreground="#A8B6D5"/></StackPanel></GroupBox></StackPanel></ScrollViewer></TabItem>
<TabItem Header="Forwarding"><StackPanel Margin="18"><TextBlock Text="Forwarding" FontSize="20" FontWeight="Bold"/><TextBlock Text="Incoming forwarding is managed by the authenticated private Setup Center/router-agent surface. This client never exposes an admin token or fakes DNAT in proxy-only modes." TextWrapping="Wrap" Margin="0,8,0,0"/></StackPanel></TabItem>
<TabItem Header="Settings"><StackPanel Margin="18"><TextBlock Text="Settings" FontSize="20" FontWeight="Bold"/><TextBlock Name="SettingsSummary" TextWrapping="Wrap" Margin="0,8,0,12"/><Button Name="SettingsRefreshButton" Content="Refresh local state" HorizontalAlignment="Left"/></StackPanel></TabItem>
<TabItem Header="Help"><StackPanel Margin="18"><TextBlock Text="Help" FontSize="20" FontWeight="Bold"/><TextBlock Text="Install once, securely pair/import AI-Board-VPN or validated external node data separately, choose node/mode/DNS, connect, then prove the selected node, public exit and DNS. External protocol credentials stay in the controller private store and never appear in this UI." TextWrapping="Wrap" Margin="0,8,0,12"/><Button Name="TutorialButton" Content="Run full native onboarding again" HorizontalAlignment="Left"/></StackPanel></TabItem>
<TabItem Header="Diagnostics"><StackPanel Margin="18"><TextBlock Text="Typed connection progress and proof" FontSize="20" FontWeight="Bold"/><WrapPanel><Button Name="PublicIpButton" Content="Prove public VPN exit" Margin="4"/><Button Name="EmergencyButton" Content="Emergency stop" Margin="4"/></WrapPanel><TextBox Name="DiagnosticsBox" Height="380" IsReadOnly="True" TextWrapping="Wrap" VerticalScrollBarVisibility="Auto"/></StackPanel></TabItem>
</TabControl><TextBlock Grid.Row="2" Margin="4,12,4,0" Foreground="#7E90B6" Text="Native WPF; fixed local controller 127.0.0.1:8788; no browser or embedded web surface."/></Grid></Window>
'@
$Reader=New-Object System.Xml.XmlNodeReader $Xaml
$Window=[Windows.Markup.XamlReader]::Load($Reader)
function Control([string]$Name){return $Window.FindName($Name)}
if($SelfTest-and$env:ROUTERVPN_CONNECTION_SELF_TEST-cne'1'){
 foreach($Name in @('StateText','RouterCombo','ModeCombo','MapCanvas','NodesGrid','ModesGrid','DnsSummary','DnsModeCombo','DnsProtocolCombo','DnsPresetCombo','DnsHostBox','DnsPortBox','DnsServerBox','DnsPathBox','DnsSaveButton','DnsRefreshButton','AdvancedSummary','MtuRetestButton','MultihopEntryCombo','MultihopExitCombo','MultihopExitModeCombo','MultihopConnectButton','MultihopSummary','DiagnosticsBox','TutorialButton','PairNodeButton','ImportNodeButton','ExternalDirectButton','ExternalViaEntryButton','DeleteNodeButton','SortCurrentButton','SortRecentButton','SortUsageButton','SortLatencyButton','SortNameButton','SelectLowestLatencyButton')){if(-not(Control $Name)){throw "Windows product self-test missing $Name"}}
 $Source=Get-Content -LiteralPath $MyInvocation.MyCommand.Path -Raw
 if(Control 'UnifiedShell'){
  $Primary=@('UnifiedConnectButton','UnifiedKillSwitch','UnifiedForwardButton','UnifiedMultihop','UnifiedSettingsButton','UnifiedModeCombo','UnifiedDnsCombo')
  try{
   $Window.Show()
   # Expand the original options control before checking its reachable children.
   $Window.UpdateLayout()
   $Options=Control 'UnifiedControlsExpander'
   if($Options -isnot [Windows.Controls.Expander] -or -not $Options.IsVisible -or -not $Options.IsEnabled -or $Options.IsExpanded){throw 'Windows layout collapsed connection options unavailable'}
   $OptionsPeer=[Windows.Automation.Peers.UIElementAutomationPeer]::CreatePeerForElement($Options)
   if($null -eq $OptionsPeer -or -not [Object]::ReferenceEquals($OptionsPeer.Owner,$Options)){throw 'Windows layout connection options owner unavailable'}
   $OptionsProvider=$OptionsPeer.GetPattern([Windows.Automation.Peers.PatternInterface]::ExpandCollapse)
   if($OptionsProvider -isnot [Windows.Automation.Provider.IExpandCollapseProvider] -or -not [Object]::ReferenceEquals($OptionsProvider,$OptionsPeer)){throw 'Windows layout connection options action unavailable'}
   # WPF implements this public provider method explicitly.
   $ExpandMethod=[Windows.Automation.Provider.IExpandCollapseProvider].GetMethod('Expand')
   [void]$ExpandMethod.Invoke($OptionsProvider,[object[]]@())
   $Window.UpdateLayout()
   if(-not $Options.IsExpanded){throw 'Windows layout connection options did not expand'}
   foreach($Size in @(@(640,480),@(1040,720))){
    $Window.Width=$Size[0];$Window.Height=$Size[1];$Window.UpdateLayout()
    foreach($Name in $Primary){
     $Item=Control $Name
     if($null-eq$Item-or-not$Item.IsVisible){throw "Windows layout missing visible $Name"}
     $Item.BringIntoView();$Window.UpdateLayout()
     $Window.Dispatcher.Invoke([Action]{},[Windows.Threading.DispatcherPriority]::Render)
     if($Name-ceq'UnifiedKillSwitch'){Write-Host "Windows native kill-switch layout: $($Size[0])x$($Size[1]); width=$($Item.ActualWidth); height=$($Item.ActualHeight); visible=$($Item.IsVisible)"}
     if($Item.ActualWidth-lt20-or$Item.ActualHeight-lt16){throw "Windows layout has an unusable $Name"}
     $Ancestor=[Windows.Media.VisualTreeHelper]::GetParent($Item)
     while($null-ne$Ancestor-and$Ancestor-isnot[Windows.Controls.ScrollContentPresenter]){$Ancestor=[Windows.Media.VisualTreeHelper]::GetParent($Ancestor)}
     if($null-eq$Ancestor){throw "Windows layout lost the scrollable controls for $Name"}
     $Bounds=$Item.TransformToAncestor($Ancestor).TransformBounds([Windows.Rect]::new(0,0,$Item.ActualWidth,$Item.ActualHeight))
     if($Bounds.Left-lt-1-or$Bounds.Top-lt-1-or$Bounds.Right-gt($Ancestor.ActualWidth+1)-or$Bounds.Bottom-gt($Ancestor.ActualHeight+1)){throw "Windows layout clips $Name at $($Size[0])x$($Size[1])"}
    }
    Write-Host "Windows native layout: $($Size[0])x$($Size[1]), $($Primary.Count) primary controls reachable"
    if($env:ROUTERVPN_CAPTURE_SELF_TEST_LAYOUT -ceq '1'){
     $Bitmap=[Windows.Media.Imaging.RenderTargetBitmap]::new([int]$Window.ActualWidth,[int]$Window.ActualHeight,96,96,[Windows.Media.PixelFormats]::Pbgra32);$Bitmap.Render($Window)
     $Encoder=[Windows.Media.Imaging.PngBitmapEncoder]::new();$Encoder.Frames.Add([Windows.Media.Imaging.BitmapFrame]::Create($Bitmap))
     $Image=[IO.File]::Open("windows-$($Size[0])x$($Size[1]).png",[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
     try{$Encoder.Save($Image)}finally{$Image.Dispose()}
    }
   }
  }finally{$Window.Close()}
 }
 Write-Host 'AI-Board-VPN Windows product self-test: OK'
 exit 0
}
$StateText=Control 'StateText';$StateDot=Control 'StateDot';$HeaderDetail=Control 'HeaderDetail';$RouterCombo=Control 'RouterCombo';$ModeCombo=Control 'ModeCombo';$BaseCombo=Control 'BaseCombo';$ConnectionDetail=Control 'ConnectionDetail';$ProofText=Control 'ProofText';$LastErrorText=Control 'LastErrorText';$NodesGrid=Control 'NodesGrid';$MapCanvas=Control 'MapCanvas';$ModesGrid=Control 'ModesGrid';$DnsSummary=Control 'DnsSummary';$DnsModeCombo=Control 'DnsModeCombo';$DnsProtocolCombo=Control 'DnsProtocolCombo';$DnsPresetCombo=Control 'DnsPresetCombo';$DnsHostBox=Control 'DnsHostBox';$DnsPortBox=Control 'DnsPortBox';$DnsServerBox=Control 'DnsServerBox';$DnsPathBox=Control 'DnsPathBox';$DnsSaveButton=Control 'DnsSaveButton';$DnsButton=Control 'DnsButton';$DnsRefreshButton=Control 'DnsRefreshButton';$AdvancedSummary=Control 'AdvancedSummary';$SettingsSummary=Control 'SettingsSummary';$DiagnosticsBox=Control 'DiagnosticsBox';$MultihopEntryCombo=Control 'MultihopEntryCombo';$MultihopEntryModeCombo=Control 'MultihopEntryModeCombo';$MultihopExitCombo=Control 'MultihopExitCombo';$MultihopExitModeCombo=Control 'MultihopExitModeCombo';$MultihopSummary=Control 'MultihopSummary'
$script:EventSeq=[uint64]0;$script:Busy=$false;$script:NodeSort='current';$script:DnsPolicySummary='Saved DNS policy not loaded yet.'
function Api{param([string]$Path,[string]$Method='GET',$Body=$null,[int]$Timeout=45);Assert-RouterVPNProfileAdmission $PSScriptRoot $Path $Method;$Uri="$BaseUrl$Path";if($Method-eq'GET'){return Invoke-RouterVPNControllerRequest -Uri $Uri -Method Get -TimeoutSec $Timeout};$Json=if($null-eq$Body){'{}'}else{$Body|ConvertTo-Json -Depth 12 -Compress};return Invoke-RouterVPNControllerRequest -Uri $Uri -Method $Method -ContentType 'application/json' -Body $Json -TimeoutSec $Timeout}
function ApiRaw{param([string]$Path,[byte[]]$Bytes,[int]$Timeout=45);return Invoke-RouterVPNControllerRequest -Uri "$BaseUrl$Path" -Method Post -ContentType 'application/json' -Body $Bytes -TimeoutSec $Timeout}
function Log([string]$Text){$DiagnosticsBox.AppendText("[$(Get-Date -Format 'HH:mm:ss')] $Text`r`n");$DiagnosticsBox.ScrollToEnd()}
function BaseChoice{$Item=$BaseCombo.SelectedItem;if($Item-and$Item.Tag){return [string]$Item.Tag};return 'auto'}
function MultihopEntryModeChoice{$Item=$MultihopEntryModeCombo.SelectedItem;if($null-ne$Item-and([string]$Item.Tag)-cin@('','wg','awg2-fast','awg2-strong','wg-pq','awg2-pq','shadowsocks','hysteria2','reality-vision','reality-pq-vision','reality-xhttp','naive-h2','naive-h3','ss-v2ray','split','max','max-tls-wg','max-tls-awg','max-quic-wg','max-quic-awg','wireguard','amneziawg','socks5','http-connect','https-connect','openvpn')){return [string]$Item.Tag};throw 'Select a supported entry mode.'}
function MultihopExitModeChoice{$Item=$MultihopExitModeCombo.SelectedItem;if($Item-and([string]$Item.Tag)-cin@('shadowsocks','hysteria2','reality-vision','reality-pq-vision','reality-xhttp','naive-h2','naive-h3','wg','awg2-fast','awg2-strong','ss-v2ray','split','max','wg-pq','awg2-pq','max-tls-wg','max-tls-awg','max-quic-wg','max-quic-awg')){return [string]$Item.Tag};throw 'Select a supported exit transport.'}
function ComboTag($Combo,[string]$Fallback){$Item=$Combo.SelectedItem;if($Item-and$Item.Tag){return [string]$Item.Tag};return $Fallback}
function SetComboTag($Combo,[string]$Tag){for($i=0;$i-lt$Combo.Items.Count;$i++){if([string]$Combo.Items[$i].Tag-eq$Tag){$Combo.SelectedIndex=$i;return}}}
function SelectedNode{if(-not$NodesGrid.SelectedItem){throw 'Highlight a node first.'};return $NodesGrid.SelectedItem}
function AddLine($x1,$y1,$x2,$y2,[string]$Color){$Line=New-Object Windows.Shapes.Line;$Line.X1=$x1;$Line.Y1=$y1;$Line.X2=$x2;$Line.Y2=$y2;$Line.Stroke=$Color;$Line.StrokeThickness=1;[void]$MapCanvas.Children.Add($Line)}
function DrawMap($Profiles,[string]$Selected){$MapCanvas.Children.Clear();$Width=[Math]::Max(640,[double]$MapCanvas.ActualWidth);$Height=[Math]::Max(200,[double]$MapCanvas.ActualHeight);foreach($Lon in @(-120,-60,0,60,120)){$X=($Lon+180)/360*$Width;AddLine $X 0 $X $Height '#2D3D57'};foreach($Lat in @(-60,-30,0,30,60)){$Y=(90-$Lat)/180*$Height;AddLine 0 $Y $Width $Y '#2D3D57'};$Count=0;foreach($Profile in @($Profiles)){try{$Lat=[Convert]::ToDouble($Profile.latitude,[Globalization.CultureInfo]::InvariantCulture);$Lon=[Convert]::ToDouble($Profile.longitude,[Globalization.CultureInfo]::InvariantCulture)}catch{continue};if($Lat-lt-90-or$Lat-gt90-or$Lon-lt-180-or$Lon-gt180-or($Lat-eq0-and$Lon-eq0)){continue};$X=($Lon+180)/360*$Width;$Y=(90-$Lat)/180*$Height;$Dot=New-Object Windows.Shapes.Ellipse;$Dot.Width=if([string]$Profile.id-eq$Selected){16}else{12};$Dot.Height=$Dot.Width;$Dot.Fill=if([string]$Profile.id-eq$Selected){'#7B68FF'}else{'#62D5FF'};[Windows.Controls.Canvas]::SetLeft($Dot,$X-$Dot.Width/2);[Windows.Controls.Canvas]::SetTop($Dot,$Y-$Dot.Height/2);$Dot.ToolTip="$($Profile.name) latitude=$Lat longitude=$Lon";[void]$MapCanvas.Children.Add($Dot);$Count++};if($Count-eq0){$Empty=New-Object Windows.Controls.TextBlock;$Empty.Text='No real node coordinates in linked profiles';$Empty.Foreground='#AEBBD5';[Windows.Controls.Canvas]::SetLeft($Empty,20);[Windows.Controls.Canvas]::SetTop($Empty,20);[void]$MapCanvas.Children.Add($Empty)}}
function SessionEvents{try{$Timeline=Api ("/api/session/events?after="+$script:EventSeq) -Timeout 3;foreach($Event in @($Timeline.events)){$Seq=[uint64]$Event.seq;if($Seq-le$script:EventSeq){continue};$Parts=@([string]$Event.phase);if($Event.runtime_mode){$Parts+=("runtime="+$Event.runtime_mode)};if($Event.base){$Parts+=("base="+$Event.base)};if($Event.message){$Parts+=$Event.message};Log ("Session #$Seq $($Event.type): $($Parts-join' | ')");$script:EventSeq=$Seq};if([uint64]$Timeline.last_event_seq-gt$script:EventSeq){$script:EventSeq=[uint64]$Timeline.last_event_seq}}catch{}}
function RefreshMultihop{try{$MH=Api '/api/multihop/status' -Timeout 5;$Nodes=@($MH.nodes);$EntrySelected=[string]$MultihopEntryCombo.SelectedValue;$ExitSelected=[string]$MultihopExitCombo.SelectedValue;$MultihopEntryCombo.ItemsSource=$Nodes;$MultihopExitCombo.ItemsSource=$Nodes;if(-not$EntrySelected-and$MH.entry_id){$EntrySelected=[string]$MH.entry_id};if(-not$ExitSelected-and$MH.exit_id){$ExitSelected=[string]$MH.exit_id};if($EntrySelected){$MultihopEntryCombo.SelectedValue=$EntrySelected};if($ExitSelected){$MultihopExitCombo.SelectedValue=$ExitSelected};$MultihopSummary.Text="Supported=$($MH.platform_supported) Connected=$($MH.connected) Actual exit=$($MH.actual_exit_id) Runtime=$($MH.runtime_exit_mode) Entry bases=$(@($MH.supported_entry_bases)-join',') Exit modes=$(@($MH.supported_exit_modes)-join',')"}catch{$MultihopSummary.Text="Multihop status unavailable: $($_.Exception.Message)"}}
function New-RouterVPNDNSPolicyPayload {
 param($Captured,[string]$DisplayedProfileID,[hashtable]$Fields)
 if($null -eq $Captured -or [string]::IsNullOrEmpty($DisplayedProfileID) -or [string]$Captured.profile_id -cne $DisplayedProfileID -or [string]::IsNullOrEmpty([string]$Captured.profile_token)){throw 'The selected node changed or DNS settings are not loaded. Refresh DNS before saving.'}
 $Body=@{profile_id=[string]$Captured.profile_id;profile_token=[string]$Captured.profile_token}
 foreach($Key in @('mode','protocol','host','port','server_name','path')){if($Fields.ContainsKey($Key)){$Body[$Key]=$Fields[$Key]}}
 return $Body
}
function RefreshDnsPolicy{
 $script:DnsPolicyCapture=$null
 try{
  $ExpectedProfileID=[string]$RouterCombo.SelectedValue
  if([string]::IsNullOrEmpty($ExpectedProfileID)){throw 'Select a node to load DNS settings.'}
  $Policy=Api '/api/dns/policy' -Timeout 5
  [void](New-RouterVPNDNSPolicyPayload -Captured $Policy -DisplayedProfileID $ExpectedProfileID -Fields @{mode=[string]$Policy.mode})
  if([string]$RouterCombo.SelectedValue -cne $ExpectedProfileID){throw 'The displayed node changed while DNS settings loaded.'}
  SetComboTag $DnsModeCombo ([string]$Policy.mode);SetComboTag $DnsProtocolCombo ([string]$Policy.protocol)
  $DnsPresetCombo.SelectedIndex=0;$DnsHostBox.Text=[string]$Policy.host;$DnsPortBox.Text=[string]$Policy.port;$DnsServerBox.Text=[string]$Policy.server_name;$DnsPathBox.Text=[string]$Policy.path
  $Lines=@("Node: $($Policy.profile_id)","Saved policy: $($Policy.mode) $($Policy.protocol) $($Policy.host):$($Policy.port)")
  if($Policy.fastest_dns_host){$Lines+=("Fastest measured: $($Policy.fastest_dns_name) • $([Math]::Round([double]$Policy.fastest_dns_latency_ms,2)) ms • $($Policy.fastest_dns_host)")}
  foreach($R in @($Policy.results|Sort-Object @{Expression={if($_.working){0}else{1}}},@{Expression={[double]$_.latency_ms}})){$Lines+=(if($R.working){"$($R.name) • $($R.address) • $([Math]::Round([double]$R.latency_ms,2)) ms"}else{"$($R.name) • $($R.address) • failed"})}
  $Lines+=[string]$Policy.note;$script:DnsPolicySummary=$Lines-join"`r`n";$script:DnsPolicyCapture=$Policy
 }catch{
  $DnsHostBox.Text='';$DnsPortBox.Text='';$DnsServerBox.Text='';$DnsPathBox.Text='';$DnsSaveButton.IsEnabled=$false
  $script:DnsPolicySummary="DNS policy unavailable: $($_.Exception.Message)"
 }
}

function DecorateModes($Modes){foreach($Mode in @($Modes)){$LayerSet=New-Object 'System.Collections.Generic.HashSet[string]';foreach($VariantProperty in @($Mode.variants.PSObject.Properties)){if($VariantProperty.Value-and$VariantProperty.Value.mode){foreach($Layer in @((UnifiedMultihopValue $VariantProperty.Value.mode 'layers'))){if($Layer){[void]$LayerSet.Add([string]$Layer)}}}};$Layers=@($LayerSet|Sort-Object)-join' • ';if(-not$Layers){$Layers='—'};$Mode|Add-Member -NotePropertyName layers_text -NotePropertyValue $Layers -Force;$Mode|Add-Member -NotePropertyName ping_text -NotePropertyValue ("{0:N1}–{1:N1} ms"-f [double]$Mode.ping_min_ms,[double]$Mode.ping_max_ms) -Force;$Mode|Add-Member -NotePropertyName traffic_text -NotePropertyValue ("+{0:N1}–{1:N1}%"-f [double]$Mode.traffic_min_pct,[double]$Mode.traffic_max_pct) -Force;$Mode|Add-Member -NotePropertyName speed_text -NotePropertyValue ("{0:N1}–{1:N1}%"-f [double]$Mode.speed_loss_min_pct,[double]$Mode.speed_loss_max_pct) -Force;$Mode|Add-Member -NotePropertyName ready_bases_text -NotePropertyValue ((@((UnifiedMultihopValue $Mode 'ready_bases'))-join', ').ToUpperInvariant()) -Force;$Reason=[string](UnifiedMultihopValue $Mode 'reason');if(-not$Reason){$Reason=if($Mode.available){'Selected variant is runnable; final Connected still requires exact selected-path proof.'}else{'No runnable variant.'}};$Mode|Add-Member -NotePropertyName reason_text -NotePropertyValue $Reason -Force};return $Modes}
function RefreshProduct{if($script:Busy){return};$script:Busy=$true;try{$Status=Api '/api/status' -Timeout 3;$Connected=[bool]$Status.connected;$StateText.Text=if($Connected){'Connected'}elseif($Status.phase){$Status.phase}else{'Off'};$StateDot.Fill=if($Connected){'#35D07F'}elseif($Status.phase-eq'failed'){'#FF5D6C'}else{'#6B7280'};$Runtime=if($Status.runtime_mode){$Status.runtime_mode}else{$Status.mode};$ConnectionDetail.Text="Phase: $($Status.phase) Logical: $($Status.logical_mode) Runtime: $Runtime Base: $($Status.base) Router: $($Status.router_id)";$LastErrorText.Text=[string]$Status.last_error;if($Connected){$ProofText.Text='Connected - selected-router private path proof passed.'};$DnsSaveButton.IsEnabled=-not$Connected;$DnsButton.IsEnabled=$Connected;$Store=Api ("/api/nodes?sort="+$script:NodeSort) -Timeout 3;$Profiles=@($Store.profiles);$OldNode=[string]$NodesGrid.SelectedValue;$RouterCombo.ItemsSource=$Profiles;$NodesGrid.ItemsSource=$Profiles;$RouterCombo.Tag=$Store|ConvertTo-Json -Depth 32|ConvertFrom-Json;$NodesGrid.Tag=$Store|ConvertTo-Json -Depth 32|ConvertFrom-Json;if($Store.selected_id){$RouterCombo.SelectedValue=[string]$Store.selected_id};if($OldNode){$NodesGrid.SelectedValue=$OldNode};DrawMap $Profiles ([string]$Store.selected_id);$Selected=@($Profiles|Where-Object{[string]$_.id-eq[string]$Store.selected_id}|Select-Object -First 1);if($Selected.Count){$Profile=$Selected[0];$Success=if($Profile.effective_mtu_success_ratio){[double]$Profile.effective_mtu_success_ratio*100}else{0};$Perf=if($Profile.effective_mtu_mbps){" Retest=$([Math]::Round([double]$Profile.effective_mtu_mbps,1))Mbps/$([Math]::Round([double]$Profile.effective_mtu_median_rtt_ms,2))ms/$([Math]::Round($Success,1))% success"}else{''};$AdvancedSummary.Text="LAN=$($Profile.home_lan_access) Kill switch=$($Profile.kill_switch_policy) MTU policy=$($Profile.mtu_policy) Effective MTU=$($Profile.effective_mtu) source=$($Profile.effective_mtu_source)$Perf tested=$($Profile.effective_mtu_tested_at) Multihop=$($Profile.multihop_enabled)";$SettingsSummary.Text="Node=$($Profile.name) Endpoint=$($Profile.endpoint) Location=$($Profile.location)"};$Session=Api '/api/session' -Timeout 3;$Dns=$Session.dns_proof;$DnsSummary.Text="$script:DnsPolicySummary`r`n`r`nRuntime proof: mode=$($Dns.mode) resolver=$($Dns.host) status=$($Dns.status) latency=$($Dns.latency_ms)ms reason=$($Dns.reason)";$Modes=DecorateModes @(Api '/api/logical-modes' -Timeout 12);$ModesGrid.ItemsSource=$Modes;$ModeCombo.ItemsSource=@($Modes|Where-Object{$_.available});if(-not$ModeCombo.SelectedValue-and$ModeCombo.Items.Count-gt0){$ModeCombo.SelectedIndex=0};$HeaderDetail.Text="Native Windows product - $($Profiles.Count) linked node(s) - order $($script:NodeSort)";RefreshMultihop;SessionEvents}catch{$StateText.Text='Controller unavailable';$StateDot.Fill='#FF5D6C';$LastErrorText.Text=$_.Exception.Message}finally{$script:Busy=$false}}
function ShowPairNodeDialog{
 [xml]$DialogXaml=@'
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation" Title="Pair AI-Board-VPN node" Height="270" Width="470" WindowStartupLocation="CenterOwner" ResizeMode="NoResize"><StackPanel Margin="18"><TextBlock Text="Create a 6-digit one-time code in the authenticated private Setup Center." TextWrapping="Wrap" Margin="0,0,0,12"/><TextBlock Text="AI Board LAN IP / hostname"/><TextBox Name="PairHost" Text="" Margin="0,4,0,10"/><TextBlock Text="One-time pairing code"/><PasswordBox Name="PairCode" MaxLength="6" Margin="0,4,0,14"/><StackPanel Orientation="Horizontal" HorizontalAlignment="Right"><Button Name="Cancel" Content="Cancel" MinWidth="90" Margin="4"/><Button Name="OK" Content="Pair" MinWidth="90" Margin="4" IsDefault="True"/></StackPanel></StackPanel></Window>
'@
 $R=New-Object System.Xml.XmlNodeReader $DialogXaml;$D=[Windows.Markup.XamlReader]::Load($R);$D.Owner=$Window;$H=$D.FindName('PairHost');$C=$D.FindName('PairCode');$OK=$D.FindName('OK');$Cancel=$D.FindName('Cancel');$script:PairAccepted=$false;$OK.Add_Click({$script:PairAccepted=$true;$D.Close()});$Cancel.Add_Click({$D.Close()});[void]$D.ShowDialog();if(-not$script:PairAccepted){return};$HostValue=[string]$H.Text;$CodeValue=[string]$C.Password;if($CodeValue-notmatch'^\d{6}$'){throw 'Pairing code must be exactly 6 digits.'};$Result=Api '/api/profile/pair' 'POST' @{host=$HostValue;code=$CodeValue} 20;Log ("Paired node: $($Result.profile.name)");RefreshProduct
}
function ImportAnyNode([byte[]]$Bytes){
 try{return @{kind='router-vpn';result=(ApiRaw '/api/profile/import' $Bytes 25)}}catch{$RouterError=$_.Exception.Message}
 try{return @{kind='external';result=(ApiRaw '/api/external-profile/import' $Bytes 25)}}catch{throw "Rejected as AI-Board-VPN bundle ($RouterError) and external schema-v3 node ($($_.Exception.Message))"}
}
function ConnectExternal([bool]$ViaEntry){
 $Profile=SelectedNode
 if($ViaEntry){ShowUnifiedExternalPath ([string]$Profile.id) $true;return}
 $Body=NewUnifiedExternalPrimaryBody $Profile $NodesGrid.Tag $true $false
 $Result=Api '/api/external-profile/connect' 'POST' $Body 180
 Log ("External connect passed exact exit proof: "+($Result|ConvertTo-Json -Depth 6 -Compress))
}
function SelectLowestMeasuredNode{
 $Result=Api '/api/profile/lowest-saved-latency' 'POST' @{} 10
 $script:NodeSort='latency'
 Log ([string]$Result.note)
}
(Control 'RefreshButton').Add_Click({RefreshDnsPolicy;RefreshProduct});(Control 'SettingsRefreshButton').Add_Click({RefreshProduct});(Control 'SortCurrentButton').Add_Click({$script:NodeSort='current';RefreshProduct});(Control 'SortRecentButton').Add_Click({$script:NodeSort='last-used';RefreshProduct});(Control 'SortUsageButton').Add_Click({$script:NodeSort='most-used';RefreshProduct});(Control 'SortLatencyButton').Add_Click({$script:NodeSort='latency';RefreshProduct});(Control 'SortNameButton').Add_Click({$script:NodeSort='name';RefreshProduct});(Control 'SelectLowestLatencyButton').Add_Click({try{SelectLowestMeasuredNode}catch{Log ("Lowest-latency selection: $($_.Exception.Message)")};RefreshProduct});(Control 'MultihopRefreshButton').Add_Click({RefreshMultihop});(Control 'MultihopConnectButton').Add_Click({try{$Entry=[string]$MultihopEntryCombo.SelectedValue;$Exit=[string]$MultihopExitCombo.SelectedValue;if(-not$Entry-or-not$Exit){throw 'Choose both an entry and exit node.'};if($Entry-eq$Exit){throw 'Multihop entry and exit nodes must be different.'};$Result=Api '/api/multihop/connect' 'POST' @{entry_id=$Entry;exit_id=$Exit;base='wg';entry_mode=(MultihopEntryModeChoice);exit_mode=(MultihopExitModeChoice)} 180;Log ("Multihop connected entry=$($Result.entry_id) exit=$($Result.exit_id) mode=$($Result.exit_mode)")}catch{Log ("Multihop failed: $($_.Exception.Message)")};RefreshProduct});(Control 'MtuRetestButton').Add_Click({try{$Result=Api '/api/mtu/retest' 'POST' @{} 130;Log ("MTU Retest: effective=$($Result.effective_mtu) source=$($Result.effective_mtu_source) tested=$($Result.effective_mtu_tested_at)")}catch{Log ("MTU Retest failed: $($_.Exception.Message)")};RefreshProduct});(Control 'AutoButton').Add_Click({try{$Result=Api '/api/auto' 'POST' @{} 120;Log ("AUTO runtime=$($Result.runtime_mode)")}catch{Log ("AUTO failed: $($_.Exception.Message)")};RefreshProduct});(Control 'ConnectButton').Add_Click({try{$Mode=[string]$ModeCombo.SelectedValue;if(-not$Mode){throw 'Choose an available mode.'};$Result=Api '/api/connect-logical' 'POST' @{mode=$Mode;base=(BaseChoice)} 150;Log ("Connected runtime=$($Result.runtime_mode) base=$($Result.base)")}catch{Log ("Connect failed: $($_.Exception.Message)")};RefreshProduct});(Control 'DisconnectButton').Add_Click({try{[void](Api '/api/disconnect' 'POST' @{} 15);Log 'Disconnected'}catch{Log $_.Exception.Message};RefreshProduct});(Control 'PublicIpButton').Add_Click({try{$Result=Api '/api/public-ip' -Timeout 12;Log ("Public VPN exit: $($Result.public_ip)")}catch{Log $_.Exception.Message}});$DnsButton.Add_Click({try{$Displayed=[string]$RouterCombo.SelectedValue;$Profile=$RouterCombo.SelectedItem;if(-not$Displayed-or-not$Profile-or[string]$Profile.id-cne$Displayed){throw 'Refresh the displayed node before DNS Retest.'};$Kind=([string]$Profile.node_kind).ToLowerInvariant();if($Kind-ceq'external'){Show-RouterVPNDNSMeasurement -BaseUrl $BaseUrl -Owner $Window -DisplayedProfileID $Displayed;return};if($Kind-cnotin@('','router-vpn')){throw 'The selected node type is invalid.'};$Result=Api '/api/dns/retest' 'POST' @{} 90;Log ("DNS winner: $($Result.winner.address) $($Result.winner.latency_ms)ms")}catch{Log $_.Exception.Message};RefreshDnsPolicy;RefreshProduct});$DnsRefreshButton.Add_Click({RefreshDnsPolicy;RefreshProduct});$DnsSaveButton.Add_Click({try{$Fields=@{mode=(ComboTag $DnsModeCombo 'home');protocol=(ComboTag $DnsProtocolCombo 'udp');host=[string]$DnsHostBox.Text;port=([int]([string]$DnsPortBox.Text));server_name=[string]$DnsServerBox.Text;path=[string]$DnsPathBox.Text};$Body=New-RouterVPNDNSPolicyPayload -Captured $script:DnsPolicyCapture -DisplayedProfileID ([string]$RouterCombo.SelectedValue) -Fields $Fields;$Result=Api '/api/dns/policy' 'POST' $Body 10;Log ("DNS policy saved for next connection: $($Result.mode) $($Result.host)")}catch{Log ("DNS policy failed: $($_.Exception.Message)")};RefreshDnsPolicy;RefreshProduct});$DnsPresetCombo.Add_SelectionChanged({$Tag=ComboTag $DnsPresetCombo 'manual';$Map=@{cf4=@('1.1.1.1','cloudflare-dns.com');cf4b=@('1.0.0.1','cloudflare-dns.com');cf6=@('2606:4700:4700::1111','cloudflare-dns.com');cf6b=@('2606:4700:4700::1001','cloudflare-dns.com');g4=@('8.8.8.8','dns.google');g4b=@('8.8.4.4','dns.google');g6=@('2001:4860:4860::8888','dns.google');g6b=@('2001:4860:4860::8844','dns.google');q4=@('9.9.9.9','dns.quad9.net');q4b=@('149.112.112.112','dns.quad9.net');q6=@('2620:fe::fe','dns.quad9.net');q6b=@('2620:fe::9','dns.quad9.net')};if($Map.ContainsKey($Tag)){$DnsHostBox.Text=$Map[$Tag][0];$DnsServerBox.Text=$Map[$Tag][1]}});(Control 'EmergencyButton').Add_Click({try{[void](Api '/api/emergency-stop' 'POST' @{} 15);Log 'Emergency stop completed'}catch{Log $_.Exception.Message};RefreshProduct});(Control 'PairNodeButton').Add_Click({try{ShowPairNodeDialog}catch{Log ("Pairing failed: $($_.Exception.Message)")}});(Control 'ImportNodeButton').Add_Click({try{$Picker=New-Object Microsoft.Win32.OpenFileDialog;$Picker.Title='Import AI-Board-VPN or external node';$Picker.Filter='AI-Board-VPN / external JSON (*.json)|*.json|All files (*.*)|*.*';if($Picker.ShowDialog($Window)){$Bytes=[IO.File]::ReadAllBytes($Picker.FileName);if($Bytes.Length-gt(32MB)){throw 'Node JSON is larger than 32 MiB.'};$Imported=ImportAnyNode $Bytes;Log ("Imported $($Imported.kind) node: $($Imported.result.profile.name)");RefreshProduct}}catch{Log ("Import failed: $($_.Exception.Message)")}});(Control 'ExternalDirectButton').Add_Click({try{ConnectExternal $false}catch{Log ("External direct failed: $($_.Exception.Message)")};RefreshProduct});(Control 'ExternalViaEntryButton').Add_Click({try{ConnectExternal $true}catch{Log ("External via entry failed: $($_.Exception.Message)")};RefreshProduct});(Control 'DeleteNodeButton').Add_Click({try{$Profile=SelectedNode;$Answer=[System.Windows.MessageBox]::Show("Remove linked node '$($Profile.name)' from this app?",'AI-Board-VPN',[System.Windows.MessageBoxButton]::YesNo,[System.Windows.MessageBoxImage]::Warning);if($Answer-eq[System.Windows.MessageBoxResult]::Yes){[void](Api '/api/profile/delete' 'POST' @{id=[string]$Profile.id} 10);Log ("Removed node $($Profile.name)");RefreshProduct}}catch{Log ("Remove failed: $($_.Exception.Message)")}});(Control 'SelectNodeButton').Add_Click({try{$Profile=SelectedNode;[void](Api '/api/profile/select' 'POST' @{id=[string]$Profile.id} 10)}catch{Log $_.Exception.Message};RefreshProduct});(Control 'LatencyButton').Add_Click({try{$Profile=SelectedNode;$Result=Api '/api/profile/latency' 'POST' @{id=[string]$Profile.id;samples=50} 180;Log ("Latency median=$($Result.median_ms)ms p90=$($Result.p90_ms)ms")}catch{Log $_.Exception.Message};RefreshProduct});$RouterCombo.Add_SelectionChanged({if($RouterCombo.SelectedValue){if(Test-RouterVPNProfileLoadPending $PSScriptRoot){return};try{[void](Api '/api/profile/select' 'POST' @{id=[string]$RouterCombo.SelectedValue} 10)}catch{};RefreshDnsPolicy;RefreshProduct}});(Control 'TutorialButton').Add_Click({[System.Windows.MessageBox]::Show('Install once. In Nodes / Map, pair with a 6-digit one-time code or import AI-Board-VPN/external schema-v3 JSON. Order nodes by current/recent, last used, most used, lowest measured latency or name. Automatic lowest-latency choice requires real 50-sample measurements on at least two usable nodes. Modes shows layers, latency/traffic/speed estimates and exact live readiness reason. DNS supports Home/Fastest/Custom/DoT/DoH/DoH3/Rescue; benchmark values are real home-node DNS query RTT. Highlight an external exit for direct connect, or choose a different entry in Advanced and use External via Advanced entry. Exact public-exit proof is mandatory; unsupported protocol/hop combinations stay rejected.','AI-Board-VPN native onboarding')|Out-Null})
function Write-DesktopConnectPhase([string]$Name,$Value){
 $Path=Join-Path ([IO.Directory]::GetCurrentDirectory()) $Name
 $Temporary=$Path+'.'+[Guid]::NewGuid().ToString('N')+'.tmp'
 $Created=$false
 try{
  $Bytes=[Text.UTF8Encoding]::new($false).GetBytes(($Value|ConvertTo-Json -Depth 8 -Compress))
  if($Bytes.Length-gt16384){throw 'Desktop connection receipt exceeded its bound.'}
  $File=[IO.File]::Open($Temporary,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None);$Created=$true
  try{$File.Write($Bytes,0,$Bytes.Length);$File.Flush($true)}finally{$File.Dispose()}
  [IO.File]::Move($Temporary,$Path)
 }finally{if($Created-and[IO.File]::Exists($Temporary)){[IO.File]::Delete($Temporary)}}
}
function Read-DesktopConnectJSON([string]$Name,[int]$Limit){
 $Path=Join-Path ([IO.Directory]::GetCurrentDirectory()) $Name
 $Item=Get-Item -LiteralPath $Path -Force -ErrorAction Stop
 if($Item.PSIsContainer-or($Item.Attributes-band[IO.FileAttributes]::ReparsePoint)-ne0){throw 'Desktop connection input is not a regular private file.'}
 $File=[IO.File]::Open($Path,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
 try{
  if($File.Length-lt2-or$File.Length-gt$Limit){throw 'Desktop connection input exceeded its bound.'}
  $Reader=[IO.StreamReader]::new($File,[Text.UTF8Encoding]::new($false,$true))
  try{return ($Reader.ReadToEnd()|ConvertFrom-Json)}finally{$Reader.Dispose()}
 }finally{$File.Dispose()}
}
function Pump-DesktopConnectWindow{
 $Frame=[Windows.Threading.DispatcherFrame]::new()
 $Tick=[Windows.Threading.DispatcherTimer]::new([Windows.Threading.DispatcherPriority]::Background)
 $Tick.Interval=[TimeSpan]::FromMilliseconds(50)
 $Handler=[EventHandler]({$Frame.Continue=$false}.GetNewClosure())
 $Tick.Add_Tick($Handler)
 try{$Tick.Start();[Windows.Threading.Dispatcher]::PushFrame($Frame)}finally{$Tick.Stop();$Tick.Remove_Tick($Handler)}
}
function Test-DesktopConnectMarker([string]$Name,[string]$Phase,[string]$Run){
 if(-not[IO.File]::Exists((Join-Path ([IO.Directory]::GetCurrentDirectory()) $Name))){return $false}
 $Value=Read-DesktopConnectJSON $Name 16384
 if($Value.schema-ne1-or[string]$Value.run_id-cne$Run-or[string]$Value.phase-cne$Phase){throw 'Desktop connection phase identity changed.'}
 return $true
}
function Wait-DesktopConnect([scriptblock]$Predicate,[Diagnostics.Stopwatch]$Clock,[string]$Run,[switch]$Cleanup){
 while($true){
  if($Clock.Elapsed.TotalSeconds-ge160){throw 'Desktop connection UI deadline expired.'}
  if(-not$Cleanup-and(Test-DesktopConnectMarker 'desktop-connect-cancel.json' 'cancel' $Run)){throw 'Desktop connection was cancelled by its original fixture.'}
  if(&$Predicate){return}
  if(-not$Window.IsVisible){throw 'Desktop connection window closed before its original operation joined.'}
  Pump-DesktopConnectWindow
 }
}
function Read-DesktopConnectPayload([string]$URL){
 $Request=[Net.HttpWebRequest]::Create($URL);$Request.Proxy=$null;$Request.KeepAlive=$false
 $Request.Timeout=4000;$Request.ReadWriteTimeout=4000;$Request.AllowAutoRedirect=$false
 $Response=$null;$Stream=$null;$Body=[IO.MemoryStream]::new()
 try{
  $Response=$Request.GetResponse()
  if([int]$Response.StatusCode-ne200){throw 'Desktop connection payload returned a non-success status.'}
  $Stream=$Response.GetResponseStream();$Buffer=New-Object byte[] 4096
  while(($Count=$Stream.Read($Buffer,0,$Buffer.Length))-gt0){if($Body.Length+$Count-gt65536){throw 'Desktop connection payload exceeded its bound.'};$Body.Write($Buffer,0,$Count)}
  $Digest=[Security.Cryptography.SHA256]::Create()
  try{return ([BitConverter]::ToString($Digest.ComputeHash($Body.ToArray())).Replace('-','').ToLowerInvariant())}finally{$Digest.Dispose()}
 }finally{if($Stream){$Stream.Dispose()};if($Response){$Response.Dispose()};$Body.Dispose();$Request.Abort()}
}
function Write-RouterVPNDesktopConnectStage([string]$Stage){
    if(-not$SelfTest-or$env:ROUTERVPN_CONNECTION_SELF_TEST-cne'1'-or$env:ROUTERVPN_CAPTURE_SELF_TEST_LAYOUT-cne'1'){return}
    if($Stage-cnotin @('bootstrap','manifest','initial-refresh','import','selection-refresh','connect','action-status','action-select','action-dispatch','request-observers','request-send','request-sent','request-ui-ready','connect-dispatched','traffic','peer-stop','loss','disconnect')){return}
    try{[Console]::Error.WriteLine('AI-Board-VPN Windows connect stage: '+$Stage)}catch{} # Diagnostic output cannot replace the original operation or error.
}
function Write-RouterVPNDesktopConnectFailure([string]$Stage){
    if(-not$SelfTest-or$env:ROUTERVPN_CONNECTION_SELF_TEST-cne'1'-or$env:ROUTERVPN_CAPTURE_SELF_TEST_LAYOUT-cne'1'){return}
    try{
        $Tail=[string]$DiagnosticsBox.Text
        if($Tail.Length-gt8192){$Tail=$Tail.Substring($Tail.Length-8192)}
        $Status=@{}
        if($null-ne$script:RouterVPNDesktopConnectLastStatus){
            foreach($Name in @('phase','mode','runtime_mode','logical_mode','base','router_id','connected','socks','last_error')){
                $Property=$script:RouterVPNDesktopConnectLastStatus.PSObject.Properties[$Name]
                if($null-ne$Property){
                    if($Property.Value-is[bool]){$Status[$Name]=$Property.Value}
                    elseif($null-ne$Property.Value){$Value=[string]$Property.Value;$Limit=if($Name-ceq'last_error'){2048}else{256};$Status[$Name]=$Value.Substring(0,[Math]::Min($Limit,$Value.Length))}
                }
            }
        }
        $Task=$script:UnifiedAsyncTask
        $Async=@{active=[bool]$script:UnifiedAsyncActive;completing=[bool]$script:UnifiedAsyncCompleting;closed=[bool]$script:UnifiedAsyncClosed;cancelled=[bool]$script:UnifiedAsyncCancelled;task_present=($null-ne$Task)}
        if($null-ne$Task){$Async.task_status=[string]$Task.Status;$Async.task_completed=[bool]$Task.IsCompleted;$Async.task_faulted=[bool]$Task.IsFaulted;$Async.task_cancelled=[bool]$Task.IsCanceled}
        $Diagnostic=@{schema=1;stage=$Stage;diagnostics_tail=$Tail;last_observed_status=$Status;async=$Async}
        [Console]::Error.WriteLine('AI-Board-VPN Windows connect failure detail: '+($Diagnostic|ConvertTo-Json -Depth 5 -Compress))
    }catch{} # Diagnostic output cannot replace the original operation or error.
}
function Invoke-DesktopConnectSelfTest{
 $Clock=[Diagnostics.Stopwatch]::StartNew();$Stage='manifest';Write-RouterVPNDesktopConnectStage 'manifest';$Run='';$Started=$false;$Failure=$null
 $script:RouterVPNDesktopConnectLastStatus=$null
 $Result=@{schema=1;run_id='';phase='complete';status='failed';connect=$false;traffic=$false;loss=$false;disconnect=$false;failure_stage=$Stage}
 try{
  $Fixture=Read-DesktopConnectJSON 'desktop-connect-fixture.json' (1MB)
  $Run=[string]$Fixture.run_id;$Result.run_id=$Run
  $Fields=@('schema','kind','run_id','profile_bundle','logical_mode','runtime_mode','private_address','dns_host','payload_url','literal_payload_url','payload_sha256')
  if(@($Fixture.PSObject.Properties).Count-ne$Fields.Count-or@($Fixture.PSObject.Properties|Where-Object{$_.Name-cnotin$Fields}).Count-ne0-or$Fixture.schema-ne1-or[string]$Fixture.kind-cne'routervpn-desktop-connect'-or$Run-cnotmatch'^[0-9a-f]{32}$'-or[string]$Fixture.logical_mode-cne'base-raw'-or[string]$Fixture.runtime_mode-cne'wg'-or[string]$Fixture.payload_sha256-cnotmatch'^[0-9a-f]{64}$'){throw 'Desktop connection manifest is invalid.'}
  $Private=[Net.IPAddress]::Parse([string]$Fixture.private_address);$Octets=$Private.GetAddressBytes()
  if($Octets.Length-ne4-or-not($Octets[0]-eq10-or($Octets[0]-eq172-and$Octets[1]-ge16-and$Octets[1]-le31)-or($Octets[0]-eq192-and$Octets[1]-eq168))){throw 'Desktop connection target is not a private IPv4 peer.'}
  if([string]$Fixture.dns_host-cne($Run+'.desktop-smoke.invalid')-or[string]$Fixture.payload_url-cne('http://'+$Fixture.dns_host+':8787/desktop-connect/'+$Run)-or[string]$Fixture.literal_payload_url-cne('http://'+$Fixture.private_address+':8787/desktop-connect/'+$Run)){throw 'Desktop connection nonce target changed.'}
  foreach($Name in @('desktop-connect-connected.json','desktop-connect-peer-stopped.json','desktop-connect-result.json','desktop-connect-cancel.json')){if([IO.File]::Exists((Join-Path ([IO.Directory]::GetCurrentDirectory()) $Name))){throw 'Desktop connection reused a prior phase.'}}
  $Window.Show();$Window.UpdateLayout()
  $RefreshTimerWasEnabled=$Timer.IsEnabled
  $Timer.Stop()
  try{
   $Stage='initial-refresh';Write-RouterVPNDesktopConnectStage 'initial-refresh'
   Wait-DesktopConnect {-not(UnifiedRefreshBusy)} $Clock $Run
   if($StateText.Text-ceq'Controller unavailable'){throw ('The original initial refresh failed: '+$LastErrorText.Text)}
   $Stage='import';Write-RouterVPNDesktopConnectStage 'import'
   $Imported=ApiRaw '/api/profile/import' ([Text.Encoding]::UTF8.GetBytes(($Fixture.profile_bundle|ConvertTo-Json -Depth 12 -Compress))) 25
   $ID=[string]$Imported.profile.id
   if(-not$Imported.ok-or-not$ID){throw 'Desktop connection did not import a real profile.'}
   [void](Api '/api/profile/select' 'POST' @{id=$ID} 10)
   $Stage='selection-refresh';Write-RouterVPNDesktopConnectStage 'selection-refresh'
   RefreshProduct
   if(-not(UnifiedRefreshBusy)){throw ('The original selected-profile refresh did not start: '+$LastErrorText.Text)}
   Wait-DesktopConnect {-not(UnifiedRefreshBusy)} $Clock $Run
   if($StateText.Text-ceq'Controller unavailable'){throw ('The original selected-profile refresh failed: '+$LastErrorText.Text)}
   SetComboTag $BaseCombo 'wg';$ModeCombo.SelectedValue='base-raw'
   (Control 'UnifiedMultihop').IsChecked=$false
   $Button=Control 'UnifiedConnectButton'
   $Selected=UnifiedSelectedProfile
   $ModeRows=@($ModeCombo.Items|Where-Object{[string]$_.id-ceq'base-raw'-and[bool]$_.available})
   if($null-eq$Button-or-not$Button.IsEnabled-or$ModeRows.Count-ne1-or$ModeCombo.SelectedValue-cne'base-raw'-or(BaseChoice)-cne'wg'-or$null-eq$Selected-or[string]$Selected.id-cne$ID-or$RouterCombo.SelectedValue-cne$ID){throw 'Desktop connection could not select its real profile and WG mode.'}
  }finally{if($RefreshTimerWasEnabled){$Timer.Start()}}
  $Window.UpdateLayout();$Stage='connect';Write-RouterVPNDesktopConnectStage 'connect';$Started=$true
  $Button.RaiseEvent([Windows.RoutedEventArgs]::new([Windows.Controls.Button]::ClickEvent))
  Write-RouterVPNDesktopConnectStage 'connect-dispatched'
  $ConnectTask=$script:UnifiedAsyncTask
  if(-not(UnifiedAsyncBusy)-or$null-eq$ConnectTask){throw 'The normal Connect action did not admit its original request.'}
  Wait-DesktopConnect {
   # The runtime can prove its native connection before the logical action
   # publishes logical_mode/base and returns. Observe original action completion
   # before reading the final status; it may finish while that read is in flight.
   $ActionCompleted=(-not(UnifiedAsyncBusy)-and$ConnectTask.IsCompleted)
   $Current=Api '/api/status' -Timeout 3
   $script:RouterVPNDesktopConnectLastStatus=$Current
   if([string]$Current.phase-ceq'failed'){throw 'The normal Connect action failed.'}
   # Let the original UI callback consume its task and record the real error.
   if(-not$ActionCompleted){return $false}
   if([bool]$Current.connected){
    if([string]$Current.router_id-cne$ID-or[string]$Current.runtime_mode-cne'wg'-or[string]$Current.logical_mode-cne'base-raw'-or[string]$Current.base-cne'wg'-or[bool]$Current.socks){throw 'Desktop connection returned a different runtime or profile.'}
    return $true
   }
   # A finished action that stayed disconnected cannot become a later success.
   throw 'The original Connect action completed without its connected state.'
  } $Clock $Run
  $Result.connect=$true;$Stage='traffic';Write-RouterVPNDesktopConnectStage 'traffic'
  $Addresses=@([Net.Dns]::GetHostAddresses([string]$Fixture.dns_host)|ForEach-Object{$_.ToString()})
  if($Addresses.Count-ne1-or$Addresses[0]-cne[string]$Fixture.private_address){throw 'Desktop connection OS DNS did not use the private peer.'}
  if((Read-DesktopConnectPayload ([string]$Fixture.payload_url))-cne[string]$Fixture.payload_sha256){throw 'Desktop connection payload did not match its fresh nonce.'}
  $Result.traffic=$true
  Write-DesktopConnectPhase 'desktop-connect-connected.json' @{schema=1;run_id=$Run;phase='connected';profile_id=$ID;runtime_mode='wg';private_address=[string]$Fixture.private_address;payload_sha256=[string]$Fixture.payload_sha256}
  $Stage='peer-stop';Write-RouterVPNDesktopConnectStage 'peer-stop'
  Wait-DesktopConnect {Test-DesktopConnectMarker 'desktop-connect-peer-stopped.json' 'peer-stopped' $Run} $Clock $Run
  $Stage='loss';Write-RouterVPNDesktopConnectStage 'loss';$Denied=$false
  try{[void](Read-DesktopConnectPayload ([string]$Fixture.literal_payload_url))}catch [Net.WebException]{
   if($null-eq$_.Exception.Response-and$_.Exception.Status-cin@([Net.WebExceptionStatus]::ConnectFailure,[Net.WebExceptionStatus]::Timeout,[Net.WebExceptionStatus]::ConnectionClosed,[Net.WebExceptionStatus]::ReceiveFailure,[Net.WebExceptionStatus]::SendFailure)){$Denied=$true}else{throw}
  }
  if(-not$Denied){throw 'Desktop connection bypassed the stopped private peer.'}
  $Result.loss=$true;$Stage='disconnect';Write-RouterVPNDesktopConnectStage 'disconnect'
  $Button.RaiseEvent([Windows.RoutedEventArgs]::new([Windows.Controls.Button]::ClickEvent))
  Wait-DesktopConnect {$Current=Api '/api/status' -Timeout 3;$script:RouterVPNDesktopConnectLastStatus=$Current;return (-not[bool]$Current.connected-and[string]$Current.phase-ceq'off'-and[string]$Current.mode-ceq'off'-and-not(UnifiedAsyncBusy))} $Clock $Run -Cleanup
  $Result.disconnect=$true;$Result.status='passed';$Result.failure_stage=''
 }catch{$Failure=$_;$Result.failure_stage=$Stage;Write-RouterVPNDesktopConnectFailure $Stage}
 finally{
  if($Started-and-not$Result.disconnect){
   try{[void](CancelUnifiedApiAsync $false);[void](Api '/api/disconnect' 'POST' @{} 20);$Current=Api '/api/status' -Timeout 3;$Result.disconnect=(-not[bool]$Current.connected-and[string]$Current.phase-ceq'off'-and[string]$Current.mode-ceq'off')}catch{$Result.disconnect=$false}
  }
  $Timer.Stop()
  if($Run-cmatch'^[0-9a-f]{32}$'){Write-DesktopConnectPhase 'desktop-connect-result.json' $Result}
  $Window.Close()
 }
 if($Failure){throw $Failure}
 if($Result.status-cne'passed'-or-not$Result.disconnect){throw 'Desktop connection did not complete its original cleanup.'}
 Write-Host 'AI-Board-VPN Windows real Connect/TUN/traffic/disconnect: OK'
}

$BaseCombo.SelectedIndex=0
$MultihopEntryModeCombo.SelectedIndex=0
$MultihopExitModeCombo.SelectedIndex=0
$DnsModeCombo.SelectedIndex=0
$DnsProtocolCombo.SelectedIndex=0
$DnsPresetCombo.SelectedIndex=0
$Timer=New-Object Windows.Threading.DispatcherTimer
$Timer.Interval=[TimeSpan]::FromSeconds(2)
$Timer.Add_Tick({RefreshProduct})
$Window.Add_Closed({$Timer.Stop()})
Write-RouterVPNDesktopConnectStage 'bootstrap'
RefreshDnsPolicy
RefreshProduct
$Timer.Start()
if($SelfTest-and$env:ROUTERVPN_CONNECTION_SELF_TEST-ceq'1'){Invoke-DesktopConnectSelfTest}else{[void]$Window.ShowDialog()}

}finally{Close-RouterVPNControllerTransport}
