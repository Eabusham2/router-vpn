$script:RouterVPNUnifiedModeKey = 'windows-selected-mode-v1.txt'
$script:RouterVPNUnifiedPresets = 'windows-custom-presets-v1.json'
if(-not(Get-Command Read-RouterVPNUIState -ErrorAction SilentlyContinue)){
    $UIStateHelpers=Join-Path (Get-Command Get-RouterVPNControllerDataRoot -ErrorAction Stop).Module.ModuleBase 'RouterVPN-Windows-UIState.psm1'
    Import-Module $UIStateHelpers -Global -ErrorAction Stop
}

function Add-RouterVPNUnifiedWindowsShell {
    param([Parameter(Mandatory=$true)][string]$ProductSource)
    Set-StrictMode -Version Latest

    $oldHeader = '<Grid Grid.Row="0" Margin="4,0,4,14">'
    if (-not $ProductSource.Contains($oldHeader)) { throw 'Windows unified shell: header contract drifted.' }
    $ProductSource = $ProductSource.Replace($oldHeader, '<Grid Grid.Row="0" Visibility="Collapsed" Margin="4,0,4,14">')

    $oldTabs = '<TabControl Grid.Row="1" Background="#0F172A" BorderBrush="#263452" Foreground="#E8ECF8">'
    if (-not $ProductSource.Contains($oldTabs)) { throw 'Windows unified shell: TabControl contract drifted.' }
    $shell = @'
<Grid Name="UnifiedShell" Grid.Row="1" Background="#08101E">
  <Grid.RowDefinitions><RowDefinition Height="*"/><RowDefinition Height="Auto"/></Grid.RowDefinitions>
  <Border Grid.Row="0" Background="#0E182B" CornerRadius="18" BorderBrush="#263A5A" BorderThickness="1" Margin="0,0,0,8">
    <Grid>
      <Canvas Name="UnifiedMapCanvas" ClipToBounds="True"/>
      <Border HorizontalAlignment="Left" VerticalAlignment="Top" Margin="14" Padding="10,7" CornerRadius="14" Background="#DD17243A">
        <StackPanel Orientation="Horizontal"><TextBlock Text="Node" FontWeight="SemiBold" Margin="0,0,8,0" VerticalAlignment="Center"/><ComboBox Name="UnifiedNodeCombo" DisplayMemberPath="display_name" SelectedValuePath="id" MinWidth="260"/><Button Name="UnifiedNodesButton" Content="Add / manage nodes" Margin="8,0,0,0" Padding="10,5"/></StackPanel>
      </Border>
      <Border HorizontalAlignment="Right" VerticalAlignment="Top" Margin="14" Padding="10,7" CornerRadius="14" Background="#DD17243A">
        <StackPanel><StackPanel Orientation="Horizontal"><Ellipse Name="UnifiedStateDot" Width="9" Height="9" Fill="#6B7280" Margin="0,0,7,0"/><TextBlock Name="UnifiedStateText" Text="Checking…" FontWeight="SemiBold"/></StackPanel><TextBlock Name="UnifiedStatusDetail" Text="Selected-path proof pending" FontSize="11" Foreground="#A8B6D5" MaxWidth="420" TextWrapping="Wrap"/></StackPanel>
      </Border>
    </Grid>
  </Border>
  <Border Grid.Row="1" Background="#F0162238" BorderBrush="#354968" BorderThickness="1" CornerRadius="22" Padding="16,8,16,14">
    <ScrollViewer MaxHeight="390" VerticalScrollBarVisibility="Auto"><StackPanel>
      <TextBlock Name="UnifiedProofText" Text="Connected requires exact selected-node path proof." Foreground="#DDE7FF" TextWrapping="Wrap" Margin="0,0,0,7"/>
      <StackPanel Orientation="Horizontal" HorizontalAlignment="Right" Margin="0,0,0,6"><Button Name="UnifiedProofButton" Content="Prove actual exit" Padding="10,5"/><Button Name="UnifiedEmergencyButton" Content="Emergency disconnect" Margin="6,0,0,0" Padding="10,5"/></StackPanel>
      <TextBlock Name="UnifiedLastError" Foreground="#FF9CA8" TextWrapping="Wrap" Margin="0,0,0,6"/>
      <Grid Margin="0,2,0,6"><Grid.ColumnDefinitions><ColumnDefinition Width="Auto"/><ColumnDefinition Width="*"/><ColumnDefinition Width="Auto"/></Grid.ColumnDefinitions><CheckBox Name="UnifiedKillSwitch" Content="Kill switch" Foreground="#F5F7FF" IsEnabled="False" MinWidth="24" MinHeight="24" VerticalAlignment="Center" Margin="0,0,8,0"/><Button Grid.Column="1" Name="UnifiedConnectButton" Content="Connect" FontSize="17" FontWeight="Bold" Padding="18,10" Background="#6857E5" Foreground="White"/><StackPanel Name="UnifiedQuickActions" Grid.Column="2" Orientation="Horizontal"/></Grid>
      <Expander Name="UnifiedControlsExpander" Header="Connection options" Foreground="#DDE7FF" IsExpanded="False" IsManipulationEnabled="True"><StackPanel>
      <Grid Margin="0,4"><Grid.ColumnDefinitions><ColumnDefinition Width="76"/><ColumnDefinition Width="Auto"/><ColumnDefinition Width="*"/><ColumnDefinition Width="Auto"/><ColumnDefinition Width="*"/><ColumnDefinition Width="Auto"/></Grid.ColumnDefinitions><TextBlock Text="Multihop" FontWeight="SemiBold" VerticalAlignment="Center"/><CheckBox Name="UnifiedMultihop" Grid.Column="1" MinWidth="24" MinHeight="24" VerticalAlignment="Center" Margin="6,0" AutomationProperties.Name="Multihop"/><ComboBox Name="UnifiedEntryCombo" Grid.Column="2" DisplayMemberPath="name" SelectedValuePath="id" MinWidth="150"/><TextBlock Grid.Column="3" Text=" → " VerticalAlignment="Center"/><ComboBox Name="UnifiedExitCombo" Grid.Column="4" DisplayMemberPath="name" SelectedValuePath="id" MinWidth="150"/><ComboBox Name="UnifiedExitMode" Grid.Column="5" Margin="6,0,0,0"><ComboBoxItem Content="Shadowsocks" Tag="shadowsocks"/><ComboBoxItem Content="Hysteria2" Tag="hysteria2"/><ComboBoxItem Content="REALITY Vision" Tag="reality-vision"/><ComboBoxItem Content="PQ REALITY Vision" Tag="reality-pq-vision"/><ComboBoxItem Content="REALITY XHTTP" Tag="reality-xhttp"/><ComboBoxItem Content="Naive H2" Tag="naive-h2"/><ComboBoxItem Content="Naive H3" Tag="naive-h3"/><ComboBoxItem Content="WireGuard" Tag="wg"/><ComboBoxItem Content="AWG Fast" Tag="awg2-fast"/><ComboBoxItem Content="AWG Strong" Tag="awg2-strong"/><ComboBoxItem Content="SS/V2Ray" Tag="ss-v2ray"/><ComboBoxItem Content="Split" Tag="split"/><ComboBoxItem Content="MAX" Tag="max"/><ComboBoxItem Content="WG + PQ" Tag="wg-pq"/><ComboBoxItem Content="AWG + PQ" Tag="awg2-pq"/><ComboBoxItem Content="Complete MAX TLS / WG" Tag="max-tls-wg"/><ComboBoxItem Content="Complete MAX TLS / AWG" Tag="max-tls-awg"/><ComboBoxItem Content="Complete MAX QUIC / WG" Tag="max-quic-wg"/><ComboBoxItem Content="Complete MAX QUIC / AWG" Tag="max-quic-awg"/></ComboBox></Grid>
      <StackPanel Margin="76,3,0,5"><WrapPanel><CheckBox Name="UnifiedOrdered" Content="Ordered nodes" Foreground="#F5F7FF" VerticalAlignment="Center" ToolTip="Choose every entry and hop in order. The selected node remains the final exit."/><Button Name="UnifiedNodeChainButton" Content="Edit ordered path…" Margin="10,0,0,0" Padding="10,5"/></WrapPanel><TextBlock Name="UnifiedNodeChainSummary" Text="Choose entry and hops, then the selected exit." TextWrapping="Wrap" Foreground="#A8B6D5" FontSize="11" Margin="0,4,0,0"/></StackPanel>
      <Grid Margin="0,4"><Grid.ColumnDefinitions><ColumnDefinition Width="76"/><ColumnDefinition Width="*"/></Grid.ColumnDefinitions><TextBlock Text="Entry base" FontWeight="SemiBold" VerticalAlignment="Center"/><ComboBox Name="UnifiedBaseCombo" Grid.Column="1" SelectedIndex="0" ToolTip="Auto follows the selected entry node's saved base. AWG uses its exact saved Fast or Strong source."><ComboBoxItem Content="Auto - saved entry base" Tag="auto"/><ComboBoxItem Content="WireGuard" Tag="wg"/><ComboBoxItem Content="AmneziaWG" Tag="awg"/></ComboBox></Grid>
      <Grid Margin="0,4"><Grid.ColumnDefinitions><ColumnDefinition Width="76"/><ColumnDefinition Width="*"/></Grid.ColumnDefinitions><TextBlock Text="Entry mode" FontWeight="SemiBold" VerticalAlignment="Center"/><ComboBox Name="UnifiedEntryMode" Grid.Column="1" SelectedIndex="0" ToolTip="Keep the saved entry mode or choose its complete transport. Entry base supplies the WG/AWG fallback when no mode was saved."><ComboBoxItem Content="Use saved entry mode / base" Tag=""/><ComboBoxItem Content="WireGuard" Tag="wg"/><ComboBoxItem Content="AWG Fast" Tag="awg2-fast"/><ComboBoxItem Content="AWG Strong" Tag="awg2-strong"/><ComboBoxItem Content="WG + PQ" Tag="wg-pq"/><ComboBoxItem Content="AWG + PQ" Tag="awg2-pq"/><ComboBoxItem Content="Shadowsocks" Tag="shadowsocks"/><ComboBoxItem Content="Hysteria2" Tag="hysteria2"/><ComboBoxItem Content="REALITY Vision" Tag="reality-vision"/><ComboBoxItem Content="PQ REALITY Vision" Tag="reality-pq-vision"/><ComboBoxItem Content="REALITY XHTTP" Tag="reality-xhttp"/><ComboBoxItem Content="Naive H2" Tag="naive-h2"/><ComboBoxItem Content="Naive H3" Tag="naive-h3"/><ComboBoxItem Content="SS/V2Ray" Tag="ss-v2ray"/><ComboBoxItem Content="Split" Tag="split"/><ComboBoxItem Content="MAX TCP/UDP" Tag="max"/><ComboBoxItem Content="MAX TLS / WG + PQ" Tag="max-tls-wg"/><ComboBoxItem Content="MAX TLS / AWG + PQ" Tag="max-tls-awg"/><ComboBoxItem Content="MAX QUIC / WG + PQ" Tag="max-quic-wg"/><ComboBoxItem Content="MAX QUIC / AWG + PQ" Tag="max-quic-awg"/><ComboBoxItem Content="Imported WireGuard - Local only" Tag="wireguard"/><ComboBoxItem Content="Imported AmneziaWG - Local only" Tag="amneziawg"/><ComboBoxItem Content="Imported SOCKS5 - Local only" Tag="socks5"/><ComboBoxItem Content="Imported HTTP CONNECT - Local only" Tag="http-connect"/><ComboBoxItem Content="Imported HTTPS CONNECT - Local only" Tag="https-connect"/><ComboBoxItem Content="Imported OpenVPN - Local only" Tag="openvpn"/></ComboBox></Grid>
      <Grid Margin="0,4"><Grid.ColumnDefinitions><ColumnDefinition Width="76"/><ColumnDefinition Width="*"/></Grid.ColumnDefinitions><TextBlock Text="Execution" FontWeight="SemiBold" VerticalAlignment="Center"/><ComboBox Name="UnifiedExecution" Grid.Column="1" SelectedIndex="2" ToolTip="Local keeps the exit tunnel on this device. Server trusts the entry node to run the exit. Compare tests both and keeps the lower valid average."><ComboBoxItem Content="Local — exit runs on device" Tag="local"/><ComboBoxItem Content="Server — exit runs on entry node" Tag="server"/><ComboBoxItem Content="Compare both — lowest valid average" Tag="auto"/></ComboBox></Grid>
      <TextBlock Name="UnifiedComparisonText" Text="Compare: (last-node response time + external-server response time) / 2. Either timeout excludes the candidate." TextWrapping="Wrap" Foreground="#A8B6D5" FontSize="11" Margin="76,0,0,4"/>
      <Button Name="UnifiedCandidatesButton" Content="Measure exits via entry…" HorizontalAlignment="Left" Margin="76,2,0,6" Padding="10,5" ToolTip="Measure candidate TCP responses through the selected WireGuard or AmneziaWG entry. Selecting an exit is separate from Connect."/>
      <Grid Margin="0,4"><Grid.ColumnDefinitions><ColumnDefinition Width="76"/><ColumnDefinition Width="*"/><ColumnDefinition Width="Auto"/></Grid.ColumnDefinitions><TextBlock Text="Settings" FontWeight="SemiBold" VerticalAlignment="Center"/><TextBlock Name="UnifiedSettingsSummary" Grid.Column="1" Foreground="#A8B6D5" VerticalAlignment="Center" TextTrimming="CharacterEllipsis"/><StackPanel Grid.Column="2" Orientation="Horizontal"><Button Name="UnifiedSettingsButton" Content="Open settings" Padding="10,5"/><Button Name="UnifiedMtuButton" Content="Retest MTU" Margin="6,0,0,0" Padding="10,5"/></StackPanel></Grid>
      <Grid Margin="0,4"><Grid.ColumnDefinitions><ColumnDefinition Width="76"/><ColumnDefinition Width="*"/><ColumnDefinition Width="Auto"/></Grid.ColumnDefinitions><TextBlock Text="Mode" FontWeight="SemiBold" VerticalAlignment="Center"/><ComboBox Name="UnifiedModeCombo" Grid.Column="1" DisplayMemberPath="display" SelectedValuePath="id"/><TextBlock Name="UnifiedOrderedModeSummary" Grid.Column="1" Text="Per-node transports · ordered path" TextWrapping="Wrap" VerticalAlignment="Center" Visibility="Collapsed"/><Button Name="UnifiedPresetsButton" Grid.Column="2" Content="Presets / CUSTOM" Margin="6,0,0,0" Padding="10,5"/></Grid>
      <Grid Margin="0,4"><Grid.ColumnDefinitions><ColumnDefinition Width="76"/><ColumnDefinition Width="*"/><ColumnDefinition Width="Auto"/></Grid.ColumnDefinitions><TextBlock Text="DNS" FontWeight="SemiBold" VerticalAlignment="Center"/><ComboBox Name="UnifiedDnsCombo" Grid.Column="1"><ComboBoxItem Content="Home AdGuard" Tag="home"/><ComboBoxItem Content="Fastest measured" Tag="fastest"/><ComboBoxItem Content="Custom" Tag="custom"/><ComboBoxItem Content="DoT" Tag="dot"/><ComboBoxItem Content="DoH" Tag="doh"/><ComboBoxItem Content="DoH3" Tag="doh3"/><ComboBoxItem Content="Rescue" Tag="rescue"/></ComboBox><Button Name="UnifiedDnsDetailsButton" Grid.Column="2" Content="DNS details" Margin="6,0,0,0" Padding="10,5"/></Grid>
    </StackPanel></Expander></StackPanel></ScrollViewer>
  </Border>
</Grid>
<Button Name="UnifiedBackButton" Grid.Row="1" Content="← Back to map" HorizontalAlignment="Left" VerticalAlignment="Top" Margin="12" Padding="12,6" Panel.ZIndex="50" Visibility="Collapsed"/>
<TabControl Name="LegacyDetailTabs" Visibility="Collapsed" Grid.Row="1" Background="#0F172A" BorderBrush="#263452" Foreground="#E8ECF8" Margin="0,48,0,0">
  <TabControl.Template><ControlTemplate TargetType="{x:Type TabControl}"><Border Background="#0F172A"><ContentPresenter ContentSource="SelectedContent"/></Border></ControlTemplate></TabControl.Template>
'@
    $ProductSource = $ProductSource.Replace($oldTabs, $shell)

    $oldFooter = '<TextBlock Grid.Row="2" Margin="4,12,4,0" Foreground="#7E90B6" Text="Native WPF; fixed local controller 127.0.0.1:8788; no browser or embedded web surface."/>'
    if ($ProductSource.Contains($oldFooter)) { $ProductSource = $ProductSource.Replace($oldFooter, '<TextBlock Grid.Row="2" Visibility="Collapsed" Text="Native WPF; fixed local controller 127.0.0.1:8788; no browser or embedded web surface."/>') }

    $bindingsOld = '$StateText=Control ''StateText'';$StateDot=Control ''StateDot'';$HeaderDetail=Control ''HeaderDetail'';$RouterCombo=Control ''RouterCombo'';$ModeCombo=Control ''ModeCombo'';$BaseCombo=Control ''BaseCombo'';$ConnectionDetail=Control ''ConnectionDetail'';$ProofText=Control ''ProofText'';$LastErrorText=Control ''LastErrorText'';$NodesGrid=Control ''NodesGrid'';$MapCanvas=Control ''MapCanvas'';'
    $bindingsNew = '$StateText=Control ''UnifiedStateText'';$StateDot=Control ''UnifiedStateDot'';$HeaderDetail=Control ''HeaderDetail'';$RouterCombo=Control ''UnifiedNodeCombo'';$ModeCombo=Control ''UnifiedModeCombo'';$BaseCombo=Control ''UnifiedBaseCombo'';$ConnectionDetail=Control ''UnifiedStatusDetail'';$ProofText=Control ''UnifiedProofText'';$LastErrorText=Control ''UnifiedLastError'';$NodesGrid=Control ''NodesGrid'';$MapCanvas=Control ''UnifiedMapCanvas'';'
    if (-not $ProductSource.Contains($bindingsOld)) { throw 'Windows unified shell: control binding contract drifted.' }
    $ProductSource = $ProductSource.Replace($bindingsOld,$bindingsNew)

    $multiOld = '$MultihopEntryCombo=Control ''MultihopEntryCombo'';$MultihopEntryModeCombo=Control ''MultihopEntryModeCombo'';$MultihopExitCombo=Control ''MultihopExitCombo'';$MultihopExitModeCombo=Control ''MultihopExitModeCombo'';$MultihopSummary=Control ''MultihopSummary'''
    $multiNew = '$MultihopEntryCombo=Control ''UnifiedEntryCombo'';$MultihopEntryModeCombo=Control ''UnifiedEntryMode'';$MultihopExitCombo=Control ''UnifiedExitCombo'';$MultihopExitModeCombo=Control ''UnifiedExitMode'';$MultihopSummary=Control ''MultihopSummary'''
    if (-not $ProductSource.Contains($multiOld)) { throw 'Windows unified shell: multihop binding contract drifted.' }
    $ProductSource = $ProductSource.Replace($multiOld,$multiNew)

    $scriptMarker = '$script:EventSeq=[uint64]0;$script:Busy=$false;$script:NodeSort=''current'';$script:DnsPolicySummary=''Saved DNS policy not loaded yet.'''
    if (-not $ProductSource.Contains($scriptMarker)) { throw 'Windows unified shell: script-state marker drifted.' }
    $extraState = @'
$script:UnifiedModeChoices=@()
Add-Type -AssemblyName System.Net.Http
$script:UnifiedAsyncClient=New-RouterVPNControllerClient -TimeoutMilliseconds 960000 -ResponseLimit 8388608
$script:UnifiedAsyncClient.Timeout=[System.Threading.Timeout]::InfiniteTimeSpan
$script:UnifiedAsyncTask=$null
$script:UnifiedAsyncRequest=$null
$script:UnifiedAsyncCts=$null
$script:UnifiedAsyncResponse=$null
$script:UnifiedAsyncSuccess=$null
$script:UnifiedAsyncFailure=$null
$script:UnifiedAsyncFinally=$null
$script:UnifiedAsyncLabel=''
$script:UnifiedAsyncCancelled=$false
$script:UnifiedAsyncDisconnectAfterCancel=$false
$script:UnifiedAsyncActive=$false
$script:UnifiedAsyncCompleting=$false
$script:UnifiedAsyncClosed=$false
$script:UnifiedCandidates=$null
$script:UnifiedEntryChoice=$null
$script:UnifiedAsyncPoller=New-Object Windows.Threading.DispatcherTimer
$script:UnifiedAsyncPoller.Interval=[TimeSpan]::FromMilliseconds(100)
# HTTP completion is not UI completion. Keep this reservation through callbacks
# and cleanup, including nested dispatcher frames opened by a callback.
function UnifiedAsyncBusy { return $script:UnifiedAsyncActive }
function UnifiedMultihopValue($Object,[string]$Name,$Default=$null){
    if($null-eq$Object){return $Default}
    if($Object-is[System.Collections.IDictionary]){if($Object.Contains($Name)){return $Object[$Name]};return $Default}
    $Property=$Object.PSObject.Properties[$Name];if($null-ne$Property){return $Property.Value};return $Default
}
function GetUnifiedMultihopComparisonText($Status){
    $Comparison=UnifiedMultihopValue $Status 'comparison'
    if($null-eq$Comparison){return 'Compare: (last-node response time + external-server response time) / 2. Either timeout excludes the candidate.'}
    $Lines=@('Execution: '+[string](UnifiedMultihopValue $Status 'execution' 'none')+' | '+[string](UnifiedMultihopValue $Comparison 'stage' 'starting'))
    if((UnifiedMultihopValue $Comparison 'last_node_measurement')-ceq'tor-last-relay-http'-and(UnifiedMultihopValue $Comparison 'external_measurement')-ceq'same-captured-endpoint-http'){
        $Lines+= 'Tor response times: (last-relay HTTP + the same external-server HTTP response) / 2. A timeout or invalid proof excludes that candidate.'
    }
    foreach($M in @(UnifiedMultihopValue $Comparison 'measurements' @())){
        $C=UnifiedMultihopValue $M 'candidate';$Name=[string](UnifiedMultihopValue $C 'execution' '')+' / '+[string](UnifiedMultihopValue $C 'transport' '')
        $Last=UnifiedMultihopValue $M 'last_node_ms';$External=UnifiedMultihopValue $M 'external_ms';$Score=UnifiedMultihopValue $M 'score_ms'
        if([bool](UnifiedMultihopValue $M 'eligible' $false) -and $null-ne$Last -and $null-ne$External -and $null-ne$Score -and [double]$Last-gt0 -and [double]$External-gt0 -and [double]$Score-gt0 -and -not[Double]::IsInfinity([double]$Last) -and -not[Double]::IsInfinity([double]$External) -and -not[Double]::IsNaN([double]$Last) -and -not[Double]::IsNaN([double]$External) -and -not[Double]::IsInfinity([double]$Score) -and -not[Double]::IsNaN([double]$Score)){
            $Lines+=('{0}: ({1:F1} + {2:F1}) / 2 = {3:F1} ms' -f $Name,[double](UnifiedMultihopValue $M 'last_node_ms' 0),[double](UnifiedMultihopValue $M 'external_ms' 0),[double](UnifiedMultihopValue $M 'score_ms' 0))
        }else{$Lines+=($Name+': rejected — '+[string](UnifiedMultihopValue $M 'failure' 'probe failed'))}
    }
    $Failure=[string](UnifiedMultihopValue $Comparison 'failure' '');if($Failure){$Lines+=$Failure}
    return $Lines-join[Environment]::NewLine
}
function RefreshUnifiedMultihopComparison($Status){
    $Comparison=UnifiedMultihopValue $Status 'comparison';$script:UnifiedComparisonLastID=[string](UnifiedMultihopValue $Comparison 'id' '')
    $Label=Control 'UnifiedComparisonText';if($null-ne$Label){$Label.Text=GetUnifiedMultihopComparisonText $Status}
}
function UnifiedCapturedComparisonRequestID([string]$Path,[string]$Method,$Body){
    $ID=UnifiedMultihopValue $Body 'comparison_request_id' $null
    if($null-eq$ID){return ''}
    if($ID-isnot[string]-or$ID-cnotmatch'\A[a-f0-9]{32}\z'-or$Method.ToUpperInvariant()-cne'POST'-or(UnifiedMultihopValue $Body 'execution')-cne'auto'){
        throw 'The captured Tor comparison request identity is invalid.'
    }
    $Allowed=$Path-ceq'/api/external-profile/connect'-and(UnifiedMultihopValue $Body 'profile_id' '')
    if($Path-ceq'/api/speed-lab/run'){$Allowed=(UnifiedMultihopValue $Body 'scope')-ceq'temporary'-and(UnifiedMultihopValue $Body 'topology')-ceq'external'-and(UnifiedMultihopValue $Body 'node_id' '')-and(UnifiedMultihopValue $Body 'entry_id' '')}
    if(-not$Allowed){throw 'This request cannot own Tor comparison progress.'}
    return $ID
}
function UnifiedCapturedComparisonTimeout([string]$Path,[string]$ID,[int]$Timeout){
    if($ID){if($Path-ceq'/api/speed-lab/run'){return 960};return 540}
    return $Timeout
}
function UnifiedCapturedComparisonStatus($Status,[string]$RequestID){
    $Comparison=UnifiedMultihopValue $Status 'comparison'
    return $null-ne$Comparison-and(UnifiedMultihopValue $Comparison 'request_id')-ceq$RequestID-and
        (UnifiedMultihopValue $Comparison 'last_node_measurement')-ceq'tor-last-relay-http'-and
        (UnifiedMultihopValue $Comparison 'external_measurement')-ceq'same-captured-endpoint-http'
}
# Independent read-only observer: bounded body, no proxy/redirects, no node secrets.
$script:UnifiedComparisonLastID=''
$script:UnifiedComparisonOldID=''
$script:UnifiedComparisonWatching=$false
$script:UnifiedComparisonGeneration=''
$script:UnifiedComparisonTaskGeneration=''
$script:UnifiedComparisonExpectedID=''
$script:UnifiedComparisonCallback=$null
$script:UnifiedComparisonDeadline=[DateTime]::MinValue
$script:UnifiedComparisonCompleting=$false
$script:UnifiedComparisonTask=$null
$script:UnifiedComparisonRequest=$null
$script:UnifiedComparisonCts=$null
$script:UnifiedComparisonNext=[DateTime]::MinValue
$script:UnifiedComparisonClient=New-RouterVPNControllerClient -TimeoutMilliseconds 2000 -ResponseLimit 32768
$script:UnifiedComparisonClient.MaxResponseContentBufferSize=32768
$script:UnifiedComparisonClient.Timeout=[System.Threading.Timeout]::InfiniteTimeSpan
$script:UnifiedComparisonPoller=New-Object Windows.Threading.DispatcherTimer
$script:UnifiedComparisonPoller.Interval=[TimeSpan]::FromMilliseconds(100)
function StopUnifiedComparisonProgress {
    $script:UnifiedComparisonWatching=$false
    $script:UnifiedComparisonGeneration=[Guid]::NewGuid().ToString('N')
    $script:UnifiedComparisonExpectedID='';$script:UnifiedComparisonCallback=$null
    $script:UnifiedComparisonDeadline=[DateTime]::MinValue
    try{if($null-ne$script:UnifiedComparisonCts){$script:UnifiedComparisonCts.Cancel()}}catch{}
}
function StartUnifiedComparisonProgress([string]$RequestID='',[int]$Timeout=180,[scriptblock]$OnProgress=$null) {
    StopUnifiedComparisonProgress
    if($RequestID-and$RequestID-cnotmatch'\A[a-f0-9]{32}\z'){throw 'Invalid captured comparison request identity.'}
    $script:UnifiedComparisonOldID=$script:UnifiedComparisonLastID
    $script:UnifiedComparisonExpectedID=$RequestID;$script:UnifiedComparisonCallback=$OnProgress
    $script:UnifiedComparisonDeadline=[DateTime]::UtcNow.AddSeconds([Math]::Max(1,$Timeout))
    $script:UnifiedComparisonWatching=$true
    $script:UnifiedComparisonNext=[DateTime]::MinValue
    $script:UnifiedComparisonPoller.Start()
}
function UnifiedComparisonProgressOwned([string]$RequestID){
    return $RequestID-and$script:UnifiedAsyncActive-and-not$script:UnifiedAsyncClosed-and-not$script:UnifiedAsyncCancelled-and
        $script:UnifiedComparisonWatching-and$script:UnifiedComparisonExpectedID-ceq$RequestID
}
function PollUnifiedComparisonProgress {
    if($script:UnifiedComparisonCompleting){return}
    if($script:UnifiedAsyncClosed-or$script:UnifiedAsyncCancelled-or-not(UnifiedAsyncBusy)-or[DateTime]::UtcNow-ge$script:UnifiedComparisonDeadline){StopUnifiedComparisonProgress}
    if($null-ne$script:UnifiedComparisonTask-and$script:UnifiedComparisonTask.IsCompleted){
        $Task=$script:UnifiedComparisonTask;$Request=$script:UnifiedComparisonRequest;$Cts=$script:UnifiedComparisonCts
        $Generation=$script:UnifiedComparisonTaskGeneration;$Response=$null
        $script:UnifiedComparisonCompleting=$true
        try{
            $Response=$Task.GetAwaiter().GetResult()
            $Text=$Response.Content.ReadAsStringAsync().GetAwaiter().GetResult()
            if($script:UnifiedComparisonWatching-and-not$script:UnifiedAsyncClosed-and$Generation-ceq$script:UnifiedComparisonGeneration-and$Response.IsSuccessStatusCode-and[Text.Encoding]::UTF8.GetByteCount($Text)-le32768){
                $Status=$Text|ConvertFrom-Json;$Comparison=UnifiedMultihopValue $Status 'comparison'
                $ID=UnifiedMultihopValue $Comparison 'id' ''
                $Matches=if($script:UnifiedComparisonExpectedID){UnifiedCapturedComparisonStatus $Status $script:UnifiedComparisonExpectedID}else{$ID-cne$script:UnifiedComparisonOldID}
                if($ID-is[string]-and$ID-and$Matches){
                    RefreshUnifiedMultihopComparison $Status
                    $Callback=$script:UnifiedComparisonCallback
                    if($null-ne$Callback){&$Callback $Status (GetUnifiedMultihopComparisonText $Status)}
                    $Complete=UnifiedMultihopValue $Comparison 'complete' $false
                    if($Complete-is[bool]-and$Complete-and$Generation-ceq$script:UnifiedComparisonGeneration){StopUnifiedComparisonProgress}
                }
            }
        }catch{}finally{
            if($null-ne$Response){$Response.Dispose()};if($null-ne$Request){$Request.Dispose()};if($null-ne$Cts){$Cts.Dispose()}
            if([object]::ReferenceEquals($Task,$script:UnifiedComparisonTask)){
                $script:UnifiedComparisonTask=$null;$script:UnifiedComparisonRequest=$null;$script:UnifiedComparisonCts=$null
                $script:UnifiedComparisonNext=[DateTime]::UtcNow.AddMilliseconds(500)
            }
            $script:UnifiedComparisonCompleting=$false
        }
    }
    if(-not$script:UnifiedComparisonWatching){if($null-eq$script:UnifiedComparisonTask){$script:UnifiedComparisonPoller.Stop()};return}
    if($null-eq$script:UnifiedComparisonTask-and[DateTime]::UtcNow-ge$script:UnifiedComparisonNext){
        try{
            $script:UnifiedComparisonRequest=[System.Net.Http.HttpRequestMessage]::new([System.Net.Http.HttpMethod]::Get,(([string]$BaseUrl).TrimEnd('/')+'/api/multihop/status'))
            $script:UnifiedComparisonCts=[System.Threading.CancellationTokenSource]::new()
            $script:UnifiedComparisonCts.CancelAfter([TimeSpan]::FromSeconds(2))
            $script:UnifiedComparisonTaskGeneration=$script:UnifiedComparisonGeneration
            $script:UnifiedComparisonTask=$script:UnifiedComparisonClient.SendAsync($script:UnifiedComparisonRequest,$script:UnifiedComparisonCts.Token)
        }catch{
            StopUnifiedComparisonProgress
            if($null-ne$script:UnifiedComparisonRequest){$script:UnifiedComparisonRequest.Dispose()}
            if($null-ne$script:UnifiedComparisonCts){$script:UnifiedComparisonCts.Dispose()}
            $script:UnifiedComparisonRequest=$null;$script:UnifiedComparisonCts=$null
        }
    }
}
$script:UnifiedComparisonPoller.Add_Tick({PollUnifiedComparisonProgress})
function SetUnifiedAsyncUI([bool]$Busy,[string]$Label=''){
    if($script:UnifiedAsyncClosed){return}
    foreach($N in @('UnifiedMtuButton','UnifiedSettingsButton','UnifiedPresetsButton','UnifiedNodesButton','UnifiedModeCombo','UnifiedMultihop','UnifiedOrdered','UnifiedNodeChainButton','UnifiedEntryCombo','UnifiedExitCombo','UnifiedEntryMode','UnifiedExitMode','UnifiedExecution','UnifiedBaseCombo','UnifiedCandidatesButton','UnifiedFastestNode','UnifiedForwardButton','UnifiedPerformanceButton','MtuRetestButton','MultihopConnectButton','AutoButton','ConnectButton','ExternalDirectButton','ExternalViaEntryButton','LatencyButton','DnsButton','UnifiedNodeCombo','UnifiedDnsCombo','UnifiedKillSwitch','UnifiedTorButton','UnifiedExternalNodeButton','UnifiedExternalPathButton')){
        $C=Control $N;if($null-ne$C){$C.IsEnabled=(-not$Busy -and (-not$script:UnifiedProtectionPending -or $N-ceq'UnifiedKillSwitch'))}
    }
    RefreshUnifiedOrderedControls
    $B=Control 'UnifiedConnectButton';if($null-ne$B -and $Busy -and $script:UnifiedAsyncOwnedStopRetry){$B.IsEnabled=$false;$B.Content='Retrying disconnect…';return};if($null-ne$B){$B.IsEnabled=($Busy -or -not$script:UnifiedProtectionPending);if($Busy){$B.Content=if($Label-match'(?i)connect|auto|custom|multihop|external'){'Cancel / Disconnect'}else{$Label}}}
}
function UnifiedMultihopStartupTimeout($Body){
    if([string]$Body.execution-cne'auto'){return 200}
    $InitialKeyModes=@('wg-pq','awg2-pq','max-tls-wg','max-tls-awg','max-quic-wg','max-quic-awg')
    # Empty entry mode delegates to a saved graph that may own an initial key.
    $Entry=if(-not[string]$Body.entry_mode-or([string]$Body.entry_mode)-cin$InitialKeyModes){30}else{0}
    $Exit=if(([string]$Body.exit_mode)-cin$InitialKeyModes){30}else{0}
    $Alternatives=if([string]$Body.exit_mode-ceq'auto'){2}else{1}
    $Phases=4*($Alternatives*$Entry+$Exit)
    if($Phases-eq0){return 200}
    return 210+$Phases
}
function StartUnifiedApiAsync([string]$Label,[string]$Path,[string]$Method='GET',$Body=$null,[int]$Timeout=180,[scriptblock]$OnSuccess=$null,[scriptblock]$OnFailure=$null,[scriptblock]$OnFinally=$null,[scriptblock]$OnComparison=$null){
    if($script:UnifiedAsyncClosed){return $false}
    if(UnifiedAsyncBusy){Log ("$Label refused: another Router VPN action is still running.");return $false}
    Assert-RouterVPNProfileAdmission $PSScriptRoot $Path $Method
    $script:UnifiedAsyncActive=$true
    $Req=$null;$Cts=$null
    try{
        Write-RouterVPNDesktopConnectStage 'request-observers'
        [void](CancelUnifiedRefreshAsync)
        if(Get-Command CancelUnifiedTelemetryRefreshAsync -ErrorAction SilentlyContinue){[void](CancelUnifiedTelemetryRefreshAsync)}
        $Verb=switch($Method.ToUpperInvariant()){
            'GET' {[System.Net.Http.HttpMethod]::Get}
            'POST' {[System.Net.Http.HttpMethod]::Post}
            'PUT' {[System.Net.Http.HttpMethod]::Put}
            'DELETE' {[System.Net.Http.HttpMethod]::Delete}
            default {throw "Unsupported asynchronous HTTP method: $Method"}
        }
        $ComparisonID=UnifiedCapturedComparisonRequestID $Path $Method $Body
        $Timeout=UnifiedCapturedComparisonTimeout $Path $ComparisonID $Timeout
        $Uri=([string]$BaseUrl).TrimEnd('/')+$Path
        $Req=[System.Net.Http.HttpRequestMessage]::new($Verb,$Uri)
        Set-RouterVPNControllerRequestTimeout $Req ([int]([Math]::Max(1,$Timeout)*1000))
        if($null-ne$Body){
            $Json=$Body|ConvertTo-Json -Depth 24 -Compress
            $Req.Content=[System.Net.Http.StringContent]::new($Json,[System.Text.Encoding]::UTF8,'application/json')
        }
        $Cts=[System.Threading.CancellationTokenSource]::new()
        $Cts.CancelAfter([TimeSpan]::FromSeconds([Math]::Max(1,$Timeout)))
        $script:UnifiedAsyncRequest=$Req;$script:UnifiedAsyncCts=$Cts;$script:UnifiedAsyncSuccess=$OnSuccess;$script:UnifiedAsyncFailure=$OnFailure;$script:UnifiedAsyncFinally=$OnFinally
        $script:UnifiedAsyncOwnedStopRetry=($Path-ceq'/api/disconnect/retry')
        $script:UnifiedAsyncLabel=$Label;$script:UnifiedAsyncCancelled=$false;$script:UnifiedAsyncDisconnectAfterCancel=$false
        Write-RouterVPNDesktopConnectStage 'request-send'
        $script:UnifiedAsyncTask=$script:UnifiedAsyncClient.SendAsync($Req,$Cts.Token)
        Write-RouterVPNDesktopConnectStage 'request-sent'
        if($ComparisonID-or$Path-ceq'/api/multihop/connect'){StartUnifiedComparisonProgress $ComparisonID $Timeout $OnComparison}
        SetUnifiedAsyncUI $true $Label
        Write-RouterVPNDesktopConnectStage 'request-ui-ready'
        $script:UnifiedAsyncPoller.Start()
        return $true
    }catch{
        $Detail=$_.Exception.Message
        try{
            if(-not$script:UnifiedAsyncClosed){
                try{if($null-ne$OnFailure){&$OnFailure $Detail}else{Log ("$Label failed: "+$Detail)}}catch{Log ("$Label error callback failed: "+$_.Exception.Message)}
                try{if($null-ne$OnFinally){&$OnFinally}}catch{Log ("$Label finalizer failed: "+$_.Exception.Message)}
            }
        }finally{
            try{if($null-ne$Cts){$Cts.Cancel()}}catch{}
            try{if($null-ne$Req){$Req.Dispose()}}catch{}
            try{if($null-ne$Cts){$Cts.Dispose()}}catch{}
            $script:UnifiedAsyncPoller.Stop()
            $script:UnifiedAsyncTask=$null;$script:UnifiedAsyncRequest=$null;$script:UnifiedAsyncCts=$null
            $script:UnifiedAsyncSuccess=$null;$script:UnifiedAsyncFailure=$null;$script:UnifiedAsyncFinally=$null;$script:UnifiedAsyncLabel=''
            $script:UnifiedAsyncActive=$false;$script:UnifiedAsyncOwnedStopRetry=$false
            SetUnifiedAsyncUI $false
        }
        return $false
    }
}
function CancelUnifiedApiAsync([bool]$DisconnectAfter=$false){
    if(-not(UnifiedAsyncBusy)){return $false}
    $script:UnifiedAsyncCancelled=$true
    StopUnifiedComparisonProgress
    # Repeated cancel/close events must not retract a requested disconnect.
    $script:UnifiedAsyncDisconnectAfterCancel=(-not$script:UnifiedAsyncOwnedStopRetry -and ($script:UnifiedAsyncDisconnectAfterCancel -or $DisconnectAfter))
    try{if($null-ne$script:UnifiedAsyncCts){$script:UnifiedAsyncCts.Cancel()}}catch{}
    return $true
}
function CompleteUnifiedApiAsync{
    if($script:UnifiedAsyncCompleting -or $null-eq$script:UnifiedAsyncTask -or -not$script:UnifiedAsyncTask.IsCompleted){return}
    $script:UnifiedAsyncCompleting=$true
    $Task=$script:UnifiedAsyncTask;$Req=$script:UnifiedAsyncRequest;$Cts=$script:UnifiedAsyncCts;$Success=$script:UnifiedAsyncSuccess;$Failure=$script:UnifiedAsyncFailure;$Finally=$script:UnifiedAsyncFinally;$Label=$script:UnifiedAsyncLabel
    $Resp=$null;$DisconnectAfter=$false
    $script:UnifiedAsyncPoller.Stop()
    try{
        $Resp=$Task.GetAwaiter().GetResult()
        $Text=$Resp.Content.ReadAsStringAsync().GetAwaiter().GetResult()
        if(-not$Resp.IsSuccessStatusCode){throw ("HTTP "+[int]$Resp.StatusCode+" "+$Text)}
        $Value=if([string]::IsNullOrWhiteSpace($Text)){$null}else{$Text|ConvertFrom-Json}
        if(-not$script:UnifiedAsyncCancelled -and -not$script:UnifiedAsyncClosed -and $null-ne$Success){&$Success $Value}
    }catch{
        if(-not$script:UnifiedAsyncCancelled -and -not$script:UnifiedAsyncClosed){
            try{if($null-ne$Failure){&$Failure $_.Exception.Message}else{Log ("$Label failed: "+$_.Exception.Message)}}catch{Log ("$Label error callback failed: "+$_.Exception.Message)}
        }
    }finally{
        try{
            if(-not$script:UnifiedAsyncClosed -and $null-ne$Finally){
                try{&$Finally}catch{Log ("$Label finalizer failed: "+$_.Exception.Message)}
            }
        }finally{
            try{if($null-ne$Resp){$Resp.Dispose()}}catch{}
            try{if($null-ne$Req){$Req.Dispose()}}catch{}
            try{if($null-ne$Cts){$Cts.Dispose()}}catch{}
            # Read cancellation after callbacks: a nested dispatcher may have
            # received Cancel while a callback was presenting a dialog.
            $DisconnectAfter=(-not$script:UnifiedAsyncOwnedStopRetry -and $script:UnifiedAsyncDisconnectAfterCancel)
            $script:UnifiedAsyncTask=$null;$script:UnifiedAsyncRequest=$null;$script:UnifiedAsyncCts=$null;$script:UnifiedAsyncResponse=$null
            $script:UnifiedAsyncSuccess=$null;$script:UnifiedAsyncFailure=$null;$script:UnifiedAsyncFinally=$null;$script:UnifiedAsyncLabel=''
            $script:UnifiedAsyncCancelled=$false;$script:UnifiedAsyncDisconnectAfterCancel=$false
            $script:UnifiedAsyncCompleting=$false;$script:UnifiedAsyncActive=$false;$script:UnifiedAsyncOwnedStopRetry=$false
        }
    }
    if($script:UnifiedAsyncClosed){return}
    if($DisconnectAfter){
        # Dispatch cancellation cleanup before synchronous status refresh.
        [void](StartUnifiedApiAsync 'Disconnecting…' '/api/disconnect' 'POST' @{} 20 {param($R)Log 'Disconnected'} {param($E)Log ('Disconnect failed: '+$E)} $null)
        return
    }
    SetUnifiedAsyncUI $false
    RefreshProduct
}
$script:UnifiedAsyncPoller.Add_Tick({CompleteUnifiedApiAsync})
$script:UnifiedRefreshClient=New-RouterVPNControllerClient -TimeoutMilliseconds 15000 -ResponseLimit 2097152
$script:UnifiedRefreshClient.Timeout=[System.Threading.Timeout]::InfiniteTimeSpan
$script:UnifiedRefreshTasks=@{}
$script:UnifiedRefreshRequests=@{}
$script:UnifiedRefreshCts=$null
$script:UnifiedRefreshDiscard=$false
$script:UnifiedStopRetryToken='';$script:UnifiedAsyncOwnedStopRetry=$false
$script:UnifiedProtectionPending=$false
$script:UnifiedProtectionProfileID=''
$script:UnifiedRefreshPoller=New-Object Windows.Threading.DispatcherTimer
$script:UnifiedRefreshPoller.Interval=[TimeSpan]::FromMilliseconds(100)
function UnifiedRefreshBusy { return $script:UnifiedRefreshTasks.Count -gt 0 }
function CancelUnifiedRefreshAsync {
    if(-not(UnifiedRefreshBusy)){return $false}
    $script:UnifiedRefreshDiscard=$true
    try{$script:UnifiedRefreshCts.Cancel()}catch{}
    return $true
}
function StartUnifiedRefreshAsync {
    if((UnifiedRefreshBusy) -or (UnifiedAsyncBusy)){return}
    $script:UnifiedRefreshTasks=@{};$script:UnifiedRefreshRequests=@{};$script:UnifiedRefreshDiscard=$false
    $script:UnifiedRefreshCts=[System.Threading.CancellationTokenSource]::new()
    $script:UnifiedRefreshCts.CancelAfter([TimeSpan]::FromSeconds(15))
    $Paths=[ordered]@{
        status='/api/status'
        nodes=('/api/nodes?sort='+[Uri]::EscapeDataString([string]$script:NodeSort))
        session='/api/session'
        modes='/api/logical-modes'
        multihop='/api/multihop/status'
        events=('/api/session/events?after='+[string]$script:EventSeq)
        protection='/api/profile/protection'
    }
    try{
        foreach($Key in $Paths.Keys){
            $Req=[System.Net.Http.HttpRequestMessage]::new([System.Net.Http.HttpMethod]::Get,([string]$BaseUrl)+[string]$Paths[$Key])
            $script:UnifiedRefreshRequests[$Key]=$Req
            $script:UnifiedRefreshTasks[$Key]=$script:UnifiedRefreshClient.SendAsync($Req,$script:UnifiedRefreshCts.Token)
        }
        $script:UnifiedRefreshPoller.Start()
    }catch{
        [void](CancelUnifiedRefreshAsync)
        $StateText.Text='Controller unavailable';$StateDot.Fill='#FF5D6C';$LastErrorText.Text=$_.Exception.Message
    }
}
function ApplyUnifiedRefreshSnapshot($Status,$Store,$Session,$ModesRaw,$MH,$Timeline,$Protection){
    $script:Busy=$true
    try{
        $Phase=[string](UnifiedMultihopValue $Status 'phase');$CandidateTest=$Phase-like'candidate:*';$Connected=[bool]$Status.connected-and-not$CandidateTest
        $ControllerBusy=Test-RouterVPNMutationBusyFromStatus $Status
        try{if(GetUnifiedStopRetryToken $Status){$ControllerBusy=$true}}catch{$ControllerBusy=$true}
        $ProtectionView=Get-RouterVPNProtectionPresentation -Captured $Protection -DisplayedProfileID ([string]$Store.selected_id)
        $script:UnifiedProtectionPending=[bool]$ProtectionView.Pending
        $script:UnifiedProtectionProfileID=if($ProtectionView.Valid){[string]$Store.selected_id}else{''}
        $MutationBusy=$ControllerBusy -or $script:UnifiedProtectionPending
        $Disconnecting=$Phase -match '(?i)(disconnecting|stopping)'
        $StateText.Text=if($CandidateTest){'Testing saved path'}elseif($Connected){'Connected'}elseif($Phase){$Phase}else{'Off'}
        $StateDot.Fill=if($Connected){'#35D07F'}elseif($Phase-eq'failed'){'#FF5D6C'}else{'#6B7280'}
        $Runtime=if((UnifiedMultihopValue $Status 'runtime_mode')){(UnifiedMultihopValue $Status 'runtime_mode')}else{$Status.mode}
        $ConnectionDetail.Text="Phase: $Phase Logical: $((UnifiedMultihopValue $Status 'logical_mode')) Runtime: $Runtime Base: $((UnifiedMultihopValue $Status 'base')) Router: $($Status.router_id)"
        $LastErrorText.Text=[string]$Status.last_error
        if($Store.selected_id -and -not[string]::IsNullOrWhiteSpace([string]$ProtectionView.Message)){$LastErrorText.Text+=([Environment]::NewLine+[string]$ProtectionView.Message)}
        if($CandidateTest){$ProofText.Text='Temporary path test. Disconnect stops this test; it does not select a daily connection.'}elseif($Connected){$ProofText.Text='Connected - selected-router private path proof passed.'}else{$ProofText.Text='Selected-node private path proof is not active.'}
        $DnsSaveButton.IsEnabled=-not$MutationBusy;$DnsButton.IsEnabled=$Connected
        foreach($Name in @('PairNodeButton','ImportNodeButton','DeleteNodeButton','SelectNodeButton','SelectLowestLatencyButton','ExternalDirectButton','ExternalViaEntryButton','MultihopConnectButton','UnifiedCandidatesButton','AutoButton','ConnectButton')){
            $C=Control $Name;if($null-ne$C){$C.IsEnabled=-not$MutationBusy}
        }
        foreach($Widget in @($RouterCombo,$ModeCombo,$BaseCombo,$DnsModeCombo,$DnsProtocolCombo,$DnsPresetCombo,$DnsHostBox,$DnsPortBox,$DnsServerBox,$DnsPathBox,$MultihopEntryCombo,$MultihopExitCombo,$MultihopEntryModeCombo,$MultihopExitModeCombo)){
            if($null-ne$Widget){$Widget.IsEnabled=-not$MutationBusy}
        }

        $Profiles=@($Store.profiles);$OldNode=[string]$NodesGrid.SelectedValue
        $RouterCombo.ItemsSource=$Profiles;$NodesGrid.ItemsSource=$Profiles
        $RouterCombo.Tag=$Store|ConvertTo-Json -Depth 32|ConvertFrom-Json;$NodesGrid.Tag=$Store|ConvertTo-Json -Depth 32|ConvertFrom-Json
        if($Store.selected_id){$RouterCombo.SelectedValue=[string]$Store.selected_id}
        RefreshUnifiedOrderedSelection $Store
        if($OldNode){$NodesGrid.SelectedValue=$OldNode}
        DrawMap $Profiles ([string]$Store.selected_id) $Status $MH
        $Selected=@($Profiles|Where-Object{[string]$_.id-eq[string]$Store.selected_id}|Select-Object -First 1)
        $UnifiedKill=Control 'UnifiedKillSwitch'
        if($null-ne$UnifiedKill){$UnifiedKill.Content=[string]$ProtectionView.Label;$UnifiedKill.IsChecked=$ProtectionView.Checked;$UnifiedKill.ToolTip=[string]$ProtectionView.Message;$UnifiedKill.IsEnabled=([bool]$ProtectionView.Enabled -and -not(TestUnifiedProtectionStatusBusy $Status) -and (-not$ControllerBusy -or [bool]$ProtectionView.Checked -or [bool]$ProtectionView.Pending))}
        if($Selected.Count){
            $Profile=$Selected[0]
            $Success=if((UnifiedMultihopValue $Profile 'effective_mtu_success_ratio')){[double](UnifiedMultihopValue $Profile 'effective_mtu_success_ratio')*100}else{0}
            $Perf=if((UnifiedMultihopValue $Profile 'effective_mtu_mbps')){" Retest=$([Math]::Round([double](UnifiedMultihopValue $Profile 'effective_mtu_mbps'),1))Mbps/$([Math]::Round([double](UnifiedMultihopValue $Profile 'effective_mtu_median_rtt_ms'),2))ms/$([Math]::Round($Success,1))% success"}else{''}
            $AdvancedSummary.Text="LAN=$($Profile.home_lan_access) Kill switch=$((UnifiedMultihopValue $Profile 'kill_switch_policy')) MTU policy=$((UnifiedMultihopValue $Profile 'mtu_policy')) Effective MTU=$((UnifiedMultihopValue $Profile 'effective_mtu')) source=$((UnifiedMultihopValue $Profile 'effective_mtu_source'))$Perf tested=$((UnifiedMultihopValue $Profile 'effective_mtu_tested_at')) Multihop=$((UnifiedMultihopValue $Profile 'multihop_enabled'))"
            $SettingsSummary.Text="Node=$($Profile.name) Endpoint=$((UnifiedMultihopValue $Profile 'endpoint')) Location=$((UnifiedMultihopValue $Profile 'location'))"
            $UnifiedSettings=Control 'UnifiedSettingsSummary'
            if($null-ne$UnifiedSettings){
                $AutoReq=@();if([bool]$Profile.auto_require_encrypted){$AutoReq+='Encrypted'};if([bool]$Profile.auto_require_obfuscation){$AutoReq+='Obfuscation'};if([bool](UnifiedMultihopValue $Profile 'auto_require_pq')){$AutoReq+='Post-quantum'}
                $AutoReqText=if($AutoReq.Count){$AutoReq -join '+'}else{'Off'}
                $UnifiedSettings.Text="IPv6=$((UnifiedMultihopValue $Profile 'ipv6_mode')) • MTU=$((UnifiedMultihopValue $Profile 'mtu_policy'))/$((UnifiedMultihopValue $Profile 'effective_mtu')) • LAN=$($Profile.home_lan_access) • AUTO requirements=$AutoReqText"
            }
            $UnifiedDns=Control 'UnifiedDnsCombo'
            if($null-ne$UnifiedDns -and (UnifiedMultihopValue $Profile 'dns_mode')){SetComboTag $UnifiedDns ([string](UnifiedMultihopValue $Profile 'dns_mode'))}
        }

        $Dns=$Session.dns_proof
        $DnsSummary.Text="$script:DnsPolicySummary$([Environment]::NewLine)$([Environment]::NewLine)Runtime proof: mode=$((UnifiedMultihopValue $Dns 'mode')) resolver=$((UnifiedMultihopValue $Dns 'host')) status=$($Dns.status) latency=$((UnifiedMultihopValue $Dns 'latency_ms'))ms reason=$((UnifiedMultihopValue $Dns 'reason'))"
        $Modes=DecorateModes @($ModesRaw);$ModesGrid.ItemsSource=$Modes;RefreshUnifiedModeChoices $Modes
        $HeaderDetail.Text="Native Windows product - $($Profiles.Count) linked node(s) - order $($script:NodeSort)"

        $Nodes=@($MH.nodes);$EntrySelected=[string]$MultihopEntryCombo.SelectedValue;$ExitSelected=[string]$MultihopExitCombo.SelectedValue
        $MultihopEntryCombo.ItemsSource=$Nodes;$MultihopExitCombo.ItemsSource=$Nodes
        if(-not$EntrySelected-and$MH.entry_id){$EntrySelected=[string]$MH.entry_id};if(-not$ExitSelected-and$MH.exit_id){$ExitSelected=[string]$MH.exit_id}
        if($EntrySelected){$MultihopEntryCombo.SelectedValue=$EntrySelected};if($ExitSelected){$MultihopExitCombo.SelectedValue=$ExitSelected}
        $MultihopSummary.Text="Supported=$($MH.platform_supported) Connected=$($MH.connected) Actual exit=$($MH.actual_exit_id) Runtime=$($MH.runtime_exit_mode) Entry bases=$(@($MH.supported_entry_bases)-join',') Exit modes=$(@($MH.supported_exit_modes)-join',')"
        RefreshUnifiedMultihopComparison $MH

        if($null-ne$Timeline.events){
        foreach($Event in @($Timeline.events)){
            $Seq=[uint64]$Event.seq;if($Seq-le$script:EventSeq){continue}
            $Parts=@([string]$Event.phase);if((UnifiedMultihopValue $Event 'runtime_mode')){$Parts+=("runtime="+(UnifiedMultihopValue $Event 'runtime_mode'))};if((UnifiedMultihopValue $Event 'base')){$Parts+=("base="+(UnifiedMultihopValue $Event 'base'))};if((UnifiedMultihopValue $Event 'message')){$Parts+=(UnifiedMultihopValue $Event 'message')}
            Log ("Session #$Seq $($Event.type): $($Parts-join' | ')");$script:EventSeq=$Seq
        }
        }
        if([uint64]$Timeline.last_event_seq-gt$script:EventSeq){$script:EventSeq=[uint64]$Timeline.last_event_seq}

        $UnifiedConnect=Control 'UnifiedConnectButton'
        if($null-ne$UnifiedConnect){
            $UnifiedConnect.Content=if($Disconnecting){'Disconnecting…'}elseif($script:UnifiedProtectionPending){'Connect'}elseif($Connected-or$MutationBusy){'Disconnect'}else{'Connect'}
            $UnifiedConnect.IsEnabled=(-not$Disconnecting -and -not$script:UnifiedProtectionPending)
        }
        SetUnifiedStopRetryPresentation $Status
        foreach($Name in @('UnifiedMultihop','UnifiedOrdered','UnifiedNodeChainButton','UnifiedModeCombo','UnifiedDnsCombo','UnifiedFastestNode')){
            $C=Control $Name;if($null-ne$C){$C.IsEnabled=-not$MutationBusy}
        }
        RefreshUnifiedOrderedControls
    }finally{$script:Busy=$false}
}
function CompleteUnifiedRefreshAsync {
    if(-not(UnifiedRefreshBusy)){return}
    foreach($Task in $script:UnifiedRefreshTasks.Values){if(-not$Task.IsCompleted){return}}
    $Discard=$script:UnifiedRefreshDiscard;$Payload=@{};$Responses=@()
    $script:UnifiedRefreshPoller.Stop()
    try{
        foreach($Key in @($script:UnifiedRefreshTasks.Keys)){
            $Resp=$script:UnifiedRefreshTasks[$Key].GetAwaiter().GetResult();$Responses+=$Resp
            $Text=$Resp.Content.ReadAsStringAsync().GetAwaiter().GetResult()
            if($Key-ceq'protection' -and [int]$Resp.StatusCode-eq400){$Payload[$Key]=$null;continue}
            if(-not$Resp.IsSuccessStatusCode){throw ("refresh "+$Key+" HTTP "+[int]$Resp.StatusCode+" "+$Text)}
            $Payload[$Key]=if([string]::IsNullOrWhiteSpace($Text)){$null}else{$Text|ConvertFrom-Json}
        }
        if(-not$Discard){ApplyUnifiedRefreshSnapshot $Payload.status $Payload.nodes $Payload.session $Payload.modes $Payload.multihop $Payload.events $Payload.protection}
    }catch{
        if(-not$Discard){$StateText.Text='Controller unavailable';$StateDot.Fill='#FF5D6C';$LastErrorText.Text=$_.Exception.Message}
    }finally{
        foreach($Resp in $Responses){try{$Resp.Dispose()}catch{}}
        foreach($Req in $script:UnifiedRefreshRequests.Values){try{$Req.Dispose()}catch{}}
        try{$script:UnifiedRefreshCts.Dispose()}catch{}
        $script:UnifiedRefreshTasks=@{};$script:UnifiedRefreshRequests=@{};$script:UnifiedRefreshCts=$null;$script:UnifiedRefreshDiscard=$false
    }
}
$script:UnifiedRefreshPoller.Add_Tick({CompleteUnifiedRefreshAsync})
function GetUnifiedPresets{$raw=Read-RouterVPNUIState -LegacyDirectory $PSScriptRoot -Name 'windows-custom-presets-v1.json';if(-not$raw){return @()};try{$values=ConvertFrom-Json -InputObject $raw;foreach($value in $values){$value}}catch{return @()}}
function SaveUnifiedPresets($Values){Write-RouterVPNUIState -LegacyDirectory $PSScriptRoot -Name 'windows-custom-presets-v1.json' -Text (ConvertTo-Json -InputObject @($Values) -Depth 8)}
function GetUnifiedModeID{$raw=Read-RouterVPNUIState -LegacyDirectory $PSScriptRoot -Name 'windows-selected-mode-v1.txt';if(-not[string]::IsNullOrWhiteSpace($raw)){return $raw.Trim()};return 'smart-auto'}
function New-RouterVPNQuickDNSPayload {
 param($Captured,[string]$DisplayedProfileID,[string]$Mode)
 if($Mode -notin @('home','rescue')){throw 'Open DNS details to configure or select a measured resolver.'}
 $Fields=@{mode=$Mode;port=0}
 if($Mode -eq 'home' -and [string]$Captured.mode -ceq 'home'){
  foreach($Key in @('protocol','host','port','server_name','path')){
   if($null -ne $Captured.PSObject.Properties[$Key]){$Fields[$Key]=$Captured.$Key}
  }
 }
 New-RouterVPNDNSPolicyPayload -Captured $Captured -DisplayedProfileID $DisplayedProfileID -Fields $Fields
}
function SetUnifiedDNSPreset {
 param([string]$Mode)
 $DisplayedProfileID=[string]$RouterCombo.SelectedValue
 if([string]::IsNullOrEmpty($DisplayedProfileID)){throw 'Select a node before changing DNS.'}
 $Captured=Api '/api/dns/policy' -Timeout 5
 $Body=New-RouterVPNQuickDNSPayload -Captured $Captured -DisplayedProfileID $DisplayedProfileID -Mode $Mode
 [void](Api '/api/dns/policy' 'POST' $Body 10)
}
function SaveUnifiedModeID([string]$Value){Write-RouterVPNUIState -LegacyDirectory $PSScriptRoot -Name 'windows-selected-mode-v1.txt' -Text $Value}
function GetUnifiedPresetsForSave($Values,[string]$Name,[string]$EditingName){
    $editingSame=[string]::Equals($Name, $EditingName)
    foreach($preset in @($Values)){
        if([string]::Equals([string]$preset.name, $EditingName)){continue}
        if(-not $editingSame -and [string]$preset.name -eq $Name){
            throw 'A different saved CUSTOM preset already uses this name. Choose another name or open that preset to edit it.'
        }
        $preset
    }
}
function RefreshUnifiedModeChoices($Modes){
    $Wanted=GetUnifiedModeID
    $Values=New-Object System.Collections.ArrayList
    [void]$Values.Add([pscustomobject]@{id='smart-auto';display='SMART AUTO — recommended';available=$true})
    [void]$Values.Add([pscustomobject]@{id='auto';display='AUTO — first proven path';available=$true})
    foreach($M in @($Modes)){
        if($null -eq $M){continue}
        $Reason=[string]$M.reason_text
        $Label=if([bool]$M.available){[string]$M.name}else{"$($M.name) — unavailable: $Reason"}
        [void]$Values.Add([pscustomobject]@{id=[string]$M.id;display=$Label;available=[bool]$M.available})
    }
    foreach($P in @(GetUnifiedPresets)){
        [void]$Values.Add([pscustomobject]@{id=('custom:'+[string]$P.name);display=('CUSTOM • '+[string]$P.name);available=$true})
    }
    if([array]::IndexOf([object[]]$Values.id, $Wanted) -lt 0){
        [void]$Values.Add([pscustomobject]@{id=$Wanted;display=($Wanted+' — unavailable');available=$false})
    }
    [void]$Values.Add([pscustomobject]@{id='action:create-custom';display='New CUSTOM preset…';available=$true})
    $script:UnifiedModeChoices=@($Values)
    $ModeCombo.ItemsSource=$script:UnifiedModeChoices
    $ModeCombo.SelectedValue=$Wanted
}
function UnifiedSelectedProfile{try{$S=$RouterCombo.Tag;$ID=[string]$RouterCombo.SelectedValue;if($null-eq$S -or -not$ID -or [string]$S.selected_id -cne $ID){return $null};$Found=@($S.profiles|Where-Object{[string]$_.id -ceq $ID});if($Found.Count-ne1){return $null};return $Found[0]}catch{return $null}}
function OpenUnifiedDetail([int]$Index){(Control 'UnifiedShell').Visibility='Collapsed';(Control 'LegacyDetailTabs').Visibility='Visible';(Control 'LegacyDetailTabs').SelectedIndex=$Index;(Control 'UnifiedBackButton').Visibility='Visible'}
function BackUnifiedMap{(Control 'LegacyDetailTabs').Visibility='Collapsed';(Control 'UnifiedBackButton').Visibility='Collapsed';(Control 'UnifiedShell').Visibility='Visible';RefreshProduct}
function GetUnifiedStopRetryToken($Status){
    if($null-eq$Status){throw 'Refresh controller status before changing the connection.'}
    $Pending=$Status.PSObject.Properties['stop_pending']
    if($null-eq$Pending){return ''}
    if($Pending.Value -isnot [bool]){throw 'The controller returned an invalid Stop receipt.'}
    if(-not$Pending.Value){return ''}
    if($Status.stop_token -isnot [string] -or [string]$Status.stop_token -cnotmatch '^[0-9a-f]{32}$'){throw 'The controller returned an invalid Stop retry token.'}
    return [string]$Status.stop_token
}
function TestUnifiedProtectionStatusBusy($Status){
    try{
        [void](GetUnifiedStopRetryToken $Status)
        $Ordinary=$Status|Select-Object * -ExcludeProperty stop_pending,stop_token
        return (Test-RouterVPNMutationBusyFromStatus $Ordinary)
    }catch{return $true}
}
function AssertUnifiedProtectionMutationIdle([bool]$Enabled){
    if($Enabled){Assert-RouterVPNMutationIdle 'changing persistent kill-switch policy';return}
    if((UnifiedAsyncBusy) -or (TestUnifiedProtectionStatusBusy (Api '/api/status' -Timeout 3))){throw 'Wait for the active connection to stop before retrying protection Off.'}
}
function SetUnifiedStopRetryPresentation($Status){
    $script:UnifiedStopRetryToken=''
    $Button=Control 'UnifiedConnectButton'
    try{$Token=GetUnifiedStopRetryToken $Status}catch{if($null-ne$Button){$Button.Content='Checking…';$Button.IsEnabled=$false};return}
    if($Token){
        $script:UnifiedStopRetryToken=$Token
        if($null-ne$Button){$Stopping=[string]$Status.phase -match '(?i)(disconnecting|stopping)';$Button.Content=if($Stopping){'Disconnecting…'}else{'Retry Disconnect'};$Button.IsEnabled=(-not$Stopping -and -not(UnifiedAsyncBusy))}
    }
}
function StartUnifiedStopRetry([string]$Token){
    if($Token -cnotmatch '^[0-9a-f]{32}$'){throw 'Refresh the original Stop receipt before retrying.'}
    # Retry is a captured cleanup action. Never preempt another local request.
    if(UnifiedAsyncBusy){Log 'Another owned action is pending; refresh before retrying Disconnect.';return}
    [void](StartUnifiedApiAsync 'Retrying disconnect…' '/api/disconnect/retry' 'POST' @{stop_token=$Token} 20 {param($R)Log 'Disconnect cleanup completed'} {param($E)Log ('Disconnect retry refused or failed: '+$E)} $null)
}
function UnifiedConnect{
    $CapturedRetry=[string]$script:UnifiedStopRetryToken
    if($CapturedRetry){try{StartUnifiedStopRetry $CapturedRetry}catch{Log $_.Exception.Message};return}
    if($script:UnifiedAsyncOwnedStopRetry){return}
    if(UnifiedAsyncBusy){
        [void](CancelUnifiedApiAsync $true)
        Log 'Cancelling active Router VPN action; disconnect will follow cleanup.'
        return
    }
    try{
        Write-RouterVPNDesktopConnectStage 'action-status'
        $Status=Api '/api/status' -Timeout 3;$Phase=[string]$Status.phase
        $RetryToken=GetUnifiedStopRetryToken $Status
        if($RetryToken){StartUnifiedStopRetry $RetryToken;return}
        if($script:UnifiedProtectionPending){throw 'Complete protection recovery before starting a connection.'}
        if([bool]$Status.connected -or $Phase -match '^(starting|checking)|trying|proving'){
            [void](StartUnifiedApiAsync 'Disconnecting…' '/api/disconnect' 'POST' @{} 20 {param($R)Log 'Disconnected'} {param($E)Log ('Disconnect failed: '+$E)} $null)
            return
        }
        $Path='';$Body=@{};$Timeout=180;$Label='Connecting…'
        Write-RouterVPNDesktopConnectStage 'action-select'
        if(Test-RouterVPNProfileLoadPending $PSScriptRoot){throw 'Recover the pending connection profile in Settings before connecting.'}
        $P=UnifiedSelectedProfile
        if(-not$P-or-not[string]$P.id){throw 'The selected node is unavailable. Refresh the node list before connecting.'}
        if(([string]$P.node_kind).ToLowerInvariant()-cnotin@('','router-vpn','external')){throw 'The selected node type is invalid.'}
        if($P-and(([string]$P.node_kind).ToLowerInvariant()-eq'external')){
            $Path='/api/external-profile/connect';$Body=(NewUnifiedExternalPrimaryBody $P $RouterCombo.Tag);$Timeout=180;$Label='Connecting external exit…'
        }elseif((Control 'UnifiedMultihop').IsChecked -and $null-ne(Control 'UnifiedOrdered') -and (Control 'UnifiedOrdered').IsChecked){
            $Ordered=Get-RouterVPNOrderedConnectionSnapshot $Window
            $Capability=Api '/api/multihop/status' -Timeout 5
            $Supported=Get-RouterVPNOrderedValue $Capability 'ordered_nodes_supported' $false
            if($Supported-isnot[bool]-or-not$Supported){throw 'This controller has not enabled the ordered native host. The complete path is retained; update the app before connecting it.'}
            $Store=Api '/api/profiles' -Timeout 5
            $RequestedExecution=[string]$Ordered.multihop_execution
            $ExecutionCapability=Get-RouterVPNOrderedExecutionCapability $Ordered.multihop_nodes $RequestedExecution ([string]$P.id)
            if(-not(Test-RouterVPNOrderedExecutionAdvertised $Capability $ExecutionCapability $RequestedExecution)){throw 'This native controller has not enabled the selected ordered execution. Your complete path is retained.'}
            $Draft=[pscustomobject]@{control_id=[string]$P.id;nodes=$Ordered.multihop_nodes;execution=$RequestedExecution;profile_tokens=(Get-RouterVPNOrderedValue (Control 'UnifiedNodeChainButton').Tag 'profile_tokens')}
            $Body=New-RouterVPNOrderedConnectPayload $Draft $Store
            $Path='/api/multihop/connect';$Timeout=380;$Label='Connecting ordered nodes…'
        }elseif((Control 'UnifiedMultihop').IsChecked){
            $Entry=[string]$MultihopEntryCombo.SelectedValue;$Exit=[string]$MultihopExitCombo.SelectedValue
            if(-not$Entry-or-not$Exit-or$Entry-eq$Exit){throw 'Multihop requires different entry and exit nodes.'}
            $Path='/api/multihop/connect';$Body=@{entry_id=$Entry;exit_id=$Exit;base=(BaseChoice);entry_mode=(MultihopEntryModeChoice);exit_mode=(MultihopExitModeChoice)};$Body.execution=[string](Control 'UnifiedExecution').SelectedItem.Tag;$Timeout=UnifiedMultihopStartupTimeout $Body;$Label='Connecting multihop…'
        }else{
                $ID=[string]$ModeCombo.SelectedValue;if(-not$ID){$ID='smart-auto'}
                if($ID-eq'action:create-custom'){ShowUnifiedCustomBuilder -NewPreset;return}
                if($ID-eq'smart-auto'){$Path='/api/strategy/smart-auto';$Timeout=240;$Label='SMART AUTO…'}
                elseif($ID-eq'auto'){$Path='/api/strategy/auto';$Timeout=200;$Label='AUTO…'}
                elseif($ID.StartsWith('custom:')){
                    $Name=$ID.Substring(7);$Preset=@(GetUnifiedPresets|Where-Object{[string]::Equals([string]$_.name, $Name)}|Select-Object -First 1)
                    if(-not$Preset){throw 'Saved CUSTOM preset is missing.'}
                    $Path='/api/strategy/custom';$Body=@{expected_selected_node_id=[string]$P.id;layers=@($Preset.layers)};$Timeout=240;$Label='CUSTOM…'
                }else{
                    $Choice=@($script:UnifiedModeChoices|Where-Object{[string]$_.id-eq$ID}|Select-Object -First 1)
                    if($Choice-and-not[bool]$Choice.available){throw [string]$Choice.display}
                    $Path='/api/connect-logical';$Body=@{mode=$ID;base=(BaseChoice)};$Timeout=180;$Label='Connecting…'
                }
        }
        # This callback uses only its response and the original script's Log.
        # A dynamic-module closure would detach it from that function scope.
        $Success={param($R)
            if($null-ne$R.runtime_mode){Log ('Connected winner: '+[string]$R.runtime_mode)}
            elseif($null-ne$R.profile){Log ('External connected: '+[string]$R.profile.name)}
            elseif($null-ne$R.entry_id){Log ("Multihop connected entry=$($R.entry_id) exit=$($R.exit_id)")}
            else{Log 'Connection proved.'}
        }
        Write-RouterVPNDesktopConnectStage 'action-dispatch'
        [void](StartUnifiedApiAsync $Label $Path 'POST' $Body $Timeout $Success {param($E)Log ('Connect failed: '+$E)} $null)
    }catch{Log ('Connect failed: '+$_.Exception.Message);RefreshProduct}
}
# Candidate measurements live only in this owned dialog; direct RTT caches are never changed.
function BeginUnifiedCandidateEntryChoice{
    $script:UnifiedEntryChoice=if($script:Busy -or (UnifiedAsyncBusy)){$null}else{@{Previous=[string]$MultihopEntryCombo.SelectedValue;Changed=$false}}
}
function MarkUnifiedCandidateEntryChoice{
    if($null-ne$script:UnifiedEntryChoice -and -not$script:Busy -and -not(UnifiedAsyncBusy)){$script:UnifiedEntryChoice.Changed=$true}
}
function CommitUnifiedCandidateEntryChoice{
    $Choice=$script:UnifiedEntryChoice;$script:UnifiedEntryChoice=$null
    if($null-ne$Choice -and $Choice.Changed -and -not$script:Busy -and -not(UnifiedAsyncBusy) -and [string]$MultihopEntryCombo.SelectedValue -and [string]$MultihopEntryCombo.SelectedValue-ne$Choice.Previous){ShowUnifiedCandidates}
}
function TestUnifiedCandidateCurrent($State){
    return -not$State.Closed -and [object]::ReferenceEquals($script:UnifiedCandidates,$State) -and [string]$MultihopEntryCombo.SelectedValue-eq$State.EntryID -and [string](BaseChoice)-ceq$State.Base
}
function TestUnifiedCandidateFresh($State){
    return (TestUnifiedCandidateCurrent $State) -and -not$State.Cancelled -and $null-ne$State.Receipt -and [DateTimeOffset]::UtcNow-lt$State.Expires
}
function TestUnifiedCandidateBase([string]$Base,[string]$Mode,[string]$Requested){
    return @('auto','wg','awg')-ccontains$Requested -and ($Requested-ceq'auto' -or $Requested-ceq$Base) -and (($Base-ceq'wg' -and $Mode-ceq'wg') -or ($Base-ceq'awg' -and @('awg2-fast','awg2-strong')-ccontains$Mode))
}
function UnifiedCandidateBaseLabel([string]$Mode){
    if($Mode-ceq'awg2-fast'){return 'AmneziaWG Fast'};if($Mode-ceq'awg2-strong'){return 'AmneziaWG Strong'};return 'WireGuard'
}
function UnifiedCandidateNumber($Value,[string]$Name){
    # Read the member directly: a PowerShell function return enumerates arrays,
    # which would turn a one-item JSON array into an apparently numeric scalar.
    $Number=$null
    if($null-ne$Value){
        if($Value-is[System.Collections.IDictionary]){if($Value.Contains($Name)){$Number=$Value[$Name]}}
        else{$Property=$Value.PSObject.Properties[$Name];if($null-ne$Property){$Number=$Property.Value}}
    }
    if($Number-isnot[byte] -and $Number-isnot[int16] -and $Number-isnot[int32] -and $Number-isnot[int64] -and $Number-isnot[single] -and $Number-isnot[double] -and $Number-isnot[decimal]){return [double]::NaN}
    return [double]$Number
}
function ReadUnifiedCandidateReceipt($State,$Receipt){
    $State.Receipt=$null;$State.Expires=[DateTimeOffset]::MinValue
    if([int](UnifiedMultihopValue $Receipt 'schema' 0)-ne1 -or [string](UnifiedMultihopValue $Receipt 'request_id' '')-cne$State.RequestID -or [string](UnifiedMultihopValue $Receipt 'entry_id' '')-cne$State.EntryID -or -not(TestUnifiedCandidateBase ([string](UnifiedMultihopValue $Receipt 'entry_base' '')) ([string](UnifiedMultihopValue $Receipt 'entry_mode' '')) $State.Base) -or (UnifiedMultihopValue $Receipt 'drained' $false)-isnot[bool] -or -not(UnifiedMultihopValue $Receipt 'drained' $false)){throw 'The routed measurement receipt does not match this entry and request, or cleanup is incomplete.'}
    $Expiry=[DateTimeOffset]::MinValue;$Measured=[DateTimeOffset]::MinValue
    if(-not[DateTimeOffset]::TryParse([string](UnifiedMultihopValue $Receipt 'expires_at' ''),[ref]$Expiry) -or -not[DateTimeOffset]::TryParse([string](UnifiedMultihopValue $Receipt 'measured_at' ''),[ref]$Measured) -or $Expiry-le[DateTimeOffset]::UtcNow -or $Expiry-le$Measured){throw 'This routed measurement receipt has expired or has no valid measurement time. Retest.'}
    $Results=@{};$Errors=@{}
    $RawResults=UnifiedMultihopValue $Receipt 'results' @();$RawErrors=UnifiedMultihopValue $Receipt 'errors' @()
    if($null-eq$RawResults){$RawResults=@()};if($null-eq$RawErrors){$RawErrors=@()}
    foreach($R in @($RawResults)){
        $ID=[string](UnifiedMultihopValue $R 'id' '')
        if(-not$State.Names.Contains($ID) -or $Results.ContainsKey($ID)){throw 'The routed response contains an unknown or duplicate candidate.'}
        $Results[$ID]=$R
    }
    foreach($E in @($RawErrors)){
        $ID=[string](UnifiedMultihopValue $E 'id' '')
        if(-not$State.Names.Contains($ID) -or $Errors.ContainsKey($ID)){throw 'The routed response contains an unknown or duplicate failure.'}
        $Errors[$ID]=[string](UnifiedMultihopValue $E 'error' 'Routed response unavailable')
    }
    $Rows=@();$Eligible=@{};$EntryBase=[string](UnifiedMultihopValue $Receipt 'entry_base' '');$EntryMode=[string](UnifiedMultihopValue $Receipt 'entry_mode' '');$EntryLabel=UnifiedCandidateBaseLabel $EntryMode
    foreach($ID in $State.Names.Keys){
        if(-not$Results.ContainsKey($ID) -and -not$Errors.ContainsKey($ID)){throw 'The routed receipt did not account for every requested candidate. Retest.'}
        $Good=$false;$Median=0.0;$Trimmed=0.0;$Reason='No routed response';$Samples=0;$Failed=0
        if($Results.ContainsKey($ID)){
            $R=$Results[$ID];$Samples=UnifiedCandidateNumber $R 'samples';$Failed=UnifiedCandidateNumber $R 'failed';$Median=UnifiedCandidateNumber $R 'median_ms';$Trimmed=UnifiedCandidateNumber $R 'trimmed_mean_ms'
            $Min=UnifiedCandidateNumber $R 'min_ms';$Max=UnifiedCandidateNumber $R 'max_ms';$P90=UnifiedCandidateNumber $R 'p90_ms';$Average=UnifiedCandidateNumber $R 'average_ms'
            $Good=$Samples-eq50 -and $Failed-eq0
            foreach($Number in @($Min,$Median,$Trimmed,$Average,$P90,$Max)){$Good=$Good -and $Number-gt0 -and $Number-le60000 -and -not[Double]::IsNaN($Number) -and -not[Double]::IsInfinity($Number)}
            $Good=$Good -and $Min-le$Median -and $Median-le$P90 -and $P90-le$Max -and $Min-le$Trimmed -and $Trimmed-le$Max -and $Min-le$Average -and $Average-le$Max
            $Reason="$Samples successful samples, $Failed failed; exactly 50 and no failures are required"
        }
        if($Errors.ContainsKey($ID)){$Good=$false;$Reason=$Errors[$ID]}
        $Response=if($Good){'via {0} · TCP response {1:F1} ms median · {2:F1} ms trimmed mean · {3} samples' -f $State.EntryName,$Median,$Trimmed,$Samples}else{'via '+$State.EntryName+' · unavailable — '+$Reason}
        $Row=[pscustomobject]@{id=[string]$ID;name=[string]$State.Names[$ID];response=($Response+' | '+$EntryLabel);eligible=$Good;median_ms=if($Good){$Median}else{$null};trimmed_mean_ms=if($Good){$Trimmed}else{$null}}
        $Rows+=,$Row;if($Good){$Eligible[$ID]=$Row}
    }
    $Fastest=[string](UnifiedMultihopValue $Receipt 'fastest_id' '')
    $Expected='';$Best=[double]::PositiveInfinity
    foreach($ID in $Eligible.Keys){$Score=[double]$Eligible[$ID].trimmed_mean_ms;if($Score-lt$Best -or ($Score-eq$Best -and (-not$Expected -or [string]::CompareOrdinal($ID,$Expected)-lt0))){$Best=$Score;$Expected=[string]$ID}}
    if($Fastest-cne$Expected){throw 'The fastest candidate does not match the complete routed trimmed-mean ranking. Retest.'}
    $State.Receipt=$Receipt;$State.EntryBase=$EntryBase;$State.EntryMode=$EntryMode;$State.Expires=$Expiry;$State.Rows=$Rows;$State.Eligible=$Eligible;$State.FastestID=$Fastest
}
function TestUnifiedCandidateValidation($State,$Value){
    return (TestUnifiedCandidateFresh $State) -and $State.Eligible.ContainsKey($State.PendingExit) -and (UnifiedMultihopValue $Value 'ok' $false)-is[bool] -and (UnifiedMultihopValue $Value 'ok' $false) -and (UnifiedMultihopValue $Value 'measured' $false)-is[bool] -and (UnifiedMultihopValue $Value 'measured' $false) -and [string](UnifiedMultihopValue $Value 'request_id' '')-ceq$State.RequestID -and [string](UnifiedMultihopValue $Value 'entry_id' '')-ceq$State.EntryID -and [string](UnifiedMultihopValue $Value 'exit_id' '')-ceq$State.PendingExit -and [string](UnifiedMultihopValue $Value 'entry_base' '')-ceq$State.EntryBase -and [string](UnifiedMultihopValue $Value 'entry_mode' '')-ceq$State.EntryMode
}
function UpdateUnifiedCandidateButtons($State){
    $Idle=$null-eq$State.Task -and $null-eq$State.CancelTask -and -not$State.Cancelled
    $Fresh=$Idle -and (TestUnifiedCandidateFresh $State)
    $Row=$State.List.SelectedItem
    $State.Select.IsEnabled=$Fresh -and $null-ne$Row -and [bool]$Row.eligible
    $State.Fastest.IsEnabled=$Fresh -and [bool]$State.FastestID
    $State.Retest.IsEnabled=$Idle
    $State.Cancel.IsEnabled=[bool]$State.RequestID -and $null-eq$State.CancelTask
    if($null-ne$State.Receipt -and -not$Fresh -and $Idle){$State.Status.Text='Measurements expired or the entry changed. Retest before selecting an exit.'}
}
function NewUnifiedCandidateRequest($State,[string]$Path,$Body,[int]$Timeout=180){
    $Req=[System.Net.Http.HttpRequestMessage]::new([System.Net.Http.HttpMethod]::Post,(([string]$BaseUrl).TrimEnd('/')+$Path))
    Set-RouterVPNControllerRequestTimeout $Req ([int]($Timeout*1000))
    $Req.Content=[System.Net.Http.StringContent]::new(($Body|ConvertTo-Json -Depth 8 -Compress),[System.Text.Encoding]::UTF8,'application/json')
    $Cts=[System.Threading.CancellationTokenSource]::new();$Cts.CancelAfter([TimeSpan]::FromSeconds($Timeout))
    try{$Task=$State.Client.SendAsync($Req,$Cts.Token);return @{Task=$Task;Request=$Req;Cts=$Cts}}catch{$Req.Dispose();$Cts.Dispose();throw}
}
function StartUnifiedCandidates($State){
    if(-not(TestUnifiedCandidateCurrent $State) -or $null-ne$State.Task -or $null-ne$State.CancelTask -or $State.RequestID){return}
    # Publish the nonce before SendAsync so even a queued POST can be cancelled.
    $State.RequestID=[Guid]::NewGuid().ToString('N');$State.Cancelled=$false;$State.CancelAck=$false;$State.PendingExit='';$State.Receipt=$null;$State.Eligible=@{};$State.FastestID='';$State.LastError='';$State.Rows=@();$State.List.ItemsSource=$null;$State.Action='';$State.Operation='measure'
    $State.Status.Text='Measuring 50 TCP responses per candidate via '+$State.EntryName+' with its saved Start Layer and DNS. Selection and Connect remain separate.'
    try{$Job=NewUnifiedCandidateRequest $State '/api/multihop/candidates' @{request_id=$State.RequestID;entry_id=$State.EntryID;base=$State.Base;candidate_ids=@($State.Names.Keys);samples=50};$State.Task=$Job.Task;$State.Request=$Job.Request;$State.Cts=$Job.Cts}catch{$State.LastError=$_.Exception.Message;StopUnifiedCandidates $State 'cancel'}
    UpdateUnifiedCandidateButtons $State
}
function FinishUnifiedCandidateCancel($State){
    if(-not$State.CancelAck -or $null-ne$State.Task -or $null-ne$State.CancelTask){return}
    $Action=$State.Action;$State.RequestID='';$State.Cancelled=$false;$State.CancelAck=$false;$State.Action=''
    if($Action-eq'close'){$State.AllowClose=$true;$State.Dialog.Close();return}
    if($Action-eq'retest'){StartUnifiedCandidates $State;return}
    $State.Status.Text=if($State.LastError){$State.LastError+' Native cleanup is confirmed. Retest to measure again.'}else{'Cancelled. Native cleanup is confirmed. Retest to measure again.'}
    UpdateUnifiedCandidateButtons $State
}
function StopUnifiedCandidates($State,[string]$Action='cancel'){
    if($State.Closed){return}
    # Retest and close never reuse an old nonce or allow a late result to win.
    if($State.Action-ne'close'){$State.Action=$Action}
    $State.Cancelled=$true;$State.Receipt=$null;$State.Eligible=@{};$State.FastestID=''
    if(-not$State.RequestID){$State.CancelAck=$true;FinishUnifiedCandidateCancel $State;return}
    try{if($null-ne$State.Cts){$State.Cts.Cancel()}}catch{}
    if($null-eq$State.CancelTask -and -not$State.CancelAck){
        $State.Status.Text='Cancelling and waiting for native cleanup…'
        try{$Job=NewUnifiedCandidateRequest $State '/api/multihop/candidates/cancel' @{request_id=$State.RequestID};$State.CancelTask=$Job.Task;$State.CancelRequest=$Job.Request;$State.CancelCts=$Job.Cts}catch{$State.Status.Text='Cleanup could not be confirmed: '+$_.Exception.Message+'. Retry Cancel.'}
    }
    UpdateUnifiedCandidateButtons $State
}
function SelectUnifiedCandidate($State,[string]$ID){
    if($null-ne$State.Task -or $null-ne$State.CancelTask -or -not(TestUnifiedCandidateFresh $State) -or -not$State.Eligible.ContainsKey($ID)){UpdateUnifiedCandidateButtons $State;return}
    $State.PendingExit=$ID;$State.Operation='validate';$State.Status.Text='Checking that this measurement still belongs to the current entry, network and saved settings…'
    try{$Job=NewUnifiedCandidateRequest $State '/api/multihop/candidates/validate' @{request_id=$State.RequestID;entry_id=$State.EntryID;exit_id=$ID} 15;$State.Task=$Job.Task;$State.Request=$Job.Request;$State.Cts=$Job.Cts}catch{$State.LastError=$_.Exception.Message;StopUnifiedCandidates $State 'cancel'}
    UpdateUnifiedCandidateButtons $State
}
function PollUnifiedCandidates($State){
    if($State.Closed){return}
    if(-not(TestUnifiedCandidateCurrent $State) -and -not$State.Cancelled){$State.LastError='The selected entry changed; this measurement was discarded.';StopUnifiedCandidates $State 'close'}
    if($null-ne$State.Task -and $State.Task.IsCompleted){
        $Response=$null;$Value=$null;$ErrorText=''
        try{$Response=$State.Task.GetAwaiter().GetResult();$Text=$Response.Content.ReadAsStringAsync().GetAwaiter().GetResult();if(-not$Response.IsSuccessStatusCode){throw ('HTTP '+[int]$Response.StatusCode+' '+$Text)};$Value=$Text|ConvertFrom-Json}catch{$ErrorText=$_.Exception.Message}finally{
            if($null-ne$Response){$Response.Dispose()};$State.Request.Dispose();$State.Cts.Dispose();$State.Task=$null;$State.Request=$null;$State.Cts=$null
        }
        if(-not$State.Cancelled -and (TestUnifiedCandidateCurrent $State)){
            try{
                if($ErrorText){throw $ErrorText}
                if($State.Operation-eq'measure'){
                    ReadUnifiedCandidateReceipt $State $Value;$State.List.ItemsSource=@($State.Rows)
                    $State.Status.Text='Routed TCP response medians and 10% trimmed means. Complete zero-failure results determine Fastest; unavailable candidates cannot be selected from this measured list. Choose an exit, then use Connect on the main sheet.'
                }elseif($State.Operation-eq'validate'){
                    if(-not(TestUnifiedCandidateValidation $State $Value)){throw 'The routed selection receipt is stale or does not match this candidate. Retest.'}
                    $MultihopExitCombo.SelectedValue=$State.PendingExit
                    Log ('Selected exit '+$State.Names[$State.PendingExit]+' from a current routed measurement via '+$State.EntryName+'. Use Connect to start the VPN.')
                    StopUnifiedCandidates $State 'close'
                }
            }catch{$State.LastError=$_.Exception.Message;StopUnifiedCandidates $State 'cancel'}
        }
    }
    if($null-ne$State.CancelTask -and $State.CancelTask.IsCompleted){
        $Response=$null
        try{$Response=$State.CancelTask.GetAwaiter().GetResult();$Text=$Response.Content.ReadAsStringAsync().GetAwaiter().GetResult();if(-not$Response.IsSuccessStatusCode){throw ('HTTP '+[int]$Response.StatusCode+' '+$Text)};$Value=$Text|ConvertFrom-Json
            if((UnifiedMultihopValue $Value 'ok' $false)-isnot[bool] -or -not(UnifiedMultihopValue $Value 'ok' $false) -or (UnifiedMultihopValue $Value 'drained' $false)-isnot[bool] -or -not(UnifiedMultihopValue $Value 'drained' $false) -or [string](UnifiedMultihopValue $Value 'request_id' '')-cne$State.RequestID){throw 'Cancellation did not acknowledge this request and native cleanup.'}
            $State.CancelAck=$true
        }catch{$State.Status.Text='Cleanup could not be confirmed: '+$_.Exception.Message+'. Retry Cancel.'}finally{
            if($null-ne$Response){$Response.Dispose()};$State.CancelRequest.Dispose();$State.CancelCts.Dispose();$State.CancelTask=$null;$State.CancelRequest=$null;$State.CancelCts=$null
        }
    }
    if($State.Cancelled){FinishUnifiedCandidateCancel $State}
    if(-not$State.Closed){UpdateUnifiedCandidateButtons $State}
}
function ShowUnifiedCandidates{
    if(UnifiedAsyncBusy){Log 'Candidate measurement refused: another Router VPN action is still running.';return}
    $Entry=[string]$MultihopEntryCombo.SelectedValue;$Names=[ordered]@{};$EntryName=$Entry
    foreach($Node in @($MultihopExitCombo.ItemsSource)){$ID=[string](UnifiedMultihopValue $Node 'id' '');if($ID-eq$Entry){$EntryName=[string](UnifiedMultihopValue $Node 'name' $ID)}elseif($ID -and -not$Names.Contains($ID)){$Names[$ID]=[string](UnifiedMultihopValue $Node 'name' $ID)}}
    if(-not$Entry -or $Names.Count-eq0){Log 'Choose a Router entry and add at least one different Router exit before measuring candidates.';return}
    if($Names.Count-gt64){Log 'A routed candidate comparison supports up to 64 exits. Reduce the Router node list before measuring.';return}
    [xml]$X=@"
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation" Title="Exits via selected entry" Width="850" Height="530" MinWidth="620" MinHeight="360" WindowStartupLocation="CenterOwner" Background="#101B2C" Foreground="#EFF4FF"><Grid Margin="18"><Grid.RowDefinitions><RowDefinition Height="Auto"/><RowDefinition Height="*"/><RowDefinition Height="Auto"/><RowDefinition Height="Auto"/></Grid.RowDefinitions><TextBlock Name="Heading" TextWrapping="Wrap" FontSize="18" Margin="0,0,0,12"/><ListView Name="Candidates" Grid.Row="1" Background="#142237" Foreground="#EFF4FF"><ListView.View><GridView><GridViewColumn Header="Exit" DisplayMemberBinding="{Binding name}" Width="160"/><GridViewColumn Header="Routed measurement" DisplayMemberBinding="{Binding response}" Width="590"/></GridView></ListView.View></ListView><TextBlock Name="Status" Grid.Row="2" TextWrapping="Wrap" Margin="0,12,0,12"/><WrapPanel Grid.Row="3" HorizontalAlignment="Right"><Button Name="Retest" Content="Retest" Padding="10,7" Margin="4"/><Button Name="Cancel" Content="Cancel measurement" Padding="10,7" Margin="4"/><Button Name="Select" Content="Select exit" Padding="10,7" Margin="4"/><Button Name="Fastest" Content="Select fastest" Padding="10,7" Margin="4"/><Button Name="Close" Content="Close" Padding="10,7" Margin="4"/></WrapPanel></Grid></Window>
"@
    $Reader=New-Object System.Xml.XmlNodeReader $X;$Dialog=[Windows.Markup.XamlReader]::Load($Reader);$Dialog.Owner=$Window
    $Client=New-RouterVPNControllerClient -TimeoutMilliseconds 900000 -ResponseLimit 2097152
    $State=@{Dialog=$Dialog;EntryID=$Entry;EntryName=$EntryName;Base=(BaseChoice);EntryBase='';EntryMode='';Names=$Names;RequestID='';Receipt=$null;Expires=[DateTimeOffset]::MinValue;Rows=@();Eligible=@{};FastestID='';PendingExit='';Operation='';Action='';LastError='';Cancelled=$false;CancelAck=$false;Closed=$false;AllowClose=$false;CloseOwner=$false;Client=$Client;Task=$null;Request=$null;Cts=$null;CancelTask=$null;CancelRequest=$null;CancelCts=$null;Timer=(New-Object Windows.Threading.DispatcherTimer)}
    foreach($N in @('Candidates','Status','Select','Fastest','Retest','Cancel')){$State[$(if($N-eq'Candidates'){'List'}else{$N})]=$Dialog.FindName($N);$Dialog.FindName($N).Tag=$State}
    $Dialog.Tag=$State;$Dialog.FindName('Close').Tag=$State;$Dialog.FindName('Heading').Text='Candidate exits via '+$EntryName+' · selected '+$State.Base+' entry base'
    $State.Retest.Add_Click({param($Sender,$Event)$S=$Sender.Tag;if($S.RequestID){StopUnifiedCandidates $S 'retest'}else{StartUnifiedCandidates $S}})
    $State.Cancel.Add_Click({param($Sender,$Event)StopUnifiedCandidates $Sender.Tag 'cancel'})
    $State.Select.Add_Click({param($Sender,$Event)$S=$Sender.Tag;if($null-ne$S.List.SelectedItem){SelectUnifiedCandidate $S ([string]$S.List.SelectedItem.id)}})
    $State.Fastest.Add_Click({param($Sender,$Event)SelectUnifiedCandidate $Sender.Tag ([string]$Sender.Tag.FastestID)})
    $State.List.Add_SelectionChanged({param($Sender,$Event)UpdateUnifiedCandidateButtons $Sender.Tag})
    $Dialog.FindName('Close').Add_Click({param($Sender,$Event)StopUnifiedCandidates $Sender.Tag 'close'})
    $Dialog.Add_Closing({param($Sender,$Event)$S=$Sender.Tag;if(-not$S.AllowClose){$Event.Cancel=$true;StopUnifiedCandidates $S 'close'}})
    $State.Timer.Interval=[TimeSpan]::FromMilliseconds(100);$State.Timer.Tag=$State;$State.Timer.Add_Tick({param($Sender,$Event)PollUnifiedCandidates $Sender.Tag})
    [void](CancelUnifiedRefreshAsync);if(Get-Command CancelUnifiedTelemetryRefreshAsync -ErrorAction SilentlyContinue){[void](CancelUnifiedTelemetryRefreshAsync)}
    # Own the same mutation reservation as every other long native action.
    $script:UnifiedCandidates=$State;$script:UnifiedAsyncActive=$true;SetUnifiedAsyncUI $true 'Measuring exits…'
    try{$State.Timer.Start();StartUnifiedCandidates $State;[void]$Dialog.ShowDialog()}finally{
        $State.Closed=$true;$State.Timer.Stop();$Client.Dispose();$script:UnifiedCandidates=$null;$script:UnifiedAsyncActive=$false;SetUnifiedAsyncUI $false
    }
    if($State.CloseOwner){$Window.Close()}else{RefreshProduct}
}

function RefreshUnifiedOrderedControls {
    $ordered=Control 'UnifiedOrdered';if($null-eq$ordered){return}
    $mode=Control 'UnifiedModeCombo';$description=Control 'UnifiedOrderedModeSummary'
    $enabled=[bool]$ordered.IsChecked-and[bool](Control 'UnifiedMultihop').IsChecked
    if($null-ne$mode){$mode.Visibility=if($enabled){'Collapsed'}else{'Visible'}}
    if($null-ne$description){$description.Visibility=if($enabled){'Visible'}else{'Collapsed'}}
    if(-not$enabled){return}
    foreach($name in @('UnifiedEntryCombo','UnifiedExitCombo','UnifiedEntryMode','UnifiedExitMode','UnifiedBaseCombo','UnifiedCandidatesButton')){
        $widget=Control $name;if($null-ne$widget){$widget.IsEnabled=$false}
    }
    $presets=Control 'UnifiedPresetsButton';if($null-ne$presets){$presets.IsEnabled=$false}
    $label=Control 'UnifiedComparisonText';if($null-ne$label){$label.Text='Ordered path: the native child proves every node. Compare selects and re-proves one execution.'}
}
function RefreshUnifiedOrderedSelection($Store) {
    $button=Control 'UnifiedNodeChainButton';$toggle=Control 'UnifiedOrdered';$label=Control 'UnifiedNodeChainSummary'
    if($null-eq$button-or$null-eq$toggle-or$null-eq$label){return}
    $description=Control 'UnifiedOrderedModeSummary';if($null-ne$description){$description.Text='Choose each intermediate transport and the final node.'}
    $id=[string](Get-RouterVPNOrderedValue $Store 'selected_id')
    $selected=@($Store.profiles|Where-Object{[string]$_.id-ceq$id})
    if($selected.Count-ne1){$button.Tag=$null;$toggle.IsChecked=$false;$label.Text='Select a linked exit node first.';return}
    if($null-eq$button.Tag-or[string](Get-RouterVPNOrderedValue $button.Tag 'control_id')-cne$id){
        $button.Tag=[pscustomobject]@{control_id=$id;nodes=@();profile_tokens=@{};execution='local'};$toggle.IsChecked=$false
        $saved=Get-RouterVPNOrderedValue $selected[0] 'multihop_nodes'
        if($null-ne$saved-and@($saved).Count-gt0){
            $button.Tag.nodes=$saved;$button.Tag.execution=[string](Get-RouterVPNOrderedValue $selected[0] 'multihop_execution');$toggle.IsChecked=$true
            foreach($item in (Control 'UnifiedExecution').Items){if([string]$item.Tag-ceq$button.Tag.execution){(Control 'UnifiedExecution').SelectedItem=$item;break}}
            (Control 'UnifiedMultihop').IsChecked=[bool](Get-RouterVPNOrderedValue $selected[0] 'multihop_enabled' $false)
            try{
                $button.Tag.nodes=@(Copy-RouterVPNOrderedNodes $saved $id)
                foreach($node in $button.Tag.nodes){$source=@($Store.profiles|Where-Object{[string]$_.id-ceq[string]$node.id});if($source.Count-ne1){throw 'A saved node is missing.'};$button.Tag.profile_tokens[$node.id]=Get-RouterVPNOrderedValue $source[0] 'profile_token'}
                [void](New-RouterVPNOrderedConnectPayload $button.Tag $Store)
            }catch{$label.Text='Saved ordered path needs attention: '+$_.Exception.Message;return}
        }
    }
    if(@($button.Tag.nodes).Count-eq0){$label.Text='Choose entry and hops, then '+[string]$selected[0].name+' as exit.';return}
    $names=@();foreach($node in @($button.Tag.nodes)){
        $match=@($Store.profiles|Where-Object{[string]$_.id-ceq[string]$node.id})
        $name=if($match.Count-eq1){[string]$match[0].name}else{'Missing: '+[string]$node.id}
        $names+=$name+' ['+(Get-RouterVPNOrderedModeTitle $node.mode)+']'
    }
    $label.Text=($names-join' → ')+' · '+[string](Control 'UnifiedExecution').SelectedItem.Content
    $description=Control 'UnifiedOrderedModeSummary';if($null-ne$description){$description.Text=(@($button.Tag.nodes|ForEach-Object{Get-RouterVPNOrderedModeTitle $_.mode})-join' → ')}
}
function ShowUnifiedOrderedNodes {
    try{
        if(UnifiedAsyncBusy){throw 'Wait for the current connection action to finish.'}
        Assert-RouterVPNMutationIdle 'editing the ordered node path'
        $store=Api '/api/profiles' -Timeout 5;$id=[string]$RouterCombo.SelectedValue
        if([string]$store.selected_id-cne$id){throw 'Refresh the selected exit before editing the path.'}
        $selected=@($store.profiles|Where-Object{[string]$_.id-ceq$id})
        if($selected.Count-ne1-or[string](Get-RouterVPNOrderedValue $selected[0] 'node_kind' '')-cnotin@('','router-vpn')){throw 'Select a linked Router VPN exit first.'}
        $draft=(Control 'UnifiedNodeChainButton').Tag
        $initial=@();if($null-ne$draft-and[string]$draft.control_id-ceq$id-and@($draft.nodes).Count){[void](New-RouterVPNOrderedConnectPayload $draft $store);$initial=@(Copy-RouterVPNOrderedNodes $draft.nodes $id)}
        [xml]$x=@"
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation" Title="Ordered node path" Width="640" Height="570" MinWidth="510" MinHeight="440" WindowStartupLocation="CenterOwner" Background="#0B1020" Foreground="#F5F7FF"><Grid Margin="18"><Grid.RowDefinitions><RowDefinition Height="Auto"/><RowDefinition Height="Auto"/><RowDefinition Height="*"/><RowDefinition Height="Auto"/><RowDefinition Height="Auto"/><RowDefinition Height="Auto"/></Grid.RowDefinitions><StackPanel><TextBlock Text="Entry → hops → exit" FontSize="22" FontWeight="Bold"/><TextBlock Text="Choose nodes in order. Use Build prefix only to add and measure the next transport through the selected prefix. Choose a final node when the path is ready. Available choices follow each node’s saved settings." TextWrapping="Wrap" Foreground="#A8B6D5" Margin="0,7,0,12"/></StackPanel><Grid Grid.Row="1"><Grid.ColumnDefinitions><ColumnDefinition Width="*"/><ColumnDefinition Width="Auto"/></Grid.ColumnDefinitions><ComboBox Name="Available" DisplayMemberPath="name" SelectedValuePath="id"/><StackPanel Grid.Column="1" Orientation="Horizontal"><ComboBox Name="PrefixMode" DisplayMemberPath="display" SelectedValuePath="id" MinWidth="155" Margin="8,0,0,0"/><Button Name="ExternalExit" Content="Use as external exit" Padding="8,6" Margin="8,0,0,0"/><Button Name="Add" Content="Add node" Padding="12,6" Margin="8,0,0,0"/></StackPanel></Grid><ListBox Name="Order" Grid.Row="2" DisplayMemberPath="display" Margin="0,12"/><WrapPanel Grid.Row="3"><Button Name="Up" Content="Move up" Padding="12,6"/><Button Name="Down" Content="Move down" Padding="12,6" Margin="8,0"/><Button Name="Remove" Content="Remove" Padding="12,6"/><Button Name="MeasureNext" Content="Measure next hop…" Padding="12,6" Margin="4,0"/><ComboBox Name="AppendMode" DisplayMemberPath="display" SelectedValuePath="id" MinWidth="130" Margin="4,0" Visibility="Collapsed"/><Button Name="PrefixOnly" Content="Build prefix only" Padding="10,6" Margin="4,0"/><Button Name="CompletePrefix" Content="Use last Shadowsocks node as final" Padding="10,6" Margin="4,0" Visibility="Collapsed"/><Button Name="ChangeMode" Content="Set selected transport" Padding="12,6" Margin="8,0,0,0"/></WrapPanel><StackPanel Grid.Row="4" Margin="0,12"><TextBlock Name="Final" FontWeight="SemiBold" TextWrapping="Wrap"/><ComboBox Name="FinalMode" DisplayMemberPath="display" SelectedValuePath="id" Margin="0,6,0,0" ToolTip="WireGuard and AWG2 exits require Local execution and Start Layer Off throughout. Hysteria2 retains the exit node's Start Layer."/><TextBlock Name="Status" Foreground="#FFBD8D" TextWrapping="Wrap" Margin="0,7,0,0"/></StackPanel><StackPanel Grid.Row="5" Orientation="Horizontal" HorizontalAlignment="Right"><Button Name="Cancel" Content="Cancel" Padding="12,7" Margin="4"/><Button Name="Apply" Content="Use this path" Padding="12,7" Margin="4"/></StackPanel></Grid></Window>
"@
        $dialog=[Windows.Markup.XamlReader]::Load((New-Object System.Xml.XmlNodeReader $x));$dialog.Owner=$Window;$dialog.Tag=@{Append=$false;Revision=[Guid]::NewGuid().ToString('N')}
        $rows=New-Object 'Collections.Generic.List[object]';foreach($node in $initial|Select-Object -SkipLast 1){[void]$rows.Add([pscustomobject]@{id=$node.id;mode=$node.mode})}
        $available=$dialog.FindName('Available');$list=$dialog.FindName('Order');$status=$dialog.FindName('Status');$prefixMode=$dialog.FindName('PrefixMode');$finalMode=$dialog.FindName('FinalMode')
        $appendMode=$dialog.FindName('AppendMode');$appendMode.ItemsSource=@('wg','awg2-fast','awg2-strong','shadowsocks','hysteria2'|ForEach-Object{[pscustomobject]@{id=$_;display=(Get-RouterVPNOrderedModeTitle $_)}})+@([pscustomobject]@{id='external-shadowsocks';display='Imported Shadowsocks'});$appendMode.SelectedIndex=0
        $finalMode.Tag=if($initial.Count){$initial[-1].mode}else{'shadowsocks'}
        $prefixMode.ItemsSource=@('wg','awg2-fast','awg2-strong','shadowsocks','socks5','http-connect','https-connect','openvpn'|ForEach-Object{[pscustomobject]@{id=$_;display=(Get-RouterVPNOrderedModeTitle $_)}});$prefixMode.SelectedIndex=0
        if($initial.Count -and $initial[0].id -ceq $id){$dialog.FindName('Final').Tag=[string]$initial[-1].id}
        $dialog.FindName('Final').Text='Final exit: '+[string]$selected[0].name
        $refresh={
            $dialog.FindName('CompletePrefix').Visibility=if($dialog.Tag.Append){'Visible'}else{'Collapsed'}
            $canComplete=$dialog.Tag.Append-and$rows.Count-ge2-and(Test-RouterVPNOrderedAppendNodes @($rows.ToArray()) $store.profiles 96)
            if($canComplete){$last=$rows[$rows.Count-1];$source=@($store.profiles|Where-Object{[string]$_.id-ceq$last.id});$packetFinal=(Test-RouterVPNOrderedHysteriaPacketFinalShape @($rows.ToArray()))-and(Test-RouterVPNOrderedHysteriaLocalPath @($rows.ToArray()) 'local' (Get-RouterVPNOrderedProfileIndex $store.profiles));$canComplete=($last.mode-cin@('shadowsocks','hysteria2')-or(Test-RouterVPNOrderedXrayMode $last.mode)-or$packetFinal)-and$source.Count-eq1-and(Test-RouterVPNOrderedPairedOff $source[0])}
            $dialog.FindName('CompletePrefix').IsEnabled=$canComplete
            $completeMode=if($rows.Count){[string]$rows[$rows.Count-1].mode}else{''}
            $dialog.FindName('CompletePrefix').Content=if(Test-RouterVPNOrderedPrefixMode $completeMode){'Use last '+(Get-RouterVPNOrderedModeTitle $completeMode)+' node as final'}elseif(Test-RouterVPNOrderedXrayMode $completeMode){'Use last REALITY node as final'}elseif($completeMode-ceq'hysteria2'){'Use last Hysteria2 node as final'}else{'Use last Shadowsocks node as final'}
            if($dialog.Tag.Append){
                $dialog.FindName('Final').Text='Incomplete prefix — select a real final before using this path.'
                $finalMode.Visibility='Collapsed';$appendMode.Visibility='Visible';$dialog.FindName('Apply').IsEnabled=$false
                $dialog.FindName('ExternalExit').IsEnabled=$false;$dialog.FindName('PrefixOnly').Content='Use selected node as final'
                $dialog.FindName('MeasureNext').Content='Measure next node…'
                $proxyEntry=$rows.Count-gt0-and$rows[0].mode-cin@('shadowsocks','hysteria2')
                $previousNext=[string]$appendMode.SelectedValue
                $nextItems=@('wg','awg2-fast','awg2-strong','shadowsocks','hysteria2'|ForEach-Object{[pscustomobject]@{id=$_;display=(Get-RouterVPNOrderedModeTitle $_)}})
                if(Test-RouterVPNOrderedXrayPrefix @($rows.ToArray())){$nextItems+=@('reality-vision','reality-pq-vision','reality-xhttp'|ForEach-Object{[pscustomobject]@{id=$_;display=(Get-RouterVPNOrderedModeTitle $_)}})}
                if(-not$proxyEntry){$nextItems+=@([pscustomobject]@{id='external-shadowsocks';display='Imported Shadowsocks'})}
                foreach($mode in @('wg','awg2-fast','awg2-strong','shadowsocks','hysteria2')){
                    $server='server-'+$mode;$compare='auto-'+$mode
                    if((Test-RouterVPNOrderedAppendExecutionNodes @($rows.ToArray()) $store.profiles $mode)-or$previousNext-cin@($server,$compare)){
                        $title=Get-RouterVPNOrderedModeTitle $mode
                        $nextItems+=@([pscustomobject]@{id=$server;display=($title+' · Server')},[pscustomobject]@{id=$compare;display=($title+' · Compare')})
                    }
                }
                if($rows.Count-gt0-and(Test-RouterVPNOrderedXrayMode $rows[$rows.Count-1].mode)){$nextItems=@()}
                $appendMode.ItemsSource=$nextItems;$appendMode.SelectedIndex=[Array]::IndexOf(@($nextItems|ForEach-Object{$_.id}),$previousNext)
                $dialog.FindName('MeasureNext').IsEnabled=$appendMode.SelectedIndex-ge0-and(Test-RouterVPNOrderedAppendNodes @($rows.ToArray()) $store.profiles 95)-and((Get-RouterVPNOrderedAppendChoiceExecution ([string]$appendMode.SelectedValue))-ceq'local'-or(Test-RouterVPNOrderedAppendExecutionNodes @($rows.ToArray()) $store.profiles (Get-RouterVPNOrderedAppendChoiceMode ([string]$appendMode.SelectedValue))))
                $index=$list.SelectedIndex;$labels=@()
                for($i=0;$i-lt$rows.Count;$i++){$node=$rows[$i];$match=@($store.profiles|Where-Object{[string]$_.id-ceq$node.id});$labels+=[pscustomobject]@{id=$node.id;display=('{0}. {1} · {2}'-f($i+1),[string]$match[0].name,(Get-RouterVPNOrderedModeTitle $node.mode))}}
                $list.ItemsSource=$labels;$list.SelectedIndex=[Math]::Min($index,$rows.Count-1)
                $used=@($rows|ForEach-Object{[string]$_.id})
                $available.ItemsSource=@($store.profiles|Where-Object{[string]$_.id-cnotin$used-and@(Get-RouterVPNOrderedAppendModes $_ $rows.Count $proxyEntry).Count-gt0});$available.SelectedIndex=0
                $selectedMode=[string]$prefixMode.SelectedValue;$appendChoices=@('wg','awg2-fast','awg2-strong','shadowsocks','hysteria2')
                $prefixMode.ItemsSource=@($appendChoices|ForEach-Object{[pscustomobject]@{id=$_;display=(Get-RouterVPNOrderedModeTitle $_)}})
                $prefixMode.SelectedIndex=[Math]::Max(0,[Array]::IndexOf($appendChoices,$selectedMode))
                $dialog.FindName('Add').IsEnabled=$rows.Count-lt95-and$available.Items.Count-gt0
                $dialog.FindName('Up').IsEnabled=$list.SelectedIndex-gt0
                $dialog.FindName('Down').IsEnabled=$list.SelectedIndex-ge0-and$list.SelectedIndex-lt$rows.Count-1
                $dialog.FindName('Remove').IsEnabled=$list.SelectedIndex-ge0
                $dialog.FindName('ChangeMode').IsEnabled=$list.SelectedIndex-ge0
                return
            }
            $selectedMode=[string]$prefixMode.SelectedValue;$completeChoices=@('wg','awg2-fast','awg2-strong','shadowsocks','socks5','http-connect','https-connect','openvpn')
            if([string](Control 'UnifiedExecution').SelectedItem.Tag -ceq 'local'){$completeChoices+=@('hysteria2')}
            $prefixMode.ItemsSource=@($completeChoices|ForEach-Object{[pscustomobject]@{id=$_;display=(Get-RouterVPNOrderedModeTitle $_)}})
            $prefixMode.SelectedIndex=[Math]::Max(0,[Array]::IndexOf($completeChoices,$selectedMode))
            $finalMode.Visibility='Visible';$appendMode.Visibility='Collapsed';$dialog.FindName('Apply').IsEnabled=$true
            $dialog.FindName('ExternalExit').IsEnabled=$true;$dialog.FindName('PrefixOnly').Content='Build prefix only'
            $dialog.FindName('MeasureNext').Content='Measure next hop…';$dialog.FindName('MeasureNext').IsEnabled=$true
            $chosenFinal=[string]$finalMode.SelectedValue;if(-not$chosenFinal){$chosenFinal=[string]$finalMode.Tag};if(-not$chosenFinal){$chosenFinal='shadowsocks'}
            $externalExit=[string]$dialog.FindName('Final').Tag
            $exitID=if($externalExit){$externalExit}else{$id}
            $finalSource=@($store.profiles|Where-Object{[string]$_.id-ceq$exitID})
            $dialog.FindName('Final').Text='Final exit: '+[string]$finalSource[0].name
            $finalChoices=@(if($externalExit){'shadowsocks'}else{Get-RouterVPNOrderedFinalModes $finalSource[0] @($rows.ToArray()) ([string](Control 'UnifiedExecution').SelectedItem.Tag) (Get-RouterVPNOrderedProfileIndex $store.profiles)})
            $finalMode.ItemsSource=@($finalChoices|ForEach-Object{[pscustomobject]@{id=$_;display=(Get-RouterVPNOrderedModeTitle $_)}});$finalMode.SelectedIndex=[Array]::IndexOf($finalChoices,$chosenFinal)
            $index=$list.SelectedIndex;$labels=@();for($i=0;$i-lt$rows.Count;$i++){$node=$rows[$i];$match=@($store.profiles|Where-Object{[string]$_.id-ceq$node.id});$name=if($match.Count-eq1){[string]$match[0].name}else{'Missing: '+$node.id};$labels+=[pscustomobject]@{id=$node.id;display=('{0}. {1} · {2}' -f ($i+1),$name,(Get-RouterVPNOrderedModeTitle $node.mode))}}
            $list.ItemsSource=$labels;$list.SelectedIndex=[Math]::Min($index,$rows.Count-1)
            $used=@($rows|ForEach-Object{[string]$_.id})
            $available.ItemsSource=@($store.profiles|Where-Object{[string]$_.id-cne$id-and([string](Get-RouterVPNOrderedValue $_ 'node_kind' '')-cin@('','router-vpn')-or(Test-RouterVPNOrderedImportedMiddle $_))-and$used-cnotcontains[string]$_.id});$available.SelectedIndex=0
            if($externalExit){
                $available.ItemsSource=@($available.Items | Where-Object { $_.id -cne $externalExit -and (Test-RouterVPNOrderedLiteralOff $_) })
                $available.SelectedIndex=0
            }elseif($rows.Count -ge 7){
                $catalog=Get-RouterVPNOrderedProfileIndex $store.profiles
                $choices=@()
                $local=([string](Control 'UnifiedExecution').SelectedItem.Tag) -ceq 'local'
                if($local -and $rows.Count -lt ((Get-RouterVPNOrderedPhysicalTraversalDepth)-1) -and $finalMode.SelectedValue -ceq 'shadowsocks' -and (Test-RouterVPNOrderedPairedOff $finalSource[0])){
                    $streams=$false;$standard=$true;$complete=$true
                    foreach($row in $rows){
                        $source=$catalog[$row.id]
                        if(-not $streams -and (Test-RouterVPNOrderedPrefixMode $row.mode) -and (Test-RouterVPNOrderedPairedOff $source)){
                            if($row.mode -cne 'wg'){$standard=$false}
                        }elseif($row.mode -ceq 'shadowsocks' -and $row -ne $rows[0] -and (Test-RouterVPNOrderedLiteralOff $source)){$streams=$true}
                        else{$complete=$false;break}
                    }
                    if($complete){$choices=@($available.Items|Where-Object {
                        (Test-RouterVPNOrderedLiteralOff $_) -or (-not $streams -and $standard -and (Test-RouterVPNOrderedPairedOff $_))
                    })}
                    $choices+=@($available.Items|Where-Object {
                        if($complete -and (Test-RouterVPNOrderedLiteralOff $_)){return $false}
                        Test-RouterVPNOrderedStreamEdit $rows $rows.Count $_.id $id $finalMode.SelectedValue 'local' $store.profiles $catalog
                    })
                }
                if(-not $local -and $rows.Count -lt ((Get-RouterVPNOrderedPhysicalTraversalDepth)-1)){
                    $choices=@($available.Items | Where-Object {
                        Test-RouterVPNOrderedStreamEdit $rows $rows.Count $_.id $id $finalMode.SelectedValue ([string](Control 'UnifiedExecution').SelectedItem.Tag) $store.profiles $catalog
                    })
                }
                if($local -and $rows.Count -lt ((Get-RouterVPNOrderedPhysicalTraversalDepth)-1)){
                    $existing=@($choices|ForEach-Object{[string]$_.id})
                    $choices+=@($available.Items|Where-Object{
                        if([string]$_.id -cin $existing){return $false}
                        foreach($mode in @('wg','awg2-fast','awg2-strong','shadowsocks','hysteria2')){
                            if(Test-RouterVPNOrderedHysteriaEdit $rows $rows.Count $_.id $mode $id $finalMode.SelectedValue 'local' $store.profiles $catalog){return $true}
                        }
                        return $false
                    })
                }
                $available.ItemsSource=$choices;$available.SelectedIndex=0
            }
            $dialog.FindName('Add').IsEnabled=$available.Items.Count -gt 0 -and $rows.Count -lt ((Get-RouterVPNOrderedPhysicalTraversalDepth)-1)
            $fixed=if($externalExit){1}else{0}
            $dialog.FindName('Up').IsEnabled=$list.SelectedIndex -gt $fixed
            $dialog.FindName('Down').IsEnabled=$list.SelectedIndex -ge $fixed -and $list.SelectedIndex -lt $rows.Count-1
            $dialog.FindName('Remove').IsEnabled=$list.SelectedIndex -ge $fixed
            $dialog.FindName('ChangeMode').IsEnabled=$list.SelectedIndex -ge 0 -and (-not $externalExit -or $list.SelectedIndex -eq 0)
        }
        $appendMode.Add_SelectionChanged({
            if($dialog.Tag.Append){$dialog.FindName('MeasureNext').IsEnabled=$appendMode.SelectedIndex-ge0-and(Test-RouterVPNOrderedAppendNodes @($rows.ToArray()) $store.profiles 95)-and((Get-RouterVPNOrderedAppendChoiceExecution ([string]$appendMode.SelectedValue))-ceq'local'-or(Test-RouterVPNOrderedAppendExecutionNodes @($rows.ToArray()) $store.profiles (Get-RouterVPNOrderedAppendChoiceMode ([string]$appendMode.SelectedValue))))}
        })
        $dialog.FindName('PrefixOnly').Add_Click({try{
            if(-not$dialog.Tag.Append){
                if([string](Control 'UnifiedExecution').SelectedItem.Tag-cne'local'-or$dialog.FindName('Final').Tag-or
                   ($rows.Count-gt0-and-not(Test-RouterVPNOrderedAppendNodes @($rows.ToArray()) $store.profiles 95))){throw 'Start with a paired transport. A Shadowsocks or Hysteria2 entry requires every prefix node to be paired with Start Layer Off.'}
                $dialog.Tag.Append=$true;$dialog.Tag.Revision=[Guid]::NewGuid().ToString('N')
                $status.Text='This editor now holds only real prefix nodes. Select the next transport and measure it; choose a real final when the prefix is ready.'
            }else{
                $chosen=[string]$finalMode.SelectedValue;if(-not$chosen){$chosen=[string]$finalMode.Tag};if(-not$chosen){$chosen='shadowsocks'}
                $nodes=@($rows.ToArray())+@([pscustomobject]@{id=$id;mode=$chosen})
                $tokens=[Collections.Hashtable]::new([StringComparer]::Ordinal)
                foreach($node in $nodes){$origin=@($store.profiles|Where-Object{[string]$_.id-ceq$node.id});if($origin.Count-ne1-or$tokens.ContainsKey($node.id)){throw 'The real final must be different from every prefix node.'};$tokens.Add($node.id,$origin[0].profile_token)}
                [void](New-RouterVPNOrderedConnectPayload ([pscustomobject]@{control_id=$id;nodes=$nodes;profile_tokens=$tokens;execution='local'}) (Api '/api/profiles' -Timeout 5))
                $dialog.Tag.Append=$false;$status.Text='The selected node is now the real final. Review the complete path before using it.'
            }
            &$refresh
        }catch{$status.Text=$_.Exception.Message}})
        $dialog.FindName('ExternalExit').Add_Click({try{
            $source=$available.SelectedItem
            if([string](Control 'UnifiedExecution').SelectedItem.Tag -cnotin @('local','server','auto') -or -not(Test-RouterVPNOrderedExternalFinalProfile $source) -or
               -not(Test-RouterVPNOrderedPairedLayer $selected[0] -AllowAuthenticated)){throw 'Choose a linked literal Shadowsocks exit with the original paired WireGuard or AmneziaWG entry.'}
            foreach($row in $rows){if($row.id -cne $id -and -not(Test-RouterVPNOrderedLiteralOff (@($store.profiles|Where-Object {$_.id -ceq $row.id})[0]))){throw 'Keep only literal Shadowsocks imports after the paired entry.'}}
            if(-not $dialog.FindName('Final').Tag){
                if($rows.Count -ge ((Get-RouterVPNOrderedPhysicalTraversalDepth)-1)){throw 'The path has reached its supported node limit.'}
                $rows.Insert(0,[pscustomobject]@{id=$id;mode='wg'})
            }
            $dialog.FindName('Final').Tag=$source.id;$finalMode.Tag='shadowsocks'; &$refresh
        }catch{$status.Text=$_.Exception.Message}})
        $dialog.FindName('Add').Add_Click({try{if($dialog.FindName('Add').IsEnabled-and$null-ne$available.SelectedItem){$mode=$prefixMode.SelectedValue;
            if($dialog.Tag.Append){
                if(Test-RouterVPNOrderedAppendImportedOff $available.SelectedItem){$mode='shadowsocks'}
                $proposed=@($rows.ToArray())+@([pscustomobject]@{id=[string]$available.SelectedValue;mode=[string]$mode})
                if(-not(Test-RouterVPNOrderedAppendNodes $proposed $store.profiles 95)){throw 'Choose a supported transport for this complete original prefix.'}
                [void]$rows.Add([pscustomobject]@{id=[string]$available.SelectedValue;mode=[string]$mode});&$refresh;$list.SelectedIndex=$rows.Count-1
                if($dialog.FindName('MeasureNext').IsEnabled){$dialog.FindName('MeasureNext').RaiseEvent([Windows.RoutedEventArgs]::new([Windows.Controls.Primitives.ButtonBase]::ClickEvent))}
                return
            }
if(Test-RouterVPNOrderedImportedMiddle $available.SelectedItem){if([string]$finalMode.SelectedValue-cne'shadowsocks'){throw 'Choose a Shadowsocks 2022 exit before adding an imported middle.'};$mode=Get-RouterVPNOrderedImportedMode $available.SelectedItem}else{
                $hysteriaEdit=Test-RouterVPNOrderedHysteriaEdit $rows $rows.Count $available.SelectedValue $mode $id $finalMode.SelectedValue ([string](Control 'UnifiedExecution').SelectedItem.Tag) $store.profiles
                $selectedStream=$mode -ceq 'shadowsocks' -and (Test-RouterVPNOrderedStreamEdit $rows $rows.Count $available.SelectedValue $id $finalMode.SelectedValue ([string](Control 'UnifiedExecution').SelectedItem.Tag) $store.profiles)
                if(-not(Test-RouterVPNOrderedPrefixMode $mode) -and -not $selectedStream -and -not $hysteriaEdit){throw 'Choose an available transport for this paired node.'}
                if($rows.Count -ge 7 -and -not $selectedStream -and -not $hysteriaEdit -and ($mode -cne 'wg' -or [string](Control 'UnifiedExecution').SelectedItem.Tag -cne 'local')){throw 'Choose an available transport for this extended path.'}
            };[void]$rows.Add([pscustomobject]@{id=[string]$available.SelectedValue;mode=$mode});&$refresh;$list.SelectedIndex=$rows.Count-1
            if($dialog.FindName('MeasureNext').IsEnabled){$dialog.FindName('MeasureNext').RaiseEvent([Windows.RoutedEventArgs]::new([Windows.Controls.Primitives.ButtonBase]::ClickEvent))}
            }}catch{$status.Text=$_.Exception.Message}})
        $dialog.FindName('ChangeMode').Add_Click({try{
            if($dialog.Tag.Append){
                if($list.SelectedIndex-lt0-or$list.SelectedIndex-ge$rows.Count){throw 'Choose a real prefix row.'}
                $at=$list.SelectedIndex;$source=@($store.profiles|Where-Object{[string]$_.id-ceq$rows[$at].id})
                $proposed=@($rows.ToArray());$proposed[$at]=[pscustomobject]@{id=$rows[$at].id;mode=[string]$prefixMode.SelectedValue}
                if($source.Count-ne1-or-not(Test-RouterVPNOrderedAppendNodes $proposed $store.profiles 95)){throw 'Keep the exact supported prefix; a Shadowsocks or Hysteria2 entry requires every member paired and unlayered.'}
                $rows[$at]=[pscustomobject]@{id=$rows[$at].id;mode=[string]$prefixMode.SelectedValue};&$refresh;$list.SelectedIndex=$at;return
            }
if($dialog.FindName('Final').Tag -and ($list.SelectedIndex -ne 0 -or -not (Test-RouterVPNOrderedPrefixMode $prefixMode.SelectedValue))){return};if($list.SelectedIndex-ge0-and$list.SelectedIndex-lt$rows.Count){$mode=$prefixMode.SelectedValue;$position=$list.SelectedIndex;$source=@($store.profiles|Where-Object{[string]$_.id-ceq$rows[$position].id});if($source.Count-ne1){throw 'The source changed.'};$hysteriaEdit=Test-RouterVPNOrderedHysteriaEdit $rows $position $rows[$position].id $mode $id $finalMode.SelectedValue ([string](Control 'UnifiedExecution').SelectedItem.Tag) $store.profiles;if(Test-RouterVPNOrderedImportedMiddle $source[0]){if($mode-cne(Get-RouterVPNOrderedImportedMode $source[0])){throw 'The imported hop retains its saved transport.'}}elseif(-not(Test-RouterVPNOrderedPrefixMode $mode) -and -not $hysteriaEdit -and -not ($mode -ceq 'shadowsocks' -and
                (Test-RouterVPNOrderedStreamEdit $rows $position $rows[$position].id $id $finalMode.SelectedValue ([string](Control 'UnifiedExecution').SelectedItem.Tag) $store.profiles))){throw 'Choose an available transport for this paired node.'};if($rows.Count -ge 8 -and -not $hysteriaEdit -and -not(Test-RouterVPNOrderedImportedMiddle $source[0]) -and $mode -cne 'wg' -and -not @($rows|Where-Object {$_.mode -ceq 'shadowsocks'}).Count){throw 'Choose WireGuard for this extended all-paired path.'};$rows[$position]=[pscustomobject]@{id=$rows[$position].id;mode=$mode};&$refresh;$list.SelectedIndex=$position}}catch{$status.Text=$_.Exception.Message}})
        $dialog.FindName('Remove').Add_Click({if($list.SelectedIndex-ge0 -and (-not $dialog.FindName('Final').Tag -or $list.SelectedIndex -gt 0)){
            if($dialog.Tag.Append){$remaining=@(for($i=0;$i-lt$rows.Count;$i++){if($i-ne$list.SelectedIndex){$rows[$i]}});if($remaining.Count-gt0-and-not(Test-RouterVPNOrderedAppendNodes $remaining $store.profiles)){return}}
            $rows.RemoveAt($list.SelectedIndex);&$refresh}})
        $move={param([int]$step)$from=$list.SelectedIndex;$to=$from+$step;if($from-ge0-and$to-ge0-and$to-lt$rows.Count -and (-not $dialog.FindName('Final').Tag -or ($from -gt 0 -and $to -gt 0))){
            if($dialog.Tag.Append){$proposed=@($rows.ToArray());$swap=$proposed[$from];$proposed[$from]=$proposed[$to];$proposed[$to]=$swap;if(-not(Test-RouterVPNOrderedAppendNodes $proposed $store.profiles)){return}}
            $item=$rows[$from];$rows.RemoveAt($from);$rows.Insert($to,$item);&$refresh;$list.SelectedIndex=$to}}
        $dialog.FindName('Up').Add_Click({&$move -1});$dialog.FindName('Down').Add_Click({&$move 1})
        $list.Add_SelectionChanged({
            $external=[bool]$dialog.FindName('Final').Tag
            $movable=$list.SelectedIndex -ge 0 -and (-not $external -or $list.SelectedIndex -gt 0)
            $dialog.FindName('Up').IsEnabled=$movable -and $list.SelectedIndex -gt $(if($external){1}else{0})
            $dialog.FindName('Down').IsEnabled=$movable -and $list.SelectedIndex -lt $rows.Count-1
            $dialog.FindName('Remove').IsEnabled=$movable
            $dialog.FindName('ChangeMode').IsEnabled=$list.SelectedIndex -ge 0 -and (-not $external -or $list.SelectedIndex -eq 0)
        })
        $dialog.FindName('Cancel').Add_Click({$dialog.Close()})
        $captureEditor={
            if($dialog.Tag.Append){
                $nodes=@($rows.ToArray());$tokens=[Collections.Hashtable]::new([StringComparer]::Ordinal)
                $ids=@($nodes|ForEach-Object{[string]$_.id});if($id-cnotin$ids){$ids+=@($id)}
                foreach($key in $ids){$origin=@($store.profiles|Where-Object{[string]$_.id-ceq$key});if($origin.Count-ne1){throw 'The original prefix or device catalog changed.'};$tokens.Add($key,$origin[0].profile_token)}
                $choice=[string]$appendMode.SelectedValue;$nextMode=Get-RouterVPNOrderedAppendChoiceMode $choice;$requested=Get-RouterVPNOrderedAppendChoiceExecution $choice
                $capture=[ordered]@{purpose='draft-prefix-append';control_id=$id;nodes=$nodes;profile_tokens=$tokens;execution='local';draft_revision=[string]$dialog.Tag.Revision;next_mode=$nextMode}
                if($choice-ceq'external-shadowsocks'){$capture['next_kind']='external'}
                if($requested-cin@('server','auto')){$capture['purpose']='draft-prefix-append-execution';$capture['requested_execution']=$requested}
                return [pscustomobject]$capture
            }
            $exitID=if($dialog.FindName('Final').Tag){[string]$dialog.FindName('Final').Tag}else{$id}
            $nodes=@($rows.ToArray())+@([pscustomobject]@{id=$exitID;mode=[string]$finalMode.SelectedValue})
            $tokens=[Collections.Hashtable]::new([StringComparer]::Ordinal)
            foreach($node in $nodes){$origin=@($store.profiles|Where-Object{[string]$_.id-ceq[string]$node.id});if($origin.Count-ne1){throw 'The original editor catalog lost a node.'};$tokens.Add($node.id,(Get-RouterVPNOrderedValue $origin[0] 'profile_token'))}
            [pscustomobject]@{control_id=$id;nodes=$nodes;profile_tokens=$tokens;execution=[string](Control 'UnifiedExecution').SelectedItem.Tag}
        }

        $dialog.FindName('CompletePrefix').Add_Click({try{
            Assert-RouterVPNMutationIdle 'completing the original ordered prefix'
            if(-not$dialog.IsVisible-or-not$dialog.Tag.Append-or[string]$RouterCombo.SelectedValue-cne$id-or[string](Control 'UnifiedExecution').SelectedItem.Tag-cne'local'){throw 'Keep the original unfinished Local editor open.'}
            $captured=&$captureEditor
            $body=New-RouterVPNOrderedCompletionPayload $captured (Api '/api/profiles' -Timeout 5)
            $preview=Api '/api/connection-profile/setup/complete-prefix' 'POST' $body -Timeout 15
            [void](Confirm-RouterVPNOrderedCompletion $body $preview)
            $current=&$captureEditor
            if(-not$dialog.IsVisible-or-not$dialog.Tag.Append-or[string]$RouterCombo.SelectedValue-cne$id-or[string](Control 'UnifiedExecution').SelectedItem.Tag-cne'local'-or$current.draft_revision-cne$captured.draft_revision-or(ConvertTo-Json @($current.nodes) -Compress)-cne(ConvertTo-Json @($captured.nodes) -Compress)){throw 'The original draft changed during complete-path compilation.'}
            [void](New-RouterVPNOrderedCompletionPayload $captured (Api '/api/profiles' -Timeout 5))
            [xml]$completeXaml=@"
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation" Title="Use last paired node as final" Width="470" Height="260" MinWidth="420" MinHeight="240" WindowStartupLocation="CenterOwner" Background="#0B1020" Foreground="#F5F7FF"><StackPanel Margin="18"><TextBlock Text="The complete path compiled with every original node in order. Name this future profile, then Save explicitly. Load and Connect remain separate choices." TextWrapping="Wrap"/><TextBox Name="Name" Margin="0,12"/><TextBlock Name="Status" TextWrapping="Wrap" Foreground="#FFBD8D"/><StackPanel Orientation="Horizontal" HorizontalAlignment="Right" Margin="0,12,0,0"><Button Name="Cancel" Content="Back" Padding="12,6" Margin="4"/><Button Name="Save" Content="Save profile" Padding="12,6" Margin="4"/></StackPanel></StackPanel></Window>
"@
            $completion=[Windows.Markup.XamlReader]::Load((New-Object System.Xml.XmlNodeReader $completeXaml));$completion.Owner=$dialog
            $completion.Title='Use last '+(Get-RouterVPNOrderedModeTitle ([string]$body.nodes[-1].mode))+' node as final'
            $completion.FindName('Cancel').Add_Click({$completion.Close()})
            $completion.FindName('Save').Add_Click({
                $name=$completion.FindName('Name').Text.Trim()
                if(-not$name){$completion.FindName('Status').Text='Enter a profile name.';return}
                $completion.FindName('Save').IsEnabled=$false
                try{
                    Assert-RouterVPNMutationIdle 'saving the complete future profile'
                    $fresh=&$captureEditor
                    if(-not$dialog.IsVisible-or-not$dialog.Tag.Append-or[string]$RouterCombo.SelectedValue-cne$id-or
                       [string](Control 'UnifiedExecution').SelectedItem.Tag-cne'local'-or$fresh.draft_revision-cne$captured.draft_revision-or
                       (ConvertTo-Json @($fresh.nodes) -Compress)-cne(ConvertTo-Json @($captured.nodes) -Compress)){throw 'The original editor changed. Review it again.'}
                    [void](New-RouterVPNOrderedCompletionPayload $captured (Api '/api/profiles' -Timeout 5))
                    $save=[ordered]@{};foreach($key in $body.Keys){$save[$key]=$body[$key]};$save.name=$name;$save.expected_completion_sha256=[string]$preview.completion_sha256
                    $reply=Api '/api/connection-profile/setup/save-completed-prefix' 'POST' $save -Timeout 15
                    [void](Confirm-RouterVPNOrderedCompletion $save $reply -Saved)
                    foreach($key in @('source_sha256','device_source_sha256','device_mtu_revision','completion_sha256')){if($reply.$key-cne$preview.$key){throw 'The saved source differs from the reviewed preview.'}}
                    $fresh=&$captureEditor
                    if(-not$dialog.IsVisible-or-not$dialog.Tag.Append-or[string]$RouterCombo.SelectedValue-cne$id-or[string](Control 'UnifiedExecution').SelectedItem.Tag-cne'local'-or$fresh.draft_revision-cne$captured.draft_revision-or
                       (ConvertTo-Json @($fresh.nodes) -Compress)-cne(ConvertTo-Json @($captured.nodes) -Compress)){throw 'The profile was saved, but the original editor changed before its response.'}
                    [void](New-RouterVPNOrderedCompletionPayload $captured (Api '/api/profiles' -Timeout 5))
                    $status.Text='Saved '+$reply.profile_name+'. Load this future profile separately, then Connect to verify the complete path.'
                    $completion.Close()
                }catch{$completion.FindName('Status').Text=$_.Exception.Message}
            })
            [void]$completion.ShowDialog()
        }catch{$status.Text=$_.Exception.Message}})
        $available.Add_DropDownOpened({
            if($dialog.Tag.Append){return}
            $execution=[string](Control 'UnifiedExecution').SelectedItem.Tag
            if($rows.Count -lt 1){return}
            $exitID=if($dialog.FindName('Final').Tag){[string]$dialog.FindName('Final').Tag}else{$id}
            $nodes=@($rows.ToArray())+@([pscustomobject]@{id=$exitID;mode=[string]$finalMode.SelectedValue})
            if(-not(Test-RouterVPNOrderedCandidatePosition $nodes ($rows.Count-1) $execution $store.profiles)){return}
            $signature=(@($rows.ToArray()|ForEach-Object{$_.id+'/'+$_.mode})-join'|')+'|'+$exitID+'|'+$finalMode.SelectedValue+'|'+$execution
            if([string]$available.Tag-ceq$signature){return}
            $available.Tag=$signature;$available.IsDropDownOpen=$false;$list.SelectedIndex=$rows.Count-1
            $dialog.FindName('MeasureNext').RaiseEvent([Windows.RoutedEventArgs]::new([Windows.Controls.Primitives.ButtonBase]::ClickEvent))
        })
        $dialog.FindName('MeasureNext').Add_Click({try{
            if($dialog.Tag.Append){
                do {
                    Assert-RouterVPNMutationIdle 'measuring the next node through the original prefix'
                    if(-not$dialog.IsVisible-or-not$dialog.Tag.Append-or[string]$RouterCombo.SelectedValue-cne$id-or
                       [string](Control 'UnifiedExecution').SelectedItem.Tag-cne'local'){throw 'Prefix append requires the original Local editor and device.'}
                    $captured=&$captureEditor;$body=New-RouterVPNOrderedAppendPayload $captured (Api '/api/profiles' -Timeout 5)
                    $list.SelectedIndex=$rows.Count-1;$position=$list.SelectedIndex
                    $choice=ShowOrderedCandidates -Draft $body -Position $position -Editor $dialog
                    if($null-eq$choice){return}
                    $fresh=&$captureEditor
                    if(-not$dialog.IsVisible-or-not$dialog.Tag.Append-or[string]$RouterCombo.SelectedValue-cne$id-or
                       [string](Control 'UnifiedExecution').SelectedItem.Tag-cne'local'-or$fresh.draft_revision-cne$captured.draft_revision-or
                       $fresh.purpose-cne$captured.purpose-or(Get-RouterVPNOrderedAppendExecution $fresh)-cne(Get-RouterVPNOrderedAppendExecution $captured)-or$fresh.next_mode-cne$captured.next_mode-or(Get-RouterVPNOrderedValue $fresh 'next_kind')-cne(Get-RouterVPNOrderedValue $captured 'next_kind')-or(ConvertTo-Json @($fresh.nodes) -Compress)-cne(ConvertTo-Json @($captured.nodes) -Compress)){throw 'The original incomplete prefix changed. Capture it again.'}
                    $path=@(Convert-RouterVPNOrderedAppendChoice $captured $body $choice (Api '/api/profiles' -Timeout 5))
                    $rows.Clear();foreach($node in $path){[void]$rows.Add([pscustomobject]@{id=$node.id;mode=$node.mode})}
                    $dialog.Tag.Revision=[Guid]::NewGuid().ToString('N');&$refresh;$list.SelectedIndex=$rows.Count-1
                    $status.Text='Appended the measured node after the temporary path stopped. Choose a real final before using this path.'
                    # The original modal review has closed after its request and native owners joined.
                } while ($rows.Count-lt96)
                return
            }
            do {
                $position=$list.SelectedIndex
                $captured=&$captureEditor
                if(-not(Test-RouterVPNOrderedCandidatePosition $captured.nodes $position $captured.execution $store.profiles)){throw 'Choose a supported original prefix to measure from.'}
                $body=New-RouterVPNOrderedConnectPayload $captured (Api '/api/profiles' -Timeout 5)
                $choice=ShowOrderedCandidates -Draft $body -Position $position -Editor $dialog
                if($null-eq$choice){return}
                if(-not $dialog.IsVisible -or $list.SelectedIndex -ne $position){throw 'The measured row or its editor changed. Recapture the current prefix.'}
                $fresh=&$captureEditor
                if([string]$RouterCombo.SelectedValue-cne$id-or[string]$choice.expected_selected_node_id-cne$id-or$fresh.execution-cne$captured.execution-or($captured.execution-cne'local'-and[string]$choice.requested_execution-cne$captured.execution)){throw 'The selected exit or execution changed. Recapture the draft.'}
                $proposed=@($choice.proposed_path);$next=$position+1
                $replacement=$null-ne$choice.PSObject.Properties['candidate_mode']
                $expectedCount=$captured.nodes.Count+1
                if($replacement){
                    $mode=Get-RouterVPNOrderedPreparedCandidateMode $captured.nodes $position $captured.execution $store.profiles
                    if(-not(Test-RouterVPNOrderedPrefixMode $mode)-or[string]$choice.candidate_mode-cne$mode-or[string]$choice.draft_action-cne'replace-measured-hop'-or$next-ge$captured.nodes.Count-1-or[string]$proposed[$next].mode-cne$mode){throw 'The measured replacement no longer matches this Local packet route.'}
                    $expectedCount=$captured.nodes.Count
                }
                if(@($choice.expected_profile_tokens.PSObject.Properties).Count-ne$proposed.Count-or$proposed.Count-ne$expectedCount-or$fresh.nodes.Count-ne$captured.nodes.Count-or[string]$proposed[$next].id-cne[string]$choice.candidate_id){throw 'The proposed path changed.'}
                for($i=0;$i-lt$captured.nodes.Count;$i++){
                    $j=if($replacement-or$i-lt$next){$i}else{$i+1}
                    foreach($field in @('id','mode')){
                        if($fresh.nodes[$i].$field-cne$captured.nodes[$i].$field-or(( -not $replacement -or $i-ne$next)-and$proposed[$j].$field-cne$captured.nodes[$i].$field)){throw 'The original draft changed. Recapture the prefix.'}
                    }
                    if($replacement-and[string]$captured.nodes[$i].id-ceq[string]$choice.candidate_id){throw 'The replacement must be a different paired node.'}
                }
                $current=Api '/api/profiles' -Timeout 5
                $tokens=[Collections.Hashtable]::new([StringComparer]::Ordinal)
                foreach($node in $proposed){
                    $original=@($store.profiles|Where-Object{[string]$_.id-ceq[string]$node.id})
                    $issued=@($choice.expected_profile_tokens.PSObject.Properties|Where-Object{$_.Name-ceq$node.id})
                    if($original.Count-ne1-or$issued.Count-ne1-or$issued[0].Value-cne$original[0].profile_token){throw 'A source changed. Reopen the ordered editor.'}
                    $tokens.Add($node.id,$issued[0].Value)
                }
                [void](New-RouterVPNOrderedConnectPayload ([pscustomobject]@{control_id=$id;nodes=$proposed;profile_tokens=$tokens;execution=$captured.execution}) $current)
                $measured=[pscustomobject]@{id=$proposed[$next].id;mode=$proposed[$next].mode}
                if($replacement){$rows[$next]=$measured}else{$rows.Insert($next,$measured)}
                &$refresh;$list.SelectedIndex=$next;$status.Text=if($replacement){'Replaced the measured hop in this draft.'}else{'Added the measured hop to this draft.'}
            } while (($replacement -or $proposed.Count -lt (Get-RouterVPNOrderedPhysicalTraversalDepth) -or (Get-RouterVPNOrderedValue $body 'external_final' $false)) -and (Test-RouterVPNOrderedCandidatePosition $proposed $next $fresh.execution $store.profiles))
        }catch{$status.Text=$_.Exception.Message}})
        $dialog.FindName('Apply').Add_Click({try{
            if($dialog.Tag.Append){throw 'Select a real final before using this incomplete prefix.'}
            Assert-RouterVPNMutationIdle 'applying the ordered node path'
            $current=Api '/api/profiles' -Timeout 5
            if([string]$RouterCombo.SelectedValue-cne$id){throw 'The selected exit changed while the editor was open.'}
            $captured=&$captureEditor
            $validated=New-RouterVPNOrderedConnectPayload $captured $current
            $captured.nodes=@($validated.nodes)
            (Control 'UnifiedNodeChainButton').Tag=$captured;(Control 'UnifiedOrdered').IsChecked=$true;(Control 'UnifiedMultihop').IsChecked=$true
            RefreshUnifiedOrderedSelection $current;RefreshUnifiedOrderedControls;$dialog.Close()
        }catch{$status.Text=$_.Exception.Message}})
        [void](CancelUnifiedRefreshAsync);&$refresh;[void]$dialog.ShowDialog()
    }catch{Log ('Ordered path: '+$_.Exception.Message)}
}
function RestoreUnifiedEditorMode {
    $PreviousBusy=$script:Busy
    try {
        $script:Busy=$true
        if([string]$ModeCombo.SelectedValue -ceq 'action:create-custom'){$ModeCombo.SelectedValue=$null}
        RefreshUnifiedModeChoices @($ModesGrid.ItemsSource)
    } finally {$script:Busy=$PreviousBusy}
}
function StartUnifiedSavedCustom($Saved){
    Assert-RouterVPNMutationIdle 'starting the saved CUSTOM preset'
    if($script:UnifiedProtectionPending -or (Control 'UnifiedMultihop').IsChecked){
        throw 'Preset saved. Finish protection recovery and turn Multihop off before connecting this CUSTOM preset.'
    }
    $Store=Api '/api/profiles' -Timeout 5
    $ID=[string]$Saved.profile_id
    $Nodes=@($Store.profiles|Where-Object{[string]$_.id -ceq $ID})
    if(-not $ID -or [string]$RouterCombo.SelectedValue -cne $ID -or [string]$Store.selected_id -cne $ID -or
       $Nodes.Count -ne 1 -or [string]$Nodes[0].node_kind -cnotin @('router-vpn','')){
        throw 'Preset saved. Select the original Router VPN node before connecting this CUSTOM preset.'
    }
    [void](StartUnifiedApiAsync 'Connecting saved CUSTOM preset…' '/api/strategy/custom' 'POST' @{expected_selected_node_id=$ID;layers=@($Saved.layers)} 240 {param($R)Log ('Connected CUSTOM winner: '+[string]$R.runtime_mode)} {param($E)Log ('CUSTOM connection failed: '+$E)} $null)
}
function ShowUnifiedCustomBuilder{
 param([switch]$NewPreset)
 try{
    $OpenedNode=[string]$RouterCombo.SelectedValue
    if($NewPreset){RestoreUnifiedEditorMode}
    $Raw=@(Api '/api/logical-modes' -Timeout 12);$Layers=New-Object 'System.Collections.Generic.HashSet[string]';foreach($M in $Raw){foreach($V in @($M.variants.PSObject.Properties)){if($V.Value -and $V.Value.mode){foreach($L in @($V.Value.mode.layers)){if($L){[void]$Layers.Add([string]$L)}}}}};$LayerList=@($Layers|Sort-Object);if(-not $LayerList){throw 'No mode layers are available.'}
 [xml]$X=@"
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation" Title="CUSTOM preset builder" Width="650" Height="640" MinWidth="520" MinHeight="460" WindowStartupLocation="CenterOwner" Background="#0B1020" Foreground="#F5F7FF"><Grid Margin="18"><Grid.RowDefinitions><RowDefinition Height="Auto"/><RowDefinition Height="Auto"/><RowDefinition Height="*"/><RowDefinition Height="Auto"/></Grid.RowDefinitions><TextBlock Text="Build a validated CUSTOM mode" FontSize="24" FontWeight="Bold"/><TextBox Name="PresetName" Grid.Row="1" Margin="0,12,0,10" Padding="8" ToolTip="Preset name"/><ScrollViewer Grid.Row="2" VerticalScrollBarVisibility="Auto"><StackPanel Name="LayerStack"/></ScrollViewer><StackPanel Grid.Row="3" Orientation="Horizontal" HorizontalAlignment="Right" Margin="0,12,0,0"><Button Name="Delete" Content="Delete saved preset" Padding="10,6" Margin="4"/><Button Name="Cancel" Content="Cancel" Padding="10,6" Margin="4"/><Button Name="Save" Content="Save" Padding="12,6" Margin="4"/><Button Name="SaveConnect" Content="Save &amp; Connect" Padding="12,6" Margin="4"/></StackPanel></Grid></Window>
"@;$R=New-Object System.Xml.XmlNodeReader $X;$D=[Windows.Markup.XamlReader]::Load($R);$D.Owner=$Window;$Name=$D.FindName('PresetName');$Stack=$D.FindName('LayerStack');$Checks=@{};foreach($L in $LayerList){$C=New-Object Windows.Controls.CheckBox;$C.Content=$L;$C.Margin='2';$Checks[$L]=$C;[void]$Stack.Children.Add($C)};$Current=[string]$ModeCombo.SelectedValue;$EditingName='';$PreservedUnknown=@();if(-not $NewPreset -and $Current.StartsWith('custom:')){$N=$Current.Substring(7);$Old=@(GetUnifiedPresets|Where-Object{[string]::Equals([string]$_.name, $N)}|Select-Object -First 1);if($Old){$EditingName=$N;$Name.Text=$N;foreach($L in @($Old.layers)){if($Checks.ContainsKey([string]$L)){$Checks[[string]$L].IsChecked=$true}else{$PreservedUnknown+=[string]$L}}}}
 $SaveAction={param([bool]$Connect);$N=$Name.Text.Trim();$Known=@($LayerList|Where-Object{$Checks[$_].IsChecked});$Selected=@($Known+$PreservedUnknown|Select-Object -Unique);if(-not $N -or $N.Length -gt 64 -or $Selected.Count -eq 0){[Windows.MessageBox]::Show('Enter a 1–64 character name and choose at least one exact layer.','CUSTOM')|Out-Null;return};try{Invoke-RouterVPNPreferenceBatch $PSScriptRoot {$P=@(GetUnifiedPresetsForSave @(GetUnifiedPresets) $N $EditingName);$P+=,[pscustomobject]@{name=$N;layers=$Selected};SaveUnifiedPresets $P;SaveUnifiedModeID ('custom:'+$N)}}catch{[Windows.MessageBox]::Show($_.Exception.Message,'CUSTOM')|Out-Null;return};$D.Tag=if($Connect){@{profile_id=$OpenedNode;layers=@($Selected)}}else{'saved'};$D.Close()};$D.FindName('Save').Add_Click({&$SaveAction $false});$D.FindName('SaveConnect').Add_Click({&$SaveAction $true});$D.FindName('Cancel').Add_Click({$D.Close()});$D.FindName('Delete').IsEnabled=[bool]$EditingName;$D.FindName('Delete').Add_Click({if($EditingName){Invoke-RouterVPNPreferenceBatch $PSScriptRoot {SaveUnifiedPresets @(GetUnifiedPresets|Where-Object{-not [string]::Equals([string]$_.name, $EditingName)});if([string]::Equals((GetUnifiedModeID), ('custom:'+$EditingName))){SaveUnifiedModeID 'smart-auto'}};$D.Tag='deleted';$D.Close()}});[void]$D.ShowDialog();if($D.Tag -is [hashtable]){StartUnifiedSavedCustom $D.Tag}
 }catch{Log ('CUSTOM builder failed: '+$_.Exception.Message)}
 finally{try{RestoreUnifiedEditorMode}catch{Log ('Could not restore selected mode: '+$_.Exception.Message)};RefreshProduct}
}
'@
    $ProductSource = $ProductSource.Replace($scriptMarker, $scriptMarker + "`n" + $extraState)
    if (-not $ProductSource.Contains('function RefreshProduct{')) { throw 'Windows unified shell: product refresh seam drifted.' }
    $ProductSource = $ProductSource.Replace('function RefreshProduct{','function RefreshProductLegacy{')
    if (-not $ProductSource.Contains('function ShowPairNodeDialog{')) { throw 'Windows unified shell: refresh wrapper seam drifted.' }
    $ProductSource = $ProductSource.Replace('function ShowPairNodeDialog{',"function RefreshProduct{StartUnifiedRefreshAsync}`nfunction ShowPairNodeDialog{")

    $legacyMultihopOld = @'
$Result=Api '/api/multihop/connect' 'POST' @{entry_id=$Entry;exit_id=$Exit;base='wg';entry_mode=(MultihopEntryModeChoice);exit_mode=(MultihopExitModeChoice)} 180;Log ("Multihop connected entry=$($Result.entry_id) exit=$($Result.exit_id) mode=$($Result.exit_mode)")
'@
    $legacyMultihopNew = @'
$Body=@{entry_id=$Entry;exit_id=$Exit;base=(BaseChoice);entry_mode=(MultihopEntryModeChoice);exit_mode=(MultihopExitModeChoice)};[void](StartUnifiedApiAsync 'Connecting multihop…' '/api/multihop/connect' 'POST' $Body 200 {param($R)Log ("Multihop connected entry=$($R.entry_id) exit=$($R.exit_id) mode=$($R.exit_mode)")} {param($E)Log ("Multihop failed: $E")} $null)
'@
    $legacyMtuOld = @'
$Result=Api '/api/mtu/retest' 'POST' @{} 130;Log ("MTU Retest: effective=$($Result.effective_mtu) source=$($Result.effective_mtu_source) tested=$($Result.effective_mtu_tested_at)")
'@
    $legacyMtuNew = @'
Show-RouterVPNMTUDialog -BaseUrl $BaseUrl -Owner $Window
'@
    $legacyAutoOld = @'
$Result=Api '/api/auto' 'POST' @{} 120;Log ("AUTO runtime=$($Result.runtime_mode)")
'@
    $legacyAutoNew = @'
[void](StartUnifiedApiAsync 'Legacy AUTO…' '/api/auto' 'POST' @{} 120 {param($R)Log ("AUTO runtime=$($R.runtime_mode)")} {param($E)Log ("AUTO failed: $E")} $null)
'@
    $legacyConnectOld = @'
$Result=Api '/api/connect-logical' 'POST' @{mode=$Mode;base=(BaseChoice)} 150;Log ("Connected runtime=$($Result.runtime_mode) base=$($Result.base)")
'@
    $legacyConnectNew = @'
$Body=@{mode=$Mode;base=(BaseChoice)};[void](StartUnifiedApiAsync 'Connecting selected mode…' '/api/connect-logical' 'POST' $Body 180 {param($R)Log ("Connected runtime=$($R.runtime_mode) base=$($R.base)")} {param($E)Log ("Connect failed: $E")} $null)
'@
    $legacyDnsOld = @'
$DnsButton.Add_Click({try{$Displayed=[string]$RouterCombo.SelectedValue;$Profile=$RouterCombo.SelectedItem;if(-not$Displayed-or-not$Profile-or[string]$Profile.id-cne$Displayed){throw 'Refresh the displayed node before DNS Retest.'};$Kind=([string]$Profile.node_kind).ToLowerInvariant();if($Kind-ceq'external'){Show-RouterVPNDNSMeasurement -BaseUrl $BaseUrl -Owner $Window -DisplayedProfileID $Displayed;return};if($Kind-cnotin@('','router-vpn')){throw 'The selected node type is invalid.'};$Result=Api '/api/dns/retest' 'POST' @{} 90;Log ("DNS winner: $($Result.winner.address) $($Result.winner.latency_ms)ms")}catch{Log $_.Exception.Message};RefreshDnsPolicy;RefreshProduct})
'@
    $legacyDnsNew = @'
$DnsButton.Add_Click({if(UnifiedAsyncBusy){Log 'DNS Retest refused: another Router VPN action is running.';return};try{$Displayed=[string]$RouterCombo.SelectedValue;$Profile=$RouterCombo.SelectedItem;if(-not$Displayed-or-not$Profile-or[string]$Profile.id-cne$Displayed){throw 'Refresh the displayed node before DNS Retest.'};$Kind=([string]$Profile.node_kind).ToLowerInvariant();if($Kind-ceq'external'){Show-RouterVPNDNSMeasurement -BaseUrl $BaseUrl -Owner $Window -DisplayedProfileID $Displayed;return};if($Kind-cnotin@('','router-vpn')){throw 'The selected node type is invalid.'};[void](StartUnifiedApiAsync 'Retesting DNS…' '/api/dns/retest' 'POST' @{} 90 {param($R)Log ("DNS winner: $($R.winner.address) $($R.winner.latency_ms)ms")} {param($E)Log ("DNS Retest failed: $E")} $null)}catch{Log $_.Exception.Message}})
'@
    $legacyLatencyOld = @'
(Control 'LatencyButton').Add_Click({try{$Profile=SelectedNode;$Result=Api '/api/profile/latency' 'POST' @{id=[string]$Profile.id;samples=50} 180;Log ("Latency median=$($Result.median_ms)ms p90=$($Result.p90_ms)ms")}catch{Log $_.Exception.Message};RefreshProduct})
'@
    $legacyLatencyNew = @'
(Control 'LatencyButton').Add_Click({try{$Profile=SelectedNode;$Body=@{id=[string]$Profile.id;samples=50};[void](StartUnifiedApiAsync 'Testing 50-sample node latency…' '/api/profile/latency' 'POST' $Body 180 {param($R)Log ("Latency median=$($R.median_ms)ms p90=$($R.p90_ms)ms")} {param($E)Log ("Latency test failed: $E")} $null)}catch{Log $_.Exception.Message}})
'@
    $legacyExternalOld = @'
 $Result=Api '/api/external-profile/connect' 'POST' $Body 180
 Log ("External connect passed exact exit proof: "+($Result|ConvertTo-Json -Depth 6 -Compress))
'@
    $legacyExternalNew = @'
 $Success={param($R)Log ("External connect passed exact exit proof: "+($R|ConvertTo-Json -Depth 6 -Compress))}
 [void](StartUnifiedApiAsync 'Connecting external exit…' '/api/external-profile/connect' 'POST' $Body 180 $Success {param($E)Log ("External connect failed: $E")} $null)
'@
    foreach($Pair in @(
        @($legacyMultihopOld.Trim(),$legacyMultihopNew.Trim()),
        @($legacyMtuOld.Trim(),$legacyMtuNew.Trim()),
        @($legacyAutoOld.Trim(),$legacyAutoNew.Trim()),
        @($legacyConnectOld.Trim(),$legacyConnectNew.Trim()),
        @($legacyDnsOld.Trim(),$legacyDnsNew.Trim()),
        @($legacyLatencyOld.Trim(),$legacyLatencyNew.Trim()),
        @($legacyExternalOld.Trim(),$legacyExternalNew.Trim())
    )){
        if(-not $ProductSource.Contains($Pair[0])){throw "Windows unified shell: legacy long-action seam drifted: $($Pair[0].Substring(0,[Math]::Min(80,$Pair[0].Length)))"}
        $ProductSource=$ProductSource.Replace($Pair[0],$Pair[1])
    }

    $modeRefreshOld = '$ModesGrid.ItemsSource=$Modes;$ModeCombo.ItemsSource=@($Modes|Where-Object{$_.available});if(-not$ModeCombo.SelectedValue-and$ModeCombo.Items.Count-gt0){$ModeCombo.SelectedIndex=0};'
    if (-not $ProductSource.Contains($modeRefreshOld)) { throw 'Windows unified shell: mode refresh contract drifted.' }
    $ProductSource = $ProductSource.Replace($modeRefreshOld, '$ModesGrid.ItemsSource=$Modes;RefreshUnifiedModeChoices $Modes;')

    $headerOld = '$HeaderDetail.Text="Native Windows product - $($Profiles.Count) linked node(s) - order $($script:NodeSort)";'
    $headerNew = '$HeaderDetail.Text="Native Windows product - $($Profiles.Count) linked node(s) - order $($script:NodeSort)";$ConnectionDetail.Text="Phase: $($Status.phase) • Logical: $($Status.logical_mode) • Runtime: $Runtime • Base: $($Status.base)";(Control ''UnifiedConnectButton'').Content=if($Connected -or ([string]$Status.phase -match ''starting|checking|trying|proving'')){''Disconnect''}else{''Connect''};$UnifiedSettings=(Control ''UnifiedSettingsSummary'');if($Selected.Count){$AutoReq=@();if([bool]$Profile.auto_require_encrypted){$AutoReq+="Encrypted"};if([bool]$Profile.auto_require_obfuscation){$AutoReq+="Obfuscation"};if([bool](UnifiedMultihopValue $Profile ''auto_require_pq'')){$AutoReq+="Post-quantum"};$AutoReqText=if($AutoReq.Count){$AutoReq -join "+"}else{"Off"};$UnifiedSettings.Text="IPv6=$($Profile.ipv6_mode) • MTU=$($Profile.mtu_policy)/$($Profile.effective_mtu) • LAN=$($Profile.home_lan_access) • AUTO requirements=$AutoReqText"};'
    if (-not $ProductSource.Contains($headerOld)) { throw 'Windows unified shell: refresh header contract drifted.' }
    $ProductSource = $ProductSource.Replace($headerOld,$headerNew)

    $beforeShow = '$BaseCombo.SelectedIndex=0'
    if (-not $ProductSource.Contains($beforeShow)) { throw 'Windows unified shell: startup marker drifted.' }
    $handlers = @'
(Control 'UnifiedConnectButton').Add_Click({UnifiedConnect})
(Control 'UnifiedCandidatesButton').Add_Click({ShowUnifiedCandidates})
(Control 'UnifiedNodeChainButton').Add_Click({ShowUnifiedOrderedNodes})
(Control 'UnifiedOrdered').Add_Click({try{Assert-RouterVPNMutationIdle 'choosing ordered multihop';if((Control 'UnifiedOrdered').IsChecked){(Control 'UnifiedMultihop').IsChecked=$true;ShowUnifiedOrderedNodes}}catch{Log $_.Exception.Message};RefreshProduct})
$MultihopEntryCombo.Add_DropDownOpened({BeginUnifiedCandidateEntryChoice})
$MultihopEntryCombo.Add_SelectionChanged({MarkUnifiedCandidateEntryChoice})
$MultihopEntryCombo.Add_DropDownClosed({CommitUnifiedCandidateEntryChoice})
$MultihopEntryCombo.Add_PreviewKeyDown({param($Sender,$Event)if(-not$Sender.IsDropDownOpen -and [string]$Event.Key-in@('Up','Down','Home','End','PageUp','PageDown')){BeginUnifiedCandidateEntryChoice}})
$MultihopEntryCombo.Add_KeyUp({param($Sender,$Event)if(-not$Sender.IsDropDownOpen -and [string]$Event.Key-in@('Up','Down','Home','End','PageUp','PageDown')){CommitUnifiedCandidateEntryChoice}})
$Window.Add_Closing({param($Sender,$Event)if($null-ne$script:UnifiedCandidates){$Event.Cancel=$true;$script:UnifiedCandidates.CloseOwner=$true;StopUnifiedCandidates $script:UnifiedCandidates 'close'}})
(Control 'UnifiedProofButton').Add_Click({try{$R=Api '/api/home-summary/prove-exit' 'POST' @{} 15;if([string]$R.actual_exit_status -ne 'proved' -or -not [string]$R.actual_exit_ip){throw 'Current-session public-exit proof did not return proved.'};$ProofText.Text="Actual public VPN exit: $($R.actual_exit_ip) • current session proved";Log ("Actual public VPN exit proved: "+[string]$R.actual_exit_ip)}catch{Log ('Exit proof failed: '+$_.Exception.Message)};RefreshProduct})
(Control 'UnifiedEmergencyButton').Add_Click({try{[void](Api '/api/emergency-stop' 'POST' @{} 20);Log 'Emergency disconnect completed'}catch{Log ('Emergency disconnect failed: '+$_.Exception.Message)};RefreshProduct})
(Control 'UnifiedNodesButton').Add_Click({OpenUnifiedDetail 1})
(Control 'UnifiedPresetsButton').Add_Click({OpenUnifiedDetail 2})
(Control 'UnifiedDnsDetailsButton').Add_Click({OpenUnifiedDetail 3})
(Control 'UnifiedSettingsButton').Add_Click({try{$DisplayedProfileID=[string]$RouterCombo.SelectedValue;$DisplayedSettingsNode=@($Profiles|Where-Object{[string]$_.id -ceq $DisplayedProfileID});if([string]::IsNullOrWhiteSpace($DisplayedProfileID)-or$DisplayedSettingsNode.Count-ne1){throw 'Select a node before opening Settings.'};$DisplayedNodeKind=if([string]$DisplayedSettingsNode[0].node_kind -ceq 'external'){'external'}else{'router'};$Saved=Show-RouterVPNProfileSettingsDialog -BaseUrl $BaseUrl -Owner $Window -DisplayedProfileID $DisplayedProfileID -DisplayedNodeKind $DisplayedNodeKind;if($null -ne $Saved){Log 'Profile settings saved'}}catch{Log ('Settings failed: '+$_.Exception.Message)};RefreshProduct})
(Control 'UnifiedMtuButton').Add_Click({Show-RouterVPNMTUDialog -BaseUrl $BaseUrl -Owner $Window})
(Control 'UnifiedBackButton').Add_Click({BackUnifiedMap})
$Window.Add_Closed({
    $script:UnifiedAsyncClosed=$true
    StopUnifiedComparisonProgress
    try{$script:UnifiedComparisonPoller.Stop();$script:UnifiedComparisonClient.Dispose()}catch{}
    try{if($null-ne$script:UnifiedComparisonRequest){$script:UnifiedComparisonRequest.Dispose()};if($null-ne$script:UnifiedComparisonCts){$script:UnifiedComparisonCts.Dispose()}}catch{}
    try{if(UnifiedAsyncBusy){[void](CancelUnifiedApiAsync $false)}}catch{}
    try{if(UnifiedRefreshBusy){[void](CancelUnifiedRefreshAsync)}}catch{}
    try{CompleteUnifiedApiAsync}catch{}
    try{$script:UnifiedAsyncPoller.Stop();$script:UnifiedRefreshPoller.Stop()}catch{}
    try{$script:UnifiedAsyncClient.Dispose();$script:UnifiedRefreshClient.Dispose()}catch{}
    try{if($null-ne$script:UnifiedAsyncRequest){$script:UnifiedAsyncRequest.Dispose()}}catch{}
    try{if($null-ne$script:UnifiedAsyncCts){$script:UnifiedAsyncCts.Dispose()}}catch{}
})
(Control 'UnifiedModeCombo').Add_SelectionChanged({if($ModeCombo.SelectedValue){if(Test-RouterVPNProfileLoadPending $PSScriptRoot){return};$ID=[string]$ModeCombo.SelectedValue;if($ID -eq 'action:create-custom'){ShowUnifiedCustomBuilder -NewPreset}else{SaveUnifiedModeID $ID}}})
(Control 'UnifiedControlsExpander').Add_ManipulationCompleted({
 param($sender,$event)
 $offset=$event.TotalManipulation.Translation
 if([Math]::Abs($offset.Y) -gt 32 -and [Math]::Abs($offset.Y) -gt [Math]::Abs($offset.X)){
     $sender.IsExpanded=($offset.Y -lt 0)
     $event.Handled=$true
 }
})
(Control 'UnifiedKillSwitch').Add_Click({try{$On=[bool](Control 'UnifiedKillSwitch').IsChecked;$DisplayedProfileID=[string]$RouterCombo.SelectedValue;if($script:UnifiedProtectionPending -and $script:UnifiedProtectionProfileID-ceq$DisplayedProfileID){$On=$false};AssertUnifiedProtectionMutationIdle $On;[void](Set-RouterVPNProfileProtection -BaseUrl $BaseUrl -DisplayedProfileID $DisplayedProfileID -Enabled $On);Log $(if($On){'Kill switch enabled'}else{'Kill switch disabled'})}catch{Log ('Kill switch update failed: '+$_.Exception.Message)};RefreshProduct})
(Control 'UnifiedDnsCombo').Add_SelectionChanged({if(-not $script:Busy){$Tag=ComboTag (Control 'UnifiedDnsCombo') 'home';if($Tag -in @('fastest','custom','dot','doh','doh3')){OpenUnifiedDetail 3;RefreshDnsPolicy}else{try{SetUnifiedDNSPreset -Mode $Tag;Log ('DNS selected: '+$Tag)}catch{Log ('DNS update failed: '+$_.Exception.Message)};RefreshDnsPolicy;RefreshProduct}}})
'@
    $ProductSource = $ProductSource.Replace($beforeShow, $handlers + "`n" + 'try{Repair-RouterVPNProfileLoad $BaseUrl}catch{Log (''Profile load recovery pending: ''+$_.Exception.Message)}' + "`n" + $beforeShow)

    $ProductSource += "`n# Unified Windows UX contract: map-first bottom control sheet Connect Disconnect quick kill switch Prove actual exit current-session proof Emergency disconnect Multihop Settings Mode DNS SMART AUTO default AUTO all presets CUSTOM visual preset builder saved delete Router node Custom external real coordinates color-coded hop roles IPv6 On Auto MTU Require encrypted Require obfuscation.`n"
    return $ProductSource
}
