function Add-RouterVPNTelemetryWindowsShell {
    param([Parameter(Mandatory=$true)][string]$ProductSource)
    Set-StrictMode -Version Latest

    $killOld='<StackPanel Name="UnifiedQuickActions" Grid.Column="2" Orientation="Horizontal"/>'
    $killNew='<StackPanel Grid.Column="2" Orientation="Horizontal" VerticalAlignment="Center" Margin="10,0,0,0"><Button Name="UnifiedForwardButton" IsEnabled="False" Content="Forward ?" Margin="0,0,6,0" Padding="8,4" ToolTip="Real active-home forwarding master"/><ComboBox Name="UnifiedFastestNode" Visibility="Collapsed" Width="150" DisplayMemberPath="display" SelectedValuePath="id" ToolTip="Select the fastest measured node or a specific AI-Board-VPN node"/><TextBlock Name="UnifiedLiveLatency" Text="-- ms" FontFamily="Consolas" FontWeight="SemiBold" Foreground="#A8B6D5" VerticalAlignment="Center" Margin="8,0"/></StackPanel>'
    if(-not $ProductSource.Contains($killOld)){throw 'Windows telemetry connect-row contract drifted.'}
    $ProductSource=$ProductSource.Replace($killOld,$killNew)

    $multiOld='<ComboBox Name="UnifiedExitMode" Grid.Column="5" Margin="6,0,0,0"><ComboBoxItem Content="Shadowsocks" Tag="shadowsocks"/><ComboBoxItem Content="Hysteria2" Tag="hysteria2"/><ComboBoxItem Content="REALITY Vision" Tag="reality-vision"/><ComboBoxItem Content="PQ REALITY Vision" Tag="reality-pq-vision"/><ComboBoxItem Content="REALITY XHTTP" Tag="reality-xhttp"/><ComboBoxItem Content="Naive H2" Tag="naive-h2"/><ComboBoxItem Content="Naive H3" Tag="naive-h3"/><ComboBoxItem Content="WireGuard" Tag="wg"/><ComboBoxItem Content="AWG Fast" Tag="awg2-fast"/><ComboBoxItem Content="AWG Strong" Tag="awg2-strong"/><ComboBoxItem Content="SS/V2Ray" Tag="ss-v2ray"/><ComboBoxItem Content="Split" Tag="split"/><ComboBoxItem Content="MAX" Tag="max"/><ComboBoxItem Content="WG + PQ" Tag="wg-pq"/><ComboBoxItem Content="AWG + PQ" Tag="awg2-pq"/><ComboBoxItem Content="Complete MAX TLS / WG" Tag="max-tls-wg"/><ComboBoxItem Content="Complete MAX TLS / AWG" Tag="max-tls-awg"/><ComboBoxItem Content="Complete MAX QUIC / WG" Tag="max-quic-wg"/><ComboBoxItem Content="Complete MAX QUIC / AWG" Tag="max-quic-awg"/></ComboBox></Grid>'
    $multiNew=$multiOld+'<TextBlock Name="UnifiedMultihopLatency" Text="" FontFamily="Consolas" FontSize="11" Foreground="#A8B6D5" Margin="76,0,0,4"/>'
    if(-not $ProductSource.Contains($multiOld)){throw 'Windows telemetry multihop-row contract drifted.'}
    $ProductSource=$ProductSource.Replace($multiOld,$multiNew)

    $settingsOld='<StackPanel Grid.Column="2" Orientation="Horizontal"><Button Name="UnifiedSettingsButton" Content="Open settings" Padding="10,5"/><Button Name="UnifiedMtuButton" Content="Retest MTU" Margin="6,0,0,0" Padding="10,5"/></StackPanel>'
    $settingsNew='<StackPanel Grid.Column="2" Orientation="Horizontal"><Button Name="UnifiedSettingsButton" Content="Open settings" Padding="10,5"/><Button Name="UnifiedPerformanceButton" Content="Performance" Margin="6,0,0,0" Padding="10,5"/><Button Name="UnifiedMtuButton" Content="Retest MTU" Margin="6,0,0,0" Padding="10,5"/></StackPanel>'
    if(-not $ProductSource.Contains($settingsOld)){throw 'Windows telemetry settings-row contract drifted.'}
    $ProductSource=$ProductSource.Replace($settingsOld,$settingsNew)

    # Replace the legacy rectangular lat/lon renderer with an offline VPN globe.
    # Only coordinates explicitly stored in linked node data are plotted.
    $globe=@'
$script:UnifiedRoute=$null
$script:UnifiedRoutePacket=$null
$script:UnifiedMapPhase=0.0
$script:UnifiedLandGeometry=$null
$script:UnifiedGlobeOutlines=@{}
$script:UnifiedMapLatency=$null
$script:UnifiedRoutePathMs=0.0
$script:UnifiedMapRouteID=''
$script:UnifiedDisplayedRoute=$null
$script:UnifiedTelemetryBoundRoute=$null
$script:UnifiedTelemetryDisconnected=$false
$script:UnifiedLocationWatcher=$null
$script:UnifiedLocationStarted=$null
$script:UnifiedMapLocationButton=$null
$script:UnifiedDeviceMark=$null
function StopUnifiedLocation {
 if($null -ne $script:UnifiedLocationWatcher){
  $script:UnifiedLocationWatcher.Stop()
  $script:UnifiedLocationWatcher.Dispose()
  $script:UnifiedLocationWatcher=$null
 }
}
function ToggleUnifiedLocation {
 if($null -ne $script:UnifiedLocationWatcher){StopUnifiedLocation;return}
 try {
  Add-Type -AssemblyName System.Device
  $script:UnifiedLocationWatcher=New-Object System.Device.Location.GeoCoordinateWatcher
  $script:UnifiedLocationStarted=[DateTimeOffset]::UtcNow
  $script:UnifiedLocationWatcher.Start($false)
 } catch {StopUnifiedLocation;Log ('Windows location is unavailable: '+$_.Exception.Message)}
}
function UpdateUnifiedLocation {
 if($null -eq $script:UnifiedMapLocationButton){return}
 $script:UnifiedDeviceMark.Visibility='Collapsed'
 $button=$script:UnifiedMapLocationButton
 $watcher=$script:UnifiedLocationWatcher
 if($null -eq $watcher){$button.Content='Show my location';return}
 if($watcher.Permission -eq 'Denied' -or $watcher.Status -eq 'Disabled'){
  StopUnifiedLocation;$button.ToolTip='Allow location for desktop apps in Windows Settings to show your position.';return
 }
 $fix=$watcher.Position
 $age=([DateTimeOffset]::UtcNow-$fix.Timestamp).TotalSeconds
 $where=$fix.Location
 if($watcher.Status -ne 'Ready' -or $where.IsUnknown -or $age -lt 0 -or $age -gt 30 -or -not ($where.HorizontalAccuracy -ge 0 -and $where.HorizontalAccuracy -le 10000)){
  $button.Content='Locating… (cancel)'
  if(([DateTimeOffset]::UtcNow-$script:UnifiedLocationStarted).TotalSeconds -gt 60){StopUnifiedLocation;$button.ToolTip='Windows could not provide a fresh location fix. Select to retry.'}
  return
 }
 $button.Content='Hide my location'
 $xy=GlobeXY $where.Latitude $where.Longitude ([Math]::Max(420.0,$MapCanvas.ActualWidth)) ([Math]::Max(190.0,$MapCanvas.ActualHeight))
 [Windows.Controls.Canvas]::SetLeft($script:UnifiedDeviceMark,$xy[0]-5)
 [Windows.Controls.Canvas]::SetTop($script:UnifiedDeviceMark,$xy[1]-5)
 $script:UnifiedDeviceMark.Visibility='Visible'
}
function GlobeUnitXY([double]$Lat,[double]$Lon){
 $latRad=$Lat*[Math]::PI/180.0
 return @(($Lon/180.0*0.92*[Math]::Cos($latRad*0.55)),(-$Lat/90.0*0.86))
}
function GlobeXY([double]$Lat,[double]$Lon,[double]$Width,[double]$Height){
 $point=GlobeUnitXY $Lat $Lon
 return @(($Width/2+$point[0]*[Math]::Max(40.0,$Width/2-18)),($Height/2+$point[1]*[Math]::Max(40.0,$Height/2-16)))
}
function GetUnifiedLandGeometry {
 if($null -ne $script:UnifiedLandGeometry){return $script:UnifiedLandGeometry}
 $asset=Join-Path (Split-Path -Parent $env:ROUTER_VPN_PRODUCT_SOURCE) 'shared/map/routervpn-land-110m.json'
 $land=Get-Content -LiteralPath $asset -Raw -Encoding UTF8 -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop
 if($land.schema -ne 1 -or $land.scale -ne 10000 -or -not $land.rings.Count){throw 'Bundled world map geometry is invalid.'}
 $geometry=[Windows.Media.StreamGeometry]::new()
 $context=$geometry.Open()
 try{
  foreach($ring in $land.rings){
   for($i=0;$i -lt $ring.Count-1;$i++){
    $xy=GlobeUnitXY ($ring[$i][1]/$land.scale) ($ring[$i][0]/$land.scale)
    $point=[Windows.Point]::new($xy[0],$xy[1])
    if($i -eq 0){$context.BeginFigure($point,$true,$true)}else{$context.LineTo($point,$true,$false)}
   }
  }
 }finally{$context.Close()}
 $geometry.Freeze()
 $script:UnifiedLandGeometry=$geometry
 return $geometry
}
function AddUnifiedGlobeShape($Geometry,[double]$Width,[double]$Height,[string]$Name,[string]$Fill,[string]$Stroke,[double]$Thickness){
 $path=[Windows.Shapes.Path]::new()
 $display=[Windows.Media.GeometryGroup]::new()
 $display.Children.Add($Geometry)
 $scaleX=[Math]::Max(40.0,$Width/2-18);$scaleY=[Math]::Max(40.0,$Height/2-16)
 $display.Transform=[Windows.Media.MatrixTransform]::new($scaleX,0,0,$scaleY,$Width/2,$Height/2)
 $path.Data=$display;$path.Uid=$Name;$path.IsHitTestVisible=$false
 if($Fill){$path.Fill=$Fill}
 if($Stroke){$path.Stroke=$Stroke;$path.StrokeThickness=$Thickness}
 [void]$MapCanvas.Children.Add($path)
}
function GetUnifiedGlobeOutline([int]$Longitude,[switch]$World){
 $key=if($World){'world'}else{[string]$Longitude}
 if($script:UnifiedGlobeOutlines.ContainsKey($key)){return $script:UnifiedGlobeOutlines[$key]}
 $geometry=[Windows.Media.StreamGeometry]::new()
 $context=$geometry.Open()
 try{
  $meridians=if($World){@(-180,180)}else{@($Longitude)}
  $first=$true
  foreach($lon in $meridians){
   for($i=0;$i -le 36;$i++){
    # Join the two date-line meridians along the polar parallels.
    $lat=if($World -and $lon -eq 180){90-5*$i}else{-90+5*$i}
    $xy=GlobeUnitXY $lat $lon
    $point=[Windows.Point]::new($xy[0],$xy[1])
    if($first){$context.BeginFigure($point,$World.IsPresent,$World.IsPresent);$first=$false}
    else{$context.LineTo($point,$true,$false)}
   }
  }
 }finally{$context.Close()}
 $geometry.Freeze();$script:UnifiedGlobeOutlines[$key]=$geometry
 return $geometry
}
function GetUnifiedGlobeLeg($From,$To,[double]$Width,[double]$Height){
 $start=GlobeXY $From[0] $From[1] $Width $Height
 $end=GlobeXY $To[0] $To[1] $Width $Height
 $delta=$To[1]-$From[1]
 if([Math]::Abs($delta) -le 180){return @{start=$start;end=$end}}
 $edge=if($delta -lt 0){180.0}else{-180.0}
 $wrappedDelta=$delta+2*$edge
 # The two signed 180-degree endpoints describe the same meridian.
 $cross=if($wrappedDelta -eq 0){1.0}else{($edge-$From[1])/$wrappedDelta}
 $lat=$From[0]+($To[0]-$From[0])*$cross
 return @{start=$start;end=$end;cross=$cross;before=(GlobeXY $lat $edge $Width $Height);after=(GlobeXY $lat (-$edge) $Width $Height)}
}
function GetUnifiedGlobePacket($Leg,[double]$Fraction){
 if($Fraction -le 0){return $Leg.start}
 if($Fraction -ge 1){return $Leg.end}
 $start=$Leg.start;$end=$Leg.end
 if($Leg.ContainsKey('cross')){
  if($Fraction -lt $Leg.cross){$end=$Leg.before;$Fraction/=$Leg.cross}
  else{$start=$Leg.after;$Fraction=($Fraction-$Leg.cross)/(1-$Leg.cross)}
 }
 return @(($start[0]+($end[0]-$start[0])*$Fraction),($start[1]+($end[1]-$start[1])*$Fraction))
}
function ClearUnifiedGlobeRoute {
 if($null -ne $script:UnifiedRoutePacket){$script:UnifiedRoutePacket.Visibility='Collapsed'}
 if($null -ne $script:UnifiedRoute -and $script:UnifiedRoute.ContainsKey('label')){
  $script:UnifiedRoute.label.Visibility='Collapsed'
  foreach($marker in $script:UnifiedRoute.labels.Values){$marker[1].Text=$marker[2]}
 }
 $script:UnifiedRoute=$null;$script:UnifiedMapPhase=0.0;$script:UnifiedMapRouteID=''
 $script:UnifiedDisplayedRoute=$null;$script:UnifiedMapLatency=$null
}
function UpdateUnifiedGlobePathLabel($Label){
 $latency=$script:UnifiedMapLatency
 $text=if($latency -and $latency.token -ceq $script:UnifiedMapRouteID -and [DateTimeOffset]::UtcNow -lt $latency.expires){'PATH {0:N1} ms' -f $latency.ms}else{'Connected route • direction'}
 if($script:UnifiedMapRouteID.StartsWith('public:')-and(UnifiedLiveHTTPSForID ([string]$RouterCombo.SelectedValue))-gt0){$text='PATH {0:N1} ms HTTPS'-f$script:UnifiedLiveHTTPS.Median}
 if($Label.Text -cne $text){$Label.Text=$text}
}
function AddGlobeLine($x1,$y1,$x2,$y2,[string]$Color,[double]$Thickness=1){
 $Line=New-Object Windows.Shapes.Line;$Line.X1=$x1;$Line.Y1=$y1;$Line.X2=$x2;$Line.Y2=$y2;$Line.Stroke=$Color;$Line.StrokeThickness=$Thickness;$Line.StrokeStartLineCap='Round';$Line.StrokeEndLineCap='Round';[void]$MapCanvas.Children.Add($Line);return $Line
}
function SelectUnifiedMapNode([string]$ID){try{Assert-RouterVPNMutationIdle 'selecting a node from the VPN globe';[void](Api '/api/profile/select' 'POST' @{id=$ID} 10);RefreshProduct;RefreshUnifiedTelemetry}catch{Log ('Map node select failed: '+$_.Exception.Message)}}
function GetUnifiedGlobeActiveRoute($MH){
 if($MH.connected -isnot [bool] -or -not $MH.connected){return $null}
 $active=Get-RouterVPNOrderedValue $MH 'active_node_ids'
 $token=[string](Get-RouterVPNOrderedValue $MH 'active_route_id')
 if($active -is [Collections.IList] -and $token -cmatch '^[0-9a-f]{64}$' -and $active.Count -ge 2 -and
    $active.Count -le (Get-RouterVPNOrderedPhysicalTraversalDepth) -and $active[0] -ceq $MH.actual_entry_id -and
    $active[-1] -ceq $MH.actual_exit_id -and @($active | Where-Object {$_ -isnot [string] -or -not $_}).Count -eq 0 -and
    @($active | Sort-Object -CaseSensitive -Unique).Count -eq $active.Count){
  return [pscustomobject]@{IDs=$active;RouteID=$token}
 }
 return $null
}
function GetUnifiedGlobeHopColor([int]$Position,[int]$Count){
 $colors=@('#3791FF','#44C878','#C29BFF','#F2D05D','#56CFD5','#F25BAC','#889BFF','#FF9A32')
 if($Position -eq 0){return $colors[0]}
 if($Position -eq $Count-1){return $colors[-1]}
 return $colors[1+(($Position-1)%($colors.Count-2))]
}
function DrawMap($Profiles,[string]$Selected,$Status,$MH){
 $MapCanvas.Children.Clear();$script:UnifiedRoute=$null;$script:UnifiedRoutePacket=$null
 $Width=[Math]::Max(420.0,[double]$MapCanvas.ActualWidth);$Height=[Math]::Max(190.0,[double]$MapCanvas.ActualHeight)
 AddUnifiedGlobeShape (GetUnifiedGlobeOutline 0 -World) $Width $Height 'globe-ocean' '#102743' '#2D527E' 2
 AddUnifiedGlobeShape (GetUnifiedLandGeometry) $Width $Height 'globe-land' '#335B60' '' 0
 foreach($lat in @(-60,-30,0,30,60)){
  $from=GlobeXY $lat -180 $Width $Height;$to=GlobeXY $lat 180 $Width $Height
  $color=if($lat -eq 0){'#436B98'}else{'#294866'};$thickness=if($lat -eq 0){1.4}else{0.8}
  $line=AddGlobeLine $from[0] $from[1] $to[0] $to[1] $color $thickness
  $line.Uid="globe-parallel-$lat";$line.IsHitTestVisible=$false
 }
 foreach($lon in @(-120,-60,0,60,120)){
  $color=if($lon -eq 0){'#436B98'}else{'#294866'};$thickness=if($lon -eq 0){1.3}else{0.8}
  AddUnifiedGlobeShape (GetUnifiedGlobeOutline $lon) $Width $Height "globe-meridian-$lon" '' $color $thickness
 }
 $Title=New-Object Windows.Controls.TextBlock;$Title.Text='AI-Board-VPN GLOBE';$Title.Foreground='#8EA6C8';$Title.FontSize=11;$Title.FontWeight='SemiBold';[Windows.Controls.Canvas]::SetLeft($Title,18);[Windows.Controls.Canvas]::SetTop($Title,12);[void]$MapCanvas.Children.Add($Title)
 $IDs=@();$routeID='';$route=$null
 try {
  if($MH.connected -is [bool] -and $MH.connected -and $Status.connected -is [bool] -and $Status.connected -and
     $Status.phase -notmatch '^(candidate:|disconnecting|stopping)'){
   $route=GetUnifiedGlobeActiveRoute $MH
   if($null -ne $route){$IDs=$route.IDs;$routeID=$route.RouteID}
  } elseif($MH.connected -is [bool] -and -not $MH.connected -and $Status.connected -is [bool] -and $Status.connected -and $Status.phase -notmatch '^(candidate:|disconnecting|stopping)' -and $Status.router_id){
   $IDs=@([string]$Status.router_id);$routeID='direct:'+[string]$Status.router_id
   if((UnifiedLiveHTTPSForID ([string]$Status.router_id))-gt0-and$script:UnifiedLiveHTTPS.IDs.Count-gt1){$IDs=$script:UnifiedLiveHTTPS.IDs;$routeID='public:'+$script:UnifiedLiveHTTPS.Binding.session_id}
  } elseif($MH.connected -is [bool] -and -not $MH.connected -and (Control 'UnifiedMultihop').IsChecked){
   if((Control 'UnifiedOrdered').IsChecked){$draft=Get-RouterVPNOrderedConnectionSnapshot $Window;$IDs=@($draft.multihop_nodes | ForEach-Object {$_.id})}
   else{$in=[string]$MultihopEntryCombo.SelectedValue;$out=[string]$MultihopExitCombo.SelectedValue;if($in -and $out -and $in -cne $out){$IDs=@($in,$out)}}
  }
 } catch {}
 if($script:UnifiedMapRouteID -cne $routeID){$script:UnifiedMapPhase=0.0}
 $script:UnifiedMapRouteID=$routeID
 $script:UnifiedDisplayedRoute=$route
 $routeLabels=@{}
 $Points=[Collections.Generic.Dictionary[string,object]]::new([StringComparer]::Ordinal);$Count=0
 foreach($Profile in @($Profiles)){
  try{$Lat=[Convert]::ToDouble($Profile.latitude,[Globalization.CultureInfo]::InvariantCulture);$Lon=[Convert]::ToDouble($Profile.longitude,[Globalization.CultureInfo]::InvariantCulture)}catch{continue}
  if([double]::IsNaN($Lat) -or [double]::IsNaN($Lon) -or $Lat -lt -90 -or $Lat -gt 90 -or $Lon -lt -180 -or $Lon -gt 180 -or ($Lat -eq 0 -and $Lon -eq 0)){continue}
  $xy=GlobeXY $Lat $Lon $Width $Height;$X=[double]$xy[0];$Y=[double]$xy[1];$ID=[string]$Profile.id;$Points[$ID]=@($Lat,$Lon)
  $position=[Array]::IndexOf($IDs,$ID)
  $Color=if($position -ge 0 -and $IDs.Count -gt 1){GetUnifiedGlobeHopColor $position $IDs.Count}elseif($position -eq 0 -or $ID -ceq $Selected){'#916CFF'}elseif($Profile.node_kind -eq 'external'){'#F25BAC'}else{'#48C7D6'}
  $Size=if($position -ge 0 -or $ID -ceq $Selected){16}else{12}
  $Dot=New-Object Windows.Shapes.Ellipse;$Dot.Width=$Size;$Dot.Height=$Size;$Dot.Fill=$Color
  $Dot.Stroke=if($Profile.node_kind -eq 'external'){'#F25BAC'}else{'#EAF3FF'}
  $Dot.StrokeThickness=if($Profile.node_kind -eq 'external'){2}else{1}
  $Dot.Tag=$ID;[Windows.Controls.Panel]::SetZIndex($Dot,2);$Dot.Cursor='Hand';$Dot.ToolTip="$($Profile.name) • real stored coordinate $Lat,$Lon";[Windows.Controls.Canvas]::SetLeft($Dot,$X-$Size/2);[Windows.Controls.Canvas]::SetTop($Dot,$Y-$Size/2);$Dot.Add_MouseLeftButtonUp({param($sender,$event)SelectUnifiedMapNode ([string]$sender.Tag)});[void]$MapCanvas.Children.Add($Dot)
  $Mean=ExternalComparisonValue $Profile 'latency_trimmed_mean_ms';$Median=ExternalComparisonValue $Profile 'latency_median_ms';$Ms=if($null-ne$Mean-and[double]$Mean -gt 0){[double]$Mean}elseif($null-ne$Median-and[double]$Median -gt 0){[double]$Median}else{$null};$Label=New-Object Windows.Controls.TextBlock;$Https=UnifiedLiveHTTPSForID $ID;$Label.Text=if($Https-gt0){$Metric=if($script:UnifiedLiveHTTPS.Labels.ContainsKey($ID)){$script:UnifiedLiveHTTPS.Labels[$ID]}else{'HTTPS'};'{0}  {1:N1} ms {2}'-f [string]$Profile.name,$Https,$Metric}elseif($Ms -gt 0){'{0}  {1:N1} ms saved'-f [string]$Profile.name,$Ms}else{[string]$Profile.name};if($Https-gt0){$Label.Uid='live-https-node';$Label.DataContext=$Profile};if($position -ge 0 -and $IDs.Count -gt 1){$Label.Text=('{0}. {1}' -f ($position+1),$Label.Text)};[Windows.Controls.Panel]::SetZIndex($Label,2);$Label.Foreground='#E8F2FF';$Label.FontSize=11;$Label.Tag=$ID;$Label.Cursor='Hand';$Label.Add_MouseLeftButtonUp({param($sender,$event)SelectUnifiedMapNode ([string]$sender.Tag)});[Windows.Controls.Canvas]::SetLeft($Label,$X+$Size/2+4);[Windows.Controls.Canvas]::SetTop($Label,$Y-8);[void]$MapCanvas.Children.Add($Label);$Count++
  if($routeID -and -not $routeID.StartsWith('public:') -and $IDs.Count -gt 1 -and $position -ge 0){
   $Label.Uid='';$Label.Text=('{0}. {1}' -f ($position+1),$Profile.name);$routeLabels[$position]=@($ID,$Label,$Label.Text)
  }
 }
 $segments=@{}
 $vertices=@(foreach($id in $IDs){if($Points.ContainsKey($id)){,$Points[$id]}else{,$null}})
 $fix=if($null -ne $script:UnifiedLocationWatcher){$script:UnifiedLocationWatcher.Position}
 $origin=$false
 if($fix -and $script:UnifiedLocationWatcher.Permission -eq 'Granted' -and $script:UnifiedLocationWatcher.Status -eq 'Ready' -and -not $fix.Location.IsUnknown){
  $age=([DateTimeOffset]::UtcNow-$fix.Timestamp).TotalSeconds
  if($age -ge 0 -and $age -lt 30 -and $fix.Location.HorizontalAccuracy -ge 0 -and $fix.Location.HorizontalAccuracy -le 10000){
   $vertices=,@($fix.Location.Latitude,$fix.Location.Longitude)+$vertices;$origin=$true
  }
 }
 for($i=0;$i -lt $vertices.Count-1;$i++){
  $a=$vertices[$i];$b=$vertices[$i+1];if($null -eq $a -or $null -eq $b){continue}
  $color=GetUnifiedGlobeHopColor ($i+1-[int]$origin) $IDs.Count
  $leg=GetUnifiedGlobeLeg $a $b $Width $Height
  $segments[$i]=$leg
  $spans=if($leg.ContainsKey('cross')){@($leg.start,$leg.before,$leg.after,$leg.end)}else{@($leg.start,$leg.end)}
  for($j=0;$j -lt $spans.Count;$j+=2){
   $line=AddGlobeLine $spans[$j][0] $spans[$j][1] $spans[$j+1][0] $spans[$j+1][1] $color 3
   $line.IsHitTestVisible=$false;[Windows.Controls.Panel]::SetZIndex($line,1)
  }
 }
 if($routeID -and ($segments.Count -or $routeLabels.Count)){
  $script:UnifiedRoute=@{segments=$segments;count=$vertices.Count-1;labels=$routeLabels;applied=$null}
  $Packet=New-Object Windows.Shapes.Ellipse;$Packet.Width=8;$Packet.Height=8;$Packet.Fill='White';$Packet.IsHitTestVisible=$false;$Packet.Visibility='Collapsed'
  [Windows.Controls.Panel]::SetZIndex($Packet,3);[void]$MapCanvas.Children.Add($Packet);$script:UnifiedRoutePacket=$Packet
  $PathLabel=New-Object Windows.Controls.TextBlock
  UpdateUnifiedGlobePathLabel $PathLabel
  $PathLabel.Foreground='#CBE7FF';[Windows.Controls.Canvas]::SetLeft($PathLabel,18);[Windows.Controls.Canvas]::SetTop($PathLabel,30);[void]$MapCanvas.Children.Add($PathLabel);$script:UnifiedRoute.label=$PathLabel
 }
 $button=New-Object Windows.Controls.Button;$button.Content='Show my location';$button.ToolTip='Show a current position from Windows location services.';$button.Add_Click({ToggleUnifiedLocation});[Windows.Controls.Canvas]::SetRight($button,18);[Windows.Controls.Canvas]::SetTop($button,10);[Windows.Controls.Panel]::SetZIndex($button,4);[void]$MapCanvas.Children.Add($button)
 $script:UnifiedMapLocationButton=$button
 $mark=New-Object Windows.Controls.TextBlock;$mark.Text='● YOU';$mark.Foreground='#75E8A3';$mark.FontWeight='Bold';$mark.IsHitTestVisible=$false;$mark.Visibility='Collapsed';[Windows.Controls.Panel]::SetZIndex($mark,3);[void]$MapCanvas.Children.Add($mark);$script:UnifiedDeviceMark=$mark
 UpdateUnifiedLocation
 if($Count -eq 0){$Empty=New-Object Windows.Controls.TextBlock;$Empty.Text='No real node coordinates in linked profiles';$Empty.Foreground='#AEBBD5';[Windows.Controls.Canvas]::SetLeft($Empty,20);[Windows.Controls.Canvas]::SetTop($Empty,40);[void]$MapCanvas.Children.Add($Empty)}
 $Privacy=New-Object Windows.Controls.TextBlock;$Privacy.Text='Only real stored coordinates • device location is never fabricated';$Privacy.Foreground='#7186A6';$Privacy.FontSize=9;[Windows.Controls.Canvas]::SetLeft($Privacy,18);[Windows.Controls.Canvas]::SetTop($Privacy,$Height-25);[void]$MapCanvas.Children.Add($Privacy)
 $credit=[Windows.Controls.TextBlock]::new();$credit.Text='Map: Natural Earth';$credit.Foreground='#8EA6C8';$credit.FontSize=9
 [Windows.Controls.Canvas]::SetRight($credit,18);[Windows.Controls.Canvas]::SetTop($credit,$Height-25);[void]$MapCanvas.Children.Add($credit)
}
function TickUnifiedMapAnimation{
 ExpireUnifiedLiveHTTPS
 UpdateUnifiedLocation
 if($null -eq $script:UnifiedRoutePacket -or $null -eq $script:UnifiedRoute){return}
 $route=$script:UnifiedRoute
 UpdateUnifiedGlobePathLabel $route.label
 $receipt=$script:UnifiedMapLatency
 if($receipt -and ($receipt.token -cne $script:UnifiedMapRouteID -or [DateTimeOffset]::UtcNow -ge $receipt.expires)){$receipt=$null}
 if(-not [object]::ReferenceEquals($receipt,$route.applied)){
  $route.applied=$receipt
  foreach($position in $route.labels.Keys){
   $marker=$route.labels[$position];$marker[1].Text=$marker[2]
   if($receipt -and $receipt.hops.ContainsKey($marker[0])){$marker[1].Text=('{0}  {1:N1} ms via path' -f $marker[2],$receipt.hops[$marker[0]])}
  }
 }
 if($route.count -le 0){return}
 $script:UnifiedMapPhase=($script:UnifiedMapPhase+.025)%$route.count
 $index=[int][Math]::Floor($script:UnifiedMapPhase);$leg=$route.segments[$index]
 if($null -eq $leg){$script:UnifiedRoutePacket.Visibility='Collapsed';return}
 $fraction=$script:UnifiedMapPhase-$index
 $x,$y=GetUnifiedGlobePacket $leg $fraction
 [Windows.Controls.Canvas]::SetLeft($script:UnifiedRoutePacket,$x-4);[Windows.Controls.Canvas]::SetTop($script:UnifiedRoutePacket,$y-4)
 $script:UnifiedRoutePacket.Visibility='Visible'
}
'@
    $drawPattern='(?s)function DrawMap\(\$Profiles,\[string\]\$Selected\)\{.*?\}\r?\nfunction SessionEvents'
    if(-not [regex]::IsMatch($ProductSource,$drawPattern)){throw 'Windows globe renderer contract drifted.'}
    $ProductSource=[regex]::Replace($ProductSource,$drawPattern,[System.Text.RegularExpressions.MatchEvaluator]{ param($m) $globe+"`nfunction SessionEvents" },1)

    $startup='$BaseCombo.SelectedIndex=0'
    if(-not $ProductSource.Contains($startup)){throw 'Windows telemetry startup seam drifted.'}
    $telemetry=@'
$script:UnifiedLiveHTTPS=$null
function UnifiedLiveNumber($Object,[string]$Key){$V=ExternalComparisonValue $Object $Key;if($null-eq$V-or$V-is[bool]-or$V-is[string]){return [double]::NaN};try{return [double]$V}catch{return [double]::NaN}}
function ReadUnifiedLiveHTTPS($Value,[long]$Started,[long]$Now=[System.Diagnostics.Stopwatch]::GetTimestamp(),[long]$Wall=[DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds(),[string]$Kind='public-path'){
 if([string](ExternalComparisonValue $Value 'measurement')-cne'routed-https-response-after-tls'-or(ExternalComparisonValue $Value 'connected')-isnot[bool]-or-not(ExternalComparisonValue $Value 'connected')){return $null}
 $R=ExternalComparisonValue $Value 'response';$D=ExternalComparisonValue $R 'distribution'
 $Metric=if($Kind-ceq'public-path'){'routed-https-response-after-tls'}elseif($Kind-ceq'private-node'){'routed-private-response-including-connection'}else{return $null};$Endpoint=if($Kind-ceq'public-path'){'https://speed.cloudflare.com/__down?bytes=1'}else{''}
 if($null-eq$R-or$null-eq$D-or@($R.PSObject.Properties).Count-ne5-or@($D.PSObject.Properties).Count-ne7-or(UnifiedLiveNumber $R 'schema')-ne1-or(UnifiedLiveNumber $R 'attempts')-ne3-or(UnifiedLiveNumber $D 'samples')-ne3-or[string](ExternalComparisonValue $R 'measurement')-cne$Metric-or[string](ExternalComparisonValue $R 'endpoint')-cne$Endpoint){return $null}
 $Binding=@{};foreach($Key in @('profile_id','profile_token','session_id','request_id','source_sha256','config_sha256','network_sha256')){$Text=ExternalComparisonValue $Value $Key;if($Text-isnot[string]-or-not$Text){return $null};$Length=if($Key-in@('session_id','request_id')){32}else{64};if($Key-ne'profile_id'-and-not(ExternalComparisonToken $Text $Length)){return $null};$Binding[$Key]=$Text}
 foreach($Key in @('median_ms','benchmark','idle','download','upload')){if(($Value-is[System.Collections.IDictionary]-and$Value.Contains($Key))-or($Value-isnot[System.Collections.IDictionary]-and$null-ne$Value.PSObject.Properties[$Key])){return $null}}
 $Numbers=@();foreach($Key in @('min_ms','median_ms','average_ms','p90_ms','max_ms','jitter_ms')){$N=UnifiedLiveNumber $D $Key;if([double]::IsNaN($N)-or[double]::IsInfinity($N)){return $null};$Numbers+=,$N}
 $Min,$Ms,$Avg,$P90,$Max,$Jitter=$Numbers;$At=UnifiedLiveNumber $Value 'measured_at';$Left=UnifiedLiveNumber $Value 'expires_in_ms'
 if([double]::IsNaN($At)-or[double]::IsNaN($Left)-or[double]::IsInfinity($At)-or[double]::IsInfinity($Left)-or$Min-le0-or$Min-gt$Ms-or$Ms-gt$P90-or$P90-gt$Max-or$Max-gt10000-or$Avg-lt$Min-or$Avg-gt$Max-or$Jitter-lt0-or$Jitter-gt($Max-$Min)-or$Left-le0-or$Left-gt10000-or$Wall-lt$At-or($Wall-$At)-ge10000-or$Now-lt$Started){return $null}
 $Frequency=[double][System.Diagnostics.Stopwatch]::Frequency;$Remaining=[Math]::Min($Left/1000-($Now-$Started)/$Frequency,(10000-($Wall-$At))/1000);if($Remaining-le0){return $null}
 $Hops=@(ExternalComparisonValue $Value 'hops');$IDs=@();$HopMs=@{};$Labels=@{}
 if($Hops.Count -gt 0 -and $null -ne $Hops[0]){
  if($Hops.Count -gt 2){return $null}
  for($i=0;$i -lt $Hops.Count;$i++){
   $Hop=$Hops[$i];$ID=ExternalComparisonValue $Hop 'node_id';$RowKind=ExternalComparisonValue $Hop 'kind';$Role=if($i -eq $Hops.Count-1){'exit'}else{'entry'}
   if($ID-isnot[string]-or-not$ID-or$HopMs.ContainsKey($ID)-or(ExternalComparisonValue $Hop 'role')-cne$Role-or(ExternalComparisonValue $Hop 'ready')-isnot[bool]-or-not(ExternalComparisonValue $Hop 'ready')-or(ExternalComparisonValue $Hop 'failure')-or($Role-ceq'exit'-and$RowKind-cne'public-path')){return $null}
   foreach($Key in @('idle','download','upload','benchmark')){if($null-ne(ExternalComparisonValue $Hop $Key)){return $null}}
   $Sample=@{connected=$true;measurement='routed-https-response-after-tls';response=(ExternalComparisonValue $Hop 'response');measured_at=$At;expires_in_ms=$Left};foreach($Key in $Binding.Keys){$Sample[$Key]=$Binding[$Key]}
   $Measured=ReadUnifiedLiveHTTPS $Sample $Started $Now $Wall $RowKind;if($null-eq$Measured){return $null}
   if($Role-ceq'exit'-and($ID-cne$Binding.profile_id-or($Measured.Values-join'|')-cne($Numbers-join'|'))){return $null}
   $IDs+=,$ID;$HopMs[$ID]=$Measured.Median;$Labels[$ID]=if($RowKind-ceq'public-path'){'HTTPS'}else{'HTTP'}
  }
 }else{$Hops=@()}
 return [pscustomobject]@{Binding=$Binding;Median=$Ms;Values=$Numbers;Hops=$Hops;IDs=$IDs;HopMs=$HopMs;Labels=$Labels;Deadline=([long]($Now+$Remaining*$Frequency))}
}
function TestUnifiedLiveHTTPSMatch($A,$B){if($null-eq$A-or$null-eq$B){return $false};foreach($Key in $A.Binding.Keys){if($A.Binding[$Key]-cne$B.Binding[$Key]){return $false}};return ($A.Values-join'|')-ceq($B.Values-join'|')-and(ConvertTo-Json -InputObject $A.Hops -Depth 12 -Compress)-ceq(ConvertTo-Json -InputObject $B.Hops -Depth 12 -Compress)}
function ClearUnifiedLiveHTTPS{
 if($null-ne$script:UnifiedLiveHTTPS-and$script:UnifiedLiveHTTPS.IDs.Count-gt1){(Control 'UnifiedMultihopLatency').Text=''}
 $script:UnifiedLiveHTTPS=$null;(Control 'UnifiedLiveLatency').Text='-- ms'
 foreach($Item in @($MapCanvas.Children)){if($Item-is[Windows.Controls.TextBlock]-and$Item.Uid-eq'live-https-node'){$Item.Text=[string]$Item.DataContext.name;$Item.Uid=''}}
}
function ExpireUnifiedLiveHTTPS{if($null-ne$script:UnifiedLiveHTTPS-and[System.Diagnostics.Stopwatch]::GetTimestamp()-ge$script:UnifiedLiveHTTPS.Deadline){ClearUnifiedLiveHTTPS}}
function UnifiedLiveHTTPSForID([string]$ID){$R=$script:UnifiedLiveHTTPS;if($null-ne$R-and[string]$RouterCombo.SelectedValue-ceq$R.Binding.profile_id-and[System.Diagnostics.Stopwatch]::GetTimestamp()-lt$R.Deadline-and-not(UnifiedAsyncBusy)){if($R.HopMs.ContainsKey($ID)){return $R.HopMs[$ID]};if($R.Binding.profile_id-ceq$ID){return $R.Median}};return 0.0}
$script:UnifiedTelemetrySync=$false
function ApplyUnifiedFastestStore($Store){
 $Values=New-Object System.Collections.ArrayList
 $ExternalCount=@($Store.profiles|Where-Object{[string]$_.node_kind-ceq'external'-and(ExternalComparisonValue (ExternalComparisonValue $_ 'external') 'https_comparison_supported')-eq$true}).Count
 $ExternalEligible=$ExternalCount-ge2-and@($Store.profiles|Where-Object{[string]$_.node_kind-ceq'external'}).Count-le128
 if($ExternalEligible){[void]$Values.Add([pscustomobject]@{id='external-comparison';display='External paths · 50 responses…'})}
 $Routers=@($Store.profiles|Where-Object{([string]$_.id) -and (([string]$_.node_kind).Trim().ToLowerInvariant() -in @('','router-vpn'))}|Sort-Object @{Expression={$Mean=ExternalComparisonValue $_ 'latency_trimmed_mean_ms';if($null-ne$Mean-and[double]$Mean -gt 0){[double]$Mean}else{[double]::PositiveInfinity}}},name)
 $RouterComparison=$Routers.Count -gt 1 -and -not (Control 'UnifiedMultihop').IsChecked
 if($RouterComparison){[void]$Values.Insert(0,[pscustomobject]@{id='fastest';display='⚡ Connect fastest Router'})}
 (Control 'UnifiedFastestNode').Visibility=if($RouterComparison -or $ExternalEligible){'Visible'}else{'Collapsed'}
 foreach($P in $Routers){$Ms=ExternalComparisonValue $P 'latency_trimmed_mean_ms';$Label=if($null-ne$Ms-and[double]$Ms -gt 0){'{0}  {1:N1} ms'-f [string]$P.name,[double]$Ms}else{[string]$P.name};[void]$Values.Add([pscustomobject]@{id=[string]$P.id;display=$Label})}
 $Preferred=[string]$Store.selected_id
 if(-not $Preferred -or -not @($Routers|Where-Object{[string]$_.id -ceq $Preferred}).Count){
  [void]$Values.Insert(0,[pscustomobject]@{id='';display='Choose a node or comparison…'});$Preferred=''
 }
 $script:UnifiedTelemetrySync=$true;(Control 'UnifiedFastestNode').ItemsSource=@($Values);(Control 'UnifiedFastestNode').SelectedValue=$Preferred;$script:UnifiedTelemetrySync=$false
}
$script:UnifiedTelemetryClient=New-RouterVPNControllerClient -TimeoutMilliseconds 12000 -ResponseLimit 2097152
$script:UnifiedTelemetryClient.Timeout=[System.Threading.Timeout]::InfiniteTimeSpan
$script:UnifiedTelemetryTasks=@{}
$script:UnifiedTelemetryRequests=@{}
$script:UnifiedTelemetryCts=$null
$script:UnifiedTelemetryDiscard=$false
$script:UnifiedTelemetryPending=$null
$script:UnifiedTelemetryOriginal=$null
$script:UnifiedTelemetryStarted=[long]0
$script:UnifiedTelemetryPoller=New-Object Windows.Threading.DispatcherTimer
$script:UnifiedTelemetryPoller.Interval=[TimeSpan]::FromMilliseconds(100)
function UnifiedTelemetryBusy{return $script:UnifiedTelemetryTasks.Count -gt 0}
function CancelUnifiedTelemetryRefreshAsync{
 ClearUnifiedGlobeRoute
 $script:UnifiedTelemetryDisconnected=$false
 ClearUnifiedLiveHTTPS;if(-not(UnifiedTelemetryBusy)){return $false};$script:UnifiedTelemetryDiscard=$true;try{$script:UnifiedTelemetryCts.Cancel()}catch{};return $true
}
function StartUnifiedTelemetryRefresh{
 ExpireUnifiedLiveHTTPS;if((UnifiedTelemetryBusy)-or(UnifiedAsyncBusy)-or@($Window.OwnedWindows|Where-Object{$_.IsVisible}).Count-gt0){return}
 $script:UnifiedTelemetryTasks=@{};$script:UnifiedTelemetryRequests=@{};$script:UnifiedTelemetryDiscard=$false;$script:UnifiedTelemetryPending=$null;$script:UnifiedTelemetryOriginal=$null;$script:UnifiedTelemetryStarted=[System.Diagnostics.Stopwatch]::GetTimestamp()
 $script:UnifiedTelemetryCts=[System.Threading.CancellationTokenSource]::new();$script:UnifiedTelemetryCts.CancelAfter([TimeSpan]::FromSeconds(12))
 $Specs=[ordered]@{status=@('GET','/api/status',$null);profiles=@('GET','/api/profiles',$null);live=@('GET','/api/connection/live-latency',$null);forward=@('GET','/api/forwarding/master',$null)}
 try{
  $script:UnifiedTelemetryBoundRoute=$script:UnifiedDisplayedRoute
  if($null-ne$script:UnifiedTelemetryBoundRoute){
   $ids=$script:UnifiedTelemetryBoundRoute.IDs
   [void]$Specs.Remove('live')
   $Specs.multihop=@('POST','/api/multihop/live-latency',@{entry_id=$ids[0];exit_id=$ids[-1];samples=2})
  }elseif($script:UnifiedTelemetryDisconnected -and (Control 'UnifiedMultihop').IsChecked){
   $Entry=[string]$MultihopEntryCombo.SelectedValue;$Exit=[string]$MultihopExitCombo.SelectedValue
   if($Entry-and$Exit-and$Entry-ne$Exit){
    [void]$Specs.Remove('live')
    $Specs.multihop=@('POST','/api/multihop/live-latency',@{entry_id=$Entry;exit_id=$Exit;samples=2})
   }
  }else{(Control 'UnifiedMultihopLatency').Text=''}
  foreach($Key in $Specs.Keys){
   $Verb=if($Specs[$Key][0]-eq'POST'){[System.Net.Http.HttpMethod]::Post}else{[System.Net.Http.HttpMethod]::Get}
   $Req=[System.Net.Http.HttpRequestMessage]::new($Verb,([string]$BaseUrl)+[string]$Specs[$Key][1])
   if($null-ne$Specs[$Key][2]){$Json=$Specs[$Key][2]|ConvertTo-Json -Depth 12 -Compress;$Req.Content=[System.Net.Http.StringContent]::new($Json,[System.Text.Encoding]::UTF8,'application/json')}
   $script:UnifiedTelemetryRequests[$Key]=$Req;$script:UnifiedTelemetryTasks[$Key]=$script:UnifiedTelemetryClient.SendAsync($Req,$script:UnifiedTelemetryCts.Token)
  }
  $script:UnifiedTelemetryPoller.Start()
 }catch{[void](CancelUnifiedTelemetryRefreshAsync)}
}
function CompleteUnifiedTelemetryRefresh{
 if(-not(UnifiedTelemetryBusy)){return};foreach($Task in $script:UnifiedTelemetryTasks.Values){if(-not$Task.IsCompleted){return}}
 $Discard=$script:UnifiedTelemetryDiscard;$Validating=$null-ne$script:UnifiedTelemetryPending;$Payload=if($Validating){$script:UnifiedTelemetryPending}else{@{}};$Responses=@();$Checked=$null;$LiveReceipt=$null;$NextRequestID="";$script:UnifiedTelemetryPoller.Stop()
 try{
  foreach($Key in @($script:UnifiedTelemetryTasks.Keys)){
   try{
    $Resp=$script:UnifiedTelemetryTasks[$Key].GetAwaiter().GetResult();$Responses+=$Resp;$Text=$Resp.Content.ReadAsStringAsync().GetAwaiter().GetResult()
    if($Resp.IsSuccessStatusCode-and-not[string]::IsNullOrWhiteSpace($Text)){if($Key-eq'validation'){$Checked=$Text|ConvertFrom-Json}else{$Payload[$Key]=$Text|ConvertFrom-Json}}
   }catch{}
  }
  $freshSeconds=10-([System.Diagnostics.Stopwatch]::GetTimestamp()-$script:UnifiedTelemetryStarted)/[double][System.Diagnostics.Stopwatch]::Frequency
  $status=$Payload['status']
  $connected=ExternalComparisonValue $status 'connected'
  $phase=ExternalComparisonValue $status 'phase'
  $idle=($connected -is [bool] -and -not $connected -and $phase -is [string] -and $phase -cin @('off','failed'))
  if(-not$Discard -and -not$Validating){
   $script:UnifiedTelemetryDisconnected=($idle -and $phase -ceq 'off')
  }
  $multihop=$Payload['multihop']
  $entryID=ExternalComparisonValue $multihop 'entry_id'
  $exitID=ExternalComparisonValue $multihop 'exit_id'
  $routeID=ExternalComparisonValue $multihop 'active_route_id'
  $path=ExternalComparisonValue $multihop 'current_path'
  if(-not $Discard -and -not $Validating -and $null -ne $script:UnifiedTelemetryBoundRoute -and
     [object]::ReferenceEquals($script:UnifiedDisplayedRoute,$script:UnifiedTelemetryBoundRoute) -and
     (($connected -is [bool] -and -not $connected) -or ($null -ne $multihop -and $routeID -cne $script:UnifiedMapRouteID))){
   ClearUnifiedGlobeRoute
  }
  if($null-eq$script:UnifiedTelemetryBoundRoute){
   if((ExternalComparisonValue $Payload['live'] 'mode') -ceq 'multihop'){[void]$Payload.Remove('live')}
   if($multihop -and (-not $script:UnifiedTelemetryDisconnected -or $path -or $routeID -or
       -not (Control 'UnifiedMultihop').IsChecked -or $entryID -cne [string]$MultihopEntryCombo.SelectedValue -or
       $exitID -cne [string]$MultihopExitCombo.SelectedValue)){[void]$Payload.Remove('multihop')}
  }elseif(-not$Discard -and $null-ne$multihop){
   $route=$script:UnifiedTelemetryBoundRoute
   if($freshSeconds -le 0 -or $script:UnifiedMapRouteID -cne $route.RouteID -or $routeID -cne $route.RouteID -or
      $entryID -cne $route.IDs[0] -or $exitID -cne $route.IDs[-1]){
    [void]$Payload.Remove('multihop')
   }elseif($null-ne$path){
    $ms=UnifiedLiveNumber $path 'median_ms'
    $connected=ExternalComparisonValue $path 'connected'
    if($connected -is [bool] -and $connected -and (ExternalComparisonValue $path 'mode') -ceq 'multihop' -and
       (ExternalComparisonValue $path 'router_id') -ceq $route.IDs[-1] -and
       (UnifiedLiveNumber $path 'samples') -eq 2 -and $ms -gt 0 -and $ms -le 10000){$Payload['live']=$path}
    else{[void]$Payload.Remove('multihop')}
   }
  }
  if(-not$Discard-and$null-ne$Payload['live']-and$null-ne(ExternalComparisonValue $Payload['live'] 'measurement')){
   if($Validating){$LiveReceipt=ReadUnifiedLiveHTTPS $Checked $script:UnifiedTelemetryStarted;if(-not(TestUnifiedLiveHTTPSMatch $script:UnifiedTelemetryOriginal $LiveReceipt)){$LiveReceipt=$null;[void]$Payload.Remove('live')}else{$Payload['live']=$Checked}}
   else{$First=ReadUnifiedLiveHTTPS $Payload['live'] $script:UnifiedTelemetryStarted;if($null-ne$First){$NextRequestID=$First.Binding.request_id;$script:UnifiedTelemetryPending=$Payload;$script:UnifiedTelemetryOriginal=$First}else{[void]$Payload.Remove('live')}}
  }
  if(-not$Discard-and-not$NextRequestID){
   if($Payload['profiles']){ApplyUnifiedFastestStore $Payload['profiles']}
   try{(Control 'UnifiedFastestNode').IsEnabled=($idle -and -not $script:UnifiedProtectionPending -and -not (Test-RouterVPNMutationBusyFromStatus $status))}catch{(Control 'UnifiedFastestNode').IsEnabled=$false}
   $privateMedian=UnifiedLiveNumber $Payload['live'] 'median_ms'
   if($null-ne$LiveReceipt-and[string]$RouterCombo.SelectedValue-ceq$LiveReceipt.Binding.profile_id-and$Window.IsVisible-and@($Window.OwnedWindows|Where-Object{$_.IsVisible}).Count-eq0-and[System.Diagnostics.Stopwatch]::GetTimestamp()-lt$LiveReceipt.Deadline-and-not(UnifiedAsyncBusy)){$script:UnifiedLiveHTTPS=$LiveReceipt;$script:UnifiedRoutePathMs=0.0;(Control 'UnifiedLiveLatency').Text=('{0:N1} ms HTTPS'-f$LiveReceipt.Median);(Control 'UnifiedLiveLatency').ToolTip='3 HTTPS responses through the current proved VPN and selected DNS, timed after DNS/TCP/TLS preparation. Expires after 10 seconds; separate from ICMP, private-node RTT and saved50.';(Control 'UnifiedLiveLatency').Foreground='#E8ECF8'}elseif($privateMedian -gt 0 -and $privateMedian -le 10000 -and $null-eq(ExternalComparisonValue $Payload['live'] 'measurement')){ClearUnifiedLiveHTTPS;$script:UnifiedRoutePathMs=$privateMedian;(Control 'UnifiedLiveLatency').Text=('{0:N1} ms'-f$privateMedian);(Control 'UnifiedLiveLatency').ToolTip=if(([string](ExternalComparisonValue $Payload['live'] 'proof')).EndsWith(' · HTTPS response after TLS through the captured external exit',[StringComparison]::Ordinal)){'HTTPS response after TLS through the captured external exit.'}else{'HTTP RTT through the current private Router-node path.'};(Control 'UnifiedLiveLatency').Foreground='#E8ECF8'}else{ClearUnifiedLiveHTTPS;$script:UnifiedRoutePathMs=0.0;(Control 'UnifiedLiveLatency').Foreground='#A8B6D5'}
   $script:UnifiedMapLatency=$null
   (Control 'UnifiedMultihopLatency').Text=''
   if($Payload['multihop']){
    $Bits=@()
    foreach($field in @('entry','exit')){
     $value=ExternalComparisonValue $multihop $field
     $median=UnifiedLiveNumber $value 'median_ms'
     if($median -gt 0 -and $median -le 10000){
      $label=if($field -eq 'entry'){'IN'}else{'OUT'}
      $Bits+=('{0} {1:N1}' -f $label,$median)
     }
    }
    if($path){
     $script:UnifiedRoutePathMs=UnifiedLiveNumber $path 'median_ms'
     if($routeID -and $script:UnifiedRoutePathMs -gt 0 -and $freshSeconds -gt 0){
      $hops=[Collections.Generic.Dictionary[string,double]]::new([StringComparer]::Ordinal)
      $ids=$script:UnifiedTelemetryBoundRoute.IDs
      $rows=ExternalComparisonValue $multihop 'hops';$validHops=$null -ne $rows -and $rows.Count -eq $ids.Count
      for($i=0;$validHops -and $i -lt $rows.Count;$i++){
       $row=$rows[$i];$id=[string](ExternalComparisonValue $row 'router_id');$ms=UnifiedLiveNumber $row 'median_ms'
       $validHops=$id -ceq $ids[$i] -and (ExternalComparisonValue $row 'connected') -eq $true -and (ExternalComparisonValue $row 'mode') -ceq 'multihop' -and (ExternalComparisonValue $row 'measured_at') -ceq (ExternalComparisonValue $path 'measured_at') -and (UnifiedLiveNumber $row 'samples') -eq 2 -and (UnifiedLiveNumber $row 'failed') -eq 0 -and $ms -gt 0 -and $ms -le 10000
       if($validHops){$hops[$id]=$ms}
      }
      if(-not $validHops){$hops.Clear()}
      if($null -eq $rows -and $ids.Count -eq 2){
       $entry=ExternalComparisonValue $multihop 'entry';$entryMs=UnifiedLiveNumber $entry 'median_ms'
       if((ExternalComparisonValue $entry 'id') -ceq $ids[0] -and $entryMs -gt 0 -and $entryMs -le 10000){$hops[$ids[0]]=$entryMs}
       $hops[$ids[1]]=$script:UnifiedRoutePathMs
      }
      $script:UnifiedMapLatency=@{token=$routeID;ms=$script:UnifiedRoutePathMs;expires=[DateTimeOffset]::UtcNow.AddSeconds($freshSeconds);hops=$hops}
     }
     $Bits+=('PATH {0:N1} ms' -f $script:UnifiedRoutePathMs)
    }
    (Control 'UnifiedMultihopLatency').Text=($Bits-join' • ')
   }
   if($null-ne$script:UnifiedLiveHTTPS-and$script:UnifiedLiveHTTPS.IDs.Count-gt1){$R=$script:UnifiedLiveHTTPS;$ID=$R.IDs[0];(Control 'UnifiedMultihopLatency').Text=('IN {0:N1} ms {1} • PATH {2:N1} ms HTTPS'-f$R.HopMs[$ID],$R.Labels[$ID],$R.Median)}
   SetUnifiedForwardingDisplay $Payload['forward']
  }
 }finally{
  foreach($Resp in $Responses){try{$Resp.Dispose()}catch{}};foreach($Req in $script:UnifiedTelemetryRequests.Values){try{$Req.Dispose()}catch{}};try{$script:UnifiedTelemetryCts.Dispose()}catch{}
  $script:UnifiedTelemetryTasks=@{};$script:UnifiedTelemetryRequests=@{};$script:UnifiedTelemetryCts=$null;$script:UnifiedTelemetryDiscard=$false
 }
 if($NextRequestID-and-not$Discard){
  try{$script:UnifiedTelemetryCts=[System.Threading.CancellationTokenSource]::new();$script:UnifiedTelemetryCts.CancelAfter([TimeSpan]::FromSeconds(3));$Req=[System.Net.Http.HttpRequestMessage]::new([System.Net.Http.HttpMethod]::Get,([string]$BaseUrl)+'/api/connection/live-latency?request_id='+$NextRequestID);$script:UnifiedTelemetryRequests.validation=$Req;$script:UnifiedTelemetryTasks.validation=$script:UnifiedTelemetryClient.SendAsync($Req,$script:UnifiedTelemetryCts.Token);$script:UnifiedTelemetryPoller.Start()}catch{$script:UnifiedTelemetryPending=$null;$script:UnifiedTelemetryOriginal=$null;[void](CancelUnifiedTelemetryRefreshAsync)}
 }else{$script:UnifiedTelemetryPending=$null;$script:UnifiedTelemetryOriginal=$null}
}
$script:UnifiedTelemetryPoller.Add_Tick({CompleteUnifiedTelemetryRefresh})
function RefreshUnifiedFastestChoices{StartUnifiedTelemetryRefresh}
function RefreshUnifiedForwardingMaster{StartUnifiedTelemetryRefresh}
function TestUnifiedForwardingState($Value){
 $Enabled=ExternalComparisonValue $Value 'enabled'
 $OK=ExternalComparisonValue $Value 'ok'
 $Router=ExternalComparisonValue $Value 'router_id'
 $Path=ExternalComparisonValue $Value 'path_token'
 return $OK -is [bool] -and $OK -and $Enabled -is [bool] -and $Router -is [string] -and $Router.Length -gt 0 -and (ExternalComparisonToken $Path 64)
}
function SetUnifiedForwardingDisplay($Value){
 $Button=Control 'UnifiedForwardButton'
 $Button.IsEnabled=(TestUnifiedForwardingState $Value)
 if($Button.IsEnabled){
  $Button.Tag=$Value
  $Button.Content=if($Value.enabled){'Forward ON'}else{'Forward OFF'}
  $Button.ToolTip='Server forwarding master on '+[string](ExternalComparisonValue $Value 'name')
 }else{
  $Button.Tag=$null
  $Button.Content='Forward ?'
  $Button.ToolTip='Connect a AI-Board-VPN home-node path to verify the forwarding master.'
 }
}
function ToggleUnifiedForwardingMaster{
 if(UnifiedAsyncBusy){Log 'Forwarding change refused: another AI-Board-VPN action is running.';return}
 $Button=Control 'UnifiedForwardButton'
 $Original=$Button.Tag
 if(-not(TestUnifiedForwardingState $Original)){SetUnifiedForwardingDisplay $null;return}
 $Want=-not $Original.enabled
 $Button.IsEnabled=$false
 $Button.Content='Forward …'
 $Success={
  param($R)
  if(-not(TestUnifiedForwardingState $R) -or $R.router_id -cne $Original.router_id -or $R.path_token -cne $Original.path_token -or $R.enabled -ne $Want){
   SetUnifiedForwardingDisplay $null
   Log 'The forwarding response did not verify the displayed connection and requested state.'
   return
  }
  SetUnifiedForwardingDisplay $R
  Log ('Forwarding master '+$(if($Want){'ON'}else{'OFF'})+' on '+[string]$R.name)
 }.GetNewClosure()
 $Body=@{enabled=$Want;router_id=$Original.router_id;path_token=$Original.path_token}
 [void](StartUnifiedApiAsync 'Updating forwarding…' '/api/forwarding/master' 'PUT' $Body 10 $Success {param($E)SetUnifiedForwardingDisplay $null;Log ('Forwarding master failed: '+$E)} {RefreshUnifiedTelemetry})
}
function RefreshUnifiedTelemetry{StartUnifiedTelemetryRefresh}
function ExternalComparisonValue($Object,[string]$Name){
 if($null-eq$Object){return $null};if($Object -is [System.Collections.IDictionary]){return $Object[$Name]};$P=$Object.PSObject.Properties[$Name];if($null-eq$P){return $null};return $P.Value
}
function ExternalComparisonToken($Value,[int]$Length){$Text=[string]$Value;return $Text.Length-eq$Length-and$Text-cmatch'\A[0-9a-f]+\z'}
function ExternalComparisonMatches($Value,[string]$Request,[string]$Cohort){return (ExternalComparisonToken (ExternalComparisonValue $Value 'request_id') 32)-and(ExternalComparisonToken (ExternalComparisonValue $Value 'cohort_id') 64)-and([string](ExternalComparisonValue $Value 'request_id')-ceq$Request)-and([string](ExternalComparisonValue $Value 'cohort_id')-ceq$Cohort)}
function ExternalComparisonScore($Row){
 if([string](ExternalComparisonValue $Row 'status')-cne'complete'){return $null};$B=ExternalComparisonValue $Row 'benchmark';$D=ExternalComparisonValue $B 'distribution'
 if($null-eq$B-or$null-eq$D-or([int](ExternalComparisonValue $B 'schema'))-ne1-or([string](ExternalComparisonValue $B 'measurement'))-cne'routed-https-response-after-tls'-or([string](ExternalComparisonValue $B 'endpoint'))-cne'https://speed.cloudflare.com/__down?bytes=1'-or([int](ExternalComparisonValue $B 'attempts'))-ne50-or([int](ExternalComparisonValue $B 'failed'))-ne0-or([int](ExternalComparisonValue $D 'samples'))-ne50){return $null}
 try{$Score=[double](ExternalComparisonValue $B 'trimmed_mean_ms')}catch{return $null};if([double]::IsNaN($Score)-or[double]::IsInfinity($Score)-or$Score-le0){return $null};return $Score
}
function ExternalComparisonRows($Rows,[bool]$Historical){
 $Lines=New-Object System.Collections.Generic.List[string];$Heading=if($Historical){'Saved history — these values are not a current winner.'}else{'50 routed HTTPS responses · 10% trimmed mean'};$Lines.Add($Heading)
 foreach($Row in @($Rows)){
  if($null-eq$Row){continue};$Name=[string](ExternalComparisonValue $Row 'name');if(-not$Name){$Name=[string](ExternalComparisonValue $Row 'id')};$Entry=[string](ExternalComparisonValue $Row 'entry_name');if(-not$Entry){$Entry=[string](ExternalComparisonValue $Row 'entry_id')};$Route=if($Entry){'Via '+$Entry}else{'Direct saved path'};$Score=ExternalComparisonScore $Row
  if($null-ne$Score){$Lines.Add(('{0} · {1} · {2} · {3:N2} ms'-f$Name,$Route,[string](ExternalComparisonValue $Row 'execution'),$Score))}else{$State=[string](ExternalComparisonValue $Row 'failure');if(-not$State){$State=[string](ExternalComparisonValue $Row 'status')};$Lines.Add($Name+' · '+$Route+' · '+$State)}
 }
 return ($Lines-join"`n")
}
function ExternalComparisonState($Value){
 $Text=([string](ExternalComparisonValue $Value 'stage')).Replace('-',' ');$Progress=[string](ExternalComparisonValue $Value 'progress');if($Progress){$Text+=' · '+$Progress}
 if([bool](ExternalComparisonValue $Value 'complete')){if([bool](ExternalComparisonValue $Value 'committed')){if([string](ExternalComparisonValue $Value 'stage')-ceq'connected'){$Text+="`nThe freshly proved winner is connected and selected."}else{$Text+="`nThe winner selection was saved. Check the current connection status."}}elseif([bool](ExternalComparisonValue $Value 'restored')){$Text+="`nYour original connection state was restored."}else{$Text+="`nRestoration is unresolved; check the main connection status."};if(-not[bool](ExternalComparisonValue $Value 'drained')){$Text+="`nCleanup is pending. Retry Cancel."}}
 foreach($Key in @('failure','warning')){$Note=[string](ExternalComparisonValue $Value $Key);if($Note){$Text+="`n"+$Note}};return $Text
}
function SetExternalComparisonControls($S){$Idle=$null-eq$S.Task-and(-not$S.Started-or$S.Finished);$S.Compare.IsEnabled=$Idle;$S.Fastest.IsEnabled=$Idle;$S.Cancel.IsEnabled=$S.Started-and-not$S.Finished}
function StartExternalComparisonRequest($S,[string]$Phase,[string]$Path,$Body=$null){
 if($S.Closed-or$null-ne$S.Task){return}
 $S.Phase=$Phase;$S.Request=$null;$S.Cts=$null
 try{
  $Verb=if($null-eq$Body){[System.Net.Http.HttpMethod]::Get}else{[System.Net.Http.HttpMethod]::Post}
  $S.Request=[System.Net.Http.HttpRequestMessage]::new($Verb,([string]$BaseUrl).TrimEnd('/')+$Path);Set-RouterVPNControllerRequestTimeout $S.Request 10000
  if($null-ne$Body){$S.Request.Content=[System.Net.Http.StringContent]::new(($Body|ConvertTo-Json -Depth 6 -Compress),[System.Text.Encoding]::UTF8,'application/json')}
  $S.Cts=[System.Threading.CancellationTokenSource]::new();$S.Cts.CancelAfter([TimeSpan]::FromSeconds(10));$S.Task=$S.Client.SendAsync($S.Request,$S.Cts.Token)
 }catch{
  if($null-ne$S.Request){$S.Request.Dispose()};if($null-ne$S.Cts){$S.Cts.Dispose()};$S.Request=$null;$S.Cts=$null;$S.Task=$null
  $S.Status.Text='Comparison request failed: '+$_.Exception.Message;if($S.Started-and-not$S.Finished){$S.CancelWanted=$true;$S.CancelAccepted=$false};$S.Next=[DateTime]::UtcNow.AddSeconds(1)
 }
 SetExternalComparisonControls $S
}
function ReceiveExternalComparison($S,$Value,[string]$Phase){
 if($Phase-ceq'offer'){
  $Request=[string](ExternalComparisonValue $Value 'request_id');$Cohort=[string](ExternalComparisonValue $Value 'cohort_id');$Candidates=@((ExternalComparisonValue $Value 'candidates')|Where-Object{$null-ne$_})
  if(-not(ExternalComparisonToken $Request 32)-or-not(ExternalComparisonToken $Cohort 64)-or$Candidates.Count-lt1-or$Candidates.Count-gt128){$S.Status.Text='Saved external paths could not be captured. Refresh and try again.';$S.Choice=$null;return}
  $S.RequestID=$Request;$S.CohortID=$Cohort;$Lines=@();foreach($Row in $Candidates){$Entry=if([bool](ExternalComparisonValue $Row 'has_entry')){[string](ExternalComparisonValue $Row 'entry_id')}else{'Direct'};$Lines+=([string](ExternalComparisonValue $Row 'name')+' · '+$Entry+' · '+[string](ExternalComparisonValue $Row 'protocol'))};$S.Result.Text=$Lines-join"`n"
  $History=ExternalComparisonValue (ExternalComparisonValue $Value 'history') 'rows';if(@($History).Count-gt0){$S.Result.Text+="`n`n"+(ExternalComparisonRows $History $true)}
  $S.Status.Text=([string]$Candidates.Count)+' saved external paths. Compare, or explicitly compare and connect the winner.';$Warning=[string](ExternalComparisonValue $Value 'warning');if($Warning){$S.Status.Text+="`n"+$Warning}
  if($null-ne$S.Choice-and-not$S.CloseWanted){$S.Started=$true;$S.Finished=$false;StartExternalComparisonRequest $S 'start' '/api/speed-lab/external-comparison' @{request_id=$S.RequestID;cohort_id=$S.CohortID;connect_fastest=[bool]$S.Choice}}
  return
 }
 if(-not(ExternalComparisonMatches $Value $S.RequestID $S.CohortID)){$S.Status.Text='A response belongs to another comparison. Result discarded; cancelling only the captured request.';$S.CancelWanted=$true;$S.CancelAccepted=$false;return}
 if($Phase-ceq'cancel'){$S.CancelAccepted=$true}
 $S.Status.Text=ExternalComparisonState $Value;$S.Result.Text=ExternalComparisonRows (ExternalComparisonValue $Value 'rows') $false
 $S.Finished=[bool](ExternalComparisonValue $Value 'complete')-and[bool](ExternalComparisonValue $Value 'drained')
 if($S.Finished){$S.Choice=$null;RefreshProduct;RefreshUnifiedTelemetry}elseif([bool](ExternalComparisonValue $Value 'complete')){$S.CancelWanted=$true;$S.CancelAccepted=$false}
}
function TickExternalComparison($S){
 if($S.Closed){return}
 if($null-ne$S.Task-and$S.Task.IsCompleted){
  $Value=$null;$Failure='';$Phase=$S.Phase;$Resp=$null
  try{$Resp=$S.Task.GetAwaiter().GetResult();$Text=$Resp.Content.ReadAsStringAsync().GetAwaiter().GetResult();if(-not$Resp.IsSuccessStatusCode){throw ('HTTP '+[int]$Resp.StatusCode+' '+$Text)};$Value=$Text|ConvertFrom-Json}catch{$Failure=$_.Exception.Message}
  finally{if($null-ne$Resp){$Resp.Dispose()};if($null-ne$S.Request){$S.Request.Dispose()};if($null-ne$S.Cts){$S.Cts.Dispose()};$S.Task=$null;$S.Request=$null;$S.Cts=$null}
  $S.Next=[DateTime]::UtcNow.AddMilliseconds(650)
  if($Failure){$S.Status.Text='Comparison request failed: '+$Failure;if($S.Started-and-not$S.Finished){$S.CancelWanted=$true;$S.CancelAccepted=$false;$S.Status.Text+="`nCancellation will be retried; cleanup is not confirmed."}else{$S.Choice=$null}}else{ReceiveExternalComparison $S $Value $Phase}
 }
 if($S.CloseWanted-and$null-eq$S.Task-and(-not$S.Started-or$S.Finished)){$S.AllowClose=$true;$S.Dialog.Close();return}
 if($null-eq$S.Task-and$S.Started-and-not$S.Finished-and[DateTime]::UtcNow-ge$S.Next){
  if($S.CancelWanted-and-not$S.CancelAccepted){StartExternalComparisonRequest $S 'cancel' '/api/speed-lab/external-comparison/cancel' @{request_id=$S.RequestID;cohort_id=$S.CohortID}}else{StartExternalComparisonRequest $S 'poll' ('/api/speed-lab/external-comparison?request_id='+$S.RequestID)}
 }
 SetExternalComparisonControls $S
}
function ShowExternalComparison{
 if($null-ne(Get-Variable RouterVPNExternalComparison -Scope Script -ErrorAction SilentlyContinue)-and$null-ne$script:RouterVPNExternalComparison-and-not$script:RouterVPNExternalComparison.Closed){[void]$script:RouterVPNExternalComparison.Dialog.Activate();return}
 [xml]$X=@"
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation" Title="Compare external paths" Width="850" Height="570" MinWidth="660" MinHeight="440" WindowStartupLocation="CenterOwner" Background="#0B1020" Foreground="#F5F7FF"><Grid Margin="18"><Grid.RowDefinitions><RowDefinition Height="Auto"/><RowDefinition Height="Auto"/><RowDefinition Height="Auto"/><RowDefinition Height="*"/><RowDefinition Height="Auto"/></Grid.RowDefinitions><TextBlock Text="Find the fastest saved external path" FontSize="23" FontWeight="Bold"/><TextBlock Grid.Row="1" Margin="0,10" TextWrapping="Wrap" Foreground="#A8B6D5" Text="Each saved path keeps its own entry, DNS and protection. Every valid path sends 50 HTTPS responses through its proved exit to the same Cloudflare endpoint. Timing starts after TLS; lowest 10% trimmed mean wins. Router TCP reachability is separate. Compare restores your original connection between trials; connecting the winner requires the explicit second action."/><TextBlock Name="Status" Grid.Row="2" Margin="0,4,0,10" TextWrapping="Wrap" Text="Loading saved external paths…"/><TextBox Name="Result" Grid.Row="3" IsReadOnly="True" TextWrapping="Wrap" VerticalScrollBarVisibility="Auto" FontFamily="Consolas" Background="#101A2B" Foreground="#E8ECF8" Padding="10"/><WrapPanel Grid.Row="4" Margin="0,12,0,0"><Button Name="Compare" Content="Compare external paths" Margin="4" Padding="10,6"/><Button Name="Fastest" Content="Compare + connect fastest" Margin="4" Padding="10,6"/><Button Name="Cancel" Content="Cancel" Margin="4" Padding="10,6"/><Button Name="Close" Content="Close" Margin="4" Padding="10,6"/></WrapPanel></Grid></Window>
"@
 $Reader=New-Object System.Xml.XmlNodeReader $X;$D=[Windows.Markup.XamlReader]::Load($Reader);$D.Owner=$Window
 $S=@{Dialog=$D;Status=$D.FindName('Status');Result=$D.FindName('Result');Compare=$D.FindName('Compare');Fastest=$D.FindName('Fastest');Cancel=$D.FindName('Cancel');Client=(New-RouterVPNControllerClient -TimeoutMilliseconds 10000 -ResponseLimit 2097152);Task=$null;Request=$null;Cts=$null;Phase='';Choice=$null;RequestID='';CohortID='';Started=$false;Finished=$true;CancelWanted=$false;CancelAccepted=$false;CloseWanted=$false;AllowClose=$false;Closed=$false;Next=[DateTime]::UtcNow;Timer=(New-Object Windows.Threading.DispatcherTimer)}
 $S.Client.Timeout=[System.Threading.Timeout]::InfiniteTimeSpan;$script:RouterVPNExternalComparison=$S
 $Begin={param([bool]$Connect)if($null-ne$S.Task-or($S.Started-and-not$S.Finished)){return};try{Assert-RouterVPNMutationIdle 'comparing saved external paths'}catch{$S.Status.Text=$_.Exception.Message;return};$S.Choice=$Connect;$S.Started=$false;$S.Finished=$true;$S.CancelWanted=$false;$S.CancelAccepted=$false;$S.Status.Text='Capturing current saved paths…';StartExternalComparisonRequest $S 'offer' '/api/speed-lab/external-comparison'}.GetNewClosure()
 $S.Compare.Add_Click({&$Begin $false}.GetNewClosure());$S.Fastest.Add_Click({&$Begin $true}.GetNewClosure())
 $S.Cancel.Add_Click({$S.CancelWanted=$true;$S.CancelAccepted=$false;$S.Status.Text='Cancelling this comparison; waiting for workers and original-state restoration.';TickExternalComparison $S}.GetNewClosure())
 $D.FindName('Close').Add_Click({$S.Dialog.Close()}.GetNewClosure())
 $D.Add_Closing({param($sender,$e)if($S.AllowClose){return};if($null-ne$S.Task-or($S.Started-and-not$S.Finished)){$e.Cancel=$true;$S.CloseWanted=$true;$S.CancelWanted=$true;$S.CancelAccepted=$false;if(-not$S.Started-and$null-ne$S.Cts){$S.Cts.Cancel()};$S.Status.Text='Closing after this comparison drains and restoration finishes.'}}.GetNewClosure())
 $D.Add_Closed({$S.Closed=$true;$S.Timer.Stop();if($null-ne$S.Cts){$S.Cts.Cancel();$S.Cts.Dispose()};if($null-ne$S.Request){$S.Request.Dispose()};$S.Client.Dispose()}.GetNewClosure())
 $S.Timer.Interval=[TimeSpan]::FromMilliseconds(200);$S.Timer.Add_Tick({TickExternalComparison $S}.GetNewClosure());$S.Timer.Start();StartExternalComparisonRequest $S 'offer' '/api/speed-lab/external-comparison';$D.Show()
}

function TestOrderedCandidateSelectedPacketSource($S,$Value,$Expected=$null){
 $nodes=ExternalComparisonValue $Value 'response_source_nodes';$mode=ExternalComparisonValue $Value 'candidate_mode'
 if((OrderedCandidateNumber $Value 'prefix_position') -ne $S.Position -or (ExternalComparisonValue $Value 'measurement') -cne 'routed-candidate-response' -or
    $null -eq (ExternalComparisonValue $Value 'response_executions') -or (ExternalComparisonValue $Value 'requested_execution') -cnotin @('auto','server') -or
    -not(TestOrderedCandidatePacketNodes $nodes $S.Position $mode)){return $false}
 if($S.Position -eq 0){$owners=$Value.response_executions;$requested=ExternalComparisonValue $Value 'requested_execution';if($owners-isnot[array]-or-not(($requested-ceq'server'-and$owners.Count-eq1-and$owners[0]-ceq'server')-or($requested-ceq'auto'-and(($owners.Count-eq1-and$owners[0]-ceq'local')-or($owners.Count-eq2-and$owners[0]-ceq'local'-and$owners[1]-ceq'server'))))){return $false}}
 $draft=ExternalComparisonValue $S 'Draft'
 if($null -ne $Expected -and ($Expected -isnot [array] -or $Expected.Count -ne $nodes.Count)){return $false}
 if($null -ne $draft -and ($draft.execution -cne (ExternalComparisonValue $Value 'requested_execution') -or $draft.nodes -isnot [array] -or $draft.nodes.Count -ne $nodes.Count)){return $false}
 for($i=0;$i -lt $nodes.Count;$i++){
  $node=$nodes[$i]
  if($null -ne $draft){$original=$draft.nodes[$i];$keys=if($original -is [Collections.IDictionary]){$original.Keys}else{$original.PSObject.Properties.Name}
   if(@($keys).Count -ne 2 -or 'id' -cnotin $keys -or 'mode' -cnotin $keys -or $original.id -cne $node.id -or $original.mode -cne $node.mode){return $false}}
  if($null -ne $Expected -and ($Expected[$i].id -cne $node.id -or $Expected[$i].mode -cne $node.mode -or $Expected[$i].kind -cne $node.kind)){return $false}
 }
 return $true
}
function TestOrderedCandidateResponseSource($S,$Value,$Expected=$null){
 if($null -ne (ExternalComparisonValue $Value 'candidate_mode')){return TestOrderedCandidateSelectedPacketSource $S $Value $Expected}
 $rows=ExternalComparisonValue $Value 'response_source_nodes';$position=$S.Position
 if((OrderedCandidateNumber $Value 'prefix_position') -ne $position -or $rows -isnot [array] -or $rows.Count -lt 3 -or $rows.Count -gt 96 -or $position -lt 1 -or $position -gt $rows.Count-2 -or ($position -lt $rows.Count-2 -and $rows.Count -ge 96)){return $false}
 $typed=$null -ne (ExternalComparisonValue $Value 'response_executions') -and $rows.Count -le 8 -and $position -eq $rows.Count-2 -and [string](ExternalComparisonValue $rows[$position] 'mode') -cin @('socks5','http-connect','https-connect','openvpn')
 if(-not $typed -and $rows.Count -lt $(if($null -ne (ExternalComparisonValue $Value 'response_executions')){3}else{4})){return $false}
 $draft=ExternalComparisonValue $S 'Draft'
 if($null -ne $Expected -and ($Expected -isnot [array] -or $Expected.Count -ne $rows.Count)){return $false}
 if($null -ne $draft -and (($draft.execution -cne 'auto' -and ($draft.execution -cne 'server' -or $null -eq (ExternalComparisonValue $Value 'response_executions'))) -or $draft.nodes.Count -ne $rows.Count)){return $false}
 $ids=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
 for($i=0;$i -lt $rows.Count;$i++){
  $row=$rows[$i];if($null -eq $row){return $false}
  $keys=if($row -is [Collections.IDictionary]){$row.Keys}else{$row.PSObject.Properties.Name}
  $kind=$row.kind
  $mode=$row.mode
  if($typed){
   if(($i -lt $position -and ($kind -cne 'router-vpn' -or $mode -cnotin @('wg','awg2-fast','awg2-strong'))) -or
      ($i -eq $position -and $kind -cne 'external') -or ($i -gt $position -and ($kind -cne 'router-vpn' -or $mode -cne 'shadowsocks'))){return $false}
  }else{
   if($i -eq 0 -or $i -eq $rows.Count-1){if($kind -cne 'router-vpn'){return $false}}
   elseif($kind -ceq 'router-vpn'){
    if($i -lt 2){return $false}
   }elseif($kind -cne 'external'){return $false}
   if(($i -eq 0 -and $mode -cnotin @('wg','awg2-fast','awg2-strong')) -or ($i -gt 0 -and $mode -cne 'shadowsocks')){return $false}
  }
  if(@($keys).Count -ne 3 -or $row.id -isnot [string] -or $row.id -cnotmatch '\A[A-Za-z0-9_-]{1,64}\z' -or -not $ids.Add($row.id) -or $kind -isnot [string]){return $false}
  if($null -ne $draft){
   $node=$draft.nodes[$i];$keys=if($node -is [Collections.IDictionary]){$node.Keys}else{$node.PSObject.Properties.Name}
   if(@($keys).Count -ne 2 -or $node.id -cne $row.id -or $node.mode -cne $mode){return $false}
  }
  if($null -ne $Expected -and ($Expected[$i].id -cne $row.id -or $Expected[$i].mode -cne $mode -or $Expected[$i].kind -cne $kind)){return $false}
 }
 return $true
}
# Connected three-node Compare catalogs predate the original-source map.
function TestOrderedCandidateLegacyConnectedResponse($S,$Value){
 if($S.Position -ne 1 -or -not (TestOrderedCandidateLocalResponse $S $Value)){return $false}
 $prefixes=ExternalComparisonValue $Value 'prefixes'
 if($prefixes -isnot [array] -or $prefixes.Count -ne 2){return $false}
 $modes=@($prefixes[0].mode,'shadowsocks')
 if($modes[0] -cnotin @('wg','awg2-fast','awg2-strong')){return $false}
 for($i=0;$i -lt 2;$i++){
  $prefix=$prefixes[$i]
  if((OrderedCandidateNumber $prefix 'position') -ne $i -or $prefix.mode -cne $modes[$i] -or -not $prefix.id){return $false}
 }
 if($prefixes[0].id -ceq $prefixes[1].id){return $false}
 foreach($choice in $Value.candidates){
  $id=ExternalComparisonValue $choice 'id'
  $fields=if($choice -is [Collections.IDictionary]){$choice.Keys}else{$choice.PSObject.Properties.Name}
  if(-not $id -or $id -cin @($prefixes[0].id,$prefixes[1].id) -or $choice.kind -cne 'router-vpn' -or 'proposal_action' -cin $fields){return $false}
  $reason=ExternalComparisonValue $choice 'save_reason'
  if('proposed_path' -cnotin $fields -and $reason -is [string] -and $reason){continue}
  $path=ExternalComparisonValue $choice 'proposed_path'
  if($path -isnot [array] -or $path.Count -ne 3){return $false}
  for($i=0;$i -lt 3;$i++){
   $node=$path[$i];$keys=if($node -is [Collections.IDictionary]){$node.Keys}else{$node.PSObject.Properties.Name}
   $expected=if($i -lt 2){$prefixes[$i].id}else{$id}
   if(@($keys).Count -ne 2 -or $node.id -cne $expected -or $node.mode -cne $modes[[int]($i -gt 0)]){return $false}
  }
 }
 return $true
}
function TestOrderedCandidateResponseProposal($Rows,$Choice,[int]$Position){
 $proposal=ExternalComparisonValue $Choice 'proposed_path'
 if($null -eq $proposal){return $false}
 $insert=$Position -lt $Rows.Count-2
 $length=$Rows.Count + [int]$insert
 $action=if($insert){'save-intermediate-profile'}else{'save-final-profile'}
 if($Choice.proposal_action -cne $action){return $false}
 if($Choice.kind -cne 'router-vpn' -or $Choice.id -isnot [string] -or $Choice.id -cnotmatch '\A[A-Za-z0-9_-]{1,64}\z' -or
    $Choice.id -cin @($Rows|ForEach-Object{$_.id}) -or $proposal -isnot [array] -or $proposal.Count -ne $length){return $false}
 for($i=0;$i -lt $length;$i++){
  $index=if($insert -and $i -gt $Position+1){$i-1}else{$i}
  $id=if($i -eq $Position+1){$Choice.id}else{$Rows[$index].id}
  $node=$proposal[$i];$keys=if($node -is [Collections.IDictionary]){$node.Keys}else{$node.PSObject.Properties.Name}
  if(@($keys).Count -ne 2 -or $node.id -cne $id -or $node.mode -cne $Rows[$index].mode){return $false}
 }
 return $true
}
function TestOrderedCandidateLocalResponse($S,$View){
 $fields=if($View -is [Collections.IDictionary]){$View.Keys}else{$View.PSObject.Properties.Name}
 if('response_executions' -cin $fields){
  $owners=$View.response_executions;$requested=ExternalComparisonValue $View 'requested_execution'
  $sourceOK=if('public_response_source_nodes' -cin $fields){TestOrderedCandidatePublicInventory $S $View}else{TestOrderedCandidateResponseSource $S $View}
  if($owners -isnot [array] -or $owners.Count -notin @(1,2) -or @($owners | Where-Object {$_ -isnot [string]}).Count -ne 0 -or
     -not $sourceOK){return $false}
  if($requested -ceq 'server'){if($owners.Count -ne 1 -or $owners[0] -cne 'server'){return $false}}
  elseif($requested -cne 'auto' -or $owners[0] -cne 'local' -or ($owners.Count -eq 2 -and $owners[1] -cne 'server')){return $false}
  $draft=ExternalComparisonValue $S 'Draft';if($null -ne $draft -and $draft.execution -cne $requested){return $false}
  $required=ExternalComparisonValue $View 'required_selected_execution'
  if('selected_execution' -cnotin $fields -and 'selection_epoch' -cnotin $fields){
   if($null -eq $draft -or (ExternalComparisonValue $View 'scope') -cne 'draft-complete-selected'){return $false}
   if($owners.Count -eq 1){return $required -ceq $owners[0]};return 'required_selected_execution' -cnotin $fields
  }
  $winner=ExternalComparisonValue $View 'selected_execution';$epoch=ExternalComparisonValue $View 'selection_epoch'
  return $winner -is [string] -and $winner -cin $owners -and $required -ceq $winner -and ($epoch -is [int] -or $epoch -is [long]) -and $epoch -gt 0
 }
 $mapped=$null -ne (ExternalComparisonValue $View 'response_source_nodes')
 if(($mapped -and -not(TestOrderedCandidateResponseSource $S $View)) -or (-not $mapped -and $S.Position -ne 1) -or [string](ExternalComparisonValue $View 'required_selected_execution') -cne 'local' -or
    [string](ExternalComparisonValue $View 'requested_execution') -cne 'auto'){return $false}
 $winner=[string](ExternalComparisonValue $View 'selected_execution')
 $epoch=ExternalComparisonValue $View 'selection_epoch'
 $draft=ExternalComparisonValue $S 'Draft'
 $hasEpoch=($epoch -is [int] -or $epoch -is [long]) -and $epoch -gt 0
 if($null -eq $draft){return $winner -ceq 'local' -and $hasEpoch}
 $nodes=@($draft.nodes)
 return $draft.execution -ceq 'auto' -and ($mapped -or ($nodes.Count -eq 3 -and $nodes[0].mode -cin @('wg','awg2-fast','awg2-strong') -and
    $nodes[1].mode -ceq 'shadowsocks' -and $nodes[2].mode -ceq 'shadowsocks')) -and
    (($null -eq $epoch -and -not $winner) -or ($winner -ceq 'local' -and $hasEpoch))
}
function TestOrderedCandidatePublicInventory($S,$View){
 $rows=ExternalComparisonValue $View 'public_response_source_nodes'
 $external=ExternalComparisonValue $View 'external_final'
 if($rows -isnot [array] -or $rows.Count -lt 3 -or $rows.Count -gt 96 -or $S.Position -lt 1 -or $S.Position -ge $rows.Count-1 -or
    (OrderedCandidateNumber $View 'prefix_position') -ne $S.Position -or $external -isnot [bool] -or -not $external -or
    (ExternalComparisonValue $View 'requested_execution') -cnotin @('local','server','auto')){return $false}
 $fields=if($View -is [Collections.IDictionary]){$View.Keys}else{$View.PSObject.Properties.Name}
 if('response_source_nodes' -cin $fields){return $false}
 $draft=ExternalComparisonValue $S 'Draft'
 if($null -ne $draft){
  $final=ExternalComparisonValue $draft 'external_final'
  if($draft.execution -cne (ExternalComparisonValue $View 'requested_execution') -or $final -isnot [bool] -or -not $final -or $draft.nodes -isnot [array] -or $draft.nodes.Count -ne $rows.Count){return $false}
 }
 $ids=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
 for($i=0;$i -lt $rows.Count;$i++){
  $row=$rows[$i];$keys=if($row -is [Collections.IDictionary]){$row.Keys}else{$row.PSObject.Properties.Name}
  $mode=$row.mode
  if($mode -isnot [string] -or ($i -eq 0 -and $mode -cnotin @('wg','awg2-fast','awg2-strong')) -or ($i -gt 0 -and $mode -cne 'shadowsocks')){return $false}
  $kind=if($i -eq 0){'router-vpn'}else{'external'}
  if(@($keys).Count -ne 3 -or $row.id -isnot [string] -or $row.id -cnotmatch '\A[A-Za-z0-9_-]{1,64}\z' -or -not $ids.Add($row.id) -or $row.kind -cne $kind){return $false}
  if($null -ne $draft){
   $node=$draft.nodes[$i];$keys=if($node -is [Collections.IDictionary]){$node.Keys}else{$node.PSObject.Properties.Name}
   if(@($keys).Count -ne 2 -or $node.id -cne $row.id -or $node.mode -cne $mode){return $false}
  }
 }
 return $true
}
function TestOrderedCandidatePublicSource($S,$View){
 if(-not(TestOrderedCandidatePublicInventory $S $View)){return $false}
 $fields=if($View -is [Collections.IDictionary]){$View.Keys}else{$View.PSObject.Properties.Name}
 if((ExternalComparisonValue $View 'requested_execution') -ceq 'local'){
  if((ExternalComparisonValue $View 'scope') -ceq 'draft-complete-selected'){return $false}
  foreach($field in @('selected_execution','selection_epoch','required_selected_execution','response_executions')){if($field -cin $fields){return $false}}
  return $true
 }
 return 'response_executions' -cin $fields -and (TestOrderedCandidateLocalResponse $S $View)
}
function TestOrderedCandidatePublicPath($S,$View,$Choice,$Path){
 if($null -eq $Choice -or -not (TestOrderedCandidatePublicSource $S $View) -or $Choice.kind -cne 'external' -or $Choice.id -isnot [string] -or
    $Choice.id -cnotmatch '\A[A-Za-z0-9_-]{1,64}\z' -or $Path -isnot [array]){return $false}
 $rows=$View.public_response_source_nodes;$at=$S.Position+1
 if($rows.Count -ge 96 -or $Path.Count -ne $rows.Count+1 -or $Choice.id -cin @($rows | ForEach-Object {$_.id})){return $false}
 for($i=0;$i -lt $Path.Count;$i++){
  $node=$Path[$i];$keys=if($node -is [Collections.IDictionary]){$node.Keys}else{$node.PSObject.Properties.Name}
  if(@($keys).Count -ne 2){return $false}
  if($i -eq $at){if($node.id -cne $Choice.id -or $node.mode -cne 'shadowsocks'){return $false};continue}
  $original=if($i -lt $at){$rows[$i]}else{$rows[$i-1]}
  if($node.id -cne $original.id -or $node.mode -cne $original.mode){return $false}
 }
 return $true
}
function TestOrderedCandidatePairedFinalEnvelope($Value,[int]$Position,$ConnectedSource=$null){
 $fields=if($Value -is [Collections.IDictionary]){$Value.Keys}else{$Value.PSObject.Properties.Name}
 $mode=ExternalComparisonValue $Value 'candidate_mode'
 $original=ExternalComparisonValue $Value 'original_final'
 $source=if($null -ne $ConnectedSource){$ConnectedSource}else{$Value}
 $keys=if($original -is [Collections.IDictionary]){$original.Keys}elseif($null -ne $original){$original.PSObject.Properties.Name}
 if($mode -isnot [string] -or $mode -cnotin @('hysteria2','wg','awg2-fast','awg2-strong') -or
    'candidate_mode' -cnotin $fields -or 'original_final' -cnotin $fields -or
    @($keys).Count -ne 2 -or 'id' -cnotin $keys -or 'mode' -cnotin $keys -or $original.mode -isnot [string] -or $original.mode -cne $mode -or $original.id -isnot [string] -or $original.id -cnotmatch '\A[A-Za-z0-9_-]{1,64}\z' -or
    (ExternalComparisonValue $Value 'measurement') -cne 'routed-candidate-response' -or
    (OrderedCandidateNumber $Value 'prefix_position') -ne $Position -or $Position -lt 0 -or
    ($Position -gt 6 -and -not(TestOrderedCandidateConnectedPairedHysteriaFinal $source $Position))){return $false}
 if('requested_execution' -cin $fields -and (ExternalComparisonValue $Value 'requested_execution') -cne 'local'){return $false}
 if('scope' -cin $fields){
  $scope=ExternalComparisonValue $Value 'scope'
  if($scope -cnotin @('saved-complete-local','saved-prefix-local')){return $false}
  if($scope -ceq 'saved-prefix-local'){
   foreach($field in @('application_open','dns_open')){$flag=ExternalComparisonValue $Value $field;if($flag -isnot [bool] -or $flag){return $false}}
   if((ExternalComparisonValue $Value 'proof_scope') -cne 'selected-prefix'){return $false}
  }
  if('origin' -cin $fields -and ($scope -cne 'saved-prefix-local' -or $Value.origin -cne 'editor-draft' -or (ExternalComparisonValue $Value 'requested_execution') -cne 'local')){return $false}
 }elseif('origin' -cin $fields){return $false}
 foreach($field in @('selected_execution','selection_epoch','required_selected_execution','response_executions','response_source_nodes','public_response_source_nodes','external_final')){if($field -cin $fields){return $false}}
 return $true
}
function TestOrderedCandidatePairedFinalDraft($S,$Value){
 $draft=ExternalComparisonValue $S 'Draft'
 if($null -eq $draft){return $null -eq (ExternalComparisonValue $Value 'origin')}
 $nodes=$draft.nodes;$prefixes=$Value.prefixes;$position=$S.Position
 $original=ExternalComparisonValue $Value 'original_final'
 if($position -lt 0 -or $position -gt 6 -or $draft.execution -cne 'local' -or
    (ExternalComparisonValue $Value 'scope') -cne 'saved-prefix-local' -or (ExternalComparisonValue $Value 'origin') -cne 'editor-draft' -or
    (ExternalComparisonValue $Value 'requested_execution') -cne 'local' -or $nodes -isnot [array] -or $nodes.Count -ne $position+2 -or
    $prefixes -isnot [array] -or $prefixes.Count -ne $position+1 -or $null -eq $original -or
    $nodes[-1].id -cne $original.id -or $nodes[-1].mode -cne $original.mode){return $false}
 for($i=0;$i -lt $prefixes.Count;$i++){
  if($nodes[$i].id -cne $prefixes[$i].id -or $nodes[$i].mode -cne $prefixes[$i].mode){return $false}
 }
 return $true
}
function TestOrderedCandidateConnectedStreamPacketFinal($View,[int]$Position){
 if($Position -ne 1 -or -not(TestOrderedCandidatePairedFinalEnvelope $View $Position) -or
    (ExternalComparisonValue $View 'candidate_mode') -cnotin @('wg','awg2-fast','awg2-strong')){return $false}
 $fields=if($View -is [Collections.IDictionary]){$View.Keys}else{$View.PSObject.Properties.Name}
 foreach($field in @('scope','origin','proof_scope','application_open','dns_open')){if($field -cin $fields){return $false}}
 $prefixes=ExternalComparisonValue $View 'prefixes'
 return $prefixes -is [array] -and $prefixes.Count -eq 2 -and
    (OrderedCandidateNumber $prefixes[0] 'position') -eq 0 -and (OrderedCandidateNumber $prefixes[1] 'position') -eq 1 -and
    $prefixes[0].mode -cin @('wg','awg2-fast','awg2-strong') -and $prefixes[1].mode -cin @('shadowsocks','hysteria2') -and
    (ExternalComparisonValue $prefixes[1] 'measurement') -ceq 'routed-candidate-response'
}
# The retained connected catalog binds the original native paired source and
# companions. Receipt envelopes reuse that source without granting preparation.
function TestOrderedCandidateConnectedPairedHysteriaFinal($View,[int]$Position){
 if($null -eq $View -or $Position -lt 0 -or $Position -gt 94 -or
    (ExternalComparisonValue $View 'candidate_mode') -cne 'hysteria2'){return $false}
 $fields=if($View -is [Collections.IDictionary]){$View.Keys}else{$View.PSObject.Properties.Name}
 foreach($field in @('scope','origin','purpose','proof_scope','application_open','dns_open','candidate_kind',
     'selected_execution','selection_epoch','required_selected_execution','response_executions',
     'response_source_nodes','public_response_source_nodes','external_final')){if($field -cin $fields){return $false}}
 if('requested_execution' -cin $fields -and (ExternalComparisonValue $View 'requested_execution') -cne 'local'){return $false}
 $prefixes=ExternalComparisonValue $View 'prefixes';$original=ExternalComparisonValue $View 'original_final'
 $keys=if($original -is [Collections.IDictionary]){$original.Keys}elseif($null -ne $original){$original.PSObject.Properties.Name}
 if($prefixes -isnot [array] -or $prefixes.Count -ne $Position+1 -or @($keys).Count -ne 2 -or
    'id' -cnotin $keys -or 'mode' -cnotin $keys -or $original.mode -cne 'hysteria2' -or
    $original.id -isnot [string] -or $original.id -cnotmatch '\A[A-Za-z0-9_-]{1,64}\z'){return $false}
 $ids=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal);$retainedProxy=$false
 for($i=0;$i -lt $prefixes.Count;$i++){
  $prefix=$prefixes[$i];$metric=ExternalComparisonValue $prefix 'measurement'
  if((OrderedCandidateNumber $prefix 'position') -ne $i -or $prefix.id -isnot [string] -or
     $prefix.id -cnotmatch '\A[A-Za-z0-9_-]{1,64}\z' -or $prefix.id -ceq $original.id -or -not $ids.Add($prefix.id)){return $false}
  if($prefix.mode -cin @('shadowsocks','hysteria2')){
   if($metric -cne 'routed-candidate-response'){return $false}
   $retainedProxy=$true
  }elseif($prefix.mode -cnotin @('wg','awg2-fast','awg2-strong') -or
          ($null -ne $metric -and $metric -cnotin @('routed-tcp-connect','routed-candidate-response'))){return $false}
 }
 return $retainedProxy
}
# These connected Local catalogs retain the complete original prefix inventory.
function TestOrderedCandidateConnectedPairedSSEnvelope($Value){
 if($null -eq $Value){return $false}
 $fields=if($Value -is [Collections.IDictionary]){$Value.Keys}else{$Value.PSObject.Properties.Name}
 foreach($field in @('scope','origin','purpose','candidate_kind','proof_scope','application_open','dns_open','candidate_mode','original_final',
     'response_source_nodes','response_executions','public_response_source_nodes','external_final',
     'selected_execution','selection_epoch','required_selected_execution','proposal_action','draft_action','draft_path')){
  if($field -cin $fields){return $false}
 }
 return 'requested_execution' -cnotin $fields -or (ExternalComparisonValue $Value 'requested_execution') -ceq 'local'
}
function TestOrderedCandidateConnectedPairedSSSource($S,$Value,[int]$Position){
 if($null -eq $Value -or [bool](ExternalComparisonValue $S 'SavedPath') -or
    [bool](ExternalComparisonValue $S 'SavedPrefix') -or $null -ne (ExternalComparisonValue $S 'Draft')){return $false}
 $fields=if($Value -is [Collections.IDictionary]){$Value.Keys}else{$Value.PSObject.Properties.Name}
 foreach($field in @('scope','origin','candidate_mode','original_final')){if($field -cin $fields){return $false}}
 if('requested_execution' -cin $fields -and (ExternalComparisonValue $Value 'requested_execution') -cne 'local'){return $false}
 $prefixes=ExternalComparisonValue $Value 'prefixes'
 if($prefixes -isnot [array] -or $prefixes.Count -lt 1 -or $prefixes.Count -gt 95 -or
    $Position -lt 0 -or $Position -ge $prefixes.Count){return $false}
 $ids=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
 $retainedProxy=$false
 for($i=0;$i -lt $prefixes.Count;$i++){
  $prefix=$prefixes[$i];$at=ExternalComparisonValue $prefix 'position';$metric=ExternalComparisonValue $prefix 'measurement'
  if(($at -isnot [int] -and $at -isnot [long]) -or $at -ne $i -or
     $prefix.id -isnot [string] -or $prefix.id -cnotmatch '\A[A-Za-z0-9_-]{1,64}\z' -or
     $prefix.mode -isnot [string] -or $prefix.mode -cnotin @('wg','awg2-fast','awg2-strong','shadowsocks','hysteria2') -or
     -not $ids.Add($prefix.id)){return $false}
  if($prefix.mode -cin @('shadowsocks','hysteria2')){
   if($metric -cne 'routed-candidate-response'){return $false}
  }elseif($null -ne $metric -and $metric -cnotin @('routed-tcp-connect','routed-candidate-response')){return $false}
  if($i -gt 0 -and $prefix.mode -cin @('shadowsocks','hysteria2')){$retainedProxy=$true}
 }
 if($prefixes[0].mode -cnotin @('shadowsocks','hysteria2') -and -not $retainedProxy){return $false}
 return $prefixes[$Position].mode -cin @('shadowsocks','hysteria2')
}
function TestOrderedCandidateConnectedPairedSSPath($View,$Choice,$Path){
 $prefixes=ExternalComparisonValue $View 'prefixes';$id=ExternalComparisonValue $Choice 'id'
 $position=ExternalComparisonValue $View 'prefix_position'
 if($prefixes -isnot [array] -or $prefixes.Count -lt 1 -or $prefixes.Count -gt 95 -or
    ($position -isnot [int] -and $position -isnot [long]) -or $position -lt 0 -or $position -ge $prefixes.Count -or
    $Path -isnot [array] -or (ExternalComparisonValue $Choice 'kind') -cne 'router-vpn' -or
    $id -isnot [string] -or $id -cnotmatch '\A[A-Za-z0-9_-]{1,64}\z'){return $false}
 $at=$position+1;$insert=$position -lt $prefixes.Count-1;$count=$prefixes.Count+1
 if($insert){$count=$count+1}
 $captured=ExternalComparisonValue $Choice 'proposed_path'
 if($count -gt 96 -or $Path.Count -ne $count -or $captured -isnot [array] -or $captured.Count -ne $count){return $false}
 $ids=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
 for($i=0;$i -lt $Path.Count;$i++){
  $node=$Path[$i];$keys=if($node -is [Collections.IDictionary]){$node.Keys}else{$node.PSObject.Properties.Name}
  if(@($keys).Count -ne 2 -or 'id' -cnotin $keys -or 'mode' -cnotin $keys -or
     $node.id -isnot [string] -or $node.id -cnotmatch '\A[A-Za-z0-9_-]{1,64}\z' -or
     $node.mode -isnot [string] -or -not $ids.Add($node.id)){return $false}
  if($i -eq $at){
   if($node.id -cne $id -or $node.mode -cne 'shadowsocks'){return $false}
  }elseif($insert -and $i -eq $Path.Count-1){
   if($node.mode -cnotin @('shadowsocks','hysteria2') -or
      $node.id -cne $captured[-1].id -or $node.mode -cne $captured[-1].mode){return $false}
  }else{
   $original=if($insert -and $i -gt $at){$prefixes[$i-1]}else{$prefixes[$i]}
   if($node.id -cne $original.id -or $node.mode -cne $original.mode){return $false}
  }
 }
 return $true
}
function TestOrderedCandidateConnectedPairedSSCatalog($S,$Value,[int]$Position){
 if(-not(TestOrderedCandidateConnectedPairedSSSource $S $Value $Position) -or
    -not(TestOrderedCandidateConnectedPairedSSEnvelope $Value) -or (OrderedCandidateNumber $Value 'schema') -ne 1 -or
    (OrderedCandidateNumber $Value 'samples') -ne 50 -or
    (ExternalComparisonValue $Value 'measurement') -cne 'routed-candidate-response'){return $false}
 $actual=ExternalComparisonValue $Value 'prefix_position'
 if(($actual -isnot [int] -and $actual -isnot [long]) -or $actual -ne $Position){return $false}
 $prefixes=ExternalComparisonValue $Value 'prefixes';$choices=ExternalComparisonValue $Value 'candidates'
 if($choices -isnot [array] -or $choices.Count -eq 0){return $false}
 $prefixIDs=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
 foreach($prefix in $prefixes){[void]$prefixIDs.Add($prefix.id)}
 $ids=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal);$final=$null
 foreach($choice in $choices){
  $fields=if($choice -is [Collections.IDictionary]){$choice.Keys}else{$choice.PSObject.Properties.Name}
  $id=ExternalComparisonValue $choice 'id';$path=ExternalComparisonValue $choice 'proposed_path'
  if($choice.kind -cne 'router-vpn' -or $id -isnot [string] -or $id -cnotmatch '\A[A-Za-z0-9_-]{1,64}\z' -or
     $prefixIDs.Contains($id) -or -not $ids.Add($id) -or 'proposal_action' -cin $fields -or
     'draft_action' -cin $fields -or 'draft_path' -cin $fields){return $false}
  if($null -ne $path){
   if(-not(TestOrderedCandidateConnectedPairedSSPath $Value $choice $path)){return $false}
   if($Position -lt $prefixes.Count-1){
    if($null -ne $final -and ($path[-1].id -cne $final.id -or $path[-1].mode -cne $final.mode)){return $false}
    $final=$path[-1]
   }
  }else{$reason=ExternalComparisonValue $choice 'save_reason';if($reason -isnot [string] -or -not $reason){return $false}}
 }
 return $null -eq $final -or -not $ids.Contains($final.id)
}
function TestOrderedCandidateConnectedPairedSSSaveBody($S,$Body){
 if(-not(TestOrderedCandidateConnectedPairedSSCatalog $S $S.View $S.Position) -or $null -eq $Body){return $false}
 $fields=if($Body -is [Collections.IDictionary]){$Body.Keys}else{$Body.PSObject.Properties.Name}
 if(@($fields).Count -ne 5){return $false}
 foreach($field in @('request_id','view_token','candidate_id','name','proposed_path')){if($field -cnotin $fields){return $false}}
 if($Body.request_id -isnot [string] -or $Body.request_id -cne $S.RequestID -or -not(ExternalComparisonToken $Body.request_id 32) -or
    $Body.view_token -isnot [string] -or $Body.view_token -cne $S.View.view_token -or -not(ExternalComparisonToken $Body.view_token 64) -or
    $Body.candidate_id -isnot [string] -or $Body.candidate_id -cne $S.ChoiceID -or $Body.name -isnot [string] -or
    -not $Body.name -or $Body.name -cne $Body.name.Trim() -or $Body.name.Length -gt 64){return $false}
 $choices=@($S.View.candidates | Where-Object {$_.id -ceq $Body.candidate_id})
 return $choices.Count -eq 1 -and
    (TestOrderedCandidateConnectedPairedSSPath $S.View $choices[0] (ExternalComparisonValue $choices[0] 'proposed_path')) -and
    (TestOrderedCandidateConnectedPairedSSPath $S.View $choices[0] $Body.proposed_path)
}
function TestOrderedCandidateConnectedPairedSSSave($S,$Value){
 $capture=ExternalComparisonValue $S 'ConnectedSSSave'
 if($null -eq $capture -or $null -eq $S.Task -or $S.Phase -cne 'save' -or
    -not[object]::ReferenceEquals($capture.Request,$S.Request) -or -not[object]::ReferenceEquals($capture.View,$S.View)){return $false}
 try{$body=$capture.Body|ConvertFrom-Json}catch{return $false}
 if(-not(TestOrderedCandidateConnectedPairedSSSaveBody $S $body)){return $false}
 $fields=if($Value -is [Collections.IDictionary]){$Value.Keys}else{$Value.PSObject.Properties.Name}
 if(@($fields).Count -ne 6){return $false}
 foreach($field in @('ok','profile_id','profile_name','proposed_path','active_path_changed','note')){if($field -cnotin $fields){return $false}}
 if($Value.ok -isnot [bool] -or -not $Value.ok -or $Value.active_path_changed -isnot [bool] -or $Value.active_path_changed -or
    $Value.profile_id -isnot [string] -or $Value.profile_id -cnotmatch '\A[A-Za-z0-9_-]{1,64}\z' -or
    $Value.profile_name -isnot [string] -or $Value.profile_name -cne $body.name -or $Value.note -isnot [string]){return $false}
 $choice=@($S.View.candidates | Where-Object {$_.id -ceq $body.candidate_id})[0]
 return TestOrderedCandidateConnectedPairedSSPath $S.View $choice (ExternalComparisonValue $Value 'proposed_path')
}
function TestOrderedCandidatePairedFinalPath($View,$Choice,$Path,[int]$Position,[bool]$Connected=$false){
 $prefixes=$View.prefixes;$id=ExternalComparisonValue $Choice 'id'
 $pairedHysteria=$Connected -and (TestOrderedCandidateConnectedPairedHysteriaFinal $View $Position)
 if($Position -lt 0 -or ($Position -gt 6 -and -not $pairedHysteria) -or $prefixes -isnot [array] -or $prefixes.Count -ne $Position+1 -or
    $Path -isnot [array] -or $Path.Count -ne $Position+2 -or $Choice.kind -cne 'router-vpn' -or
    $id -isnot [string] -or $id -cnotmatch '\A[A-Za-z0-9_-]{1,64}\z'){return $false}
 $fields=if($Choice -is [Collections.IDictionary]){$Choice.Keys}else{$Choice.PSObject.Properties.Name}
 if('draft_action' -cin $fields -or 'draft_path' -cin $fields -or
    ('proposal_action' -cin $fields -and $Choice.proposal_action -cne 'save-final-profile')){return $false}
 $streamMiddle=$Connected -and (TestOrderedCandidateConnectedStreamPacketFinal $View $Position)
 $ids=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
 for($i=0;$i -lt $Path.Count;$i++){
  $node=$Path[$i];$keys=if($node -is [Collections.IDictionary]){$node.Keys}else{$node.PSObject.Properties.Name}
  if(@($keys).Count -ne 2 -or 'id' -cnotin $keys -or 'mode' -cnotin $keys -or $node.mode -isnot [string] -or $node.id -ceq $View.original_final.id -or $node.id -isnot [string] -or $node.id -cnotmatch '\A[A-Za-z0-9_-]{1,64}\z' -or -not $ids.Add($node.id)){return $false}
  if($i -eq $Position+1){if($node.id -cne $id -or $node.mode -cne $View.candidate_mode){return $false};continue}
  $prefix=$prefixes[$i]
  if((OrderedCandidateNumber $prefix 'position') -ne $i -or ($prefix.mode -cnotin @('wg','awg2-fast','awg2-strong') -and -not($streamMiddle -and $i -eq 1) -and -not $pairedHysteria) -or
     $node.id -cne $prefix.id -or $node.mode -cne $prefix.mode){return $false}
 }
 return $true
}
function TestOrderedCandidatePairedFinalCatalog($Value,[int]$Position,[bool]$Connected=$false){
 if(-not(TestOrderedCandidatePairedFinalEnvelope $Value $Position) -or (OrderedCandidateNumber $Value 'schema') -ne 1 -or (OrderedCandidateNumber $Value 'samples') -ne 50){return $false}
 $choices=$Value.candidates
 if($choices -isnot [array] -or $choices.Count -eq 0){return $false}
 $ids=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
 foreach($choice in $choices){if(-not(TestOrderedCandidatePairedFinalPath $Value $choice (ExternalComparisonValue $choice 'proposed_path') $Position $Connected) -or -not $ids.Add($choice.id)){return $false}}
 for($i=0;$i -le $Position;$i++){
  $metric=ExternalComparisonValue $Value.prefixes[$i] 'measurement'
  if($i -eq $Position){if($metric -cne 'routed-candidate-response'){return $false}}
  elseif($null -ne $metric -and $metric -cnotin @('routed-tcp-connect','routed-candidate-response')){return $false}
 }
 return $true
}
# Source shape only; the issued view retains the private layer/import captures.
function TestOrderedCandidatePacketNodes($Nodes,[int]$Position,[string]$Mode){
 if($Mode -cnotin @('wg','awg2-fast','awg2-strong') -or $Nodes -isnot [array] -or $Nodes.Count -lt 3 -or $Nodes.Count -gt 96 -or $Position -lt 0 -or $Position -gt $Nodes.Count-3){return $false}
 $ids=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
 for($i=0;$i -lt $Nodes.Count;$i++){
  $node=$Nodes[$i];$keys=if($node -is [Collections.IDictionary]){$node.Keys}else{$node.PSObject.Properties.Name}
  if(@($keys).Count -ne 3 -or 'id' -cnotin $keys -or 'mode' -cnotin $keys -or 'kind' -cnotin $keys -or $node.id -isnot [string] -or $node.id -cnotmatch '\A[A-Za-z0-9_-]{1,64}\z' -or -not $ids.Add($node.id)){return $false}
  if($node.kind -ceq 'external'){
   if($Nodes.Count -gt 8 -or $i -eq 0 -or $i -eq $Nodes.Count-1 -or $i -eq $Position+1 -or $node.mode -cne 'shadowsocks' -or $Nodes[-1].mode -cne 'shadowsocks'){return $false}
  }elseif($node.kind -ceq 'router-vpn'){
   if($i -eq $Nodes.Count-1){if($node.mode -cnotin @('shadowsocks','hysteria2') -or ($Nodes.Count -gt 8 -and $node.mode -cne 'shadowsocks')){return $false}}
   elseif($node.mode -cnotin @('wg','awg2-fast','awg2-strong') -or ($Nodes.Count -gt 8 -and $node.mode -cne 'wg')){return $false}
  }else{return $false}
 }
 return $Nodes[$Position+1].mode -ceq $Mode
}
function TestOrderedCandidatePacketEnvelope($Value,[int]$Position){
 $fields=if($Value -is [Collections.IDictionary]){$Value.Keys}else{$Value.PSObject.Properties.Name}
 $mode=ExternalComparisonValue $Value 'candidate_mode';$nodes=ExternalComparisonValue $Value 'response_source_nodes'
 if($mode -cnotin @('wg','awg2-fast','awg2-strong') -or (ExternalComparisonValue $Value 'measurement') -cne 'routed-candidate-response' -or
    (OrderedCandidateNumber $Value 'prefix_position') -ne $Position -or $nodes -isnot [array] -or $nodes.Count -lt 3 -or $nodes.Count -gt 96 -or $Position -lt 0 -or $Position -gt $nodes.Count-3){return $false}
 if((ExternalComparisonValue $Value 'requested_execution') -cin @('auto','server') -or 'response_executions' -cin $fields){
  foreach($field in @('original_final','scope','origin','proof_scope','application_open','dns_open','public_response_source_nodes','external_final')){if($field -cin $fields){return $false}}
  return TestOrderedCandidateLocalResponse @{Position=$Position} $Value
 }
 if('requested_execution' -cin $fields -and (ExternalComparisonValue $Value 'requested_execution') -cne 'local'){return $false}
 foreach($field in @('original_final','scope','origin','selected_execution','selection_epoch','required_selected_execution','response_executions','public_response_source_nodes','external_final')){if($field -cin $fields){return $false}}
 return TestOrderedCandidatePacketNodes $nodes $Position $mode
}
function TestOrderedCandidatePacketPath($View,$Choice,$Path,[int]$Position){
 if(-not(TestOrderedCandidatePacketEnvelope $View $Position)){return $false}
 $nodes=$View.response_source_nodes;$id=ExternalComparisonValue $Choice 'id'
 if($Path -isnot [array] -or $Path.Count -ne $nodes.Count -or $Choice.kind -cne 'router-vpn' -or $id -isnot [string] -or
    $id -cnotmatch '\A[A-Za-z0-9_-]{1,64}\z' -or $id -cin @($nodes | ForEach-Object {$_.id}) -or
    (ExternalComparisonValue $Choice 'proposal_action') -cne 'save-intermediate-profile'){return $false}
 $fields=if($Choice -is [Collections.IDictionary]){$Choice.Keys}else{$Choice.PSObject.Properties.Name}
 if('draft_action' -cin $fields -or 'draft_path' -cin $fields){return $false}
 for($i=0;$i -lt $nodes.Count;$i++){
  $node=$Path[$i];$keys=if($node -is [Collections.IDictionary]){$node.Keys}else{$node.PSObject.Properties.Name}
  if(@($keys).Count -ne 2 -or 'id' -cnotin $keys -or 'mode' -cnotin $keys){return $false}
  if($i -eq $Position+1){if($node.id -cne $id -or $node.mode -cne $View.candidate_mode){return $false}}
  elseif($node.id -cne $nodes[$i].id -or $node.mode -cne $nodes[$i].mode){return $false}
 }
 return $true
}
function TestOrderedCandidatePacketCatalog($Value,[int]$Position){
 if(-not(TestOrderedCandidatePacketEnvelope $Value $Position) -or (OrderedCandidateNumber $Value 'schema') -ne 1 -or (OrderedCandidateNumber $Value 'samples') -ne 50){return $false}
 $choices=$Value.candidates;$prefixes=$Value.prefixes;$nodes=$Value.response_source_nodes
 if($choices -isnot [array] -or $choices.Count -eq 0 -or $prefixes -isnot [array] -or $prefixes.Count -ne $nodes.Count-1){return $false}
 $ids=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
 foreach($choice in $choices){if(-not(TestOrderedCandidatePacketPath $Value $choice (ExternalComparisonValue $choice 'proposed_path') $Position) -or -not $ids.Add($choice.id)){return $false}}
 for($i=0;$i -lt $prefixes.Count;$i++){
  $prefix=$prefixes[$i];$metric=ExternalComparisonValue $prefix 'measurement'
  if((OrderedCandidateNumber $prefix 'position') -ne $i -or $prefix.id -cne $nodes[$i].id -or $prefix.mode -cne $nodes[$i].mode){return $false}
  if($i -eq $Position){if($metric -cne 'routed-candidate-response'){return $false}}
  elseif($null -ne $metric -and $metric -cnotin @('routed-tcp-connect','routed-candidate-response')){return $false}
 }
 return $true
}

function OrderedCandidateAppendScope($S){return (OrderedCandidateScope $S)-cin@('draft-prefix-append','draft-prefix-append-execution')}
function OrderedCandidateAppendRequested($S){
 $draft=ExternalComparisonValue $S 'Draft';$purpose=ExternalComparisonValue $draft 'purpose'
 $fields=if($draft-is[Collections.IDictionary]){@($draft.Keys)}elseif($null-ne$draft){@($draft.PSObject.Properties.Name)}else{@()}
 if($purpose-ceq'draft-prefix-append'){if('requested_execution'-cnotin$fields){return 'local'};return ''}
 $requested=ExternalComparisonValue $draft 'requested_execution'
 if($purpose-ceq'draft-prefix-append-execution'-and$requested-is[string]-and$requested-cin@('server','auto')){return $requested};return ''
}
function TestOrderedAppendKeys($Value,$Required,$Optional=@()){
 if($null-eq$Value){return $false}
 $keys=if($Value-is[Collections.IDictionary]){@($Value.Keys)}else{@($Value.PSObject.Properties.Name)}
 foreach($key in $Required){if($key-cnotin$keys){return $false}}
 foreach($key in $keys){if($key-cnotin$Required-and$key-cnotin$Optional){return $false}};return $true
}
function TestOrderedAppendExecutionCandidate($Value,[string]$Execution,[string]$Entry,[string]$Candidate){
 return (TestOrderedAppendKeys $Value @('execution','transport','entry_id','exit_id'))-and
  (ExternalComparisonValue $Value 'execution')-ceq$Execution-and(ExternalComparisonValue $Value 'transport')-ceq'ordered-prefix-append'-and
  (ExternalComparisonValue $Value 'entry_id')-ceq$Entry-and(ExternalComparisonValue $Value 'exit_id')-ceq$Candidate
}
function TestOrderedAppendExecutionMeasurement($Value,[string]$Execution,[string]$Entry,[string]$Candidate){
 if(-not(TestOrderedAppendKeys $Value @('candidate','eligible') @('last_node_ms','external_ms','score_ms','failure'))-or
    -not(TestOrderedAppendExecutionCandidate (ExternalComparisonValue $Value 'candidate') $Execution $Entry $Candidate)){return $false}
 $eligible=ExternalComparisonValue $Value 'eligible';if($eligible-isnot[bool]){return $false}
 $last=OrderedCandidateNumber $Value 'last_node_ms';$external=OrderedCandidateNumber $Value 'external_ms';$score=OrderedCandidateNumber $Value 'score_ms'
 if($eligible){
  if((ExternalComparisonValue $Value 'failure')-or[double]::IsNaN($last)-or[double]::IsNaN($external)-or[double]::IsNaN($score)-or$last-le0-or$external-le0-or$score-le0){return $false}
  return [Math]::Abs($score-($last/2+$external/2))-le[Math]::Max(0.000001,[Math]::Abs($score)*0.000000001)
 }
 $failure=ExternalComparisonValue $Value 'failure'
 if($failure-isnot[string]-or-not$failure-or$null-ne(ExternalComparisonValue $Value 'score_ms')){return $false}
 foreach($field in @('last_node_ms','external_ms')){if($null-ne(ExternalComparisonValue $Value $field)){$n=OrderedCandidateNumber $Value $field;if([double]::IsNaN($n)-or$n-le0){return $false}}};return $true
}
function TestOrderedAppendExecutionSelection($Value,[string]$Winner,[string]$Entry,[string]$Candidate){
 if(-not(TestOrderedAppendKeys $Value @('target','measurements','winner','final'))-or
    (ExternalComparisonValue $Value 'target')-cnotin@('https://1.1.1.1/cdn-cgi/trace','https://1.0.0.1/cdn-cgi/trace')-or
    -not(TestOrderedAppendExecutionCandidate (ExternalComparisonValue $Value 'winner') $Winner $Entry $Candidate)){return $false}
 $rows=ExternalComparisonValue $Value 'measurements';if($rows-isnot[array]-or$rows.Count-ne2){return $false}
 $seen=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal);$winning=$null
 foreach($row in $rows){
  $execution=ExternalComparisonValue (ExternalComparisonValue $row 'candidate') 'execution'
  if($execution-cnotin@('local','server')-or-not$seen.Add($execution)-or-not(TestOrderedAppendExecutionMeasurement $row $execution $Entry $Candidate)){return $false}
  if($execution-ceq$Winner){$winning=$row}
 }
 if($null-eq$winning-or-not[bool](ExternalComparisonValue $winning 'eligible')){return $false}
 $best=OrderedCandidateNumber $winning 'score_ms'
 foreach($row in $rows){if([bool](ExternalComparisonValue $row 'eligible')-and(OrderedCandidateNumber $row 'score_ms')-lt$best-0.000001){return $false}}
 $final=ExternalComparisonValue $Value 'final'
 return (TestOrderedAppendExecutionMeasurement $final $Winner $Entry $Candidate)-and[bool](ExternalComparisonValue $final 'eligible')
}
function OrderedCandidateReceiptScore($S,$Row,[long]$Now,[string]$Metric){
 $score=OrderedCandidateScore $Row $Now $Metric
 if($null-eq$score-or(OrderedCandidateScope $S)-cne'draft-prefix-append-execution'){return $score}
 $view=ExternalComparisonValue $S 'View';$requested=OrderedCandidateAppendRequested $S
 if($Metric-cne(OrderedCandidateViewMetric $S $view)-or$requested-cnotin@('server','auto')-or
    (OrderedCandidateNumber $Row 'schema')-ne1-or(ExternalComparisonValue $Row 'purpose')-cne'draft-prefix-append-execution'-or
    (ExternalComparisonValue $Row 'source_sha256')-cne(ExternalComparisonValue $view 'source_sha256')-or
    (ExternalComparisonValue $Row 'execution_source_sha256')-cne(ExternalComparisonValue $view 'execution_source_sha256')-or
    (ExternalComparisonValue $Row 'requested_execution')-cne$requested-or(OrderedCandidateNumber $Row 'prefix_position')-ne$S.Position){return $null}
 $nodes=@(ExternalComparisonValue $view 'response_source_nodes');if($nodes.Count-le$S.Position-or(ExternalComparisonValue $Row 'prefix_id')-cne$nodes[$S.Position].id){return $null}
 $request=ExternalComparisonValue $Row 'request_id';$capture=ExternalComparisonValue $Row 'capture_sha256';$candidate=ExternalComparisonValue $Row 'candidate_id'
 if($request-isnot[string]-or$request-cnotmatch'\A[0-9a-f]{32}\z'-or$capture-isnot[string]-or$capture-cnotmatch'\A[0-9a-f]{64}\z'-or
    (ExternalComparisonValue $Row 'execution_capture_sha256')-cne$capture){return $null}
 $choices=@($view.candidates|Where-Object{(ExternalComparisonValue $_ 'id')-ceq$candidate})
 if($choices.Count-ne1-or(ExternalComparisonValue $Row 'candidate_source_sha256')-cne(ExternalComparisonValue $choices[0] 'source_sha256')){return $null}
 $winner=ExternalComparisonValue $Row 'winning_execution';$selection=ExternalComparisonValue $Row 'selection'
 if($requested-ceq'server'){if($winner-cne'server'-or$null-ne$selection){return $null}}
 elseif($winner-cnotin@('local','server')-or-not(TestOrderedAppendExecutionSelection $selection $winner ([string]$nodes[0].id) $candidate)){return $null}
 return $score
}
function OrderedCandidateExecutionSummary($S,$Row){
 if((OrderedCandidateScope $S)-cne'draft-prefix-append-execution'-or$null-eq(OrderedCandidateReceiptScore $S $Row ([DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds()) (OrderedCandidateViewMetric $S $S.View))){return ''}
 $winner=[string](ExternalComparisonValue $Row 'winning_execution');$selection=ExternalComparisonValue $Row 'selection'
 if($null-eq$selection){return 'Measured execution: '+$winner+'. This receipt does not change the draft execution.'}
 $lines=@('Compare winner: '+$winner+' · '+[string]$selection.target)
 foreach($m in @($selection.measurements)){$lane=[string]$m.candidate.execution;if($m.eligible){$lines+=('{0}: last node {1:N2} ms; HTTPS {2:N2} ms; score {3:N2} ms'-f$lane,$m.last_node_ms,$m.external_ms,$m.score_ms)}else{$lines+=$lane+': unavailable'}}
 $f=$selection.final;$lines+=('Final recheck: last node {0:N2} ms; HTTPS {1:N2} ms; score {2:N2} ms'-f$f.last_node_ms,$f.external_ms,$f.score_ms)
 return $lines-join[Environment]::NewLine
}

function TestOrderedCandidateAppendEnvelope($S,$Value){
 $draft=ExternalComparisonValue $S 'Draft';$purpose=ExternalComparisonValue $draft 'purpose';$requested=OrderedCandidateAppendRequested $S;$executionAppend=$purpose-ceq'draft-prefix-append-execution'
 $nextKind=ExternalComparisonValue $draft 'next_kind'
 if($null-ne$nextKind-and($nextKind-isnot[string]-or$nextKind-cne'external')){return $false}
 $external=$nextKind-ceq'external';$metric=if($external){'routed-public-candidate-response'}else{'routed-candidate-response'}
 if($null-eq$draft -or -not$requested -or
    (ExternalComparisonValue $draft 'execution')-cne'local' -or -not[bool](ExternalComparisonValue $S 'SavedPath') -or
    -not[bool](ExternalComparisonValue $S 'SavedPrefix') -or (OrderedCandidateScope $S)-cne$purpose -or
    (ExternalComparisonValue $Value 'purpose')-cne$purpose -or (ExternalComparisonValue $Value 'scope')-cne$purpose -or
    (ExternalComparisonValue $Value 'origin')-cne'editor-draft' -or (ExternalComparisonValue $Value 'requested_execution')-cne$requested -or
    (ExternalComparisonValue $Value 'measurement')-cne$metric -or (ExternalComparisonValue $Value 'proof_scope')-cne'selected-prefix' -or
    (OrderedCandidateNumber $Value 'schema')-ne1 -or (OrderedCandidateNumber $Value 'prefix_position')-ne$S.Position){return $false}
 foreach($name in @('application_open','dns_open')){$flag=ExternalComparisonValue $Value $name;if($flag-isnot[bool]-or$flag){return $false}}
 $fields=if($Value-is[Collections.IDictionary]){$Value.Keys}else{$Value.PSObject.Properties.Name}
 if($external){if((ExternalComparisonValue $Value 'candidate_kind')-cne'external'){return $false}}elseif('candidate_kind'-cin$fields){return $false}
 foreach($name in @('original_final','selected_execution','selection_epoch','required_selected_execution','response_executions','public_response_source_nodes','external_final')){
  if($name-cin$fields){return $false}
 }
 if($executionAppend){
  $executionSource=ExternalComparisonValue $Value 'execution_source_sha256'
  if($executionSource-isnot[string]-or$executionSource-cnotmatch'\A[0-9a-f]{64}\z'){return $false}
 }else{foreach($name in @('execution_source_sha256','execution_capture_sha256','winning_execution','selection')){if($name-cin$fields){return $false}}}
 $mode=ExternalComparisonValue $Value 'candidate_mode';$nodes=$null
 if($Value-is[Collections.IDictionary]){$nodes=$Value['response_source_nodes']}else{$property=$Value.PSObject.Properties['response_source_nodes'];if($null-ne$property){$nodes=$property.Value}}
 $supportedMode=if($external){$mode-cin@(Get-RouterVPNOrderedExternalModes)}else{Test-RouterVPNOrderedFinalMode $mode}
 if(-not$supportedMode-or$mode-cne(ExternalComparisonValue $draft 'next_mode')-or
    $nodes-isnot[array]-or$nodes.Count-lt1-or$nodes.Count-ge96-or$draft.nodes-isnot[array]-or$draft.nodes.Count-ne$nodes.Count-or
    $S.Position-ne$nodes.Count-1-or(OrderedCandidateNumber $Value 'append_position')-ne$nodes.Count-or
    (OrderedCandidateNumber $draft 'append_position')-ne$nodes.Count){return $false}
 $revision=ExternalComparisonValue $draft 'draft_revision';$device=ExternalComparisonValue $draft 'expected_selected_node_id'
 $token=ExternalComparisonValue (ExternalComparisonValue $draft 'expected_profile_tokens') $device
 if($revision-isnot[string]-or$revision-cnotmatch'\A[0-9a-f]{32}\z'-or(ExternalComparisonValue $Value 'draft_revision')-cne$revision-or
    $device-isnot[string]-or$device-cnotmatch'\A[A-Za-z0-9_-]{1,64}\z'-or$token-isnot[string]-or$token-cnotmatch'\A[0-9a-f]{64}\z'-or
    (ExternalComparisonValue $Value 'device_revision')-cne$token){return $false}
 foreach($name in @('source_sha256','config_sha256','device_source_sha256','device_mtu_revision')){
  $valueHash=ExternalComparisonValue $Value $name
  if($valueHash-isnot[string]-or$valueHash-cnotmatch'\A[0-9a-f]{64}\z'){return $false}
 }
 $ids=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
 for($i=0;$i-lt$nodes.Count;$i++){
  $node=$nodes[$i];$original=$draft.nodes[$i]
  $keys=if($node-is[Collections.IDictionary]){$node.Keys}else{$node.PSObject.Properties.Name}
  $originalKeys=if($original-is[Collections.IDictionary]){$original.Keys}else{$original.PSObject.Properties.Name}
  $paired=$node.kind-ceq'router-vpn'-and(Test-RouterVPNOrderedFinalMode $node.mode)
  $imported=$i-gt0-and$node.kind-ceq'external'-and$node.mode-cin@(Get-RouterVPNOrderedExternalModes)
  if(@($keys).Count-ne3-or'id'-cnotin$keys-or'mode'-cnotin$keys-or'kind'-cnotin$keys-or@($originalKeys).Count-ne2-or
     'id'-cnotin$originalKeys-or'mode'-cnotin$originalKeys-or$node.id-isnot[string]-or$node.id-cnotmatch'\A[A-Za-z0-9_-]{1,64}\z'-or
     -not$ids.Add($node.id)-or-not($paired-or$imported)-or
     $original.id-cne$node.id-or$original.mode-cne$node.mode){return $false}
 }
 return $true
}
function TestOrderedCandidateAppendPath($S,$View,$Choice,$Path){
 if(-not(TestOrderedCandidateAppendEnvelope $S $View)){return $false}
 $nodes=$View.response_source_nodes;$id=ExternalComparisonValue $Choice 'id'
 $kind=if((ExternalComparisonValue $View 'candidate_kind')-ceq'external'){'external'}else{'router-vpn'}
 $fields=if($Choice-is[Collections.IDictionary]){$Choice.Keys}else{$Choice.PSObject.Properties.Name}
 if($Path-isnot[array]-or$Path.Count-ne$nodes.Count+1-or$id-isnot[string]-or$id-cnotmatch'\A[A-Za-z0-9_-]{1,64}\z'-or
    $id-cin@($nodes|ForEach-Object{$_.id})-or(ExternalComparisonValue $Choice 'kind')-cne$kind-or
    (ExternalComparisonValue $Choice 'draft_action')-cne'append-measured-hop'-or'proposal_action'-cin$fields-or'save_reason'-cin$fields){return $false}
 for($i=0;$i-lt$Path.Count;$i++){
  $row=$Path[$i];$keys=if($row-is[Collections.IDictionary]){$row.Keys}else{$row.PSObject.Properties.Name}
  if(@($keys).Count-ne2-or'id'-cnotin$keys-or'mode'-cnotin$keys){return $false}
  if($i-lt$nodes.Count){if($row.id-cne$nodes[$i].id-or$row.mode-cne$nodes[$i].mode){return $false}}
  elseif($row.id-cne$id-or$row.mode-cne$View.candidate_mode){return $false}
 }
 return $true
}
function TestOrderedCandidateAppendCatalog($S,$Value){
 if(-not(TestOrderedCandidateAppendEnvelope $S $Value)-or(OrderedCandidateNumber $Value 'samples')-ne50){return $false}
 $nodes=$Value.response_source_nodes;$prefixes=$Value.prefixes;$choices=$Value.candidates
 if($choices-isnot[array]-or$choices.Count-eq0-or$prefixes-isnot[array]-or$prefixes.Count-ne$nodes.Count){return $false}
 $ids=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
 foreach($choice in $choices){
  if((OrderedCandidateScope $S)-ceq'draft-prefix-append-execution'){$source=ExternalComparisonValue $choice 'source_sha256';if($source-isnot[string]-or$source-cnotmatch'\A[0-9a-f]{64}\z'){return $false}}
  if(-not$ids.Add($choice.id)-or-not(TestOrderedCandidateAppendPath $S $Value $choice (ExternalComparisonValue $choice 'proposed_path'))-or
     -not(TestOrderedCandidateAppendPath $S $Value $choice (ExternalComparisonValue $choice 'draft_path'))){return $false}
 }
 for($i=0;$i-lt$prefixes.Count;$i++){
  if((OrderedCandidateNumber $prefixes[$i] 'position')-ne$i-or$prefixes[$i].id-cne$nodes[$i].id-or$prefixes[$i].mode-cne$nodes[$i].mode-or
     (ExternalComparisonValue $prefixes[$i] 'measurement')-cne(ExternalComparisonValue $Value 'measurement')){return $false}
 }
 return $true
}

function TestOrderedCandidatePreparedEnvelope($S,$Value){
 if((OrderedCandidateAppendScope $S)-or(ExternalComparisonValue $Value 'purpose')-cin@('draft-prefix-append','draft-prefix-append-execution')){return TestOrderedCandidateAppendEnvelope $S $Value}
 $draft=ExternalComparisonValue $S 'Draft'
 if((OrderedCandidateScope $S) -ceq 'draft-complete-selected' -or (ExternalComparisonValue $Value 'scope') -ceq 'draft-complete-selected'){
  if(-not [bool](ExternalComparisonValue $S 'SavedPath') -or $null -eq $draft -or $draft.execution -cnotin @('auto','server') -or
     (ExternalComparisonValue $Value 'scope') -cne 'draft-complete-selected' -or (ExternalComparisonValue $Value 'origin') -cne 'editor-draft' -or
     (OrderedCandidateNumber $Value 'schema') -ne 1 -or (OrderedCandidateNumber $Value 'prefix_position') -ne $S.Position -or
     (ExternalComparisonValue $Value 'measurement') -cne 'routed-candidate-response'){return $false}
  $fields=if($Value -is [Collections.IDictionary]){$Value.Keys}else{$Value.PSObject.Properties.Name}
  foreach($field in @('original_final','proof_scope','application_open','dns_open','public_response_source_nodes','external_final')){if($field -cin $fields){return $false}}
  return TestOrderedCandidateLocalResponse $S $Value
 }
 if(-not [bool](ExternalComparisonValue $S 'SavedPath') -or -not [bool](ExternalComparisonValue $S 'SavedPrefix') -or
    (ExternalComparisonValue $Value 'scope') -cne 'saved-prefix-local' -or
    (ExternalComparisonValue $Value 'proof_scope') -cne 'selected-prefix' -or
    (ExternalComparisonValue $Value 'measurement') -cne 'routed-candidate-response' -or
    (OrderedCandidateNumber $Value 'schema') -ne 1 -or (OrderedCandidateNumber $Value 'prefix_position') -ne $S.Position){return $false}
 foreach($field in @('application_open','dns_open')){$flag=ExternalComparisonValue $Value $field;if($flag -isnot [bool] -or $flag){return $false}}
 $fields=if($Value -is [Collections.IDictionary]){$Value.Keys}else{$Value.PSObject.Properties.Name}
 foreach($field in @('original_final','selected_execution','selection_epoch','required_selected_execution','response_executions','public_response_source_nodes','external_final')){if($field -cin $fields){return $false}}
 if($null -ne $draft){
  if($draft.execution -cne 'local' -or (ExternalComparisonValue $Value 'origin') -cne 'editor-draft' -or
     (ExternalComparisonValue $Value 'requested_execution') -cne 'local'){return $false}
 }elseif('origin' -cin $fields -or 'requested_execution' -cin $fields){return $false}
 $mode=ExternalComparisonValue $Value 'candidate_mode';$nodes=ExternalComparisonValue $Value 'response_source_nodes'
 if($mode -cnotin @('wg','awg2-fast','awg2-strong') -or $nodes -isnot [array] -or $nodes.Count -lt 3 -or $nodes.Count -gt 96 -or $S.Position -lt 0){return $false}
 if($S.Position -gt $nodes.Count-3){return $false}
 if($null -ne $draft -and ($draft.nodes -isnot [array] -or $draft.nodes.Count -ne $nodes.Count)){return $false}
 if(-not(TestOrderedCandidatePacketNodes $nodes $S.Position $mode)){return $false}
 if($null -ne $draft){for($i=0;$i -lt $nodes.Count;$i++){
  $node=$nodes[$i];$original=$draft.nodes[$i];$keys=if($original -is [Collections.IDictionary]){$original.Keys}else{$original.PSObject.Properties.Name}
  if(@($keys).Count -ne 2 -or 'id' -cnotin $keys -or 'mode' -cnotin $keys -or $original.id -cne $node.id -or $original.mode -cne $node.mode){return $false}
 }}
 return $true
}
function TestOrderedCandidatePreparedPath($S,$View,$Choice,$Path){
 if((OrderedCandidateAppendScope $S)){return TestOrderedCandidateAppendPath $S $View $Choice $Path}
 if(-not(TestOrderedCandidatePreparedEnvelope $S $View)){return $false}
 $nodes=$View.response_source_nodes;$id=ExternalComparisonValue $Choice 'id'
 if($Path -isnot [array] -or $Path.Count -ne $nodes.Count -or (ExternalComparisonValue $Choice 'kind') -cne 'router-vpn' -or
    $id -isnot [string] -or $id -cnotmatch '\A[A-Za-z0-9_-]{1,64}\z' -or $id -cin @($nodes | ForEach-Object {$_.id}) -or
    (ExternalComparisonValue $Choice 'proposal_action') -cne 'save-intermediate-profile'){return $false}
 for($i=0;$i -lt $nodes.Count;$i++){
  $node=$Path[$i];$keys=if($node -is [Collections.IDictionary]){$node.Keys}else{$node.PSObject.Properties.Name}
  if(@($keys).Count -ne 2 -or 'id' -cnotin $keys -or 'mode' -cnotin $keys){return $false}
  if($i -eq $S.Position+1){if($node.id -cne $id -or $node.mode -cne $View.candidate_mode){return $false}}
  elseif($node.id -cne $nodes[$i].id -or $node.mode -cne $nodes[$i].mode){return $false}
 }
 return $true
}
function TestOrderedCandidatePreparedCatalog($S,$Value){
 if((OrderedCandidateAppendScope $S)){return TestOrderedCandidateAppendCatalog $S $Value}
 if(-not(TestOrderedCandidatePreparedEnvelope $S $Value) -or (OrderedCandidateNumber $Value 'samples') -ne 50){return $false}
 $nodes=$Value.response_source_nodes;$prefixes=$Value.prefixes;$choices=$Value.candidates
 if($choices -isnot [array] -or $choices.Count -eq 0 -or $prefixes -isnot [array] -or $prefixes.Count -ne $nodes.Count-1){return $false}
 $ids=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
 foreach($choice in $choices){
  if(-not(TestOrderedCandidatePreparedPath $S $Value $choice (ExternalComparisonValue $choice 'proposed_path')) -or -not $ids.Add($choice.id)){return $false}
  $fields=if($choice -is [Collections.IDictionary]){$choice.Keys}else{$choice.PSObject.Properties.Name}
  if($null -ne (ExternalComparisonValue $S 'Draft')){
   if((ExternalComparisonValue $choice 'draft_action') -cne 'replace-measured-hop' -or
      -not(TestOrderedCandidatePreparedPath $S $Value $choice (ExternalComparisonValue $choice 'draft_path'))){return $false}
  }elseif('draft_action' -cin $fields -or 'draft_path' -cin $fields){return $false}
 }
 for($i=0;$i -lt $prefixes.Count;$i++){
  $prefix=$prefixes[$i];$metric=ExternalComparisonValue $prefix 'measurement'
  if((OrderedCandidateNumber $prefix 'position') -ne $i -or $prefix.id -cne $nodes[$i].id -or $prefix.mode -cne $nodes[$i].mode){return $false}
  if($i -eq $S.Position){if($metric -cne 'routed-candidate-response'){return $false}}
  elseif($null -ne $metric -and $metric -cnotin @('routed-tcp-connect','routed-candidate-response')){return $false}
 }
 return $true
}
function OrderedCandidateViewMetric($S,$View){
 $metric=ExternalComparisonValue $View 'measurement'
 if($metric -cnotin @('routed-tcp-connect','routed-candidate-response','routed-public-candidate-response')){return ''}
 $fields=if($View -is [Collections.IDictionary]){$View.Keys}else{$View.PSObject.Properties.Name}
 if('candidate_mode' -cin $fields -or 'original_final' -cin $fields){
  if($null -eq (ExternalComparisonValue $View 'original_final')){
   if(TestOrderedCandidatePreparedCatalog $S $View){return $metric}
   if(-not [bool](ExternalComparisonValue $S 'SavedPath') -and $null -eq (ExternalComparisonValue $S 'Draft') -and (TestOrderedCandidatePacketCatalog $View $S.Position)){return $metric}
  }elseif((TestOrderedCandidatePairedFinalCatalog $View $S.Position (-not [bool](ExternalComparisonValue $S 'SavedPath') -and $null -eq (ExternalComparisonValue $S 'Draft'))) -and (TestOrderedCandidatePairedFinalDraft $S $View)){return $metric}
  return ''
 }
 if(TestOrderedCandidateConnectedPairedSSSource $S $View $S.Position){
  if(-not(TestOrderedCandidateConnectedPairedSSCatalog $S $View $S.Position)){return ''}
  return $metric
 }
 $prefix=@($View.prefixes | Where-Object {(OrderedCandidateNumber $_ 'position') -eq $S.Position})
 if($prefix.Count -ne 1){return ''}
 $offer=ExternalComparisonValue $prefix[0] 'measurement'
 if($metric -ceq 'routed-public-candidate-response'){
  if($offer -cne $metric -or $prefix[0].mode -cne 'shadowsocks' -or -not (TestOrderedCandidatePublicSource $S $View) -or
     $prefix[0].id -cne $View.public_response_source_nodes[$S.Position].id){return ''}
  $candidates=$View.candidates
  if($candidates -isnot [array]){return ''}
  $ids=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
  foreach($candidate in $candidates){
   if($candidate.kind -cne 'external' -or $candidate.id -isnot [string] -or $candidate.id -cnotmatch '\A[A-Za-z0-9_-]{1,64}\z' -or
      $candidate.id -cin @($View.public_response_source_nodes | ForEach-Object {$_.id}) -or -not $ids.Add($candidate.id)){return ''}
  }
  return $metric
 }elseif($metric -ceq 'routed-tcp-connect'){
  if($prefix[0].mode -cin @('wg','awg2-fast','awg2-strong') -and ($null -eq $offer -or $offer -ceq $metric)){return $metric}
 }elseif($S.Position -gt 0 -and $prefix[0].mode -cin @('shadowsocks','socks5','http-connect','https-connect','openvpn') -and $offer -ceq $metric -and
          (((OrderedCandidateScope $S) -cne 'draft-complete-selected' -and
          [string](ExternalComparisonValue $View 'requested_execution') -cin @('','local') -and
          [string](ExternalComparisonValue $View 'selected_execution') -cin @('','local')) -or (TestOrderedCandidateLocalResponse $S $View))){
  $draft=ExternalComparisonValue $S 'Draft'
  if($null -ne $draft){
   if(($draft.execution -cne 'local' -and -not (TestOrderedCandidateLocalResponse $S $View)) -or $S.Position -ge $draft.nodes.Count-1){return ''}
   $node=$draft.nodes[$S.Position]
   if($node.id -cne $prefix[0].id -or $node.mode -cne $prefix[0].mode){return ''}
  }
  return $metric
 }
 return ''
}
function TestOrderedCandidateDraftInsertion($S,$Choice,$Path,$View=$null){
 $draft=ExternalComparisonValue $S 'Draft'
 if($null -eq $View){$View=ExternalComparisonValue $S 'View'}
 if((OrderedCandidateAppendScope $S)){return TestOrderedCandidateAppendPath $S $View $Choice $Path}
 if($null -ne (ExternalComparisonValue $View 'candidate_mode')){return $null -ne $draft -and $View.candidate_mode -cne 'hysteria2' -and (ExternalComparisonValue $Choice 'draft_action') -ceq 'replace-measured-hop' -and (TestOrderedCandidatePreparedPath $S $View $Choice $Path)}
 if($null -ne $draft -and (OrderedCandidateViewMetric $S $View) -ceq 'routed-public-candidate-response'){
  return (ExternalComparisonValue $Choice 'draft_action') -ceq 'insert-measured-hop' -and (TestOrderedCandidatePublicPath $S $View $Choice $Path)
 }
 if($null -eq $draft -or $null -eq $Choice -or (OrderedCandidateViewMetric $S $view) -cne 'routed-candidate-response' -or
    (ExternalComparisonValue $Choice 'draft_action') -cne 'insert-measured-hop' -or $Choice.kind -cne 'router-vpn' -or
    $Choice.id -cnotmatch '\A[A-Za-z0-9_-]{1,64}\z' -or $Path -isnot [array]){return $false}
 $nodes=@($draft.nodes);$at=$S.Position+1
 if($nodes.Count -ge 96 -or $at -lt 2 -or $at -ge $nodes.Count -or $Path.Count -ne $nodes.Count+1){return $false}
 if($nodes[$S.Position].mode -cin @('socks5','http-connect','https-connect','openvpn')){return $false}
 if($draft.execution -ceq 'auto' -and $nodes.Count -gt 3){
  if(-not (TestOrderedCandidateResponseSource $S $view)){return $false}
 }
 for($i=0;$i -lt $Path.Count;$i++){
  $row=$Path[$i];$keys=if($row -is [Collections.IDictionary]){$row.Keys}else{$row.PSObject.Properties.Name}
  if(@($keys).Count -ne 2){return $false}
  if($i -eq $at){if($row.id -cne $Choice.id -or $row.mode -cne 'shadowsocks'){return $false};continue}
  $original=if($i -lt $at){$nodes[$i]}else{$nodes[$i-1]}
  if($original.id -ceq $Choice.id -or $row.id -cne $original.id -or $row.mode -cne $original.mode){return $false}
 }
 return $true
}
function OrderedCandidateFinalProfileChoice($S,$Choice){
 if((OrderedCandidateAppendScope $S)){return $false}
 $draft=ExternalComparisonValue $S 'Draft'
 if($null -ne (ExternalComparisonValue (ExternalComparisonValue $S 'View') 'original_final')){
  return (ExternalComparisonValue $Choice 'proposal_action') -ceq 'save-final-profile' -and
    (TestOrderedCandidatePairedFinalDraft $S $S.View) -and
    (TestOrderedCandidatePairedFinalPath $S.View $Choice (ExternalComparisonValue $Choice 'proposed_path') $S.Position (-not [bool](ExternalComparisonValue $S 'SavedPath') -and $null -eq $draft))
 }
 if($null -ne (ExternalComparisonValue $S.View 'candidate_mode')){return TestOrderedCandidatePreparedPath $S $S.View $Choice (ExternalComparisonValue $Choice 'proposed_path')}
 if($null -ne $draft -and (OrderedCandidateViewMetric $S $S.View) -ceq 'routed-public-candidate-response'){
  return (ExternalComparisonValue $Choice 'proposal_action') -ceq 'save-intermediate-profile' -and
    (TestOrderedCandidatePublicPath $S $S.View $Choice (ExternalComparisonValue $Choice 'proposed_path'))
 }
 $source=ExternalComparisonValue (ExternalComparisonValue $S 'View') 'response_source_nodes'
 if($null -ne $source){
  return $null -ne $draft -and (OrderedCandidateViewMetric $S $S.View) -ceq 'routed-candidate-response' -and
      (TestOrderedCandidateResponseSource $S $S.View) -and (TestOrderedCandidateResponseProposal $source $Choice $S.Position)
 }
 if((ExternalComparisonValue $Choice 'proposal_action') -ceq 'save-intermediate-profile'){
  $original=@($draft.nodes);$proposal=@(ExternalComparisonValue $Choice 'proposed_path')
  $at=$S.Position+1
  if($null -eq $draft -or $draft.execution -cne 'local' -or (OrderedCandidateViewMetric $S $S.View) -cne 'routed-candidate-response' -or
     (ExternalComparisonValue $Choice 'kind') -cne 'router-vpn' -or -not $Choice.id -or $Choice.id -cin @($original | ForEach-Object {$_.id}) -or
     $original.Count -ge 96 -or $proposal.Count -ne $original.Count+1 -or $at -lt 2 -or $at -ge $original.Count-1 -or
     $original[$at-1].mode -cne 'shadowsocks' -or $original[$at].mode -cne 'shadowsocks' -or $original[-1].mode -cne 'shadowsocks' -or
     $proposal[$at].id -cne $Choice.id -or $proposal[$at].mode -cne 'shadowsocks'){return $false}
  for($i=0;$i -lt $original.Count;$i++){
   $j=if($i -lt $at){$i}else{$i+1}
   if($original[$i].id -cne $proposal[$j].id -or $original[$i].mode -cne $proposal[$j].mode){return $false}
  }
  return $true
 }
 if($null -eq $draft -or ($draft.execution -cne 'local' -and -not (TestOrderedCandidateLocalResponse $S $S.View)) -or (OrderedCandidateViewMetric $S $S.View) -cne 'routed-candidate-response' -or
    (ExternalComparisonValue $Choice 'proposal_action') -cne 'save-final-profile' -or (ExternalComparisonValue $Choice 'kind') -cne 'router-vpn'){return $false}
 $original=@($draft.nodes);$proposal=@(ExternalComparisonValue $Choice 'proposed_path')
 if($original.Count -lt 3 -or $original.Count -ne $proposal.Count -or $S.Position -ne $original.Count-2 -or
    $original[-1].mode -cne 'shadowsocks' -or $proposal[-1].mode -cne 'shadowsocks' -or
    $proposal[-1].id -cne $Choice.id -or $Choice.id -cin @($original | ForEach-Object {$_.id})){return $false}
 for($i=0;$i -lt $original.Count-1;$i++){
  if($original[$i].id -cne $proposal[$i].id -or $original[$i].mode -cne $proposal[$i].mode){return $false}
 }
 return $true
}
function OrderedCandidateScore($Row,[long]$Now,[string]$Metric='routed-tcp-connect'){
 $kind=switch -CaseSensitive ($Metric){'routed-tcp-connect'{'tcp-connect'} 'routed-candidate-response'{'private-agent-response'} 'routed-public-candidate-response'{'public-exit-response'} default{return $null}}
 if((ExternalComparisonValue $Row 'measurement') -cne $Metric -or (ExternalComparisonValue $Row 'stage') -cne 'complete'){return $null}
 foreach($name in @('complete','drained')){$flag=ExternalComparisonValue $Row $name;if($flag -isnot [bool] -or -not $flag){return $null}}
 $at=ExternalComparisonValue $Row 'measured_at';$until=ExternalComparisonValue $Row 'expires_at'
 if(($at -isnot [int] -and $at -isnot [long]) -or ($until -isnot [int] -and $until -isnot [long]) -or $at -le 0 -or $at -gt $Now -or $until -ne ($at+120000) -or $until -le $Now){return $null}
 $rows=@(ExternalComparisonValue $Row 'results');if($rows.Count -ne 1){return $null}
 $r=$rows[0];if($null -eq $r){return $null};$fields=if($r -is [Collections.IDictionary]){$r.Keys}else{$r.PSObject.Properties.Name}
 if('candidate_disposition' -cin $fields){return $null}
 $b=ExternalComparisonValue $r 'benchmark';$d=ExternalComparisonValue $b 'distribution';$ready=ExternalComparisonValue $r 'ready'
 if($Metric -ceq 'routed-public-candidate-response' -and (ExternalComparisonValue $b 'endpoint') -cne 'https://1.1.1.1/cdn-cgi/trace'){return $null}
 if($ready -isnot [bool] -or -not $ready -or (ExternalComparisonValue $r 'kind') -cne $kind -or (ExternalComparisonValue $r 'role') -cne 'candidate' -or
    (ExternalComparisonValue $r 'node_id') -cne (ExternalComparisonValue $Row 'candidate_id') -or (ExternalComparisonValue $b 'measurement') -cne $Metric -or
    (OrderedCandidateNumber $b 'attempts') -ne 50 -or (OrderedCandidateNumber $b 'failed') -ne 0 -or (OrderedCandidateNumber $d 'samples') -ne 50){return $null}
 $score=OrderedCandidateNumber $b 'trimmed_mean_ms';$min=OrderedCandidateNumber $d 'min_ms';$max=OrderedCandidateNumber $d 'max_ms'
 foreach($number in @($score,$min,$max)){if([double]::IsNaN($number) -or $number -le 0 -or $number -gt 60000){return $null}}
 if($score -lt $min -or $score -gt $max){return $null};return $score
}
function OrderedCandidateBase($S){
 if($null-ne(ExternalComparisonValue $S 'Draft')){return '/api/multihop/draft-candidates'}
 if([bool](ExternalComparisonValue $S 'SavedPath')){return '/api/multihop/saved-candidates'};return '/api/multihop/prefix-candidates'
}
function OrderedCandidateScope($S){$purpose=ExternalComparisonValue (ExternalComparisonValue $S 'Draft') 'purpose';if($purpose-cin@('draft-prefix-append','draft-prefix-append-execution')){return $purpose};if([string](ExternalComparisonValue (ExternalComparisonValue $S 'Draft') 'execution')-cin@('server','auto')){return 'draft-complete-selected'};if([bool](ExternalComparisonValue $S 'SavedPrefix')){return 'saved-prefix-local'};return 'saved-complete-local'}
function OrderedCandidateCatalogPath($S){
 $position=if([bool](ExternalComparisonValue $S 'InitialCatalog')){'initial'}else{$S.Position}
 $Path=(OrderedCandidateBase $S)+'/catalog?prefix_position='+$position
 if([bool](ExternalComparisonValue $S 'SavedPrefix')){$Path+='&scope='+(OrderedCandidateScope $S)}
 if(-not [bool](ExternalComparisonValue $S 'SavedPath') -or (OrderedCandidateScope $S) -ceq 'draft-complete-selected'){$Path+='&server_response=true'}
 return $Path
}
function OrderedCandidateScopedBody($S,[hashtable]$Body){$Captured=@{}+$Body;if([bool](ExternalComparisonValue $S 'SavedPrefix')){$Captured.scope=OrderedCandidateScope $S};return $Captured}
function OrderedCandidateNumber($Value,[string]$Key){
 $N=ExternalComparisonValue $Value $Key
 if($N-isnot[int]-and$N-isnot[long]-and$N-isnot[double]-and$N-isnot[decimal]){return [double]::NaN}
 $Number=[double]$N;if([double]::IsNaN($Number)-or[double]::IsInfinity($Number)){return [double]::NaN};return $Number
}
function TestOrderedCandidateDraftExecution($S,$Value,[bool]$Catalog){
 $Requested=[string](ExternalComparisonValue $S.Draft 'execution')
 if([string](ExternalComparisonValue $Value 'requested_execution')-cne$Requested){return $false}
 $Winner=ExternalComparisonValue $Value 'selected_execution';$Epoch=ExternalComparisonValue $Value 'selection_epoch'
 if($Catalog){
  if($null-ne$Winner-or$null-ne$Epoch){return $false}
  $Node=@($S.Draft.nodes)[$S.Position];$Found=@($Value.prefixes|Where-Object{(OrderedCandidateNumber $_ 'position')-eq$S.Position})
  return $Found.Count-eq1-and[string]$Found[0].id-ceq[string]$Node.id-and[string]$Found[0].mode-ceq[string]$Node.mode-and([string]$Node.mode-cin@('wg','awg2-fast','awg2-strong')-or((TestOrderedCandidateLocalResponse $S $Value)-and(OrderedCandidateViewMetric $S $Value)-cin@('routed-candidate-response','routed-public-candidate-response')))
 }
 $Bound=[string](ExternalComparisonValue $S 'SelectedWinner')
 if($null -ne (ExternalComparisonValue $Value 'response_executions') -and -not(TestOrderedCandidateLocalResponse $S $Value)){return $false}
 if($null-eq$Winner-and$null-eq$Epoch){return -not$Bound-and-not[bool](ExternalComparisonValue $Value 'accepted')-and-not[bool](ExternalComparisonValue $Value 'reviewing')-and-not[bool](ExternalComparisonValue $Value 'chosen')-and@((ExternalComparisonValue $Value 'results')|Where-Object{$null-ne$_}).Count-eq0}
 if([bool](ExternalComparisonValue $Value 'admission_cancelled')){return $false}
 if((ExternalComparisonValue $Value 'measurement') -ceq 'routed-candidate-response' -and -not(TestOrderedCandidateLocalResponse $S $Value)){
  if($Winner -cne 'server' -or $Requested -cne 'auto' -or (ExternalComparisonValue $Value 'required_selected_execution') -cne 'local' -or
     -not(TestOrderedCandidateResponseSource $S $Value) -or (ExternalComparisonValue $Value 'native_down') -isnot [bool] -or -not $Value.native_down -or
     [bool](ExternalComparisonValue $Value 'chosen') -or [bool](ExternalComparisonValue $Value 'saved') -or
     (ExternalComparisonValue $Value 'saved_profile_id') -cne '' -or $Value.results -isnot [array] -or $Value.results.Count -ne 0 -or
     (-not (ExternalComparisonValue $Value 'failure') -and (ExternalComparisonValue $Value 'cancelled') -ne $true)){return $false}
  foreach($field in @('running','accepted','reviewing')){$flag=ExternalComparisonValue $Value $field;if($flag -isnot [bool] -or $flag){return $false}}
 }
 if($Winner-isnot[string]-or$Winner-cnotin@('local','server')-or($Requested-ceq'server'-and$Winner-cne'server')-or($Epoch-isnot[int]-and$Epoch-isnot[long])-or$Epoch-le0){return $false}
 return -not$Bound-or($Winner-ceq$Bound-and$Epoch-eq$S.SelectedEpoch)
}
function OrderedCandidateSavedEnvelope($S,$Value,[bool]$Catalog=$false){
 if($null-ne(ExternalComparisonValue $S 'Draft')-and[string](ExternalComparisonValue $Value 'origin')-cne'editor-draft'){return $false}
 $metric=if($Catalog){OrderedCandidateViewMetric $S $Value}else{OrderedCandidateViewMetric $S $S.View}
 if(-not $metric -or [string](ExternalComparisonValue $Value 'scope')-cne(OrderedCandidateScope $S)-or(OrderedCandidateNumber $Value 'schema')-ne1-or(OrderedCandidateNumber $Value 'prefix_position')-ne$S.Position-or[string](ExternalComparisonValue $Value 'measurement')-cne$metric){return $false}
 if((OrderedCandidateScope $S)-ceq'draft-complete-selected'){if(-not(TestOrderedCandidateDraftExecution $S $Value $Catalog)){return $false}}
 elseif([bool](ExternalComparisonValue $S 'SavedPrefix')){foreach($Field in @('application_open','dns_open')){$Flag=ExternalComparisonValue $Value $Field;if($Flag-isnot[bool]-or$Flag){return $false}};if([string](ExternalComparisonValue $Value 'proof_scope')-cne'selected-prefix'){return $false}}
 if($Catalog){return (OrderedCandidateNumber $Value 'samples')-eq50}
 $Changed=ExternalComparisonValue $Value 'active_path_changed'
 return $Changed-is[bool]-and-not$Changed-and[string](ExternalComparisonValue $S.View 'scope')-ceq[string](ExternalComparisonValue $Value 'scope')
}
function OrderedCandidateBeforeStart($Value){
 $Started=ExternalComparisonValue $Value 'started';$Cancelled=ExternalComparisonValue $Value 'admission_cancelled'
 return $Cancelled-is[bool]-and$Cancelled-and$Started-is[bool]-and-not$Started
}
function OrderedCandidateCancelBody($S){
 $Body=@{request_id=$S.RequestID};$View=ExternalComparisonValue $S 'View'
 if([bool](ExternalComparisonValue $S 'SavedPath') -or $null -ne (ExternalComparisonValue $View 'original_final') -or $null -ne (ExternalComparisonValue $View 'response_source_nodes') -or $null -ne (ExternalComparisonValue $View 'response_executions')){$Body.view_token=[string]$View.view_token}
 return (OrderedCandidateScopedBody $S $Body)
}
function OrderedCandidateReady($S){
 if($S.CancelWanted-or$S.CloseWanted-or$null-eq$S.Receipt-or-not[bool](ExternalComparisonValue $S.Receipt 'accepted')){return $false}
 if([bool](ExternalComparisonValue $S 'SavedPath')){return (OrderedCandidateSavedEnvelope $S $S.Receipt)-and-not(OrderedCandidateBeforeStart $S.Receipt)-and[bool](ExternalComparisonValue $S.Receipt 'native_down')-and[bool](ExternalComparisonValue $S.Receipt 'reviewing')-and-not[bool](ExternalComparisonValue $S.Receipt 'cleanup_pending')-and-not[string](ExternalComparisonValue $S 'SavedProfileID')}
 return -not$S.PendingDrain
}
function SetOrderedCandidateControls($S){
 $Idle=$null-eq$S.Task-and-not$S.PendingDrain
 $S.Refresh.IsEnabled=$Idle;$S.Prefix.IsEnabled=$Idle-and$null-eq(ExternalComparisonValue $S 'Draft');$Captured=$null-ne$S.Prefix.SelectedValue-and[int]$S.Prefix.SelectedValue-eq$S.Position;$S.Run.IsEnabled=$Idle-and$Captured-and$null-ne$S.View
 $S.Cancel.IsEnabled=$S.PendingDrain;$S.Save.IsEnabled=$false
 $useDraft=ExternalComparisonValue $S 'UseDraft'
 if($null -ne $useDraft){
  $row=$S.Table.SelectedItem
  $insert=$null -ne $row -and (TestOrderedCandidateDraftInsertion $S $row.Choice (ExternalComparisonValue $row.Choice 'draft_path'))
  $useDraft.Visibility=if($insert){'Visible'}else{'Collapsed'}
  $useDraft.Content=if((OrderedCandidateAppendScope $S)){'Append measured node'}elseif((ExternalComparisonValue $S.View 'candidate_mode')){'Use replacement in draft'}else{'Use in draft'}
  $useDraft.IsEnabled=$insert -and $null -eq $S.Task -and $Captured -and (OrderedCandidateReady $S) -and $null -ne $row.Receipt -and
     $null -ne (OrderedCandidateReceiptScore $S $row.Receipt ([DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds()) (OrderedCandidateViewMetric $S $S.View))
 }
 $draft=ExternalComparisonValue $S 'Draft'
 $finalChoice=$null -ne $draft -and $null -ne $S.Table.SelectedItem -and (OrderedCandidateFinalProfileChoice $S $S.Table.SelectedItem.Choice)
 if($null -ne $draft -and $null -ne (ExternalComparisonValue $S.ProfileName 'Parent')){
  $S.ProfileName.Parent.Visibility=if($finalChoice){'Visible'}else{'Collapsed'}
  $S.Save.Content=if($finalChoice -and $S.Table.SelectedItem.Choice.proposal_action -ceq 'save-intermediate-profile'){'Save profile with this hop'}elseif($finalChoice){'Save profile with this final'}else{'Add measured hop to draft'}
 }
 if($null-eq$S.Task-and$Captured-and(OrderedCandidateReady $S)-and$null-ne$S.Table.SelectedItem){$Row=$S.Table.SelectedItem;if($null-ne$Row.Receipt-and$null-ne(OrderedCandidateReceiptScore $S $Row.Receipt ([DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds()) (OrderedCandidateViewMetric $S $S.View))-and@((ExternalComparisonValue $Row.Choice 'proposed_path')|Where-Object{$null-ne$_}).Count-ge2){$S.Save.IsEnabled=-not(OrderedCandidateAppendScope $S)-and($null -eq $draft -or (OrderedCandidateViewMetric $S $S.View) -ne 'routed-candidate-response' -or $finalChoice)}}
}
function StartOrderedCandidateRequest($S,[string]$Phase,[string]$Path,$Body=$null){
 if($S.Closed-or$null-ne$S.Task){return};$S.Phase=$Phase
 $initial=$Phase -ceq 'catalog' -and [bool](ExternalComparisonValue $S 'InitialCatalog')
 $S.InitialCatalogRequest=$null;$S.ConnectedSSSave=$null
 if($initial){$S.InitialCatalog=$false}
 $Timeout=if($Phase-ceq'run'){180000}elseif($Phase-ceq'save'){25000}else{20000}
 try{
 if($initial -and ([bool](ExternalComparisonValue $S 'SavedPath') -or [bool](ExternalComparisonValue $S 'SavedPrefix') -or
    $null -ne $S.Draft -or $null -ne $S.View -or $null -ne $S.Receipt -or $S.RequestID -cne '' -or $null -ne $Body -or
    $Path -cne '/api/multihop/prefix-candidates/catalog?prefix_position=initial&server_response=true')){
  throw 'Initial candidate discovery requires the original connected dialog.'
 }
 $ssSave=$Phase -ceq 'save' -and (TestOrderedCandidateConnectedPairedSSSource $S $S.View $S.Position)
 if($ssSave -and ($Path -cne '/api/multihop/prefix-candidates/save-profile' -or -not(OrderedCandidateReady $S) -or
    -not(TestOrderedCandidateConnectedPairedSSSaveBody $S $Body))){throw 'The connected Shadowsocks save changed its measured choice.'}
 $Verb=if($null-eq$Body){[System.Net.Http.HttpMethod]::Get}else{[System.Net.Http.HttpMethod]::Post};$S.Request=[System.Net.Http.HttpRequestMessage]::new($Verb,([string]$BaseUrl).TrimEnd('/')+$Path);Set-RouterVPNControllerRequestTimeout $S.Request $Timeout
 if($initial){$S.InitialCatalogRequest=$S.Request}
 if($null-ne$Body){$requestBody=$Body|ConvertTo-Json -Depth 12 -Compress;$S.Request.Content=[System.Net.Http.StringContent]::new($requestBody,[System.Text.Encoding]::UTF8,'application/json')}
 if($ssSave){$S.ConnectedSSSave=@{Request=$S.Request;View=$S.View;Body=$requestBody}}
 $S.Cts=[System.Threading.CancellationTokenSource]::new();$S.Cts.CancelAfter($Timeout);$S.Task=$S.Client.SendAsync($S.Request,$S.Cts.Token)
 }catch{$S.Status.Text=$_.Exception.Message;if($Phase-ceq'run'){$S.PendingDrain=$true};$S.Task=$null}
 SetOrderedCandidateControls $S
}
function ReceiveOrderedCandidates($S,$Value,[string]$Phase){
 $initial=ExternalComparisonValue $S 'InitialCatalogRequest'
 if($null -ne $initial){
  if($Phase -cne 'catalog' -or -not[object]::ReferenceEquals($initial,$S.Request) -or $null -eq $S.Task -or
     [bool](ExternalComparisonValue $S 'SavedPath') -or [bool](ExternalComparisonValue $S 'SavedPrefix') -or
     $null -ne $S.Draft -or $null -ne $S.View -or $null -ne $S.Receipt -or $S.RequestID -cne ''){
   throw 'Initial candidate response changed its original connected request.'
  }
  $position=ExternalComparisonValue $Value 'prefix_position'
  if(($position -isnot [int] -and $position -isnot [long]) -or $position -lt 0 -or $position -ge 95 -or
     ($position -ne 0 -and -not(TestOrderedCandidateConnectedStreamPacketFinal $Value ([int]$position)) -and
      -not(TestOrderedCandidateConnectedPairedHysteriaFinal $Value ([int]$position)) -and
      -not(TestOrderedCandidateConnectedPairedSSCatalog $S $Value ([int]$position)))){
   throw 'Initial candidate discovery changed its captured prefix.'
  }
  $S.Position=[int]$position
 }
 $connectedSS=$Phase -cne 'catalog' -and (TestOrderedCandidateConnectedPairedSSSource $S $S.View $S.Position)
 if($connectedSS -and -not(TestOrderedCandidateConnectedPairedSSEnvelope $Value)){throw 'The connected Shadowsocks response changed its Local purpose.'}
 $priorMode=ExternalComparisonValue (ExternalComparisonValue $S 'View') 'candidate_mode'
 $modeFields=if($Value -is [Collections.IDictionary]){$Value.Keys}else{$Value.PSObject.Properties.Name}
 $packetMode=if($Phase -ceq 'catalog'){
  (ExternalComparisonValue $Value 'candidate_mode') -cin @('wg','awg2-fast','awg2-strong') -and 'original_final' -cnotin $modeFields
 }else{
  $priorMode -cin @('wg','awg2-fast','awg2-strong') -and $null -eq (ExternalComparisonValue (ExternalComparisonValue $S 'View') 'original_final')
 }
 $appendMode=(OrderedCandidateAppendScope $S)
 $preparedMode=($packetMode -or $appendMode) -and ([bool](ExternalComparisonValue $S 'SavedPath') -or $null -ne (ExternalComparisonValue $S 'Draft'))
  if($preparedMode){
   if($Phase -ceq 'catalog'){
    if(-not(TestOrderedCandidatePreparedCatalog $S $Value)){throw 'The temporary candidate catalog changed its captured source.'}
   }else{
    if(-not(TestOrderedCandidatePreparedEnvelope $S $Value) -or -not(TestOrderedCandidatePreparedEnvelope $S $S.View) -or
       $Value.candidate_mode -cne $priorMode -or $Value.view_token -cne $S.View.view_token -or $Value.request_id -cne $S.RequestID -or
       $Value.response_source_nodes.Count -ne $S.View.response_source_nodes.Count){throw 'The temporary candidate response belongs to another captured source.'}
    foreach($field in @('started','admission_cancelled','running','drained','cancelled','native_down','accepted','reviewing','cleanup_pending','active_path_changed')){if((ExternalComparisonValue $Value $field) -isnot [bool]){throw 'The temporary candidate lost its native lifecycle proof.'}}
    if($Value.started -eq $Value.admission_cancelled){throw 'The temporary candidate changed its admission state.'}
   if($Phase -ceq 'cancel'){
    if($Value.results -isnot [array] -or $Value.results.Count -ne 0 -or (ExternalComparisonValue $Value 'saved_profile_id') -isnot [string] -or $Value.saved_profile_id -cne '' -or
       $Value.native_down -ne $Value.started -or ($Value.admission_cancelled -and [bool](ExternalComparisonValue $S 'SavedAdmitted'))){throw 'Original temporary candidate cleanup remains pending.'}
    foreach($field in @('ok','cancelled','drained')){$flag=ExternalComparisonValue $Value $field;if($flag -isnot [bool] -or -not $flag){throw 'Original temporary candidate cleanup was not confirmed.'}}
    foreach($field in @('running','accepted','reviewing','cleanup_pending','active_path_changed')){if($Value.$field){throw 'Temporary candidate work or review remains active.'}}
   }elseif($Value.admission_cancelled){throw 'An unstarted candidate response cannot complete admitted work.'}
     if((OrderedCandidateAppendScope $S)){
      foreach($field in @('purpose','source_sha256','config_sha256','draft_revision','device_revision','device_source_sha256','device_mtu_revision','append_position')){
       if((ExternalComparisonValue $Value $field)-cne(ExternalComparisonValue $S.View $field)){throw 'The append response changed its original prefix or independent device source.'}
      }
       if((OrderedCandidateScope $S)-ceq'draft-prefix-append-execution'){foreach($field in @('execution_source_sha256','requested_execution')){if((ExternalComparisonValue $Value $field)-cne(ExternalComparisonValue $S.View $field)){throw 'The append execution response changed its original source or explicit choice.'}}}
      if($Phase-ceq'save'-or[string](ExternalComparisonValue $Value 'saved_profile_id')){throw 'An incomplete prefix cannot save a connection profile.'}
     }
    for($i=0;$i -lt $Value.response_source_nodes.Count;$i++){foreach($key in @('id','mode','kind')){if($Value.response_source_nodes[$i].$key -cne $S.View.response_source_nodes[$i].$key){throw 'The temporary candidate changed an original member.'}}}
    if($Phase -cin @('save','choose') -or [string](ExternalComparisonValue $Value 'saved_profile_id')){
     $choices=@($S.View.candidates | Where-Object {$_.id -ceq $S.ChoiceID})
     if($choices.Count -ne 1 -or $Value.candidate_id -cne $S.ChoiceID -or
        -not(TestOrderedCandidatePreparedPath $S $S.View $choices[0] (ExternalComparisonValue $Value 'proposed_path'))){throw 'The temporary candidate changed the measured replacement or retained suffix.'}
     if($Phase -ceq 'choose'){
      if((-not$appendMode -and $Value.candidate_mode -ceq 'hysteria2') -or $null -eq (ExternalComparisonValue $S 'Draft') -or (ExternalComparisonValue $Value 'draft_action') -cne $(if((OrderedCandidateAppendScope $S)){'append-measured-hop'}else{'replace-measured-hop'})){throw 'The draft update is not the measured replacement.'}
     }elseif($Value.proposal_action -cne $choices[0].proposal_action){throw 'The saved replacement changed its original profile action.'}
    }
   }
  }
 if($packetMode -and -not $preparedMode){
  if([bool](ExternalComparisonValue $S 'SavedPath') -or $null -ne (ExternalComparisonValue $S 'Draft')){throw 'Intermediate packet responses require the original connected route.'}
  if($Phase -ceq 'catalog'){
   if(-not(TestOrderedCandidatePacketCatalog $Value $S.Position)){throw 'The packet catalog changed its original successor or complete route.'}
  }else{
   if($Value.candidate_mode -cne $priorMode -or -not(TestOrderedCandidatePacketEnvelope $Value $S.Position) -or -not(TestOrderedCandidatePacketEnvelope $S.View $S.Position) -or
      $Value.view_token -cne $S.View.view_token -or $Value.request_id -cne $S.RequestID -or $Value.response_source_nodes.Count -ne $S.View.response_source_nodes.Count){throw 'The packet candidate response belongs to another captured path.'}
   for($i=0;$i -lt $Value.response_source_nodes.Count;$i++){foreach($key in @('id','mode','kind')){if($Value.response_source_nodes[$i].$key -cne $S.View.response_source_nodes[$i].$key){throw 'The packet candidate changed an original member.'}}}
   if($Phase -ceq 'save' -or [string](ExternalComparisonValue $Value 'saved_profile_id')){
    $choices=@($S.View.candidates | Where-Object {$_.id -ceq $S.ChoiceID})
    if($choices.Count -ne 1 -or $Value.candidate_id -cne $S.ChoiceID -or $Value.proposal_action -cne 'save-intermediate-profile' -or
       $Value.active_path_changed -isnot [bool] -or $Value.active_path_changed -or -not(TestOrderedCandidatePacketPath $S.View $choices[0] (ExternalComparisonValue $Value 'proposed_path') $S.Position)){throw 'The saved packet candidate changed the retained suffix or protocol.'}
   }elseif($Phase -ceq 'cancel'){
    $started=ExternalComparisonValue $Value 'started';$before=ExternalComparisonValue $Value 'admission_cancelled'
    if($started -isnot [bool] -or $before -isnot [bool] -or $started -eq $before -or ($before -and (ExternalComparisonValue $S 'SavedAdmitted')) -or $Value.results -isnot [array] -or $Value.results.Count -ne 0 -or ($null -ne (ExternalComparisonValue $Value 'saved_profile_id') -and (ExternalComparisonValue $Value 'saved_profile_id') -cne '')){throw 'The packet candidate cancellation is still pending.'}
    foreach($field in @('ok','cancelled','drained')){$flag=ExternalComparisonValue $Value $field;if($flag -isnot [bool] -or -not $flag){throw 'Packet candidate cleanup was not confirmed.'}}
    foreach($field in @('running','accepted','reviewing','cleanup_pending','active_path_changed')){$flag=ExternalComparisonValue $Value $field;if($flag -isnot [bool] -or $flag){throw 'Packet candidate work or review remains active.'}}
   }elseif($Phase -cin @('run','poll')){$S.SavedAdmitted=$true}

  }
 }
 if(-not $packetMode -and -not $preparedMode -and ('candidate_mode' -cin $modeFields -or 'original_final' -cin $modeFields -or ($Phase -cne 'catalog' -and $null -ne $priorMode))){
  if([bool](ExternalComparisonValue $S 'SavedPath')){
   if(-not(OrderedCandidateSavedEnvelope $S $Value ($Phase -ceq 'catalog'))){throw 'Paired final responses changed their original Local measurement purpose.'}
  }elseif('scope' -cin $modeFields -or 'origin' -cin $modeFields -or $null -ne (ExternalComparisonValue $S 'Draft')){throw 'Paired final responses changed their original connected Local purpose.'}
  if($Phase -ceq 'catalog'){
   if(-not(TestOrderedCandidatePairedFinalCatalog $Value $S.Position (-not [bool](ExternalComparisonValue $S 'SavedPath') -and $null -eq (ExternalComparisonValue $S 'Draft'))) -or -not(TestOrderedCandidatePairedFinalDraft $S $Value)){throw 'The paired final catalog changed its original packet prefix or final mode.'}
  }else{
   if(-not(TestOrderedCandidatePairedFinalEnvelope $Value $S.Position $S.View) -or $Value.candidate_mode -cne $priorMode -or
      $Value.original_final.id -cne $S.View.original_final.id -or
      $Value.view_token -cne $S.View.view_token -or $Value.request_id -cne $S.RequestID){throw 'The paired final response belongs to another captured path.'}
   if($Phase -ceq 'save' -or [string](ExternalComparisonValue $Value 'saved_profile_id')){
    $choices=@($S.View.candidates | Where-Object {$_.id -ceq $S.ChoiceID})
    if($choices.Count -ne 1 -or $Value.candidate_id -cne $S.ChoiceID -or $Value.proposal_action -cne 'save-final-profile' -or
       $Value.active_path_changed -isnot [bool] -or $Value.active_path_changed -or
       -not(TestOrderedCandidatePairedFinalPath $S.View $choices[0] (ExternalComparisonValue $Value 'proposed_path') $S.Position (-not [bool](ExternalComparisonValue $S 'SavedPath') -and $null -eq (ExternalComparisonValue $S 'Draft')))){throw 'The saved final changed the measured prefix or candidate mode.'}
   }
  }
 }
 $source=ExternalComparisonValue $Value 'response_source_nodes'
 $expected=ExternalComparisonValue (ExternalComparisonValue $S 'View') 'response_source_nodes'
 if($packetMode -or $preparedMode){$source=$null;$expected=$null}
 $fields=if($Value -is [Collections.IDictionary]){$Value.Keys}else{$Value.PSObject.Properties.Name}
 $owners=ExternalComparisonValue $Value 'response_executions'
 $prior=ExternalComparisonValue $S 'View';$originalOwners=ExternalComparisonValue $prior 'response_executions'
 $publicMetric='routed-public-candidate-response'
 $reported=ExternalComparisonValue $Value 'measurement'
 $publicJob=$Phase -cne 'catalog' -and (ExternalComparisonValue $prior 'measurement') -ceq $publicMetric
 if(-not$appendMode-and($reported -ceq $publicMetric -or $publicJob)){
  $selectedPublic=$null -ne $owners -or $null -ne $originalOwners
  if($selectedPublic){
   if(-not(TestOrderedCandidatePublicSource $S $Value)){throw 'The selected public candidate lost its original source or execution owner.'}
   if($publicJob -and ($Value.view_token -cne $prior.view_token -or $Value.request_id -cne $S.RequestID -or $reported -cne $publicMetric)){throw 'The selected public response belongs to another request.'}
   if((ExternalComparisonValue $Value 'selected_execution') -cin @('local','server')){
    $limit=if($Value.selected_execution -ceq 'server'){2500.0}else{60000.0}
    foreach($row in @(ExternalComparisonValue $Value 'results')){foreach($result in @(ExternalComparisonValue $row 'results')){
     $benchmark=ExternalComparisonValue $result 'benchmark';if($null -eq $benchmark){continue}
     $distribution=ExternalComparisonValue $benchmark 'distribution'
     $maximum=OrderedCandidateNumber $distribution 'max_ms';$jitter=OrderedCandidateNumber $distribution 'jitter_ms'
     if([double]::IsNaN($maximum) -or $maximum -le 0 -or $maximum -gt $limit -or [double]::IsNaN($jitter) -or $jitter -lt 0 -or $jitter -gt $limit){throw 'The public response timings exceed their selected execution limit.'}
    }}
   }
  }else{
   foreach($field in @('selected_execution','selection_epoch','required_selected_execution','response_executions','response_source_nodes')){
    if($field -cin $fields){throw 'A Local public candidate response cannot acquire another execution owner.'}
   }
   if('requested_execution' -cin $fields -and (ExternalComparisonValue $Value 'requested_execution') -cne 'local'){throw 'The public candidate response changed its Local execution.'}
  }
  if('external_final' -cin $fields -and ($Value.external_final -isnot [bool] -or -not $Value.external_final)){throw 'The public candidate response changed its original exit role.'}
  if($publicJob -and 'public_response_source_nodes' -cin $fields){
   if(-not (TestOrderedCandidatePublicSource $S $Value) -or $Value.public_response_source_nodes.Count -ne $prior.public_response_source_nodes.Count){throw 'The public candidate response changed the original path.'}
   for($i=0;$i -lt $prior.public_response_source_nodes.Count;$i++){
    foreach($key in @('id','mode','kind')){if($Value.public_response_source_nodes[$i].$key -cne $prior.public_response_source_nodes[$i].$key){throw 'The public candidate response changed an original member.'}}
   }
  }
  if($publicJob -and $selectedPublic -and $null -eq $S.Draft){
   if($Phase -ceq 'cancel'){
    $started=ExternalComparisonValue $Value 'started';$beforeStart=ExternalComparisonValue $Value 'admission_cancelled'
    $saved=ExternalComparisonValue $Value 'saved_profile_id'
    if($started -isnot [bool] -or $beforeStart -isnot [bool] -or $started -eq $beforeStart -or
       ($beforeStart -and (ExternalComparisonValue $S 'SavedAdmitted')) -or $Value.results -isnot [array] -or $Value.results.Count -ne 0 -or
       ($null -ne $saved -and ($saved -isnot [string] -or $saved -cne ''))){throw 'The original public candidate cancellation is still pending.'}
    foreach($field in @('ok','cancelled','drained')){$flag=ExternalComparisonValue $Value $field;if($flag -isnot [bool] -or -not $flag){throw 'Public candidate cleanup was not confirmed.'}}
    foreach($field in @('running','accepted','reviewing','cleanup_pending','active_path_changed')){$flag=ExternalComparisonValue $Value $field;if($flag -isnot [bool] -or $flag){throw 'Public candidate work or review remains active.'}}
   }
  }
 }elseif('public_response_source_nodes' -cin $fields){throw 'The public exit source has a different candidate measurement.'}
 if('response_executions' -cin $fields -and -not(TestOrderedCandidateLocalResponse $S $Value)){throw 'The authenticated response owner is invalid.'}
 if($Phase -cne 'catalog' -and ($null -ne $owners -or $null -ne $originalOwners)){
  if($null -eq $owners -or $null -eq $originalOwners -or ($owners -join ',') -cne ($originalOwners -join ',') -or
    (ExternalComparisonValue $Value 'requested_execution') -cne (ExternalComparisonValue $prior 'requested_execution') -or
    ($null -eq $S.Draft -and ((ExternalComparisonValue $Value 'selected_execution') -cne (ExternalComparisonValue $prior 'selected_execution') -or
     (ExternalComparisonValue $Value 'selection_epoch') -ne (ExternalComparisonValue $prior 'selection_epoch')))){throw 'The authenticated response owner changed.'}
 }
 if($publicJob -and $null -ne $owners -and $null -eq $S.Draft -and $Phase -cin @('run','poll')){
  foreach($field in @('started','running','accepted','reviewing')){$flag=ExternalComparisonValue $Value $field;if($flag -is [bool] -and $flag){$S.SavedAdmitted=$true}}
 }
 if($Phase -eq 'catalog' -and $null -ne $source){
  $prefix=@($Value.prefixes|Where-Object {(OrderedCandidateNumber $_ 'position') -eq $S.Position})
  if(-not(TestOrderedCandidateLocalResponse $S $Value) -or $Value.measurement -cne 'routed-candidate-response' -or $prefix.Count -ne 1 -or
     $prefix[0].id -cne $Value.response_source_nodes[$S.Position].id -or $prefix[0].mode -cne $Value.response_source_nodes[$S.Position].mode){throw 'The private response differs from its captured prefix.'}
  foreach($choice in $Value.candidates){
   $fields=if($choice -is [Collections.IDictionary]){$choice.Keys}else{$choice.PSObject.Properties.Name}
   if('proposed_path' -cin $fields -or 'proposal_action' -cin $fields){
    if(-not (TestOrderedCandidateResponseProposal $Value.response_source_nodes $choice $S.Position)){throw 'The measured proposal changed an original source.'}
   }elseif(-not (TestOrderedCandidateDraftInsertion $S $choice (ExternalComparisonValue $choice 'draft_path') $Value)){throw 'The measured candidate has no complete path.'}
  }
 }elseif(-not $packetMode -and $Phase -ceq 'catalog' -and -not (ExternalComparisonValue $S 'SavedPath') -and $null -eq (ExternalComparisonValue $S 'Draft') -and
          (ExternalComparisonValue $Value 'measurement') -ceq 'routed-candidate-response' -and
          ((ExternalComparisonValue $Value 'requested_execution') -ceq 'auto' -or (ExternalComparisonValue $Value 'required_selected_execution') -ceq 'local')){
  if(-not (TestOrderedCandidateLegacyConnectedResponse $S $Value)){throw 'The original route is missing from this candidate catalog.'}
 }elseif($Phase -ne 'catalog' -and ($null -ne $source -or $null -ne $expected)){
  if($null -eq $expected -or -not(TestOrderedCandidateResponseSource $S $Value $expected) -or
    $Value.view_token -cne $S.View.view_token){throw 'The private response source changed.'}
  if($null -eq $S.Draft -and (-not(TestOrderedCandidateLocalResponse $S $Value) -or $Value.selection_epoch -ne $S.View.selection_epoch)){throw 'The selected route changed.'}
  if($null -eq $S.Draft){
   if((ExternalComparisonValue $Value 'request_id') -cne $S.RequestID){throw 'The private response belongs to another request.'}
   if($Phase -ceq 'cancel'){
    $started=ExternalComparisonValue $Value 'started';$beforeStart=ExternalComparisonValue $Value 'admission_cancelled'
    $saved=ExternalComparisonValue $Value 'saved_profile_id'
    if($started -isnot [bool] -or $beforeStart -isnot [bool] -or $started -eq $beforeStart -or
       ($beforeStart -and (ExternalComparisonValue $S 'SavedAdmitted')) -or $Value.measurement -cne 'routed-candidate-response' -or
       (OrderedCandidateNumber $Value 'prefix_position') -ne $S.Position -or
       $Value.results -isnot [array] -or $Value.results.Count -ne 0 -or ($null -ne $saved -and ($saved -isnot [string] -or $saved -cne ''))){
      throw 'The original candidate cancellation is still pending.'
    }
    foreach($field in @('ok','cancelled','drained')){$flag=ExternalComparisonValue $Value $field;if($flag -isnot [bool] -or -not $flag){throw 'Candidate cleanup was not confirmed.'}}
    foreach($field in @('running','accepted','reviewing','cleanup_pending','active_path_changed')){$flag=ExternalComparisonValue $Value $field;if($flag -isnot [bool] -or $flag){throw 'Candidate work or review remains active.'}}
   }elseif($Phase -cin @('run','poll') -and $Value.measurement -ceq 'routed-candidate-response' -and (OrderedCandidateNumber $Value 'prefix_position') -eq $S.Position){
    $S.SavedAdmitted=$true
   }
  }
  if($Phase -ceq 'save' -and $null -eq $S.Draft){
   $receipt=@{id=$S.ChoiceID;kind='router-vpn';proposal_action=$Value.proposal_action;proposed_path=(ExternalComparisonValue $Value 'proposed_path')}
   if($Value.request_id -cne $S.RequestID -or $Value.candidate_id -cne $S.ChoiceID -or $Value.active_path_changed -isnot [bool] -or
      $Value.active_path_changed -or -not(TestOrderedCandidateResponseProposal $expected $receipt $S.Position)){throw 'The saved profile differs from the measured final.'}
  }
 }
 $SavedPath=[bool](ExternalComparisonValue $S 'SavedPath')
 $recoveredSave=$SavedPath -and [string](ExternalComparisonValue $Value 'saved_profile_id')
 if($publicJob -and ($Phase -ceq 'save' -or $recoveredSave)){
  $choices=@($prior.candidates | Where-Object {$_.id -ceq $S.ChoiceID})
  if($Value.request_id -cne $S.RequestID -or $Value.view_token -cne $prior.view_token -or
     (OrderedCandidateNumber $Value 'prefix_position') -ne $S.Position -or $Value.measurement -cne $prior.measurement -or
     $Value.candidate_id -cne $S.ChoiceID -or $Value.proposal_action -cne 'save-intermediate-profile' -or
     $choices.Count -ne 1 -or -not (TestOrderedCandidatePublicPath $S $prior $choices[0] (ExternalComparisonValue $Value 'proposed_path'))){throw 'The saved public candidate profile changed its original route.'}
 }
 if($Phase-ceq'catalog'){
  $metric=OrderedCandidateViewMetric $S $Value
  if(-not $metric -or (OrderedCandidateNumber $Value 'samples') -ne 50){throw 'The catalog does not identify an eligible original measurement prefix.'}
  if(-not$appendMode-and$metric -ceq 'routed-public-candidate-response'){
   foreach($choice in $Value.candidates){
    $choiceKeys=if($choice -is [Collections.IDictionary]){$choice.Keys}else{$choice.PSObject.Properties.Name}
    $path=ExternalComparisonValue $choice 'proposed_path'
    if($null -ne $path){
     if((ExternalComparisonValue $choice 'proposal_action') -cne 'save-intermediate-profile' -or -not (TestOrderedCandidatePublicPath $S $Value $choice $path)){throw 'The public candidate proposal changed the retained suffix or public exit.'}
    }elseif('proposal_action' -cin $choiceKeys -or -not (ExternalComparisonValue $choice 'save_reason')){throw 'The public candidate has no complete proposal or reason.'}
    if($null -ne (ExternalComparisonValue $choice 'draft_path') -and -not (TestOrderedCandidateDraftInsertion $S $choice $choice.draft_path $Value)){throw 'The public candidate draft insertion changed its original source.'}
   }
  }
  if($metric -ceq 'routed-candidate-response' -and @($Value.candidates | Where-Object {[string](ExternalComparisonValue $_ 'kind') -cne 'router-vpn'}).Count){throw 'A private response requires an eligible paired candidate.'}
  if($SavedPath-and-not(OrderedCandidateSavedEnvelope $S $Value $true)){throw 'The catalog belongs to another saved-path purpose or prefix.'}
  if(-not(ExternalComparisonToken ([string]$Value.view_token) 64)-or[int]$Value.prefix_position-ne$S.Position-or[long]$Value.expires_at-le[DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds()){throw 'The saved catalog is expired or belongs to another prefix.'}
  $S.View=$Value;$S.SaveFinalProfile=$false;$S.SelectedWinner='';$S.SelectedEpoch=0;$S.Receipt=$null;$S.Rows=@();foreach($C in @($Value.candidates)){$S.Rows+= [pscustomobject]@{Name=[string]$C.name;ID=[string]$C.id;Timing='Not tested';Choice=$C;Receipt=$null}}
  $S.Table.ItemsSource=$S.Rows;$S.Prefix.ItemsSource=@($Value.prefixes|ForEach-Object{[pscustomobject]@{position=[int]$_.position;display=('After node '+([int]$_.position+1)+' · '+[string]$_.name+' · '+[string]$_.mode)}});$S.Prefix.SelectedValue=$S.Position
  if($null-ne(ExternalComparisonValue $S 'Draft')){
   foreach($row in $S.Rows){if($null -ne (ExternalComparisonValue $Value 'candidate_mode') -or $metric -ceq 'routed-public-candidate-response' -or @((ExternalComparisonValue $row.Choice 'proposed_path')|Where-Object{$null-ne$_}).Count-ge3 -or (TestOrderedCandidateDraftInsertion $S $row.Choice (ExternalComparisonValue $row.Choice 'draft_path'))){[void]$S.Table.SelectedItems.Add($row)}}
   $S.AutoRun=$S.Table.SelectedItems.Count-gt0
  }
  $S.SavedProfileID='';$S.Status.Text=if($appendMode-and$metric-ceq'routed-public-candidate-response'){'Measure 50 verified public HTTPS responses through this incomplete prefix. Choose appends only after the temporary path fully stops.'}elseif($preparedMode){'Measure 50 authenticated responses through the selected prefix. The original route must close before using a measured replacement or saving a future profile.'}elseif((OrderedCandidateScope $S)-ceq'draft-complete-selected'){'Test the complete draft temporarily. Choose a measured hop after the route closes.'}elseif([bool](ExternalComparisonValue $S 'SavedPrefix')){'Test only the selected saved prefix. It must return to Disconnected before future-profile choices appear.'}elseif($SavedPath){'Test the complete saved Local path temporarily. It must return to Disconnected before future-profile choices appear.'}elseif($packetMode){'Measure 50 authenticated responses through a candidate tunnel. Save replaces this intermediate node and retains the complete prefix and suffix.'}elseif($null -ne (ExternalComparisonValue $Value 'original_final')){'Measure 50 authenticated responses through the captured Local prefix. Save replaces only the final node in a separate profile for the next connection.'}elseif($metric -ceq 'routed-candidate-response'){'Measure 50 authenticated private-agent responses through the captured prefix and each eligible paired candidate.'}elseif($metric -ceq 'routed-public-candidate-response'){'Measure 50 HTTPS responses after TLS through each candidate and verify its expected public exit IP.'}else{'Select candidates, then test 50 TCP handshakes through this connected prefix.'};return
 }
 if($SavedPath){
  if(-not(OrderedCandidateSavedEnvelope $S $Value)){throw 'The response changed its original saved-path purpose or prefix.'}
  if([string](ExternalComparisonValue $Value 'request_id')-cne$S.RequestID-or[string](ExternalComparisonValue $Value 'view_token')-cne[string]$S.View.view_token){throw 'Saved-path response belongs to another captured test.'}
  if((OrderedCandidateScope $S)-ceq'draft-complete-selected'-and(ExternalComparisonValue $Value 'selected_execution')){$S.SelectedWinner=[string]$Value.selected_execution;$S.SelectedEpoch=$Value.selection_epoch}
  if((OrderedCandidateBeforeStart $Value)-and[bool](ExternalComparisonValue $S 'SavedAdmitted')){throw 'A previously admitted test still requires its original native shutdown.'}
  if([bool](ExternalComparisonValue $Value 'running')-or[bool](ExternalComparisonValue $Value 'started')-or[bool](ExternalComparisonValue $Value 'native_down')-or[bool](ExternalComparisonValue $Value 'reviewing')){$S.SavedAdmitted=$true}
  $draft=ExternalComparisonValue $S 'Draft'
  if($Phase -ceq 'choose'){
   $draftAction=if((OrderedCandidateAppendScope $S)){'append-measured-hop'}elseif($preparedMode){'replace-measured-hop'}else{'insert-measured-hop'}
   $matches=@($S.View.candidates | Where-Object {$_.id -ceq $S.ChoiceID})
   $ownerMatches=if($null -ne (ExternalComparisonValue $S.View 'response_executions')){
    $S.SelectedWinner -ceq (ExternalComparisonValue $Value 'selected_execution') -and $S.SelectedEpoch -gt 0
   }else{$null -eq $draft -or $draft.execution -cne 'auto' -or ($S.SelectedWinner -ceq 'local' -and $S.SelectedEpoch -gt 0)}
   if($null -eq $draft -or $S.CancelWanted -or $S.CloseWanted -or $matches.Count -ne 1 -or
      (ExternalComparisonValue $Value 'candidate_id') -cne $S.ChoiceID -or (ExternalComparisonValue $Value 'draft_action') -cne $draftAction -or
      (ExternalComparisonValue $Value 'saved_profile_id') -cne '' -or
      -not (TestOrderedCandidateDraftInsertion $S $matches[0] (ExternalComparisonValue $matches[0] 'draft_path')) -or
      -not (TestOrderedCandidateDraftInsertion $S $matches[0] (ExternalComparisonValue $Value 'proposed_path')) -or
      -not $ownerMatches){throw 'The chosen path differs from the measured draft update.'}
    if((OrderedCandidateScope $S)-ceq'draft-prefix-append-execution'){$retained=@($S.Rows|Where-Object{$_.ID-ceq$S.ChoiceID});if($retained.Count-ne1-or$null-eq(OrderedCandidateReceiptScore $S $retained[0].Receipt ([DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds()) (OrderedCandidateViewMetric $S $S.View))){throw 'The original per-candidate execution receipt expired or changed before Choose.'}}
   foreach($field in @('chosen','drained','native_down')){
    $flag=ExternalComparisonValue $Value $field
    if($flag -isnot [bool] -or -not $flag){throw 'The measured draft choice did not finish cleanup.'}
   }
   foreach($field in @('accepted','running','reviewing','cleanup_pending','cancelled')){
    $flag=ExternalComparisonValue $Value $field
    if($flag -isnot [bool] -or $flag){throw 'The measured draft choice is still in use.'}
   }
   $saved=ExternalComparisonValue $Value 'saved'
   if($null -ne (ExternalComparisonValue $Value 'profile_id') -or ($null -ne $saved -and ($saved -isnot [bool] -or $saved))){throw 'The draft choice reported a profile write.'}
   $S.PendingDrain=$false;$S.Receipt=$null;$S.Dialog.Tag=$Value;$S.CloseWanted=$true;return
  }
  if($null -ne $draft -and [string](ExternalComparisonValue $Value 'saved_profile_id')){
   $savedAction=ExternalComparisonValue $Value 'proposal_action'
   $chosenSource=@($S.View.candidates | Where-Object {$_.id -ceq $S.ChoiceID})
   if($chosenSource.Count -ne 1 -or $chosenSource[0].proposal_action -cne $savedAction){throw 'The saved profile action changed.'}
   if($preparedMode -or $savedAction -ceq 'save-intermediate-profile' -or $null -ne $expected){
    $receipt=@{id=$S.ChoiceID;kind=$chosenSource[0].kind;proposal_action=$savedAction;proposed_path=(ExternalComparisonValue $Value 'proposed_path')}
    if(-not (OrderedCandidateFinalProfileChoice $S $chosenSource[0]) -or -not (OrderedCandidateFinalProfileChoice $S $receipt)){throw 'The saved profile changed the measured intermediate or original suffix.'}
   }
   if(-not [bool](ExternalComparisonValue $S 'SaveFinalProfile') -or $savedAction -cnotin @('save-final-profile','save-intermediate-profile') -or
      (ExternalComparisonValue $Value 'candidate_id') -cne $S.ChoiceID -or [bool](ExternalComparisonValue $Value 'chosen')){throw 'The saved profile differs from the captured final choice.'}
  }elseif($Phase -ceq 'save' -and [bool](ExternalComparisonValue $S 'SaveFinalProfile')){throw 'The new named profile was not confirmed.'}
  if($Phase-ceq'save'-and$null-ne$draft-and-not[bool](ExternalComparisonValue $S 'SaveFinalProfile')){
   if($S.CancelWanted-or$S.CloseWanted-or$Value.chosen-ne$true-or$Value.drained-ne$true-or$Value.native_down-ne$true-or$Value.accepted-ne$false-or[string]$Value.saved_profile_id-or[string]$Value.candidate_id-cne$S.ChoiceID){throw 'The original choice did not finish cleanup.'}
   $S.PendingDrain=$false;$S.Receipt=$null;$S.Dialog.Tag=$Value;$S.CloseWanted=$true;return
  }
  $SavedID=[string](ExternalComparisonValue $Value 'saved_profile_id')
  if($SavedID){
   if($SavedID.Length-gt160-or([string](ExternalComparisonValue $S 'SavedProfileID')-and[string](ExternalComparisonValue $S 'SavedProfileID')-cne$SavedID)){throw 'Saved-profile response changed its original write.'}
   $Down=[bool](ExternalComparisonValue $Value 'native_down');$Changed=[bool](ExternalComparisonValue $Value 'active_path_changed')
   $S.SavedProfileID=$SavedID;$S.PendingDrain=-not([bool](ExternalComparisonValue $Value 'drained')-and$Down-and-not$Changed);$S.CancelWanted=$S.PendingDrain;$S.Receipt=$null;$S.Rows=@();$S.Table.ItemsSource=$S.Rows
   $Name=[string](ExternalComparisonValue $Value 'profile_name');if(-not$Name){$Name=$SavedID}
   $S.Status.Text='Saved '+$Name+' for a future connection. '+$(if($S.PendingDrain){'Original cleanup is not confirmed; Cancel will retry.'}else{'The temporary path is disconnected. Use Profiles to load it.'})
   if($Changed){$S.Status.Text+=' The controller reported an unexpected active-path change.'}
   $Failure=[string](ExternalComparisonValue $Value 'failure');if($Failure){$S.Status.Text+=' The comparison was invalidated: '+$Failure};return
  }
 }
 if($Phase-ceq'cancel'){if([string]$Value.request_id-cne$S.RequestID-or-not[bool]$Value.drained-or($SavedPath-and((-not[bool](ExternalComparisonValue $Value 'native_down')-and-not(OrderedCandidateBeforeStart $Value))-or[bool](ExternalComparisonValue $Value 'active_path_changed')))){throw 'Original candidate cleanup remains pending.'};$S.PendingDrain=$false;$S.Receipt=$null;$S.Status.Text=if($SavedPath-and(OrderedCandidateBeforeStart $Value)){'Cancelled before the temporary path started.'}else{'Cancelled; original native measurement drained.'};return}
 if($Phase-ceq'save'){if(($connectedSS -or $null -ne (ExternalComparisonValue $S 'ConnectedSSSave')) -and -not(TestOrderedCandidateConnectedPairedSSSave $S $Value)){throw 'The saved Shadowsocks profile changed the original named request or measured path.'};if($SavedPath-or-not[bool]$Value.ok-or[bool]$Value.active_path_changed){throw 'The complete next-connection profile write was not confirmed.'};$S.Receipt=$null;$S.Status.Text='Saved '+[string]$Value.profile_name+'. Disconnect before loading this complete profile. The active path is unchanged.';return}
 if($S.CancelWanted-or$S.CloseWanted){$S.PendingDrain=$true;$S.Receipt=$null;$S.Rows=@();$S.Table.ItemsSource=$S.Rows;$S.Status.Text='Waiting for cancellation of this exact completed request.';return}
 if([string]$Value.request_id-cne$S.RequestID-or[string]$Value.view_token-cne[string]$S.View.view_token-or[int]$Value.prefix_position-ne$S.Position){throw 'Candidate response belongs to another captured job.'}
 $metric=OrderedCandidateViewMetric $S $S.View
 if(-not $metric -or (ExternalComparisonValue $Value 'measurement') -cne $metric){throw 'Candidate result changed its original measurement method.'}
 $timing=if($metric -ceq 'routed-candidate-response'){'50/50 private responses'}elseif($metric -ceq 'routed-public-candidate-response'){'50/50 HTTPS exit responses'}else{'50/50 TCP'}
 $S.PendingDrain=-not[bool]$Value.drained;$S.Receipt=$Value;$Valid=@();$Now=[DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds()
 $executionIDs=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal);$executionRequests=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
 if(-not$SavedPath-or(OrderedCandidateReady $S)){foreach($R in @($Value.results)){$Score=OrderedCandidateReceiptScore $S $R $Now $metric;if($null-eq$Score){continue};if((OrderedCandidateScope $S)-ceq'draft-prefix-append-execution'-and(-not$executionIDs.Add([string]$R.candidate_id)-or-not$executionRequests.Add([string]$R.request_id))){throw 'The batch repeated a candidate execution receipt.'};$C=@($S.View.candidates|Where-Object{[string]$_.id-ceq[string]$R.candidate_id});if($C.Count-ne1 -or ($metric -ceq 'routed-candidate-response' -and [string](ExternalComparisonValue $C[0] 'kind') -cne 'router-vpn')){throw 'Candidate result is outside its eligible saved catalog.'};$Valid+=[pscustomobject]@{Name=[string]$C[0].name;ID=[string]$R.candidate_id;Timing=('{0:N2} ms · {1}'-f$Score,($timing+$(if((OrderedCandidateScope $S)-ceq'draft-prefix-append-execution'){' · '+[string]$R.winning_execution}else{''})));Score=$Score;Choice=$C[0];Receipt=$R}}}
 $SelectedID=if($null-ne$S.Table.SelectedItem){[string]$S.Table.SelectedItem.ID}else{''};$S.Rows=@($Valid|Sort-Object Score,ID);$S.Table.ItemsSource=$S.Rows
 if($SelectedID){$Original=@($S.Rows|Where-Object{[string]$_.ID-ceq$SelectedID});if($Original.Count-eq1){$S.Table.SelectedItem=$Original[0]}}
 if($SavedPath){
  $Cleanup=[bool](ExternalComparisonValue $Value 'cleanup_pending');if($Cleanup){$S.CancelWanted=$true}
  $S.Status.Text=if((OrderedCandidateReady $S)-and(OrderedCandidateScope $S)-ceq'draft-complete-selected'){'Selected execution: '+$S.SelectedWinner+'. Choose a measured hop for this draft.'}elseif((OrderedCandidateReady $S)-and(OrderedCandidateAppendScope $S)){'Disconnected. Choose one measured node for this draft; each candidate retains its own execution receipt.'}elseif(OrderedCandidateReady $S){'Disconnected. Results are sorted by 10% trimmed mean and expire 120 seconds after measurement. Select one to save an explicit future profile.'}elseif($Cleanup){'Original cleanup is pending; Cancel will retry before another operation.'}elseif($S.PendingDrain-and(OrderedCandidateScope $S)-ceq'draft-complete-selected'){'Testing the original draft. Waiting for its temporary route to close.'}elseif($S.PendingDrain){'Testing the original saved Local path. Waiting for native shutdown before showing choices.'}else{'No adoptable receipt. '+[string](ExternalComparisonValue $Value 'failure')}
 }else{$S.Status.Text=if($S.PendingDrain){'Native cleanup is pending. Retry Cancel before another operation.'}elseif([bool]$Value.accepted){'Complete '+$timing+' results, sorted by 10% trimmed mean. Each expires 120 seconds after measurement. Select one to preview an explicit next-connection profile.'}else{'No adoptable receipt. '+[string]$Value.failure}}
}
function TickOrderedCandidates($S){
 if($S.Closed){return}
 if($null-ne$S.Task-and$S.Task.IsCompleted){$Phase=$S.Phase;$Response=$null
  try{$Response=$S.Task.GetAwaiter().GetResult();$Text=$Response.Content.ReadAsStringAsync().GetAwaiter().GetResult();if(-not$Response.IsSuccessStatusCode){throw ('HTTP '+[int]$Response.StatusCode+' '+$Text)};$Value=$Text|ConvertFrom-Json;ReceiveOrderedCandidates $S $Value $Phase}catch{$S.Status.Text=$_.Exception.Message;if($Phase-ceq'run'-or$Phase-ceq'cancel'-or([bool](ExternalComparisonValue $S 'SavedPath')-and$Phase-in@('poll','save','choose'))){$S.PendingDrain=$true;$S.CancelWanted=$true};$S.Receipt=$null;if($Phase-ceq'run'-or$Phase-ceq'poll'){$S.Rows=@();$S.Table.ItemsSource=$S.Rows}}
  finally{if($null-ne$Response){$Response.Dispose()};if($null-ne$S.Request){$S.Request.Dispose()};if($null-ne$S.Cts){$S.Cts.Dispose()};$S.Task=$null;$S.Request=$null;$S.Cts=$null;$S.InitialCatalogRequest=$null;$S.ConnectedSSSave=$null;$S.Next=[DateTime]::UtcNow.AddSeconds(1)}
 }
 if((ExternalComparisonValue $S 'AutoRun')-and$null-eq$S.Task){
  $S.AutoRun=$false
  if(-not$S.CloseWanted-and-not$S.CancelWanted){$S.Run.RaiseEvent([Windows.RoutedEventArgs]::new([Windows.Controls.Primitives.ButtonBase]::ClickEvent))}
 }
 if($S.CancelWanted-and$S.PendingDrain-and$null-eq$S.Task-and[DateTime]::UtcNow-ge$S.Next){StartOrderedCandidateRequest $S 'cancel' ((OrderedCandidateBase $S)+'/cancel') (OrderedCandidateCancelBody $S)}
 if($S.CloseWanted-and$null-eq$S.Task-and-not$S.PendingDrain){$S.AllowClose=$true;$S.Dialog.Close();return}
 $Observe=([bool](ExternalComparisonValue $S 'SavedPath')-and$S.PendingDrain-and-not$S.CancelWanted)-or(-not$S.PendingDrain-and$null-ne$S.Receipt-and[bool](ExternalComparisonValue $S.Receipt 'accepted'))
 if($null-eq$S.Task-and$Observe-and[DateTime]::UtcNow-ge$S.Next){StartOrderedCandidateRequest $S 'poll' ((OrderedCandidateBase $S)+'?request_id='+$S.RequestID)}
 foreach($Row in $S.Rows){if($null-ne$Row.Receipt-and$null-eq(OrderedCandidateReceiptScore $S $Row.Receipt ([DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds()) (OrderedCandidateViewMetric $S $S.View))){$Row.Timing='Expired — retest'}}
 SetOrderedCandidateControls $S
}
function UseExistingOrderedCandidateDialog($Existing,[bool]$SavedPath,[bool]$SavedPrefix,$Draft){
 if($null-eq$Existing-or$Existing.Closed){return $false}
 $Same=$null-eq$Draft-and$null-eq$Existing.Draft-and$SavedPath-eq$Existing.SavedPath-and$SavedPrefix-eq$Existing.SavedPrefix
 if(-not$Same){
  if($null-eq$Existing.Task-and-not$Existing.PendingDrain){
   $Existing.Dialog.Close()
   if($Existing.Closed){return $false}
  }
  $Existing.Status.Text='Finish or cancel the current candidate test before opening a different test.'
 }
 [void]$Existing.Dialog.Activate()
 return $true
}
function ShowOrderedCandidates{
 param([bool]$SavedPath=$false,[bool]$SavedPrefix=$false,$Draft=$null,[int]$Position=0,$Editor=$null)
 if($null-ne$Draft){$SavedPrefix=$true}
 if($SavedPrefix){$SavedPath=$true}
 $Existing=Get-Variable RouterVPNOrderedCandidates -Scope Script -ValueOnly -ErrorAction SilentlyContinue
 if(UseExistingOrderedCandidateDialog $Existing $SavedPath $SavedPrefix $Draft){return}
 [xml]$X=@"
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation" Title="Candidates through connected prefix" Width="850" Height="600" MinWidth="700" MinHeight="500" WindowStartupLocation="CenterOwner"><Grid Margin="18"><Grid.RowDefinitions><RowDefinition Height="Auto"/><RowDefinition Height="Auto"/><RowDefinition Height="*"/><RowDefinition Height="Auto"/><RowDefinition Height="Auto"/><RowDefinition Height="Auto"/></Grid.RowDefinitions><TextBlock Name="PurposeNote" TextWrapping="Wrap" Text="Candidate timings measure TCP connections, authenticated private-agent responses, or HTTPS exit responses. Connected Local Hysteria2, WireGuard and AWG2 finals support authenticated responses through their paired packet prefix. Eligible Shadowsocks or Hysteria2 stops in a connected Local path can measure authenticated private responses. A saved proposal retains the remaining path when inserting a candidate, or replaces only the final. A Server trial requires a separately provisioned candidate. Save a measured choice for the next connection."/><StackPanel Grid.Row="1" Orientation="Horizontal" Margin="0,12"><ComboBox Name="Prefix" Width="520" DisplayMemberPath="display" SelectedValuePath="position"/><Button Name="Refresh" Content="Capture this prefix" Margin="8,0"/></StackPanel><DataGrid Name="Candidates" Grid.Row="2" AutoGenerateColumns="False" IsReadOnly="True" SelectionMode="Extended"><DataGrid.Columns><DataGridTextColumn Header="Saved candidate" Binding="{Binding Name}" Width="*"/><DataGridTextColumn Header="Timing" Binding="{Binding Timing}" Width="300"/></DataGrid.Columns></DataGrid><TextBox Name="Preview" Grid.Row="3" Margin="0,10" IsReadOnly="True" TextWrapping="Wrap"/><StackPanel Grid.Row="4" Orientation="Horizontal"><TextBlock Text="Next-connection profile name" VerticalAlignment="Center"/><TextBox Name="ProfileName" Width="320" Margin="10,0" MaxLength="64"/></StackPanel><StackPanel Grid.Row="5"><TextBlock Name="Status" TextWrapping="Wrap" Margin="0,10"/><WrapPanel><Button Name="Run" Content="Test selected candidates" Margin="4" Padding="10,6"/><Button Name="UseDraft" Content="Use in draft" Visibility="Collapsed" Margin="4" Padding="10,6"/><Button Name="Save" Content="Save next-connection profile" Margin="4" Padding="10,6"/><Button Name="Cancel" Content="Cancel test" Margin="4" Padding="10,6"/><Button Name="Close" Content="Close" Margin="4" Padding="10,6"/></WrapPanel></StackPanel></Grid></Window>
"@
 $Reader=New-Object System.Xml.XmlNodeReader $X;$D=[Windows.Markup.XamlReader]::Load($Reader);$D.Owner=$Window
 $S=@{Dialog=$D;Table=$D.FindName('Candidates');Prefix=$D.FindName('Prefix');Refresh=$D.FindName('Refresh');Run=$D.FindName('Run');UseDraft=$D.FindName('UseDraft');Save=$D.FindName('Save');Cancel=$D.FindName('Cancel');Status=$D.FindName('Status');Preview=$D.FindName('Preview');ProfileName=$D.FindName('ProfileName');Client=(New-RouterVPNControllerClient -TimeoutMilliseconds 180000 -ResponseLimit 2097152);Task=$null;Request=$null;Cts=$null;Phase='';Position=$Position;Draft=$Draft;InitialCatalog=(-not $SavedPath -and $null -eq $Draft);InitialCatalogRequest=$null;ConnectedSSSave=$null;AutoRun=$false;ChoiceID='';View=$null;Rows=@();Receipt=$null;RequestID='';SavedPath=$SavedPath;SavedPrefix=$SavedPrefix;SavedProfileID='';SavedAdmitted=$false;PendingDrain=$false;CancelWanted=$false;CloseWanted=$false;AllowClose=$false;Closed=$false;Next=[DateTime]::UtcNow;Timer=(New-Object Windows.Threading.DispatcherTimer)}
 $S.Client.Timeout=[System.Threading.Timeout]::InfiniteTimeSpan;$script:RouterVPNOrderedCandidates=$S
 if($SavedPrefix){$D.Title='Test saved prefix';$D.FindName('PurposeNote').Text='Temporarily measure each supported candidate through the selected prefix. Packet prefixes time 50 TCP handshakes. Eligible Shadowsocks prefixes time 50 private-agent responses or HTTPS responses through an independent imported candidate. HTTPS timing starts after TLS and verifies the expected exit IP. The current exit does not need to respond. The VPN returns to Disconnected before choices appear. Choose a measured candidate to save a future profile.'}elseif($SavedPath){$D.Title='Test saved Local path';$D.FindName('PurposeNote').Text='Temporarily prove the complete saved Local path. For each eligible candidate, measure 50 TCP handshakes through a packet prefix or 50 responses through a Shadowsocks prefix. Paired candidates answer private-agent challenges; imported candidates use HTTPS after TLS with their expected exit IP. The path returns to Disconnected before future-profile choices appear. Choose a measured candidate to save a future profile.'}
 if($null-ne$Draft){$D.Owner=$Editor;$D.Title='Measure the next hop';$S.ProfileName.Parent.Visibility='Collapsed';$S.Save.Content='Add measured hop to draft';$D.FindName('PurposeNote').Text='Measure 50 samples per eligible linked candidate through the selected draft prefix. The captured prefix determines whether each sample times a TCP handshake, a private-agent response, or HTTPS through an imported candidate after TLS and exit-IP verification. Add one measured hop after the temporary route closes.'}
 if((OrderedCandidateAppendScope $S)){$D.Title='Measure next node';$D.FindName('PurposeNote').Text=if((OrderedCandidateScope $S)-ceq'draft-prefix-append-execution'){'Measure this captured prefix through Server, or compare Local and Server using the same last-node and HTTPS target. Each candidate then completes 50 responses through its captured transport. Choose appends one node after shutdown; the draft remains Local.'}elseif((ExternalComparisonValue $Draft 'next_kind')-ceq'external'){'Measure 50 verified public HTTPS responses through this incomplete prefix. Each response must match the expected exit captured from the import. Application traffic and DNS remain closed. Choose appends only after the temporary path fully stops.'}else{'Measure 50 authenticated responses through this incomplete prefix. Application traffic and DNS remain closed. Choose appends the measured node only after the temporary path fully stops. Select a real final before saving a connection.'};$S.Save.Visibility='Collapsed'}
 $S.Refresh.Add_Click({if(-not$S.SavedPath-and$null-eq$S.Draft-and$null-eq$S.Prefix.SelectedValue){$S.Status.Text='No captured prefix is available. Close and reopen this chooser for a fresh connected capture.';return};if($null-ne$S.Prefix.SelectedValue){$S.Position=[int]$S.Prefix.SelectedValue};$S.View=$null;$S.Receipt=$null;StartOrderedCandidateRequest $S 'catalog' (OrderedCandidateCatalogPath $S) $S.Draft}.GetNewClosure())
 $S.Run.Add_Click({SetOrderedCandidateControls $S;if(-not$S.Run.IsEnabled){$S.Status.Text='Capture the selected prefix before testing.';return};if([long]$S.View.expires_at-le[DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds()){$S.Status.Text='The catalog expired. Capture this prefix again before testing.';return};$IDs=@($S.Table.SelectedItems|ForEach-Object{[string]$_.ID});if($IDs.Count-lt1){$S.Status.Text='Select at least one candidate row.';return};$S.RequestID=[Guid]::NewGuid().ToString('N');$S.SelectedWinner='';$S.SelectedEpoch=0;$S.Receipt=$null;$S.PendingDrain=$true;$S.CancelWanted=$false;$S.SavedAdmitted=$false;StartOrderedCandidateRequest $S 'run' (OrderedCandidateBase $S) (OrderedCandidateScopedBody $S @{request_id=$S.RequestID;view_token=[string]$S.View.view_token;prefix_position=$S.Position;candidate_ids=$IDs;samples=50})}.GetNewClosure())
 $S.Prefix.Add_SelectionChanged({SetOrderedCandidateControls $S}.GetNewClosure())
 $S.Table.Add_SelectionChanged({
  $row=$S.Table.SelectedItem
  if($null -ne $row){
   $draftPath=ExternalComparisonValue $row.Choice 'draft_path'
   $path=ExternalComparisonValue $row.Choice 'proposed_path'
   $named=@($path|Where-Object{$null-ne$_}|ForEach-Object{$_.id+' ('+$_.mode+')'}) -join ' → '
   if(TestOrderedCandidateDraftInsertion $S $row.Choice $draftPath){
    $insert=@($draftPath|ForEach-Object{$_.id+' ('+$_.mode+')'}) -join ' → '
    $S.Preview.Text='Use in draft · '+$insert
    if($named -and $named -cne $insert){$S.Preview.Text+=[Environment]::NewLine+'Named profile · '+$named}
   }elseif($named){$S.Preview.Text='Proposed complete path: '+$named}else{$S.Preview.Text=[string](ExternalComparisonValue $row.Choice 'save_reason')}
    $executionText=OrderedCandidateExecutionSummary $S $row.Receipt;if($executionText){$S.Preview.Text+=[Environment]::NewLine+$executionText}
  }
  SetOrderedCandidateControls $S
 }.GetNewClosure())
 $S.UseDraft.Add_Click({
  SetOrderedCandidateControls $S
  if(-not $S.UseDraft.IsEnabled){return}
  $row=$S.Table.SelectedItem;$S.ChoiceID=$row.ID;$S.SaveFinalProfile=$false
  StartOrderedCandidateRequest $S 'choose' ((OrderedCandidateBase $S)+'/choose') (OrderedCandidateScopedBody $S @{
   request_id=$S.RequestID;view_token=$S.View.view_token;candidate_id=$S.ChoiceID;proposed_path=$row.Choice.draft_path
  })
 }.GetNewClosure())
 $S.Save.Add_Click({SetOrderedCandidateControls $S;if(-not$S.Save.IsEnabled){return};$Name=$S.ProfileName.Text.Trim();$Row=$S.Table.SelectedItem;$S.ChoiceID=[string]$Row.ID;if($null-ne(ExternalComparisonValue $S 'Draft')){
   $S.SaveFinalProfile=OrderedCandidateFinalProfileChoice $S $Row.Choice
   if($S.SaveFinalProfile){
    if(-not $Name){$S.Status.Text='Enter a name for the measured path.';return}
    StartOrderedCandidateRequest $S 'save' ((OrderedCandidateBase $S)+'/save-profile') (OrderedCandidateScopedBody $S @{request_id=$S.RequestID;view_token=[string]$S.View.view_token;candidate_id=$S.ChoiceID;name=$Name;proposed_path=@($Row.Choice.proposed_path)})
    return
   }
   StartOrderedCandidateRequest $S 'save' ((OrderedCandidateBase $S)+'/choose') (OrderedCandidateScopedBody $S @{request_id=$S.RequestID;view_token=[string]$S.View.view_token;candidate_id=$S.ChoiceID;proposed_path=@($Row.Choice.proposed_path)})
   return
 };if(-not$Name){$S.Status.Text='Enter an explicit name for the next-connection profile.';return};StartOrderedCandidateRequest $S 'save' ((OrderedCandidateBase $S)+'/save-profile') (OrderedCandidateScopedBody $S @{request_id=$S.RequestID;view_token=[string]$S.View.view_token;candidate_id=[string]$Row.ID;name=$Name;proposed_path=@((ExternalComparisonValue $Row.Choice 'proposed_path')|Where-Object{$null-ne$_})})}.GetNewClosure())
 $Cancel={ $S.CancelWanted=$true;$S.Receipt=$null;if($null-ne$S.Cts-and$S.Phase-ceq'run'){$S.Cts.Cancel()};$S.Status.Text='Cancelling the original request; waiting for native cleanup.';TickOrderedCandidates $S }.GetNewClosure()
 $S.Cancel.Add_Click($Cancel);$D.FindName('Close').Add_Click({$D.Close()}.GetNewClosure())
 $D.Add_Closing({param($sender,$e)if($S.AllowClose){return};if($null-ne$S.Task-or$S.PendingDrain){$e.Cancel=$true;$S.CloseWanted=$true;&$Cancel}}.GetNewClosure())
 $D.Add_Closed({$S.Closed=$true;$S.Timer.Stop();$S.Client.Dispose()}.GetNewClosure())
 $S.Timer.Interval=[TimeSpan]::FromMilliseconds(200);$S.Timer.Add_Tick({TickOrderedCandidates $S}.GetNewClosure());$S.Timer.Start();StartOrderedCandidateRequest $S 'catalog' (OrderedCandidateCatalogPath $S) $Draft
 if($null-ne$Draft){[void]$D.ShowDialog();return $D.Tag};$D.Show()
}

$script:UnifiedPerformancePanel=$null
function UnifiedPerformanceOwned($State,$Token){
 return -not$State.Closed-and[object]::ReferenceEquals($State.Current,$Token)-and[object]::ReferenceEquals($State.Task,$script:UnifiedAsyncTask)
}
function SetUnifiedPerformanceIdle($State){
 if($State.Closed){return};foreach($B in $State.Buttons){$B.IsEnabled=$true};$State.Cancel.IsEnabled=$false
}
function CancelUnifiedPerformance($State){
 $State.Pending=$null;$State.Timer.Stop()
 if($null-ne$State.Current-and$null-ne$State.Task-and[object]::ReferenceEquals($State.Task,$script:UnifiedAsyncTask)-and(UnifiedAsyncBusy)){
  [void](CancelUnifiedApiAsync $false)
  if(-not$State.Closed){$State.Result.Text='Cancelling this request; controller cleanup may still be pending.'}
 }elseif($null-eq$State.Current){SetUnifiedPerformanceIdle $State}
}
function CloseUnifiedPerformance($State){
 $State.Closed=$true;CancelUnifiedPerformance $State
 # The actual async owner retains the request and callbacks until completion.
 if($null-eq$State.Current-and[object]::ReferenceEquals($script:UnifiedPerformancePanel,$State)){$script:UnifiedPerformancePanel=$null}
}
function FinishUnifiedPerformanceRequest($State,$Token){
 if(-not[object]::ReferenceEquals($State.Current,$Token)){return}
 $State.Current=$null;$State.Task=$null
 if($State.Closed){$State.Pending=$null;if([object]::ReferenceEquals($script:UnifiedPerformancePanel,$State)){$script:UnifiedPerformancePanel=$null};return}
 if($null-ne$State.Pending){$State.Timer.Start()}else{SetUnifiedPerformanceIdle $State}
}
function GetUnifiedPerformanceLocalSource($Value,$Count,$Token,$Entry,$Exit){
 $local=$Value.PSObject.Properties['ordered_local_source'];$selected=$Value.PSObject.Properties['ordered_original_source']
 if(($null-eq$local)-eq($null-eq$selected)-or$Count-lt2-or$Count-gt96){return $null}
 $record=if($null-ne$selected){$selected.Value}else{$local.Value}
 if($null-eq$record){return $null};$keys=@($record.PSObject.Properties.Name)
 $externalExit=''
 $mapped=($null -ne $selected -and 'selected_roles_json' -cin $keys) -or ($null -eq $selected -and 'local_roles_json' -cin $keys)
 if('external_final_node_id' -cin $keys){
  $externalExit=$record.external_final_node_id
  if($externalExit-isnot[string]-or$externalExit-cne$Exit-or$externalExit-ceq$Entry-or($null-eq$selected-and$Value.execution-cne'local')){return $null}
 }elseif(-not $mapped -and $Count-lt9){return $null}
 $expected=3;$winner='';$generation='';$paired=$false;$packets=1;$roles=$null;$rolesJSON=''
 if($null-ne$selected){
  $expected=5
  if('selected_execution'-cnotin$keys-or'generation_sha256'-cnotin$keys-or$record.selected_execution-cnotin@('local','server')-or$record.selected_execution-cne$Value.execution-or$record.generation_sha256-isnot[string]-or$record.generation_sha256.Length-ne64-or$record.generation_sha256-cnotmatch'^[0-9a-f]{64}$'){return $null}
  if('selected_roles_json' -cin $keys){
   $roles=Get-RouterVPNOrderedLocalRoles $record.selected_roles_json $Count -Selected
   if($null -eq $roles){return $null}
   $rolesJSON=$record.selected_roles_json;$expected=6
  }
  $winner=$record.selected_execution;$generation=$record.generation_sha256
 }elseif('local_roles_json' -cin $keys){
  $roles=Get-RouterVPNOrderedLocalRoles $record.local_roles_json $Count
  if($null-eq$roles-or'paired_wireguard'-cin$keys-or'paired_prefix_nodes'-cin$keys){return $null}
  $rolesJSON=$record.local_roles_json;$expected=4
 }elseif('paired_wireguard' -cin $keys){
  if($record.paired_wireguard -isnot [bool] -or -not $record.paired_wireguard){return $null}
  $paired=$true;$expected=4
 }elseif('paired_prefix_nodes' -cin $keys){
  $p=$record.paired_prefix_nodes
  if(($p -isnot [int] -and $p -isnot [long]) -or $p -lt 1 -or $p -gt $Count-2){return $null}
  $packets=$p;$expected=4
 }
 if($externalExit){$expected++}
 if($mapped -and (($roles[-1] -ceq 'public-path') -ne [bool]$externalExit)){return $null}
 if($keys.Count-ne$expected-or'source_sha256'-cnotin$keys-or'config_sha256'-cnotin$keys-or'node_ids'-cnotin$keys){return $null}
 foreach($digest in @($record.source_sha256,$record.config_sha256)){if($digest-isnot[string]-or$digest.Length-ne64-or$digest-cnotmatch'^[a-f0-9]{64}$'){return $null}}
 $ids=$record.node_ids
 if($ids-isnot[array]-or$ids.Count-ne$Count-or$ids[0]-cne$Entry-or$ids[-1]-cne$Exit){return $null}
 $seen=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
 foreach($id in $ids){if($id-isnot[string]-or-not$id-or(($null-ne$selected-or$externalExit)-and($id.Length-gt64-or$id-cnotmatch'^[A-Za-z0-9_-]+$'))-or[Text.Encoding]::UTF8.GetByteCount($id)-gt128-or$id-match'[\p{Cc}]'-or-not$seen.Add($id)){return $null}}
 return @{Source=$record.source_sha256;Config=$record.config_sha256;IDs=@($ids);Token=$Token;ExternalFinal=$externalExit;Winner=$winner;Generation=$generation;Paired=$paired;Packets=$packets;Roles=$roles;RolesJSON=$rolesJSON}
}
function TestUnifiedPerformanceLocalResult($Value,$Original){
 $ids=$Original.IDs;$count=$ids.Count
 if($Value.connected-isnot[bool]-or-not$Value.connected-or$Value.mode-cne'multihop'-or$Value.entry_id-cne$ids[0]-or$Value.exit_id-cne$ids[-1]-or$Value.ordered_capture-cne$Original.Token-or
    ($Value.ordered_nodes-isnot[int]-and$Value.ordered_nodes-isnot[long])-or$Value.ordered_nodes-ne$count-or($Value.bytes-isnot[int]-and$Value.bytes-isnot[long])-or$Value.bytes-ne8388608-or$Value.hops-isnot[array]-or$Value.hops.Count-ne$count){return $false}
 $current=GetUnifiedPerformanceLocalSource $Value $count $Original.Token $ids[0] $ids[-1]
 if($null-eq$current-or$current.Source-cne$Original.Source-or$current.ExternalFinal-cne$Original.ExternalFinal-or$current.Config-cne$Original.Config-or$current.Winner-cne$Original.Winner-or$current.Generation-cne$Original.Generation-or$current.Paired-ne$Original.Paired-or$current.Packets-ne$Original.Packets-or$current.RolesJSON-cne$Original.RolesJSON){return $false}
 for($i=0;$i-lt$count;$i++){
  $id=$ids[$i];$row=$Value.hops[$i];$interior=$i-gt0-and$i-lt($count-1)
  $role=if($i-eq0){'entry'}elseif($interior){'intermediate'}else{'exit'}
  $path=if($Original.Winner){"Cumulative $($Original.Winner) path"}else{"Cumulative path"}
  $public=if($null-ne$Original.Roles){$Original.Roles[$i]-ceq'public-path'}elseif($Original.ExternalFinal){$i -gt 0}else{$interior -and $i -ge $Original.Packets -and -not $Original.Paired}
  $prefix="$path through node $($i+1) of $count";if($public){$prefix+=' to the public benchmark'}
  if($current.IDs[$i]-cne$id-or$row.role-cne$role-or$row.router_id-cne$id-or$row.speed_label-cne($prefix+' transfer')-or$row.latency_label-cne($prefix+' HTTP response')-or
     $row.latency.router_id-cne$id-or$row.speed.router_id-cne$id-or($row.speed.bytes-isnot[int]-and$row.speed.bytes-isnot[long])-or$row.speed.bytes-ne8388608){return $false}
 }
 return $true
}
function StartUnifiedPerformanceRequest($State,[string]$Label,[string]$Path,$Body,[int]$Timeout,[int]$Depth,[bool]$RefreshAfter,[bool]$HopPreflight=$false,$LocalOriginal=$null){
 if($State.Closed-or$null-ne$State.Current-or$null-ne$State.Pending){return $false}
 if(UnifiedAsyncBusy){$State.Result.Text='Another AI-Board-VPN action is still running.';return $false}
 $Token=[object]::new();$State.Current=$Token;$State.Task=$null
 foreach($B in $State.Buttons){$B.IsEnabled=$false};$State.Cancel.IsEnabled=$true;$State.Result.Text=$Label
 $Success={param($R)
  if(-not(UnifiedPerformanceOwned $State $Token)){return}
  if($HopPreflight){
   $connected=$R.PSObject.Properties['connected'];$entry=$R.PSObject.Properties['entry_id'];$exit=$R.PSObject.Properties['exit_id']
   if($null-eq$connected-or$connected.Value-isnot[bool]-or-not$connected.Value-or$null-eq$entry-or$null-eq$exit-or$entry.Value-isnot[string]-or$exit.Value-isnot[string]-or[string]::IsNullOrWhiteSpace($entry.Value)-or[string]::IsNullOrWhiteSpace($exit.Value)-or$entry.Value-ceq$exit.Value){throw 'Connect an actual multihop graph with different entry and exit nodes first.'}
   # Capture this status response once. The controller revalidates the active
   # graph on POST and throughout measurement; GET/POST is not atomic.
   $Body=@{entry_id=[string]$entry.Value;exit_id=[string]$exit.Value;bytes=4194304}
   $capture=$R.PSObject.Properties['ordered_capture'];$count=$R.PSObject.Properties['ordered_nodes']
   $source=$R.PSObject.Properties['ordered_local_source'];$selectedSource=$R.PSObject.Properties['ordered_original_source'];$original=$null
   if($null-ne$capture-or$null-ne$count-or$null-ne$source-or$null-ne$selectedSource){
    if($null-eq$capture-or$capture.Value-isnot[string]-or$capture.Value.Length-ne64-or$capture.Value-cnotmatch'^[a-f0-9]{64}$'-or$null-eq$count-or($count.Value-isnot[int]-and$count.Value-isnot[long])-or$count.Value-lt2-or$count.Value-gt96){throw 'The ordered native route has no complete measurement capture.'}
    if($count.Value-gt8-or$null-ne$source-or$null-ne$selectedSource){
     $execution=$R.PSObject.Properties['execution']
     $original=GetUnifiedPerformanceLocalSource $R $count.Value $capture.Value $entry.Value $exit.Value
     if($null-eq$execution-or$null-eq$original-or(-not$original.Winner-and$execution.Value-cne'local')){throw 'The ordered native route has no complete measurement capture.'}
    }
    $Body.ordered_capture=[string]$capture.Value;$Body.bytes=8388608
   }
   $State.Pending=$Body;$State.PendingThroughput=$original
   $State.Result.Text='Active multihop captured; waiting for the status request to retire…'
  }else{
   if($Path-ceq'/api/multihop/speed-test'){
    if($null-ne$LocalOriginal){
     if(-not(TestUnifiedPerformanceLocalResult $R $LocalOriginal)){throw 'The throughput result belongs to another ordered route.'}
    }else{
     $count=$R.PSObject.Properties['ordered_nodes']
     if($null-ne$R.PSObject.Properties['ordered_local_source']-or$null-ne$R.PSObject.Properties['ordered_original_source']-or($null-ne$count-and$count.Value-gt8)){throw 'The throughput result belongs to another ordered route.'}
    }
   }
   $State.Result.Text=($R|ConvertTo-Json -Depth $Depth);if($RefreshAfter){RefreshProduct}}
 }.GetNewClosure()
 $Failure={param($E)if(UnifiedPerformanceOwned $State $Token){$State.Result.Text=$E}}.GetNewClosure()
 $Finally={FinishUnifiedPerformanceRequest $State $Token}.GetNewClosure()
 $Method=if($HopPreflight){'GET'}else{'POST'}
 $Started=StartUnifiedApiAsync $Label $Path $Method $Body $Timeout $Success $Failure $Finally
 if($Started-and[object]::ReferenceEquals($State.Current,$Token)){$State.Task=$script:UnifiedAsyncTask;if($State.Closed){CancelUnifiedPerformance $State}}
 if(-not$Started-and[object]::ReferenceEquals($State.Current,$Token)){$State.Current=$null;$State.Task=$null;SetUnifiedPerformanceIdle $State}
 return $Started
}
function ContinueUnifiedPerformanceHop($State){
 $State.Timer.Stop();$Body=$State.Pending;$State.Pending=$null;$original=$State.PendingThroughput;$State.PendingThroughput=$null
 if($State.Closed-or$null-eq$Body){return}
 if($null-ne$State.Current-or(UnifiedAsyncBusy)){$State.Result.Text='The captured hop request was superseded by another action. Run it again.';if($null-eq$State.Current){SetUnifiedPerformanceIdle $State};return}
 $Timeout=if($Body.ContainsKey('ordered_capture')){100}else{70}
 [void](StartUnifiedPerformanceRequest $State 'Testing cumulative routed hop speeds…' '/api/multihop/speed-test' $Body $Timeout 10 $false $false $original)
}
function ShowUnifiedPerformance{
 if($null-ne$script:UnifiedPerformancePanel){if(-not$script:UnifiedPerformancePanel.Closed){[void]$script:UnifiedPerformancePanel.Dialog.Activate();return};if($null-ne$script:UnifiedPerformancePanel.Current){Log 'The previous Performance request is still retiring.';return}}
 [xml]$PX=@"
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation" Title="AI-Board-VPN Performance" Width="760" Height="470" MinWidth="600" MinHeight="380" WindowStartupLocation="CenterOwner" Background="#0B1020" Foreground="#F5F7FF"><Grid Margin="20"><Grid.RowDefinitions><RowDefinition Height="Auto"/><RowDefinition Height="Auto"/><RowDefinition Height="*"/><RowDefinition Height="Auto"/></Grid.RowDefinitions><TextBlock Text="Latency &amp; path performance" FontSize="23" FontWeight="Bold"/><TextBlock Grid.Row="1" Margin="0,8,0,12" Foreground="#A8B6D5" TextWrapping="Wrap" Text="Router-node RTT uses the current private tunnel; external live response uses three routed HTTPS responses, timed after TLS and expiring after 10 seconds. Real path speed transfers authenticated bounded data to the active exit. Routed hop speed independently transfers through every proved node prefix, including intermediate nodes, in the active multihop graph; unreachable hops report their real error. Auto MTU is a separate optimizer."/><TextBox Name="Result" Grid.Row="2" IsReadOnly="True" TextWrapping="Wrap" VerticalScrollBarVisibility="Auto" FontFamily="Consolas" Background="#101A2B" Foreground="#E8ECF8" Padding="10"/><WrapPanel Grid.Row="3" Margin="0,12,0,0"><Button Name="Live" Content="Live path response" Margin="4" Padding="11,6"/><Button Name="Durable" Content="50-sample selected node" Margin="4" Padding="11,6"/><Button Name="Speed" Content="Real path speed" Margin="4" Padding="11,6"/><Button Name="HopSpeed" Content="Routed hop speeds" Margin="4" Padding="11,6"/><Button Name="PrefixCandidates" Content="Candidates through prefix" Margin="4" Padding="11,6"/><Button Name="SavedCandidates" Content="Test saved Local path" Margin="4" Padding="11,6"/><Button Name="SavedPrefixCandidates" Content="Test selected prefix only" Margin="4" Padding="11,6"/><Button Name="Mtu" Content="Throughput + Auto MTU" Margin="4" Padding="11,6"/><Button Name="External" Content="Compare external / connect fastest" Margin="4" Padding="11,6"/><Button Name="CancelTest" Content="Cancel test" Margin="4" Padding="11,6" IsEnabled="False"/><Button Name="Close" Content="Close" Margin="4" Padding="11,6"/></WrapPanel></Grid></Window>
"@
 $Reader=New-Object System.Xml.XmlNodeReader $PX;$D=[Windows.Markup.XamlReader]::Load($Reader);$D.Owner=$Window
 $State=[pscustomobject]@{Dialog=$D;Result=$D.FindName('Result');Cancel=$D.FindName('CancelTest');Buttons=@();Current=$null;Task=$null;Pending=$null;PendingThroughput=$null;Closed=$false;Timer=(New-Object Windows.Threading.DispatcherTimer)}
 $State.Buttons=@($D.FindName('Live'),$D.FindName('Durable'),$D.FindName('Speed'),$D.FindName('HopSpeed'),$D.FindName('PrefixCandidates'),$D.FindName('SavedCandidates'),$D.FindName('SavedPrefixCandidates'),$D.FindName('Mtu'),$D.FindName('External'))
 $script:UnifiedPerformancePanel=$State
 $State.Timer.Interval=[TimeSpan]::FromMilliseconds(50);$State.Timer.Add_Tick({ContinueUnifiedPerformanceHop $State}.GetNewClosure())
 $D.FindName('Live').Add_Click({[void](StartUnifiedPerformanceRequest $State 'Checking current path response…' '/api/connection/live-latency' @{samples=5} 12 6 $false)}.GetNewClosure())
 $D.FindName('Durable').Add_Click({try{$P=SelectedNode;[void](StartUnifiedPerformanceRequest $State 'Testing 50-sample node latency…' '/api/profile/latency' @{id=[string]$P.id;samples=50} 180 6 $true)}catch{if(-not$State.Closed){$State.Result.Text=$_.Exception.Message}}}.GetNewClosure())
 $D.FindName('Speed').Add_Click({[void](StartUnifiedPerformanceRequest $State 'Testing real path speed…' '/api/connection/speed-test' @{bytes=8388608} 45 8 $false)}.GetNewClosure())
 $D.FindName('PrefixCandidates').Add_Click({ShowOrderedCandidates}.GetNewClosure())
 $D.FindName('SavedCandidates').Add_Click({ShowOrderedCandidates -SavedPath $true}.GetNewClosure())
 $D.FindName('SavedPrefixCandidates').Add_Click({ShowOrderedCandidates -SavedPrefix $true}.GetNewClosure())
 $D.FindName('HopSpeed').Add_Click({[void](StartUnifiedPerformanceRequest $State 'Checking the active multihop graph…' '/api/multihop/status' $null 5 10 $false $true)}.GetNewClosure())
 $D.FindName('Mtu').Add_Click({Show-RouterVPNMTUDialog -BaseUrl $BaseUrl -Owner $D}.GetNewClosure())
 $D.FindName('External').Add_Click({$D.Close();ShowExternalComparison}.GetNewClosure())
 $D.FindName('CancelTest').Add_Click({CancelUnifiedPerformance $State}.GetNewClosure())
 $D.FindName('Close').Add_Click({$D.Close()}.GetNewClosure())
 $D.Add_Closed({CloseUnifiedPerformance $State}.GetNewClosure())
 [void]$D.ShowDialog()
}
(Control 'UnifiedMultihop').Add_Checked({RefreshUnifiedFastestChoices})
(Control 'UnifiedMultihop').Add_Unchecked({RefreshUnifiedFastestChoices})
(Control 'UnifiedFastestNode').Add_SelectionChanged({
 if($script:UnifiedTelemetrySync){return};$ID=[string](Control 'UnifiedFastestNode').SelectedValue;if(-not$ID){return}
 try{
  Assert-RouterVPNMutationIdle 'selecting a AI-Board-VPN node'
  if(UnifiedAsyncBusy){throw 'Another AI-Board-VPN action is still running.'}
  if($ID-eq'external-comparison'){ShowExternalComparison;return}
  if($ID-eq'fastest'){
   if((Control 'UnifiedMultihop').IsChecked){throw 'Turn off Multihop before choosing a single fastest Router.'}
   $mode=[string]$ModeCombo.SelectedValue;if(-not $mode){$mode='smart-auto'}
   $request=@{samples=50;select=$true;connect_fastest=$true;mode=$mode}
   if($mode.StartsWith('custom:')){
    $preset=@(GetUnifiedPresets | Where-Object {$_.name -ceq $mode.Substring(7)} | Select-Object -First 1)
    if(-not $preset){throw 'Restore the selected CUSTOM preset before connecting.'}
    $request.mode='custom';$fields=Get-RouterVPNCustomFields $preset[0];foreach($key in $fields.Keys){$request[$key]=$fields[$key]}
   }
   [void](StartUnifiedApiAsync 'Connecting fastest Router…' '/api/profile/fastest' 'POST' $request 435 {param($R)
    if((ExternalComparisonValue $R 'connected') -eq $true -and $R.selected -eq $true -and $R.selected_id -ceq $R.winner.id){Log ('Connected to '+$R.winner.name+' after 50 samples per candidate.')}
    else{Log 'The controller did not confirm a connected winner. Check connection status.'}
   } {param($E)Log ('Fastest selection failed: '+$E)} {RefreshProduct;RefreshUnifiedTelemetry})
  }else{
   $Success={param($R)Log ('Selected AI-Board-VPN node '+$ID)}.GetNewClosure()
   [void](StartUnifiedApiAsync 'Selecting node…' '/api/profile/select' 'POST' @{id=$ID} 10 $Success {param($E)Log ('Node selection failed: '+$E)} {RefreshProduct;RefreshUnifiedTelemetry})
  }
 }catch{Log ('Node selection failed: '+$_.Exception.Message);RefreshUnifiedTelemetry}
})
(Control 'UnifiedForwardButton').Add_Click({ToggleUnifiedForwardingMaster})
(Control 'UnifiedPerformanceButton').Add_Click({ShowUnifiedPerformance})
'@
    $ProductSource=$ProductSource.Replace($startup,$telemetry+"`n"+$startup)

    $tick='$Timer.Add_Tick({RefreshProduct})'
    if($ProductSource.Contains($tick)){$ProductSource=$ProductSource.Replace($tick,'$Timer.Add_Tick({RefreshProduct;RefreshUnifiedTelemetry})')}
    $initial="RefreshProduct`n`$Timer.Start()"
    if($ProductSource.Contains($initial)){$ProductSource=$ProductSource.Replace($initial,"RefreshProduct`nRefreshUnifiedTelemetry`n`$Timer.Start()")}

    $timerMarker='$Timer=New-Object Windows.Threading.DispatcherTimer'
    $timerInject=@'
$UnifiedMapAnimationTimer=New-Object Windows.Threading.DispatcherTimer
$UnifiedMapAnimationTimer.Interval=[TimeSpan]::FromMilliseconds(60)
$UnifiedMapAnimationTimer.Add_Tick({TickUnifiedMapAnimation})
$UnifiedMapAnimationTimer.Start()
'@
    if(-not $ProductSource.Contains($timerMarker)){throw 'Windows map animation timer seam drifted.'}
    $ProductSource=$ProductSource.Replace($timerMarker,$timerInject+"`n"+$timerMarker)
    $closeMarker='$Window.Add_Closed({$Timer.Stop()})'
    if($ProductSource.Contains($closeMarker)){$ProductSource=$ProductSource.Replace($closeMarker,'$Window.Add_Closed({$Timer.Stop();$UnifiedMapAnimationTimer.Stop();StopUnifiedLocation;try{if(UnifiedTelemetryBusy){[void](CancelUnifiedTelemetryRefreshAsync)}}catch{};try{$script:UnifiedTelemetryPoller.Stop();$script:UnifiedTelemetryClient.Dispose()}catch{}})')}

    $ProductSource+="`n# Windows telemetry UX contract: stylized offline VPN globe, clickable real-coordinate nodes, entry/exit/external/selected role colors, measured node ms, live entry-to-exit route with animated packet and PATH ms, fastest/specific node selector that stays separate from Connect, live path RTT beside Connect/Disconnect, live multihop IN/OUT/PATH RTT, authenticated Real path speed, Routed hop speeds via /api/multihop/speed-test, separate MTU optimizer, Performance panel, and real /api/forwarding/master active-home toggle.`n"
    return $ProductSource
}
