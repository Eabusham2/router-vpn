param(
  [ValidateSet('optimize','measure','apply','restore','self-test')][string]$Action = 'optimize'
)

$ErrorActionPreference = 'Stop'
$PrivateState=Join-Path $PSScriptRoot 'Private-RouterVPN-State.ps1'
if(-not(Test-Path -LiteralPath $PrivateState -PathType Leaf)){throw 'AI-Board-VPN private-state helper is missing.'}
. $PrivateState
$MinMtu = 1200
$MaxMtu = 1500
$Step = 20
$MaxCandidates = 16
$RttSamples = 6
$BurstPackets = 32
$BurstRounds = 3
$SocketTimeoutMs = 750
$ProofKind = 'router-vpn-private-agent-v1'

function Has-Property($Object,[string]$Name) { return $null -ne $Object -and ($Object.PSObject.Properties.Name -contains $Name) }
function Hash-Text([string]$Label,[string]$Text) {
  $sha=[Security.Cryptography.SHA256]::Create()
  try{$bytes=$sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($Label+[char]0+$Text));return (-join($bytes|ForEach-Object{$_.ToString('x2')})).Substring(0,24)}finally{$sha.Dispose()}
}
function Require-Admin {
  $id=[Security.Principal.WindowsIdentity]::GetCurrent();$p=New-Object Security.Principal.WindowsPrincipal($id)
  if(-not $p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)){throw 'Optimize MTU requires Administrator rights to change the live tunnel interface.'}
}
function Root-Path {
  return Resolve-RouterVPNPrivateRoot ([string]$env:HOMEVPN_ROOT)
}
function Read-Store {
  $root=Root-Path
  $store=Get-RouterVPNProfileStore $root
  $selected=if($env:HOMEVPN_PROFILE_ID){[string]$env:HOMEVPN_PROFILE_ID}elseif(Has-Property $store 'selected_id'){[string]$store.selected_id}else{''}
  $profile=Get-RouterVPNSelectedProfile $store $selected
  [pscustomobject]@{Path=(Join-Path $root 'routers.json');Store=$store;Profile=$profile}
}
function Private-IP([string]$Value){
  $ip=$null
  if(-not[Net.IPAddress]::TryParse($Value.Trim().Trim('[',']'),[ref]$ip)){throw 'MTU optimizer requires a literal private tunnel address.'}
  $b=$ip.GetAddressBytes();$ok=$false
  if($ip.AddressFamily-eq[Net.Sockets.AddressFamily]::InterNetwork){$ok=($b[0]-eq10)-or($b[0]-eq127)-or($b[0]-eq169-and$b[1]-eq254)-or($b[0]-eq172-and$b[1]-ge16-and$b[1]-le31)-or($b[0]-eq192-and$b[1]-eq168)}
  else{$ok=$ip.IsIPv6LinkLocal-or$ip.Equals([Net.IPAddress]::IPv6Loopback)-or(($b[0]-band0xfe)-eq0xfc)}
  if(-not$ok){throw 'MTU optimizer refuses a public benchmark destination.'}
  return $ip
}
function Get-Json-NoProxy([Uri]$Uri){
  $req=[Net.HttpWebRequest]::Create($Uri);$req.Method='GET';$req.Proxy=$null;$req.Timeout=3000;$req.ReadWriteTimeout=3000;$req.CachePolicy=New-Object Net.Cache.RequestCachePolicy([Net.Cache.RequestCacheLevel]::NoCacheNoStore)
  $resp=$req.GetResponse();try{$reader=New-Object IO.StreamReader($resp.GetResponseStream());$text=$reader.ReadToEnd();if($text.Length-gt16384){throw 'Path proof response exceeded limit'};return $text|ConvertFrom-Json}finally{$resp.Close()}
}
function Prove-Node($Profile){
  $expected=if(Has-Property $Profile 'node_proof_id'){[string]$Profile.node_proof_id}else{''}
  if($expected-notmatch'^[0-9a-f]{64}$'){throw 'Selected node has no valid exact proof id.'}
  $raw=if((Has-Property $Profile 'path_probe_url')-and$Profile.path_probe_url){[string]$Profile.path_probe_url}else{'http://10.77.0.1:8787/health'}
  $uri=[Uri]$raw;if($uri.Scheme-ne'http'-or$uri.UserInfo-or$uri.Fragment-or$uri.AbsolutePath-notin@('/','/health')){throw 'MTU optimizer proof URL must be private literal HTTP /health.'}
  [void](Private-IP $uri.Host)
  $body=Get-Json-NoProxy $uri
  if(-not$body-or$body.ok-ne$true-or[string]$body.node_id-ne$expected-or[string]$body.proof-ne$ProofKind){throw 'Selected-node identity changed or proof failed during MTU optimization.'}
}
function Route-Alias([string]$Target){
  if($env:HOMEVPN_TUN_ALIAS){return [string]$env:HOMEVPN_TUN_ALIAS}
  $route=Find-NetRoute -RemoteIPAddress $Target|Sort-Object RouteMetric,InterfaceMetric|Select-Object -First 1
  if(-not$route-or-not$route.InterfaceAlias){throw 'Could not identify the active AI-Board-VPN tunnel interface.'}
  return [string]$route.InterfaceAlias
}
function Address-Family($Ip){if($Ip.AddressFamily-eq[Net.Sockets.AddressFamily]::InterNetworkV6){return 'IPv6'};return 'IPv4'}
function Get-MtuGraphContext {
  $names=@('HOMEVPN_MTU_GRAPH_TOKEN','HOMEVPN_MTU_GRAPH_SCOPE','HOMEVPN_MTU_CONTROL_PROFILE_ID','HOMEVPN_MTU_PHYSICAL_ENTRY_ID','HOMEVPN_MTU_PHYSICAL_ENTRY_ENDPOINT')
  $environment=[Environment]::GetEnvironmentVariables('Process');$count=0
  foreach($name in $names){if($environment.Contains($name)){$count++}}
  if($count-eq0){return $null}
  if($count-ne$names.Count){throw 'Incomplete captured MTU graph identity.'}
  $token=[string]$environment[$names[0]];$scope=[string]$environment[$names[1]];$control=[string]$environment[$names[2]];$entry=[string]$environment[$names[3]];$endpoint=[string]$environment[$names[4]]
  if($token-cnotmatch'^[0-9a-f]{64}$'-or$scope-cne'multihop-exit-path'){throw 'Invalid captured MTU graph identity.'}
  foreach($id in @($control,$entry)){if($id-cnotmatch'^[A-Za-z0-9_.-]{1,64}$'-or$id-eq'.'-or$id.Contains('..')){throw 'Invalid captured MTU graph entry or control identity.'}}
  $ip=$null
  if(-not[Net.IPAddress]::TryParse($endpoint,[ref]$ip)-or$endpoint.Contains('%')-or$ip.ToString()-cne$endpoint-or$entry-ceq[string]$env:HOMEVPN_PROFILE_ID){throw 'Invalid captured MTU physical entry.'}
  return [pscustomobject]@{token=$token;scope=$scope;control_id=$control;entry_id=$entry;endpoint=$endpoint}
}
function Minimum-Mtu([bool]$Captured=$false){
  $raw=[string]$env:HOMEVPN_MTU_MINIMUM
  if(-not$raw-and-not$Captured){return 576}
  if($raw-cnotmatch'^[0-9]{3,4}$'-or[int]$raw-lt576-or[int]$raw-gt1280){throw 'Invalid captured MTU minimum.'}
  return [int]$raw
}
function Get-MtuOwnerCapability {
  $token=[string]$env:HOMEVPN_MTU_OWNER_TOKEN;$endpoint=[string]$env:HOMEVPN_MTU_OWNER_URL;$helper=[string]$env:HOMEVPN_MTU_OWNER_HELPER
  [void](Get-MtuGraphContext)
  [void](Minimum-Mtu $true)
  if($token-cnotmatch'^[0-9a-f]{32}$'-or$endpoint-cnotmatch'^http://127\.0\.0\.1:([1-9][0-9]{0,4})/mtu$'){throw 'Missing captured MTU operation capability.'}
  $port=[int]$Matches[1];if($port-lt1-or$port-gt65535-or-not[IO.Path]::IsPathRooted($helper)){throw 'Invalid captured MTU helper or operation endpoint.'}
  $file=Get-Item -LiteralPath $helper -Force -ErrorAction Stop
  if($file.PSIsContainer-or($file.Attributes-band[IO.FileAttributes]::ReparsePoint)-ne0){throw 'Invalid captured MTU helper.'}
  return [pscustomobject]@{Helper=$file.FullName;Token=$token}
}
function Invoke-MtuOwner([string]$Alias,[string]$Family,[int]$Mtu=0){
  $capability=Get-MtuOwnerCapability
  $minimum=Minimum-Mtu $true
  if([string]::IsNullOrWhiteSpace($Alias)-or$Family-cnotin@('IPv4','IPv6')-or($Mtu-ne0-and($Mtu-lt$minimum-or$Mtu-gt9000))){throw 'Invalid captured MTU interface request.'}
  $familyNumber=if($Family-ceq'IPv6'){6}else{4}
  $start=New-Object Diagnostics.ProcessStartInfo;$start.FileName=$capability.Helper;$start.UseShellExecute=$false;$start.CreateNoWindow=$true;$start.RedirectStandardOutput=$true;$start.RedirectStandardError=$true
  $start.Arguments=if($Mtu-eq0){'--mtu-owner-read'}else{'--mtu-owner-set '+$Mtu.ToString([Globalization.CultureInfo]::InvariantCulture)}
  $process=New-Object Diagnostics.Process;$process.StartInfo=$start
  try{
    if(-not$process.Start()){throw 'Captured MTU helper is unavailable.'}
    $stdout=$process.StandardOutput.ReadToEndAsync();$stderr=$process.StandardError.ReadToEndAsync()
    if(-not$process.WaitForExit(18000)){try{$process.Kill();[void]$process.WaitForExit(3000)}catch{};throw 'Captured MTU helper timed out.'}
    if(-not$stdout.Wait(1000)-or-not$stderr.Wait(1000)){throw 'Captured MTU helper output did not drain.'}
    $raw=[string]$stdout.Result
    if($process.ExitCode-ne0-or$stderr.Result-or$raw.Length-eq0-or$raw.Length-gt4096){throw 'Captured MTU operation was rejected.'}
  }finally{$process.Dispose()}
  # This bounded six-field grammar rejects duplicates/unknowns/nulls before
  # PowerShell 5.1 ConvertFrom-Json can discard duplicate object members.
  $jsonString='"(?:[^"\\\x00-\x1f]|\\(?:["\\/bfnrt]|u[0-9a-fA-F]{4}))*"'
  $member='"(?:owner_token|interface|family|index|mtu|identity)"\s*:\s*(?:'+$jsonString+'|(?:0|[1-9][0-9]*))'
  $grammar='\A\s*\{\s*(?:'+$member+'\s*,\s*){5}'+$member+'\s*\}\s*\z'
  if(-not[Text.RegularExpressions.Regex]::IsMatch($raw,$grammar,[Text.RegularExpressions.RegexOptions]::CultureInvariant,[TimeSpan]::FromMilliseconds(100))){throw 'Invalid captured MTU owner reply.'}
  $reply=$raw|ConvertFrom-Json
  if(@($reply.PSObject.Properties.Name).Count-ne6-or$reply.owner_token-isnot[string]-or$reply.owner_token-cne$capability.Token-or$reply.interface-isnot[string]-or$reply.interface-cne$Alias-or$reply.family-is[string]-or$reply.family-ne$familyNumber-or$reply.index-is[string]-or$reply.index-lt1-or$reply.index-gt2147483647-or$reply.mtu-is[string]-or$reply.mtu-lt$minimum-or$reply.mtu-gt9000-or$reply.identity-isnot[string]-or$reply.identity.Length-eq0-or$reply.identity.Length-gt256-or$reply.identity-match'[\x00\r\n]'-or($Mtu-ne0-and$reply.mtu-ne$Mtu)){throw 'Captured MTU owner or exact kernel readback changed.'}
  # The owned native TUN may obtain a new reader/index after a change. Only
  # this exact operation capability may report that replacement identity.
  return $reply
}
function Read-Mtu([string]$Alias,[string]$Family){
  return [int](Invoke-MtuOwner $Alias $Family).mtu
}
function Set-Mtu([string]$Alias,[string]$Family,[int]$Mtu){
  if($Mtu-lt(Minimum-Mtu $true)-or$Mtu-gt9000){throw 'Invalid captured live MTU.'}
  [void](Invoke-MtuOwner $Alias $Family)
  [void](Invoke-MtuOwner $Alias $Family $Mtu)
}
function Candidate-Mtus([int]$Ceiling){
  $minimum=[Math]::Max($MinMtu,(Minimum-Mtu));$ceiling=[Math]::Max($minimum,[Math]::Min($MaxMtu,$Ceiling));$floor=[Math]::Max($minimum,$ceiling-$Step*($MaxCandidates-1));$set=New-Object 'System.Collections.Generic.HashSet[int]'
  for($m=$floor;$m-le$ceiling;$m+=$Step){[void]$set.Add($m)}
  foreach($m in @(1280,1320,1360,1380,1400,1420,1440,1460,1480,1500)){if($m-ge$floor-and$m-le$ceiling){[void]$set.Add($m)}}
  return @($set|Sort-Object -Descending|Select-Object -First $MaxCandidates)
}
function Median([double[]]$Values){if(-not$Values-or$Values.Count-eq0){return 0.0};$s=@($Values|Sort-Object);$n=$s.Count;if($n%2){return [double]$s[[int]($n/2)]};return ([double]$s[$n/2-1]+[double]$s[$n/2])/2.0}
function Bench-Candidate($Ip,[int]$Port,[int]$Mtu){
  if($env:HOMEVPN_MTU_BENCH_FAKE){$table=$env:HOMEVPN_MTU_BENCH_FAKE|ConvertFrom-Json;$row=$table.PSObject.Properties[[string]$Mtu].Value;if(-not$row){return [pscustomobject]@{mtu=$Mtu;working=$false;success_ratio=0.0;mbps=0.0;median_rtt_ms=9999.0}};return [pscustomobject]@{mtu=$Mtu;working=if(Has-Property $row 'working'){[bool]$row.working}else{$true};success_ratio=[double]$row.success_ratio;mbps=[double]$row.mbps;median_rtt_ms=[double]$row.median_rtt_ms}}
  $family=$Ip.AddressFamily;$overhead=if($family-eq[Net.Sockets.AddressFamily]::InterNetworkV6){48}else{28};$size=[Math]::Max(64,$Mtu-$overhead);$payload=New-Object byte[] $size;[Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($payload)
  $udp=New-Object Net.Sockets.UdpClient($family);$udp.Client.ReceiveTimeout=$SocketTimeoutMs;$udp.Connect($Ip,$Port);$rtts=New-Object 'System.Collections.Generic.List[double]';$rates=New-Object 'System.Collections.Generic.List[double]';$sent=0;$replies=0
  try{
    for($i=0;$i-lt$RttSamples;$i++){try{$sw=[Diagnostics.Stopwatch]::StartNew();[void]$udp.Send($payload,$payload.Length);$sent++;$remote=New-Object Net.IPEndPoint([Net.IPAddress]::Any,0);if($family-eq[Net.Sockets.AddressFamily]::InterNetworkV6){$remote=New-Object Net.IPEndPoint([Net.IPAddress]::IPv6Any,0)};$data=$udp.Receive([ref]$remote);$sw.Stop();if($data.Length-gt0){$replies++;$rtts.Add($sw.Elapsed.TotalMilliseconds)}}catch{}}
    for($round=0;$round-lt$BurstRounds;$round++){$sw=[Diagnostics.Stopwatch]::StartNew();$roundSent=0;$roundReplies=0;$recvBytes=0;for($i=0;$i-lt$BurstPackets;$i++){try{[void]$udp.Send($payload,$payload.Length);$roundSent++;$sent++}catch{break}};$deadline=[DateTime]::UtcNow.AddMilliseconds($SocketTimeoutMs);while($roundReplies-lt$roundSent-and[DateTime]::UtcNow-lt$deadline){try{$remote=New-Object Net.IPEndPoint([Net.IPAddress]::Any,0);if($family-eq[Net.Sockets.AddressFamily]::InterNetworkV6){$remote=New-Object Net.IPEndPoint([Net.IPAddress]::IPv6Any,0)};$data=$udp.Receive([ref]$remote);if($data.Length-gt0){$roundReplies++;$replies++;$recvBytes+=$data.Length}}catch{break}};$sw.Stop();if($roundSent-gt0){$bits=([double]($roundSent*$payload.Length+$recvBytes))*8.0;$rates.Add($bits/[Math]::Max(.001,$sw.Elapsed.TotalSeconds)/1000000.0)}}
  }finally{$udp.Close()}
  $ratio=if($sent){[double]$replies/$sent}else{0};$rtt=if($rtts.Count){Median $rtts.ToArray()}else{9999};$mbps=if($rates.Count){Median $rates.ToArray()}else{0};$working=$ratio-ge.90-and$rtts.Count-ge3-and$mbps-gt0
  [pscustomobject]@{mtu=$Mtu;working=$working;success_ratio=[Math]::Round($ratio,4);mbps=[Math]::Round($mbps,3);median_rtt_ms=[Math]::Round($rtt,3)}
}
function Pick-Winner($Results){
  $good=@($Results|Where-Object{$_.working-and[double]$_.success_ratio-ge.90});if(-not$good){throw 'No MTU candidate passed the private tunnel benchmark.'};$fastest=($good|Measure-Object -Property mbps -Maximum).Maximum;$near=@($good|Where-Object{[double]$_.mbps-ge([double]$fastest*.97)});$bestRtt=($near|Measure-Object -Property median_rtt_ms -Minimum).Minimum;return $near|Where-Object{[double]$_.median_rtt_ms-le([double]$bestRtt+.25)}|Sort-Object mtu -Descending|Select-Object -First 1
}
function Resolve-EndpointIP([string]$Endpoint){
  $candidate=$null;if([Net.IPAddress]::TryParse($Endpoint.Trim().Trim('[',']'),[ref]$candidate)){return $candidate}
  try{return [Net.Dns]::GetHostAddresses($Endpoint)|Select-Object -First 1}catch{return $null}
}
function Get-NetworkFingerprint($Profile){
  if($env:HOMEVPN_NETWORK_CONTEXT){return Hash-Text 'network-override-v1' ([string]$env:HOMEVPN_NETWORK_CONTEXT)}
  $graph=Get-MtuGraphContext;$endpoint=if($graph){$graph.endpoint}else{([string]$Profile.endpoint).Trim()};$ip=Resolve-EndpointIP $endpoint;$parts=New-Object 'System.Collections.Generic.List[string]';$parts.Add('v1');$parts.Add('windows')
  if($ip){
    $parts.Add('family='+$(if($ip.AddressFamily-eq[Net.Sockets.AddressFamily]::InterNetworkV6){'6'}else{'4'}))
    try{$route=Find-NetRoute -RemoteIPAddress $ip.IPAddressToString|Sort-Object RouteMetric,InterfaceMetric|Select-Object -First 1;if($route){$parts.Add('if='+[string]$route.InterfaceAlias);$parts.Add('index='+[string]$route.InterfaceIndex);$parts.Add('next='+[string]$route.NextHop);$fam=if($ip.AddressFamily-eq[Net.Sockets.AddressFamily]::InterNetworkV6){'IPv6'}else{'IPv4'};$local=Get-NetIPAddress -InterfaceIndex $route.InterfaceIndex -AddressFamily $fam -ErrorAction SilentlyContinue|Where-Object{$_.IPAddress-notmatch'^(169\.254\.|fe80:)'}|Select-Object -First 1;if($local){$parts.Add('source='+[string]$local.IPAddress)}}}catch{$parts.Add('route=unavailable')}
  }else{$parts.Add('endpoint-resolution=failed')}
  return Hash-Text 'network-route-v1' ([string]::Join('|',$parts))
}
function Get-GeneratedProfileFingerprint($Profile){
  $id=if(Has-Property $Profile 'id'){([string]$Profile.id).Trim()}else{([string]$env:HOMEVPN_PROFILE_ID).Trim()};$mode=([string]$env:HOMEVPN_MODE).Trim();$root=[string]$env:HOMEVPN_ROOT
  if([string]::IsNullOrWhiteSpace($root)-or[string]::IsNullOrWhiteSpace($mode)){return Hash-Text 'generated-profile-v1' ('missing|'+$id+'|'+$mode)}
  $candidates=@();if($id){$candidates+=Join-Path (Join-Path (Join-Path $root 'generated') $id) $mode};if($id-eq'router'){$candidates+=Join-Path (Join-Path $root 'generated') $mode};$dir=$null;foreach($candidate in $candidates){$candidate=Resolve-RouterVPNPrivateChild $root $candidate;if(Test-Path -LiteralPath $candidate -PathType Container){$dir=Get-Item -LiteralPath $candidate;break}}
  if(-not$dir){return Hash-Text 'generated-profile-v1' ('missing|'+$id+'|'+$mode)}
  $all=@(Get-ChildItem -LiteralPath $dir.FullName -Recurse -Force);foreach($item in $all){if(($item.Attributes -band [IO.FileAttributes]::ReparsePoint)-ne0){throw 'Generated MTU path profile contains a reparse point.'}};$files=@($all|Where-Object{-not$_.PSIsContainer}|Sort-Object FullName);if($files.Count-gt128){throw 'Generated MTU path profile has too many files.'};$total=[int64]0;$parts=New-Object 'System.Collections.Generic.List[string]'
  foreach($file in $files){if($file.Length-gt4MB){throw 'Generated MTU path profile file exceeds safety limit.'};$total+=$file.Length;if($total-gt16MB){throw 'Generated MTU path profile exceeds safety limit.'};$rel=$file.FullName.Substring($dir.FullName.Length).TrimStart([char]'\',[char]'/');$hash=(Get-FileHash -Algorithm SHA256 -LiteralPath $file.FullName).Hash.ToLowerInvariant();$parts.Add($rel+'='+$hash)}
  return Hash-Text 'generated-profile-v1' ([string]::Join('|',$parts))
}
function Path-Context($Profile){
  $graph=Get-MtuGraphContext
  $endpoint=if($graph){$graph.endpoint}else{([string]$Profile.endpoint).Trim().ToLowerInvariant()}
  $mode=([string]$env:HOMEVPN_MODE).Trim().ToLowerInvariant();$logical=([string]$env:HOMEVPN_LOGICAL_MODE).Trim().ToLowerInvariant();$base=([string]$env:HOMEVPN_BASE).Trim().ToLowerInvariant();$family=([string]$env:HOMEVPN_IP_FAMILY).Trim().ToLowerInvariant()
  $id=if(Has-Property $Profile 'id'){([string]$Profile.id).Trim().ToLowerInvariant()}else{([string]$env:HOMEVPN_PROFILE_ID).Trim().ToLowerInvariant()}
  if(-not$family){$ip=Resolve-EndpointIP $endpoint;if($ip){$family=if($ip.AddressFamily-eq[Net.Sockets.AddressFamily]::InterNetworkV6){'6'}else{'4'}}else{$family='unknown'}}
  $network=Get-NetworkFingerprint $Profile;$generated=Get-GeneratedProfileFingerprint $Profile;$graphIdentity=''
  if($graph){$graphIdentity=[string]::Join('|',@($graph.scope,$graph.token,$graph.control_id,$graph.entry_id,$graph.endpoint));$generated=Hash-Text 'mtu-owned-graph-v1' ($generated+[char]0+$graphIdentity)}
  $parts=@($endpoint,$mode,$logical,$base,$family,$id,$network,$generated);if($graph){$parts+=,$graphIdentity}
  $raw=[string]::Join('|',$parts)
  [pscustomobject]@{Key=(Hash-Text 'mtu-path-v2' $raw);Network=$network;Generated=$generated}
}
function Path-Key($Profile){return (Path-Context $Profile).Key}
function Get-MtuGuardSettings($Profile){
  $graph=Get-MtuGraphContext;$control=$Profile;$runtimeId=[string]$Profile.id;$controlId=$runtimeId;$endpoint=[string]$Profile.endpoint
  if($graph){
    $store=Get-RouterVPNProfileStore (Root-Path)
    $entry=Get-RouterVPNSelectedProfile $store $graph.entry_id;$control=Get-RouterVPNSelectedProfile $store $graph.control_id
    $ip=$null
    if([string]$entry.id-cne$graph.entry_id-or[string]$control.id-cne$graph.control_id-or-not[Net.IPAddress]::TryParse(([string]$entry.endpoint).Trim('[',']'),[ref]$ip)-or$ip.ToString()-cne$graph.endpoint){throw 'Captured MTU graph physical entry or control identity changed.'}
    $runtimeId=$graph.entry_id;$controlId=$graph.control_id;$endpoint=$graph.endpoint
  }
  $policy=if(Has-Property $control 'kill_switch_policy'){([string]$control.kill_switch_policy).ToLowerInvariant()}else{'off'}
  if($policy-cnotin@('off','on-connect','always')){throw 'Invalid captured MTU control policy.'}
  $lan=(Has-Property $control 'home_lan_access')-and[bool]$control.home_lan_access
  return [pscustomobject]@{RuntimeId=$runtimeId;ControlId=$controlId;Endpoint=$endpoint;Policy=$policy;LAN=$lan}
}
function Ensure-KillSwitch($Profile,[string]$Alias){
  $settings=Get-MtuGuardSettings $Profile
  if($settings.Policy-eq'off'){return}
  $helper=Join-Path $PSScriptRoot 'windows-kill-switch.ps1';if(-not(Test-Path -LiteralPath $helper)){throw 'Windows kill-switch helper is missing.'}
  $environment=[Environment]::GetEnvironmentVariables('Process');$saved=@{}
  foreach($name in $environment.Keys){if($name.StartsWith('HOMEVPN_MTU_')-or$name.StartsWith('HOMEVPN_NATIVE_')-or$name.StartsWith('HOMEVPN_NODE_')-or$name-eq'HOMEVPN_EXTERNAL_SESSION'){$saved[$name]=[string]$environment[$name]}}
  foreach($name in @('HOMEVPN_PROFILE_ID','HOMEVPN_POLICY_PROFILE_ID','HOMEVPN_ENDPOINT')){$saved[$name]=[Environment]::GetEnvironmentVariable($name,'Process')}
  try{
    foreach($name in $saved.Keys){Remove-Item -LiteralPath ('Env:'+$name) -ErrorAction SilentlyContinue}
    $env:HOMEVPN_PROFILE_ID=$settings.RuntimeId;$env:HOMEVPN_POLICY_PROFILE_ID=$settings.ControlId;$env:HOMEVPN_ENDPOINT=$settings.Endpoint
    $lan=if($settings.LAN){'true'}else{'false'}
    & $helper -Action prepare -Root (Root-Path) -TunnelAlias $Alias -Endpoint $settings.Endpoint -Policy $settings.Policy -HomeLANAccess $lan
    if($LASTEXITCODE-ne0){throw 'Windows kill switch could not be enforced before MTU optimization.'}
  }finally{foreach($name in $saved.Keys){if($null-eq$saved[$name]){Remove-Item -LiteralPath ('Env:'+$name) -ErrorAction SilentlyContinue}else{[Environment]::SetEnvironmentVariable($name,$saved[$name],'Process')}}}
}

function Invoke-ApplyMeasured([bool]$Rollback){
  Require-Admin
  $alias=([string]$env:HOMEVPN_MTU_APPLY_INTERFACE).Trim();$familyRaw=([string]$env:HOMEVPN_MTU_APPLY_FAMILY).Trim();$valueRaw=([string]$env:HOMEVPN_MTU_APPLY_VALUE).Trim()
  if([string]::IsNullOrWhiteSpace($alias)-or$familyRaw-notin@('4','6')-or$valueRaw-notmatch'^\d+$'){throw 'MTU apply requires an explicit measured interface, IP family, and MTU.'}
  $family=if($familyRaw-eq'6'){'IPv6'}else{'IPv4'};$value=[int]$valueRaw;$previous=Read-Mtu $alias $family
  if($Rollback){Set-Mtu $alias $family $value;[pscustomobject]@{ok=$true;owner_token=(Get-MtuOwnerCapability).Token;interface=$alias;family=[int]$familyRaw;previous_mtu=$previous;applied_mtu=$value;rollback=$true}|ConvertTo-Json -Depth 10;return}
  $ctx=Read-Store;$profile=$ctx.Profile;$policy=if(Has-Property $profile 'mtu_policy'){([string]$profile.mtu_policy).ToLowerInvariant()}else{'default'};if($policy-ne'auto'){throw 'MTU policy changed before measured result adoption.'}
  Prove-Node $profile;$target=if((Has-Property $profile 'daita_host')-and$profile.daita_host){[string]$profile.daita_host}else{'10.77.0.1'};$ip=Private-IP $target;$activeFamily=Address-Family $ip
  if($activeFamily-ne$family){throw 'Active MTU path IP family changed before adoption.'};$activeAlias=Route-Alias $target;if($activeAlias-ne$alias){throw 'Active MTU path interface changed before adoption.'}
  Ensure-KillSwitch $profile $alias;$path=Path-Context $profile;$expected=([string]$env:HOMEVPN_MTU_EXPECTED_PATH_KEY).Trim();if([string]::IsNullOrWhiteSpace($expected)-or$path.Key-ne$expected){throw 'Active MTU path fingerprint changed before adoption.'}
  try{Set-Mtu $alias $family $value;Prove-Node $profile}catch{$operationError=$_;try{Set-Mtu $alias $family $previous}catch{throw 'MTU adoption failed and captured interface rollback was not confirmed.'};throw $operationError}
  [pscustomobject]@{ok=$true;owner_token=(Get-MtuOwnerCapability).Token;interface=$alias;family=[int]$familyRaw;previous_mtu=$previous;applied_mtu=$value;path_key=$path.Key;network_fingerprint=$path.Network;profile_fingerprint=$path.Generated;rollback=$false}|ConvertTo-Json -Depth 10
}

if($Action-eq'self-test'){
  $sample=@([pscustomobject]@{mtu=1380;working=$true;success_ratio=1.0;mbps=100.0;median_rtt_ms=10.0},[pscustomobject]@{mtu=1360;working=$true;success_ratio=1.0;mbps=102.0;median_rtt_ms=9.9},[pscustomobject]@{mtu=1340;working=$false;success_ratio=.5;mbps=130.0;median_rtt_ms=8.0});if((Pick-Winner $sample).mtu-ne1380){throw 'Winner tie policy self-test failed'};if((Candidate-Mtus 1380)[0]-ne1380){throw 'Candidate ceiling self-test failed'}
  $profile=[pscustomobject]@{id='node';endpoint='203.0.113.10'};$old=[string]$env:HOMEVPN_NETWORK_CONTEXT;try{$env:HOMEVPN_NETWORK_CONTEXT='wifi-a';$first=Path-Key $profile;$env:HOMEVPN_NETWORK_CONTEXT='cellular-b';$second=Path-Key $profile;if($first-eq$second){throw 'Network-change path-key self-test failed'}}finally{$env:HOMEVPN_NETWORK_CONTEXT=$old};Write-Output 'MTU throughput optimizer Windows self-test OK';exit 0
}
if($Action-eq'apply'){Invoke-ApplyMeasured $false;exit 0}
if($Action-eq'restore'){Invoke-ApplyMeasured $true;exit 0}

Require-Admin;$ctx=Read-Store;$profile=$ctx.Profile;$policy=if(Has-Property $profile 'mtu_policy'){([string]$profile.mtu_policy).ToLowerInvariant()}else{'default'};if($policy-ne'auto'-and$env:HOMEVPN_MTU_OPTIMIZE_FORCE-notin@('1','true','yes')){throw 'Set this node MTU policy to Auto before running Optimize MTU.'};if($env:HOMEVPN_JUMBO-eq'true'){throw 'Jumbo is explicit; disable Jumbo before automatic MTU optimization.'}
Prove-Node $profile;$target=if((Has-Property $profile 'daita_host')-and$profile.daita_host){[string]$profile.daita_host}else{'10.77.0.1'};$ip=Private-IP $target;$port=if((Has-Property $profile 'daita_port')-and[int]$profile.daita_port-gt0){[int]$profile.daita_port}else{45999};$alias=Route-Alias $target;$family=Address-Family $ip;$familyNumber=if($family-eq'IPv6'){6}else{4};$original=Read-Mtu $alias $family;Ensure-KillSwitch $profile $alias;$ceiling=if((Has-Property $profile 'effective_mtu')-and[int]$profile.effective_mtu-ge[Math]::Max($MinMtu,(Minimum-Mtu $true))){[int]$profile.effective_mtu}else{[Math]::Min($MaxMtu,$original)};$results=New-Object System.Collections.ArrayList;$winner=$null
try{foreach($mtu in @(Candidate-Mtus $ceiling)){Set-Mtu $alias $family $mtu;Start-Sleep -Milliseconds 120;Prove-Node $profile;[void]$results.Add((Bench-Candidate $ip $port $mtu))};$winner=Pick-Winner @($results);Set-Mtu $alias $family ([int]$winner.mtu);Prove-Node $profile;$path=Path-Context $profile;$adopted=$true;if($Action-eq'measure'){Set-Mtu $alias $family $original;$adopted=$false};[pscustomobject]@{ok=$true;owner_token=(Get-MtuOwnerCapability).Token;interface=$alias;family=$familyNumber;original_mtu=$original;winner=$winner;results=@($results);path_key=$path.Key;network_fingerprint=$path.Network;profile_fingerprint=$path.Generated;adopted=$adopted;durable_adoption=$false;durable_owner='AI-Board-VPN Go controller /api/mtu/retest'}|ConvertTo-Json -Depth 20}catch{$operationError=$_;try{Set-Mtu $alias $family $original}catch{throw 'MTU optimization failed and captured interface rollback was not confirmed.'};throw $operationError}
