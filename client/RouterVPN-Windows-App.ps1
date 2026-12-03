param(
    [string]$BaseUrl = 'http://127.0.0.1:8788',
    [switch]$SelfTest,
    [string]$ControllerPipe,
    [long]$ControllerParentHandle
)

$ErrorActionPreference='Stop'
$SelfTestReportDirectory=[IO.Directory]::GetCurrentDirectory()
function Write-RouterVPNConnectionSelfTestStage([string]$Stage){
    if(-not$SelfTest-or$env:ROUTERVPN_CONNECTION_SELF_TEST-cne'1'-or$env:ROUTERVPN_CAPTURE_SELF_TEST_LAYOUT-cne'1'){return}
    if($Stage-cnotin @('controller-module','controller-handoff','controller-status','wpf-assemblies','load-mtu','load-dns','load-profile-settings','load-session-mutation','load-unified-shell','load-telemetry','load-speed-lab','load-tor-bridge','product-composition','self-test-contract','product-layout')){return}
    try{[Console]::Error.WriteLine('AI-Board-VPN Windows app stage: '+$Stage)}catch{} # Diagnostic output cannot replace the original operation or error.
}
$SelfTestStage='controller-module'
Write-RouterVPNConnectionSelfTestStage 'controller-module'
function Write-RouterVPNSelfTestFailure {
    param($Failure,[string]$Stage)
    # Only the original-user native self-test can request this fixed receipt.
    # Its working directory already passed the launcher's private-root proof.
    # Never copy raw error/config text, a bearer, or an arbitrary report path.
    if(-not$SelfTest-or$env:ROUTERVPN_CAPTURE_SELF_TEST_LAYOUT-cne'1'){return}
    try{
        $Chain=@();$Current=$Failure.Exception
        for($Index=0;$Index-lt4-and$null-ne$Current;$Index++){
            $Message=[string]$Current.Message;$Sample=$Message.Substring(0,[Math]::Min(4096,$Message.Length))
            $Hasher=[Security.Cryptography.SHA256]::Create()
            try{$Digest=([BitConverter]::ToString($Hasher.ComputeHash([Text.Encoding]::UTF8.GetBytes($Sample)))).Replace('-','').ToLowerInvariant()}finally{$Hasher.Dispose()}
            $Markers=@();foreach($Marker in @('Windows product self-test missing','Windows layout missing visible','Windows layout has an unusable','Windows layout lost the scrollable controls','Windows layout clips','contract drifted','Cannot bind argument','Unable to find type','Exception calling','STA')){if($Sample.Contains($Marker)){$Markers+=$Marker}}
            $Controls=@();foreach($ControlName in @('UnifiedConnectButton','UnifiedKillSwitch','UnifiedForwardButton','UnifiedMultihop','UnifiedSettingsButton','UnifiedModeCombo','UnifiedDnsCombo')){if($Sample.Contains($ControlName)){$Controls+=$ControlName}}
            $Item=[ordered]@{type=$Current.GetType().FullName;hresult=[long]$Current.HResult;message_characters=$Message.Length;sample_characters=$Sample.Length;sample_sha256=$Digest;markers=$Markers;controls=$Controls}
            foreach($Field in @('LineNumber','LinePosition')){$Property=$Current.PSObject.Properties[$Field];if($null-ne$Property-and$Property.Value-is[int]){$Item[$Field]=[int]$Property.Value}}
            $Chain+=[pscustomobject]$Item;$Current=$Current.InnerException
        }
        $ErrorID=[string]$Failure.FullyQualifiedErrorId;$IDSample=$ErrorID.Substring(0,[Math]::Min(4096,$ErrorID.Length))
        $Hasher=[Security.Cryptography.SHA256]::Create()
        try{$IDDigest=([BitConverter]::ToString($Hasher.ComputeHash([Text.Encoding]::UTF8.GetBytes($IDSample)))).Replace('-','').ToLowerInvariant()}finally{$Hasher.Dispose()}
        $Source=[IO.Path]::GetFileName([string]$Failure.InvocationInfo.ScriptName)
        if($Source-cnotmatch'^RouterVPN-Windows-[A-Za-z0-9-]+\.ps(m)?1$'){$Source='composed-or-external'}
        $Frames=@();foreach($Line in @(([string]$Failure.ScriptStackTrace)-split'\r?\n')|Select-Object -First 8){
            if($Line-match'^at ([A-Za-z0-9_<>-]{1,80}), (.*): line ([0-9]{1,7})$'){
                $Function=$Matches[1];$FrameSource=[IO.Path]::GetFileName($Matches[2]);$Number=[int]$Matches[3]
                if($FrameSource-cnotmatch'^RouterVPN-Windows-[A-Za-z0-9-]+\.ps(m)?1$'){$FrameSource='composed-or-external'}
                $Frames+=@{function=$Function;source=$FrameSource;line=$Number}
            }
        }
        $Report=[ordered]@{schema=1;phase=$Stage;category=[string]$Failure.CategoryInfo.Category;error_id_characters=$ErrorID.Length;error_id_sample_characters=$IDSample.Length;error_id_sample_sha256=$IDDigest;source=$Source;line=[int]$Failure.InvocationInfo.ScriptLineNumber;column=[int]$Failure.InvocationInfo.OffsetInLine;frames=$Frames;exceptions=$Chain}
        $Bytes=[Text.Encoding]::UTF8.GetBytes(($Report|Microsoft.PowerShell.Utility\ConvertTo-Json -Depth 6 -Compress))
        if($Bytes.Length-gt16384){return}
        $File=[IO.File]::Open([IO.Path]::Combine($SelfTestReportDirectory,'windows-self-test-error.json'),[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
        try{$File.Write($Bytes,0,$Bytes.Length)}finally{$File.Dispose()}
    }catch{} # Diagnostics cannot replace the original failure or owner retirement.
}
try{
# Read the loaded function directly. Even a provider cmdlet lookup can trigger
# module initialization before the captured controller pipe is opened.
if($null-eq${function:New-RouterVPNControllerClient}){
    Import-Module ([IO.Path]::Combine($PSScriptRoot,'RouterVPN-Windows-ControllerTransport.psm1')) -Global -ErrorAction Stop
}

$Handoff=@{}
foreach($Name in @('ControllerPipe','ControllerParentHandle')){if($PSBoundParameters.ContainsKey($Name)){$Handoff[$Name]=$PSBoundParameters[$Name]}}
$SelfTestStage='controller-handoff'
Write-RouterVPNConnectionSelfTestStage 'controller-handoff'
$CapturedBase=Initialize-RouterVPNControllerTransport @Handoff
try{
$SelfTestStage='controller-status'
Write-RouterVPNConnectionSelfTestStage 'controller-status'
if(-not$PSBoundParameters.ContainsKey('BaseUrl')){$BaseUrl=$CapturedBase}
$BaseUrl=$BaseUrl.TrimEnd('/')
if($BaseUrl-cne$CapturedBase){throw 'AI-Board-VPN requires the fixed local controller captured by this UI owner.'}
Assert-RouterVPNControllerBaseUrl $BaseUrl
if($SelfTest-and$CapturedBase-ceq'https://127.0.0.1:8788'){
    $CapturedStatus=Invoke-RouterVPNControllerRequest -Uri ($BaseUrl+'/api/status') -Method Get -TimeoutSec 10
    if($null-eq$CapturedStatus-or$null-eq$CapturedStatus.PSObject.Properties['mode']-or$null-eq$CapturedStatus.PSObject.Properties['phase']-or
       [string]::IsNullOrWhiteSpace([string]$CapturedStatus.mode)-or[string]::IsNullOrWhiteSpace([string]$CapturedStatus.phase)){
        throw 'The owned Windows app self-test did not receive its captured controller status.'
    }
}

$SelfTestStage='wpf-assemblies'
Write-RouterVPNConnectionSelfTestStage 'wpf-assemblies'
Add-Type -AssemblyName PresentationFramework
Add-Type -AssemblyName PresentationCore
Add-Type -AssemblyName WindowsBase

# Windows PowerShell 5 treats UTF-8-without-BOM script files as the legacy ANSI
# code page. Read helper source explicitly as UTF-8 and dot-source ScriptBlocks so
# the unified shell may safely contain normal Unicode display glyphs without the
# parser turning an arrow into quote-like mojibake.
# Bind the first filesystem cmdlet to its system module, as the transport does
# for its first Add-Type. Cold unqualified discovery must not delay the app.
$SelfTestStage='load-mtu'
Write-RouterVPNConnectionSelfTestStage 'load-mtu'
$MTUHelpers=Microsoft.PowerShell.Management\Join-Path $PSScriptRoot 'RouterVPN-Windows-MTU.ps1'
if(-not(Test-Path -LiteralPath $MTUHelpers)){throw "AI-Board-VPN MTU helpers are missing: $MTUHelpers"}
$MTUSource=Get-Content -LiteralPath $MTUHelpers -Raw -Encoding UTF8
. ([ScriptBlock]::Create($MTUSource))
$SelfTestStage='load-dns'
Write-RouterVPNConnectionSelfTestStage 'load-dns'
$DNSMeasurementHelpers=Join-Path $PSScriptRoot 'RouterVPN-Windows-DNSMeasurement.ps1'
if(-not(Test-Path -LiteralPath $DNSMeasurementHelpers)){throw "AI-Board-VPN DNS measurement helpers are missing: $DNSMeasurementHelpers"}
$DNSMeasurementSource=Get-Content -LiteralPath $DNSMeasurementHelpers -Raw -Encoding UTF8
. ([ScriptBlock]::Create($DNSMeasurementSource))
$SelfTestStage='load-profile-settings'
Write-RouterVPNConnectionSelfTestStage 'load-profile-settings'
$ProfileSettingsHelpers=Join-Path $PSScriptRoot 'RouterVPN-Windows-ProfileSettings.ps1'
if(-not(Test-Path -LiteralPath $ProfileSettingsHelpers)){throw "AI-Board-VPN profile settings helpers are missing: $ProfileSettingsHelpers"}
$ProfileSettingsSource=Get-Content -LiteralPath $ProfileSettingsHelpers -Raw -Encoding UTF8
. ([ScriptBlock]::Create($ProfileSettingsSource))
$SelfTestStage='load-session-mutation'
Write-RouterVPNConnectionSelfTestStage 'load-session-mutation'
$SessionMutationHelpers=Join-Path $PSScriptRoot 'RouterVPN-Windows-SessionMutation.ps1'
if(-not(Test-Path -LiteralPath $SessionMutationHelpers)){throw "AI-Board-VPN Windows session-mutation helpers are missing: $SessionMutationHelpers"}
$SessionMutationSource=Get-Content -LiteralPath $SessionMutationHelpers -Raw -Encoding UTF8
. ([ScriptBlock]::Create($SessionMutationSource))
$SelfTestStage='load-unified-shell'
Write-RouterVPNConnectionSelfTestStage 'load-unified-shell'
$UnifiedShellHelpers=Join-Path $PSScriptRoot 'RouterVPN-Windows-UnifiedShell.ps1'
if(-not(Test-Path -LiteralPath $UnifiedShellHelpers)){throw "AI-Board-VPN unified shell helpers are missing: $UnifiedShellHelpers"}
$UnifiedShellSource=Get-Content -LiteralPath $UnifiedShellHelpers -Raw -Encoding UTF8
$UnifiedShellSource=Convert-RouterVPNWindowsUnifiedSessionMutation -Source $UnifiedShellSource
. ([ScriptBlock]::Create($UnifiedShellSource))
$SelfTestStage='load-telemetry'
Write-RouterVPNConnectionSelfTestStage 'load-telemetry'
$TelemetryHelpers=Join-Path $PSScriptRoot 'RouterVPN-Windows-Telemetry.ps1'
if(-not(Test-Path -LiteralPath $TelemetryHelpers)){throw "AI-Board-VPN telemetry helpers are missing: $TelemetryHelpers"}
$TelemetrySource=Get-Content -LiteralPath $TelemetryHelpers -Raw -Encoding UTF8
. ([ScriptBlock]::Create($TelemetrySource))
$SelfTestStage='load-speed-lab'
Write-RouterVPNConnectionSelfTestStage 'load-speed-lab'
$SpeedLabHelpers=Join-Path $PSScriptRoot 'RouterVPN-Windows-SpeedLab.ps1'
if(-not(Test-Path -LiteralPath $SpeedLabHelpers)){throw "AI-Board-VPN Speed Lab helpers are missing: $SpeedLabHelpers"}
$SpeedLabSource=Get-Content -LiteralPath $SpeedLabHelpers -Raw -Encoding UTF8
. ([ScriptBlock]::Create($SpeedLabSource))
$SelfTestStage='load-tor-bridge'
Write-RouterVPNConnectionSelfTestStage 'load-tor-bridge'
$TorBridgeHelpers=Join-Path $PSScriptRoot 'RouterVPN-Windows-TorBridge.ps1'
if(-not(Test-Path -LiteralPath $TorBridgeHelpers)){throw "AI-Board-VPN Tor bridge UI helpers are missing: $TorBridgeHelpers"}
$TorBridgeSource=Get-Content -LiteralPath $TorBridgeHelpers -Raw -Encoding UTF8
. ([ScriptBlock]::Create($TorBridgeSource))

# The shipping Windows product is composed from this launcher + the unified shell
# + telemetry + Speed Lab + Tor bridge transforms + Product-v2. Keep the controller
# contract declared here and verify the actual implementation during -SelfTest.
$UnifiedControllerContract=@(
    '/api/status','/api/profiles','/api/logical-modes','/api/strategy/auto','/api/strategy/smart-auto','/api/strategy/custom',
    '/api/connect-logical','/api/disconnect','/api/profile/select','/api/profile/latency','/api/profile/fastest',
    '/api/connection/live-latency','/api/connection/speed-test','/api/multihop/live-latency','/api/multihop/speed-test','/api/public-ip','/api/dns/retest','/api/emergency-stop',
    '/api/dns/measurement','/api/dns/measurement/cancel','/api/dns/measurement/select','/api/dns/policy',
    '/api/profile/device','/api/profile/startup','/api/profile/settings',
    '/api/mtu/status','/api/mtu/retest','/api/mtu/cancel','/api/speed-lab/options','/api/speed-lab/run','/api/tor-bridge/capabilities','/api/tor-bridge/import','/api/tor-bridge/connect'
)
$LegacyAutoAuditMarker='/api/auto'

$OnboardingSteps=@(
    @{Title='Welcome to AI-Board-VPN';Body='The map is the daily app. Setup Center remains the separate authenticated deployment/admin surface. Install this native app once, then securely add/select Router nodes or compatible Custom/external exits.'},
    @{Title='Map and nodes';Body='One normal node is selected by default. Router and Custom/external nodes share one catalog. Only real stored coordinates are plotted; AI-Board-VPN never fabricates a map pin from an IP address. The connect-side dropdown can live-test Router nodes and choose the fastest measured median RTT.'},
    @{Title='Connect and proof';Body='The main button changes Connect <-> Disconnect. Connected is asserted only after the selected-node private path proof. Live RTT beside the button measures the current private tunnel path; runtime/base/fallback, DNS proof and real public exit remain separate truth signals.'},
    @{Title='Modes';Body='SMART AUTO is the default mode. AUTO is a first-class mode. All logical presets remain discoverable and unavailable ones keep their exact readiness reason. CUSTOM orders one to eight complete native transports from application to outer network while keeping their protocol internals intact. Older required-layer presets retain catalog selection. Incompatible paths fail with a reason.'},
    @{Title='DNS and Settings';Body='DNS is changed from the control dock and detailed resolver setup/retest drills in. Settings contains kill switch, IPv6 On default, LAN policy, WireGuard / AmneziaWG base preference, Auto measured/fixed MTU, DAITA-like traffic padding, Jumbo TUN, AUTO encryption/obfuscation filters, forwarding ownership and Speed Lab with real throughput plus idle/download-loaded/upload-loaded latency.'},
    @{Title='Multihop';Body='Multihop is entry -> exit -> Internet. Entry and exit must be different and the graph must be supported by the real Windows dataplane. The main sheet shows live entry/exit direct RTT and, when connected, current multihop private-path RTT. Speed Lab can test the current graph or build a temporary direct/multihop/external graph without saving it.'},
    @{Title='Tor censorship bridges';Body='Tor bridge profiles can use obfs4, meek, Snowflake, WebTunnel, or validated Auto / Custom bridge-line sets. Windows x64 uses the packaged native Tor and pluggable-transport runtime when its capability checks pass. Windows ARM64 uses the packaged x64 Tor process only when Windows 11 reports emulation support and its execution checks pass; the VPN client and driver stay ARM64. Unsupported paths remain unavailable with a reason.'},
    @{Title='Windows permissions and recovery';Body='Full-device Wintun/TUN, routes, DNS and strict firewall enforcement can require Windows administrator/network-driver permission. WSL is not counted as the native dataplane. Use normal Disconnect for intentional exit and Emergency stop only for a stuck runtime.'},
    @{Title='Final checks';Body='After the first real connection, verify selected-node proof, selected DNS, actual public exit, IPv4/IPv6 leak behavior, kill switch, reconnect, network change, sleep/wake, live RTT, Speed Lab loaded latency, routed hop speed where multihop is active, and the current display scaling. Setup Center Full Guide remains the server/router administration source of truth.'}
)

function Get-OnboardingState{
    $raw=Read-RouterVPNUIState -LegacyDirectory $PSScriptRoot -Name 'windows-onboarding-v3.json'
    if(-not$raw){return [pscustomobject]@{done=$false;step=0}}
    try{$s=$raw|ConvertFrom-Json;return [pscustomobject]@{done=[bool]$s.done;step=[Math]::Max(0,[Math]::Min([int]$s.step,$OnboardingSteps.Count-1))}}catch{return [pscustomobject]@{done=$false;step=0}}
}
function Save-OnboardingState([int]$Step,[bool]$Done){Write-RouterVPNUIState -LegacyDirectory $PSScriptRoot -Name 'windows-onboarding-v3.json' -Text (@{version=3;done=$Done;step=$Step}|ConvertTo-Json -Compress)}
function global:Show-RouterVPNProductOnboarding{
    param([switch]$Force)
    # Latest map-first contract: normal startup must never open a modal in front
    # of Connect/Multihop/Settings/Mode/DNS. The full wizard remains available
    # explicitly from Help and can still preserve/rerun its persistent steps.
    if(-not$Force){return}
    $state=Get-OnboardingState;$step=0;$keepDone=[bool]$state.done
    while($true){
        [xml]$X=@'
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation" Title="AI-Board-VPN setup" Width="700" Height="470" MinWidth="540" MinHeight="400" WindowStartupLocation="CenterScreen" ResizeMode="CanResize" Background="#0B1020" Foreground="#F5F7FF"><Grid Margin="24"><Grid.RowDefinitions><RowDefinition Height="Auto"/><RowDefinition Height="Auto"/><RowDefinition Height="*"/><RowDefinition Height="Auto"/></Grid.RowDefinitions><TextBlock Name="Progress" Foreground="#93A4C7"/><TextBlock Name="Title" Grid.Row="1" FontSize="26" FontWeight="Bold" Margin="0,8,0,14" TextWrapping="Wrap"/><ScrollViewer Grid.Row="2" VerticalScrollBarVisibility="Auto"><TextBlock Name="Body" FontSize="15" LineHeight="24" TextWrapping="Wrap" Foreground="#E8ECF8"/></ScrollViewer><Grid Grid.Row="3" Margin="0,18,0,0"><Grid.ColumnDefinitions><ColumnDefinition Width="Auto"/><ColumnDefinition Width="Auto"/><ColumnDefinition Width="*"/><ColumnDefinition Width="Auto"/></Grid.ColumnDefinitions><Button Name="Back" Content="Back" Padding="14,8" Margin="0,0,8,0"/><Button Name="Close" Grid.Column="1" Content="Close and resume later" Padding="14,8"/><Button Name="Next" Grid.Column="3" Content="Next" Padding="18,8" IsDefault="True"/></Grid></Grid></Window>
'@
        $reader=New-Object System.Xml.XmlNodeReader $X;$d=[Windows.Markup.XamlReader]::Load($reader);$d.FindName('Progress').Text="Step $($step+1) of $($OnboardingSteps.Count) - app onboarding is separate from Setup Center";$d.FindName('Title').Text=[string]$OnboardingSteps[$step].Title;$d.FindName('Body').Text=[string]$OnboardingSteps[$step].Body;$d.FindName('Back').IsEnabled=$step-gt0;$d.FindName('Next').Content=if($step-eq$OnboardingSteps.Count-1){'Finish'}else{'Next'};$d.FindName('Back').Add_Click({$d.Tag='back';$d.Close()});$d.FindName('Close').Add_Click({$d.Tag='close';$d.Close()});$d.FindName('Next').Add_Click({$d.Tag='next';$d.Close()});[void]$d.ShowDialog();$choice=[string]$d.Tag
        if($choice-eq'back'){$step=[Math]::Max(0,$step-1);Save-OnboardingState $step $keepDone;continue};if($choice-eq'next'){if($step-ge$OnboardingSteps.Count-1){Save-OnboardingState 0 $true;return};$step++;Save-OnboardingState $step $keepDone;continue};Save-OnboardingState $step $keepDone;return
    }
}

function Set-RouterVPNProductHelpBinding {
    param([Parameter(Mandatory=$true)][string]$Source)
    # Every shell layer inserts handlers before the startup marker. Matching
    # from Help through that marker would erase the generated app bindings.
    # Parse without executing, then replace only Help's script-block argument.
    $Ast=[ScriptBlock]::Create($Source).Ast
    $Bindings=@($Ast.FindAll({
        param($Node)
        $Node -is [System.Management.Automation.Language.InvokeMemberExpressionAst] -and
        -not $Node.Static -and
        $Node.Member -is [System.Management.Automation.Language.StringConstantExpressionAst] -and
        $Node.Member.Value -eq 'Add_Click' -and
        $Node.Expression.Extent.Text -match '^\(\s*Control\s+[''"]TutorialButton[''"]\s*\)$'
    },$true))
    if($Bindings.Count -ne 1){throw 'AI-Board-VPN Windows full-onboarding Help seam drifted: expected exactly one Help binding.'}
    $Binding=$Bindings[0]
    if($Binding.Arguments.Count -ne 1 -or $Binding.Arguments[0] -isnot [System.Management.Automation.Language.ScriptBlockExpressionAst]){
        throw 'AI-Board-VPN Windows full-onboarding Help seam drifted: expected one callback script block.'
    }
    $Callback=$Binding.Arguments[0].Extent
    # PowerShell AST offsets and .NET Substring both count UTF-16 code units;
    # Unicode before the callback and CRLF source therefore remain intact.
    return $Source.Substring(0,$Callback.StartOffset)+
        '{Show-RouterVPNProductOnboarding -Force}'+
        $Source.Substring($Callback.EndOffset)
}

$SelfTestStage='product-composition'
Write-RouterVPNConnectionSelfTestStage 'product-composition'
$Product=Join-Path $PSScriptRoot 'RouterVPN-Windows-Product-v2.ps1'
if(-not(Test-Path -LiteralPath $Product)){throw "AI-Board-VPN native Windows product shell is missing: $Product"}
$ProductSource=Get-Content -LiteralPath $Product -Raw -Encoding UTF8
$ProductSource=Convert-RouterVPNWindowsProductSessionMutation -Source $ProductSource

$AdaptiveLayout=@(
    @('Height="800" Width="1180" MinHeight="680" MinWidth="980"','Height="720" Width="1040" MinHeight="480" MinWidth="640"'),
    @('<RowDefinition Height="240"/>','<RowDefinition Height="2*" MinHeight="140"/>'),
    @('TextWrapping="Wrap" Width="760" Margin="8,4,0,0"','TextWrapping="Wrap" MaxWidth="760" Margin="8,4,0,0"'),
    @('<TextBox Name="DiagnosticsBox" Height="380"','<TextBox Name="DiagnosticsBox" MinHeight="180"')
)
foreach($pair in $AdaptiveLayout){if(-not$ProductSource.Contains($pair[0])){throw "AI-Board-VPN adaptive Windows layout contract drifted before: $($pair[0])"};$ProductSource=$ProductSource.Replace($pair[0],$pair[1])}

$SelfTestSourceRead='$Source=Get-Content -LiteralPath $MyInvocation.MyCommand.Path -Raw'
$SelfTestSourceReadFixed='$Source=Get-Content -LiteralPath $env:ROUTER_VPN_PRODUCT_SOURCE -Raw -Encoding UTF8'
if(-not$ProductSource.Contains($SelfTestSourceRead)){throw 'AI-Board-VPN Windows product self-test source-path contract drifted.'}
$ProductSource=$ProductSource.Replace($SelfTestSourceRead,$SelfTestSourceReadFixed)

$ProductSource=Add-RouterVPNUnifiedWindowsShell -ProductSource $ProductSource
$ProductSource=Add-RouterVPNTelemetryWindowsShell -ProductSource $ProductSource
$ProductSource=Add-RouterVPNSpeedLabWindowsShell -ProductSource $ProductSource
$ProductSource=Add-RouterVPNTorBridgeWindowsShell -ProductSource $ProductSource
$ProductSource=Set-RouterVPNProductHelpBinding -Source $ProductSource
$ProductScript=[ScriptBlock]::Create($ProductSource)

$PreviousProductSource=$env:ROUTER_VPN_PRODUCT_SOURCE;$env:ROUTER_VPN_PRODUCT_SOURCE=$Product
try{
    if($SelfTest){
        $SelfTestStage='self-test-contract'
        Write-RouterVPNConnectionSelfTestStage 'self-test-contract'
        $self=Get-Content -LiteralPath $MyInvocation.MyCommand.Path -Raw -Encoding UTF8
        foreach($marker in @('RouterVPN-Windows-SessionMutation.ps1','Convert-RouterVPNWindowsProductSessionMutation','Convert-RouterVPNWindowsUnifiedSessionMutation','RouterVPN-Windows-Telemetry.ps1','RouterVPN-Windows-SpeedLab.ps1','RouterVPN-Windows-TorBridge.ps1','Add-RouterVPNUnifiedWindowsShell','Add-RouterVPNTelemetryWindowsShell','Add-RouterVPNSpeedLabWindowsShell','Add-RouterVPNTorBridgeWindowsShell','windows-onboarding-v3.json','Show-RouterVPNProductOnboarding -Force','SMART AUTO is the default mode','IPv6 On default','Auto measured/fixed MTU','DAITA-like traffic padding','AUTO encryption/obfuscation filters','Tor censorship bridges')){if(-not$self.Contains($marker)){throw "Windows unified launcher self-test missing $marker"}}
        foreach($marker in $UnifiedControllerContract){if(-not$UnifiedShellSource.Contains($marker)-and-not$TelemetrySource.Contains($marker)-and-not$SpeedLabSource.Contains($marker)-and-not$TorBridgeSource.Contains($marker)-and-not$ProductSource.Contains($marker)-and-not$MTUSource.Contains($marker)-and-not$DNSMeasurementSource.Contains($marker)-and-not$ProfileSettingsSource.Contains($marker)){throw "Windows composed controller contract missing $marker"}}
        # Controller routes and helper-internal telemetry/Speed-Lab fields are
        # enforced by the composed-source contract above and the helpers' own
        # self-tests. This list intentionally guards Product-v2 UI seams only.
        foreach($marker in @('UnifiedShell','UnifiedMapCanvas','UnifiedConnectButton','UnifiedFastestNode','UnifiedLiveLatency','UnifiedForwardButton','UnifiedKillSwitch','UnifiedMultihop','UnifiedMultihopLatency','UnifiedPerformanceButton','UnifiedModeCombo','UnifiedDnsCombo','UnifiedTorButton','Tor bridges','ShowUnifiedTorBridgeBuilder','SMART AUTO','New CUSTOM preset','Snowflake','WebTunnel','Auto / Custom','System.Collections.Generic.HashSet','real stored coordinates')){if(-not$ProductSource.Contains($marker)){throw "Windows unified product self-test missing $marker"}}
        $SelfTestStage='product-layout'
        Write-RouterVPNConnectionSelfTestStage 'product-layout'
        & $ProductScript -BaseUrl $BaseUrl -SelfTest
    }else{Show-RouterVPNProductOnboarding;& $ProductScript -BaseUrl $BaseUrl}
    if(-not$?){throw 'AI-Board-VPN native Windows product shell failed.'}
}finally{if($null-eq$PreviousProductSource){Remove-Item Env:ROUTER_VPN_PRODUCT_SOURCE -ErrorAction SilentlyContinue}else{$env:ROUTER_VPN_PRODUCT_SOURCE=$PreviousProductSource}}

# Native shipping contract: map-first WPF daily app; one Connect/Disconnect action;
# normal startup never blocks the map with onboarding; Help force-opens the full saved native onboarding wizard;
# fastest-node side dropdown; live path RTT; quick kill switch; Forward shortcut;
# real multihop with live IN/OUT/PATH RTT; Settings->Mode->DNS; native Speed Lab with current/temporary direct/multihop/external paths, real HTTPS Mbps, idle/download-loaded/upload-loaded latency and Auto/Custom min/max timing;
# Tor bridge profile builder for obfs4/meek/Snowflake/WebTunnel/Custom with truthful Windows runtime unavailability;
# SMART AUTO default; AUTO first-class; visible readiness; GUI CUSTOM presets;
# real-coordinate map with measured node ms; fixed local controller only; no browser/PWA final shell.

}catch{Write-RouterVPNSelfTestFailure $_ $SelfTestStage;throw}finally{Close-RouterVPNControllerTransport}
}catch{Write-RouterVPNSelfTestFailure $_ $SelfTestStage;throw}
