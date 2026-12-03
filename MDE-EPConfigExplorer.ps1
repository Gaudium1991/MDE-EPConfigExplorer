<#
.SYNOPSIS
    MDE Endpoint Protection Config Explorer
    Export HTML navigabile e confronto delle configurazioni Endpoint Protection
    di Microsoft Defender for Endpoint (Intune / MDE Security Settings Management + API MDE).

.DESCRIPTION
    Interfaccia grafica (WinForms) con tre schede:
      1. Export     - autenticazione App Registration (client credentials) e generazione di un
                      report HTML autonomo e navigabile con tutte le policy Endpoint Protection,
                      impostazioni configurate, assegnazioni (gruppi inclusi/esclusi, filtri),
                      device group, tag e indicatori MDE.
      2. Confronto  - importa un export HTML generato da questo strumento (baseline) e lo confronta
                      con la configurazione attuale del tenant oppure con un secondo export HTML,
                      mostrando le differenze ed esportandole in HTML.
      3. Permessi   - permessi API necessari e procedura di configurazione.

    Lo script e' in sola lettura: esegue esclusivamente chiamate GET verso Microsoft Graph
    e verso le API di Microsoft Defender for Endpoint. Il client secret non viene salvato.

    Permessi applicativi (Application permissions) richiesti, con admin consent:
      Microsoft Graph
        - DeviceManagementConfiguration.Read.All
        - Group.Read.All            (in alternativa GroupMember.Read.All)
      WindowsDefenderATP (API Microsoft Defender for Endpoint)
        - Machine.Read.All
        - Ti.Read.All

.PARAMETER Export
    Modalita' riga di comando: genera l'export HTML della configurazione.
.PARAMETER Compare
    Modalita' riga di comando: confronta -Baseline con il tenant attuale oppure con -Other.
.PARAMETER TestAccess
    Modalita' riga di comando: verifica autenticazione e permessi.
.PARAMETER TenantId
    Tenant ID (o dominio). In alternativa variabile d'ambiente MDE_TENANT_ID, altrimenti viene richiesto.
.PARAMETER AppId
    Application (client) ID. In alternativa variabile d'ambiente MDE_APP_ID, altrimenti viene richiesto.
.PARAMETER ClientSecret
    Sconsigliato (resta nella cronologia della shell). Preferire la variabile d'ambiente
    MDE_CLIENT_SECRET oppure l'inserimento nascosto richiesto all'avvio.
.PARAMETER OutputFolder
    Cartella di destinazione dei report (default: Documenti/MDE-EP-Exports).
.PARAMETER Baseline
    Export HTML di riferimento per il confronto.
.PARAMETER Other
    Secondo export HTML da confrontare. Se omesso il confronto avviene con il tenant attuale.
.PARAMETER Open
    Apre il report generato nel browser predefinito.

.EXAMPLE
    # Interfaccia grafica (solo Windows)
    powershell.exe -ExecutionPolicy Bypass -File .\MDE-EPConfigExplorer.ps1

.EXAMPLE
    # Riga di comando (Windows, macOS, Linux con PowerShell 7)
    pwsh ./MDE-EPConfigExplorer.ps1 -TestAccess -TenantId <tenant> -AppId <app>
    pwsh ./MDE-EPConfigExplorer.ps1 -Export -TenantId <tenant> -AppId <app> -Open
    pwsh ./MDE-EPConfigExplorer.ps1 -Compare -Baseline ./export.html -TenantId <tenant> -AppId <app>
    pwsh ./MDE-EPConfigExplorer.ps1 -Compare -Baseline ./vecchio.html -Other ./nuovo.html

.NOTES
    Requisiti: GUI   -> Windows, Windows PowerShell 5.1 oppure PowerShell 7.x.
               CLI   -> PowerShell 7.x su Windows, macOS o Linux (oppure Windows PowerShell 5.1).
    Codici di uscita CLI: 0 = ok / nessuna differenza, 1 = errore, 2 = confronto con differenze.
#>
[CmdletBinding(DefaultParameterSetName = 'Gui')]
param(
    [Parameter(ParameterSetName = 'Export', Mandatory = $true)][switch]$Export,
    [Parameter(ParameterSetName = 'Compare', Mandatory = $true)][switch]$Compare,
    [Parameter(ParameterSetName = 'Test', Mandatory = $true)][switch]$TestAccess,
    [string]$TenantId,
    [string]$AppId,
    [string]$ClientSecret,
    [string]$OutputFolder,
    [Parameter(ParameterSetName = 'Compare', Mandatory = $true)][string]$Baseline,
    [Parameter(ParameterSetName = 'Compare')][string]$Other,
    [switch]$NoLegacy,
    [switch]$NoMachines,
    [switch]$NoMachineList,
    [switch]$NoIndicators,
    [switch]$Open
)

#region Bootstrap -----------------------------------------------------------------------------
$script:CliMode   = $PSCmdlet.ParameterSetName -ne 'Gui'
$script:OnWindows = ($PSVersionTable.PSEdition -eq 'Desktop') -or $IsWindows

if (-not $script:CliMode -and -not $script:OnWindows) {
    Write-Host 'L''interfaccia grafica e'' disponibile solo su Windows. Su questo sistema usare la riga di comando:' -ForegroundColor Yellow
    Write-Host ''
    Write-Host '  pwsh ./MDE-EPConfigExplorer.ps1 -TestAccess -TenantId <tenant> -AppId <app>'
    Write-Host '  pwsh ./MDE-EPConfigExplorer.ps1 -Export     -TenantId <tenant> -AppId <app> [-OutputFolder <dir>] [-Open]'
    Write-Host '  pwsh ./MDE-EPConfigExplorer.ps1 -Compare    -Baseline <export.html> -TenantId <tenant> -AppId <app> [-Open]'
    Write-Host '  pwsh ./MDE-EPConfigExplorer.ps1 -Compare    -Baseline <export.html> -Other <export2.html> [-Open]'
    Write-Host ''
    Write-Host 'Il secret viene richiesto in modo nascosto (oppure variabile d''ambiente MDE_CLIENT_SECRET).'
    Write-Host 'Opzioni: -NoLegacy -NoMachines -NoMachineList -NoIndicators.  Dettagli: Get-Help ./MDE-EPConfigExplorer.ps1 -Full'
    exit 1
}

if (-not $script:CliMode -and [System.Threading.Thread]::CurrentThread.ApartmentState -ne 'STA') {
    # WinForms (in particolare le finestre di dialogo file) richiede un thread STA
    $exe = (Get-Process -Id $PID).Path
    Start-Process -FilePath $exe -ArgumentList @('-NoProfile', '-STA', '-ExecutionPolicy', 'Bypass', '-File', "`"$PSCommandPath`"")
    return
}

try { [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12 } catch { }

$script:ToolName    = 'MDE-EPConfigExplorer'
$script:ToolVersion = '1.0.0'

$script:Config = @{
    GraphBase  = 'https://graph.microsoft.com/beta'
    GraphScope = 'https://graph.microsoft.com/.default'
    MdeBase    = 'https://api.securitycenter.microsoft.com/api'
    MdeScope   = 'https://api.securitycenter.microsoft.com/.default'

    # Famiglie di template Endpoint security (Settings Catalog) considerate "Endpoint Protection".
    # Disk encryption, Account protection ed EPM sono escluse volutamente: aggiungerle qui se servono.
    TemplateFamilies = @{
        'endpointSecurityAntivirus'                    = 'Antivirus'
        'endpointSecurityFirewall'                     = 'Firewall'
        'endpointSecurityAttackSurfaceReduction'       = 'Attack Surface Reduction'
        'endpointSecurityEndpointDetectionAndResponse' = 'Endpoint Detection and Response'
        'endpointSecurityApplicationControl'           = 'App Control for Business'
    }
    # Baseline di sicurezza incluse solo se il nome del template corrisponde a questo pattern
    BaselinePattern = 'Defender'

    # Policy Settings Catalog "generiche" (senza template): incluse solo le impostazioni Defender
    DefenderSettingPattern = 'defender|firewall|smartscreen|exploitguard|attacksurfacereduction|applicationcontrol|devicecontrol|windowsadvancedthreatprotection|wdav|mdatp|antivirus'

    # Template Endpoint security legacy (intents)
    IntentSubtypes = @{
        'antivirus'                 = 'Antivirus'
        'firewall'                  = 'Firewall'
        'attackSurfaceReduction'    = 'Attack Surface Reduction'
        'endpointDetectionReponse'  = 'Endpoint Detection and Response'
        'endpointDetectionResponse' = 'Endpoint Detection and Response'
    }

    # Profili Device configuration legacy
    LegacyDeviceConfigTypes = @{
        '#microsoft.graph.windows10EndpointProtectionConfiguration'                = 'Endpoint Protection (profilo legacy)'
        '#microsoft.graph.windowsDefenderAdvancedThreatProtectionConfiguration'    = 'Endpoint Detection and Response'
    }
    LegacyExcludedProps = @('id', 'displayName', 'description', 'createdDateTime', 'lastModifiedDateTime', 'version',
        'roleScopeTagIds', 'supportsScopeTags', 'deviceManagementApplicabilityRuleOsEdition',
        'deviceManagementApplicabilityRuleOsVersion', 'deviceManagementApplicabilityRuleDeviceMode', 'assignments')

    RequiredRoles = @{
        Graph = @('DeviceManagementConfiguration.Read.All', 'Group.Read.All')
        Mde   = @('Machine.Read.All', 'Ti.Read.All')
    }
}

$script:Tokens      = @{}
$script:Creds       = $null
$script:Warnings    = New-Object System.Collections.Generic.List[string]
$script:GroupCache  = @{}
$script:FilterCache = @{}
$script:LogBox      = $null
$script:DiffResults = @()
$script:DiffMeta    = $null
#endregion

#region Utility -------------------------------------------------------------------------------
function Invoke-UiPump {
    if ($script:LogBox) { [System.Windows.Forms.Application]::DoEvents() }
}

function Write-Log {
    param([string]$Message, [ValidateSet('INFO', 'WARN', 'ERR', 'OK')][string]$Level = 'INFO')
    $line = '{0} [{1}] {2}' -f (Get-Date -Format 'HH:mm:ss'), $Level, $Message
    if ($script:LogBox) {
        $script:LogBox.AppendText($line + [Environment]::NewLine)
        Invoke-UiPump
    }
    else {
        $color = switch ($Level) { 'WARN' { 'Yellow' } 'ERR' { 'Red' } 'OK' { 'Green' } default { 'Gray' } }
        Write-Host $line -ForegroundColor $color
    }
}

function Add-Warning {
    param([string]$Message)
    $script:Warnings.Add($Message)
    Write-Log $Message 'WARN'
}

function Start-SleepResponsive {
    param([int]$Seconds)
    $end = (Get-Date).AddSeconds($Seconds)
    while ((Get-Date) -lt $end) { Start-Sleep -Milliseconds 200; Invoke-UiPump }
}

function Get-HttpStatus {
    param($ErrorRecord)
    try { return [int]$ErrorRecord.Exception.Response.StatusCode } catch { return 0 }
}

function Get-RetryAfter {
    param($ErrorRecord)
    try {
        $h = $ErrorRecord.Exception.Response.Headers
        if ($h -is [System.Net.WebHeaderCollection]) {
            $v = $h['Retry-After']; if ($v) { return [int]$v }
        }
        elseif ($h -and $h.RetryAfter -and $h.RetryAfter.Delta) {
            return [int]$h.RetryAfter.Delta.TotalSeconds
        }
    }
    catch { }
    return 0
}

function Get-ErrorText {
    param($ErrorRecord)
    $status = Get-HttpStatus $ErrorRecord
    $msg = $ErrorRecord.Exception.Message
    if ($ErrorRecord.ErrorDetails -and $ErrorRecord.ErrorDetails.Message) {
        try {
            $j = $ErrorRecord.ErrorDetails.Message | ConvertFrom-Json
            if ($j.error.message) { $msg = $j.error.message }
            elseif ($j.error_description) { $msg = $j.error_description }
            elseif ($j.error) { $msg = [string]$j.error }
        }
        catch { $msg = $ErrorRecord.ErrorDetails.Message }
    }
    if ($status -eq 403) { $msg += ' (verificare i permessi API e l''admin consent)' }
    if ($status) { return 'HTTP {0} - {1}' -f $status, $msg }
    return $msg
}

function Get-ShortHash {
    param([string]$Text)
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        $b = $sha.ComputeHash([System.Text.Encoding]::UTF8.GetBytes($Text))
        return (($b[0..7] | ForEach-Object { $_.ToString('x2') }) -join '')
    }
    finally { $sha.Dispose() }
}

function Protect-SensitiveValue {
    # Nasconde blob di onboarding/offboarding e segreti, mantenendo un hash per il confronto
    param([string]$Name, [string]$Value)
    if ($Value -and $Name -match 'onboarding|offboarding|blob|secret|password' -and $Value.Length -gt 64) {
        return '(valore nascosto, {0} caratteri - sha256:{1})' -f $Value.Length, (Get-ShortHash $Value)
    }
    return $Value
}

function Format-Scalar {
    param($Value)
    if ($null -eq $Value) { return $null }
    if ($Value -is [string]) { return $Value }
    if ($Value -is [bool]) { return $Value.ToString().ToLower() }
    if ($Value -is [datetime]) { return $Value.ToString('o') }
    if ($Value -is [System.ValueType]) { return [string]$Value }
    if ($Value -is [System.Collections.IEnumerable]) {
        $items = @($Value)
        if ($items.Count -eq 0) { return $null }
        $allScalar = $true
        foreach ($i in $items) { if (-not ($null -eq $i -or $i -is [string] -or $i -is [System.ValueType])) { $allScalar = $false; break } }
        if ($allScalar) { return (($items | ForEach-Object { [string]$_ }) -join '; ') }
        return (ConvertTo-Json -InputObject $items -Compress -Depth 10)
    }
    return (ConvertTo-Json -InputObject $Value -Compress -Depth 10)
}

function ConvertTo-FriendlyName {
    param([string]$Name)
    $s = $Name -creplace '([a-z0-9])([A-Z])', '$1 $2'
    if ($s.Length -gt 0) { $s = $s.Substring(0, 1).ToUpper() + $s.Substring(1) }
    return $s
}

function ConvertTo-PlainText {
    param([System.Security.SecureString]$Secure)
    $b = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($Secure)
    try { return [Runtime.InteropServices.Marshal]::PtrToStringBSTR($b) }
    finally { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($b) }
}
#endregion

#region Autenticazione e chiamate API ----------------------------------------------------------
function Set-ApiCredentials {
    param([string]$TenantId, [string]$AppId, [System.Security.SecureString]$Secret)
    $script:Creds  = @{ TenantId = $TenantId; AppId = $AppId; Secret = $Secret }
    $script:Tokens = @{}
}

function Get-ApiToken {
    param([string]$Scope)
    if (-not $script:Creds) { throw 'Credenziali non impostate.' }
    $cached = $script:Tokens[$Scope]
    if ($cached -and $cached.Expires -gt (Get-Date).AddMinutes(5)) { return $cached.Token }

    $body = @{
        client_id     = $script:Creds.AppId
        client_secret = (ConvertTo-PlainText $script:Creds.Secret)
        scope         = $Scope
        grant_type    = 'client_credentials'
    }
    $uri = 'https://login.microsoftonline.com/{0}/oauth2/v2.0/token' -f $script:Creds.TenantId
    $r = Invoke-RestMethod -Method Post -Uri $uri -Body $body -ContentType 'application/x-www-form-urlencoded' -ErrorAction Stop
    $script:Tokens[$Scope] = @{ Token = $r.access_token; Expires = (Get-Date).AddSeconds([int]$r.expires_in) }
    return $r.access_token
}

function Get-TokenRoles {
    param([string]$Token)
    $p = $Token.Split('.')[1].Replace('-', '+').Replace('_', '/')
    switch ($p.Length % 4) { 2 { $p += '==' } 3 { $p += '=' } }
    $j = [System.Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($p)) | ConvertFrom-Json
    return @($j.roles)
}

function Invoke-Api {
    param(
        [ValidateSet('Graph', 'Mde')][string]$Api,
        [string]$Path,
        [switch]$All
    )
    if ($Api -eq 'Graph') { $base = $script:Config.GraphBase; $scope = $script:Config.GraphScope }
    else { $base = $script:Config.MdeBase; $scope = $script:Config.MdeScope }

    $uri = if ($Path -match '^https://') { $Path } else { '{0}/{1}' -f $base, $Path.TrimStart('/') }
    $results = New-Object System.Collections.Generic.List[object]

    while ($uri) {
        $resp = $null
        $attempt = 0
        while ($true) {
            $attempt++
            try {
                $headers = @{ Authorization = 'Bearer ' + (Get-ApiToken $scope) }
                $resp = Invoke-RestMethod -Method Get -Uri $uri -Headers $headers -ErrorAction Stop
                break
            }
            catch {
                $status = Get-HttpStatus $_
                if ((@(429, 500, 502, 503, 504) -contains $status) -and $attempt -le 6) {
                    $wait = Get-RetryAfter $_
                    if (-not $wait) { $wait = [int][Math]::Min(60, [Math]::Pow(2, $attempt) * 2) }
                    Write-Log ('HTTP {0} - nuovo tentativo tra {1}s' -f $status, $wait) 'WARN'
                    Start-SleepResponsive $wait
                    continue
                }
                throw
            }
        }
        if (-not $All) { return $resp }
        if ($null -ne $resp.value) { foreach ($i in @($resp.value)) { $results.Add($i) } }
        $uri = $resp.'@odata.nextLink'
        Invoke-UiPump
    }
    return $results.ToArray()
}

function Test-ApiAccess {
    Write-Log 'Verifica connessione e permessi...'
    foreach ($api in @('Graph', 'Mde')) {
        $scope = if ($api -eq 'Graph') { $script:Config.GraphScope } else { $script:Config.MdeScope }
        $label = if ($api -eq 'Graph') { 'Microsoft Graph' } else { 'Defender for Endpoint API' }
        try {
            $tok = Get-ApiToken $scope
            $roles = Get-TokenRoles $tok
            Write-Log ('{0}: token ottenuto. Ruoli concessi: {1}' -f $label, $(if ($roles.Count) { $roles -join ', ' } else { '(nessuno)' })) 'OK'
            foreach ($r in $script:Config.RequiredRoles[$api]) {
                $alts = @($r, ($r -replace '\.Read\.', '.ReadWrite.'))
                if ($r -eq 'Group.Read.All') { $alts += @('GroupMember.Read.All', 'Directory.Read.All', 'Group.ReadWrite.All', 'Directory.ReadWrite.All') }
                $ok = $false; foreach ($a in $alts) { if ($roles -contains $a) { $ok = $true } }
                if ($ok) { Write-Log ('  [OK]      {0}' -f $r) 'OK' } else { Write-Log ('  [MANCA]   {0}' -f $r) 'ERR' }
            }
        }
        catch { Write-Log ('{0}: autenticazione fallita - {1}' -f $label, (Get-ErrorText $_)) 'ERR' }
    }
    try {
        $null = Invoke-Api -Api Graph -Path 'deviceManagement/configurationPolicies?$top=1'
        Write-Log 'Lettura policy Intune: OK' 'OK'
    }
    catch { Write-Log ('Lettura policy Intune fallita: {0}' -f (Get-ErrorText $_)) 'ERR' }
    try {
        $null = Invoke-Api -Api Mde -Path 'machines?$top=1'
        Write-Log 'Lettura dispositivi MDE: OK' 'OK'
    }
    catch { Write-Log ('Lettura dispositivi MDE fallita: {0}' -f (Get-ErrorText $_)) 'ERR' }
    try {
        $null = Invoke-Api -Api Mde -Path 'indicators?$top=1'
        Write-Log 'Lettura indicatori MDE: OK' 'OK'
    }
    catch { Write-Log ('Lettura indicatori MDE fallita: {0}' -f (Get-ErrorText $_)) 'ERR' }
}
#endregion

#region Raccolta configurazioni ----------------------------------------------------------------
function Resolve-GroupName {
    param([string]$GroupId)
    if (-not $GroupId) { return '(nessun gruppo)' }
    if (-not $script:GroupCache.ContainsKey($GroupId)) {
        try {
            $g = Invoke-Api -Api Graph -Path ('groups/{0}?$select=displayName' -f $GroupId)
            $script:GroupCache[$GroupId] = [string]$g.displayName
        }
        catch {
            $script:GroupCache[$GroupId] = '(gruppo non risolto) {0}' -f $GroupId
            if ((Get-HttpStatus $_) -ne 404) { Add-Warning ('Impossibile risolvere il gruppo {0}: {1}' -f $GroupId, (Get-ErrorText $_)) }
        }
    }
    return $script:GroupCache[$GroupId]
}

function Initialize-AssignmentFilters {
    $script:FilterCache = @{}
    try {
        foreach ($f in @(Invoke-Api -Api Graph -Path 'deviceManagement/assignmentFilters' -All)) {
            $script:FilterCache[[string]$f.id] = [string]$f.displayName
        }
        Write-Log ('Filtri di assegnazione caricati: {0}' -f $script:FilterCache.Count)
    }
    catch { Add-Warning ('Impossibile leggere i filtri di assegnazione: {0}' -f (Get-ErrorText $_)) }
}

function Convert-Assignment {
    param($Assignment)
    $t = $Assignment.target
    $type = [string]$t.'@odata.type'
    $intent = 'Include'; $targetType = 'Gruppo'; $target = ''; $groupId = ''
    switch ($type) {
        '#microsoft.graph.groupAssignmentTarget'            { $groupId = [string]$t.groupId; $target = Resolve-GroupName $groupId }
        '#microsoft.graph.exclusionGroupAssignmentTarget'   { $intent = 'Exclude'; $groupId = [string]$t.groupId; $target = Resolve-GroupName $groupId }
        '#microsoft.graph.allDevicesAssignmentTarget'       { $targetType = 'Tutti'; $target = 'Tutti i dispositivi' }
        '#microsoft.graph.allLicensedUsersAssignmentTarget' { $targetType = 'Tutti'; $target = 'Tutti gli utenti' }
        default                                             { $targetType = 'Altro'; $target = $type }
    }
    $filter = ''; $filterMode = ''
    $fid = [string]$t.deviceAndAppManagementAssignmentFilterId
    if ($fid -and $fid -ne '00000000-0000-0000-0000-000000000000') {
        $filter = if ($script:FilterCache.ContainsKey($fid)) { $script:FilterCache[$fid] } else { '(filtro) ' + $fid }
        $filterMode = [string]$t.deviceAndAppManagementAssignmentFilterType
    }
    return [ordered]@{
        intent     = $intent
        targetType = $targetType
        target     = $target
        groupId    = $groupId
        filter     = $filter
        filterMode = $filterMode
    }
}

function Get-PolicyAssignments {
    param([string]$Path, [string]$PolicyName)
    $list = New-Object System.Collections.Generic.List[object]
    try {
        foreach ($a in @(Invoke-Api -Api Graph -Path $Path -All)) { if ($a) { $list.Add((Convert-Assignment $a)) } }
    }
    catch { Add-Warning ('Impossibile leggere le assegnazioni di "{0}": {1}' -f $PolicyName, (Get-ErrorText $_)) }
    return $list.ToArray()
}

function Get-ManagementLabel {
    param([string]$Technologies)
    $mdm = $Technologies -match 'mdm'
    $sense = $Technologies -match 'microsoftSense'
    if ($mdm -and $sense) { return 'Intune + MDE Security Settings Management' }
    if ($sense) { return 'MDE Security Settings Management' }
    return 'Intune (MDM)'
}

function New-PolicyRecord {
    param(
        [string]$Id, [string]$Name, [string]$Description, [string]$Category, [string]$Source,
        [string]$Template, [string]$Platforms, [string]$Technologies, $Created, $Modified,
        [object[]]$Assignments, [object[]]$Settings, [string]$Note
    )
    return [ordered]@{
        id           = $Id
        name         = $Name
        description  = $Description
        category     = $Category
        source       = $Source
        template     = $Template
        platforms    = $Platforms
        technologies = $Technologies
        management   = (Get-ManagementLabel $Technologies)
        created      = (Format-Scalar $Created)
        modified     = (Format-Scalar $Modified)
        note         = $Note
        assignments  = @($Assignments | Where-Object { $_ })
        settings     = @($Settings | Where-Object { $_ })
    }
}

function Resolve-ChoiceValue {
    param($Definition, $Value)
    if ($null -eq $Value) { return '' }
    $v = [string]$Value
    if ($Definition -and $Definition.options) {
        foreach ($o in @($Definition.options)) {
            if ($o -and [string]$o.itemId -eq $v -and $o.displayName) { return [string]$o.displayName }
        }
    }
    if ($Definition -and $Definition.id -and $v.StartsWith([string]$Definition.id + '_')) {
        return $v.Substring(([string]$Definition.id).Length + 1)
    }
    return $v
}

function Expand-SettingInstance {
    # Appiattisce ricorsivamente una settingInstance del Settings Catalog in righe percorso/valore
    param($Instance, [hashtable]$Definitions, [string]$Prefix, $Output)
    if (-not $Instance) { return }
    $defId = [string]$Instance.settingDefinitionId
    $def = if ($defId) { $Definitions[$defId] } else { $null }
    $name = if ($def -and $def.displayName) { [string]$def.displayName } else { $defId }
    $path = if ($Prefix) { '{0} > {1}' -f $Prefix, $name } else { $name }
    $type = [string]$Instance.'@odata.type'

    switch -Wildcard ($type) {
        '*choiceSettingInstance' {
            $val = $Instance.choiceSettingValue
            $Output.Add([ordered]@{ path = $path; id = $defId; value = (Resolve-ChoiceValue $def $val.value) })
            foreach ($child in @($val.children)) { if ($child) { Expand-SettingInstance $child $Definitions $path $Output } }
        }
        '*choiceSettingCollectionInstance' {
            $vals = @($Instance.choiceSettingCollectionValue | Where-Object { $_ })
            $Output.Add([ordered]@{ path = $path; id = $defId; value = (($vals | ForEach-Object { Resolve-ChoiceValue $def $_.value }) -join '; ') })
            foreach ($v in $vals) { foreach ($child in @($v.children)) { if ($child) { Expand-SettingInstance $child $Definitions $path $Output } } }
        }
        '*simpleSettingInstance' {
            $sv = $Instance.simpleSettingValue
            if ([string]$sv.'@odata.type' -like '*Secret*') { $value = '(valore segreto)' }
            else { $value = Protect-SensitiveValue $defId (Format-Scalar $sv.value) }
            $Output.Add([ordered]@{ path = $path; id = $defId; value = $value })
        }
        '*simpleSettingCollectionInstance' {
            $vals = @($Instance.simpleSettingCollectionValue | Where-Object { $_ } | ForEach-Object { [string]$_.value })
            $Output.Add([ordered]@{ path = $path; id = $defId; value = ($vals -join '; ') })
        }
        '*groupSettingCollectionInstance' {
            $idx = 0
            foreach ($g in @($Instance.groupSettingCollectionValue)) {
                if (-not $g) { continue }
                $idx++
                foreach ($child in @($g.children)) { if ($child) { Expand-SettingInstance $child $Definitions ('{0} [{1}]' -f $path, $idx) $Output } }
            }
        }
        '*groupSettingInstance' {
            foreach ($child in @($Instance.groupSettingValue.children)) { if ($child) { Expand-SettingInstance $child $Definitions $path $Output } }
        }
        default {
            $Output.Add([ordered]@{ path = $path; id = $defId; value = (Format-Scalar $Instance) })
        }
    }
}

function Get-SettingsCatalogPolicies {
    $out = New-Object System.Collections.Generic.List[object]
    Write-Log 'Lettura policy Endpoint security / Settings Catalog...'
    $all = @(Invoke-Api -Api Graph -Path 'deviceManagement/configurationPolicies' -All)
    Write-Log ('Configuration policy totali nel tenant: {0}. Filtro componenti Endpoint Protection...' -f $all.Count)

    foreach ($p in $all) {
        if (-not $p) { continue }
        $fam = [string]$p.templateReference.templateFamily
        $tplName = [string]$p.templateReference.templateDisplayName
        $category = $null
        $generic = $false
        if ($fam -and $script:Config.TemplateFamilies.ContainsKey($fam)) { $category = $script:Config.TemplateFamilies[$fam] }
        elseif ($fam -like 'baseline*') {
            if ($tplName -match $script:Config.BaselinePattern) { $category = 'Security Baseline (Defender)' } else { continue }
        }
        elseif (-not $fam -or $fam -eq 'none') { $generic = $true }
        else { continue }

        $raw = @()
        try { $raw = @(Invoke-Api -Api Graph -Path ('deviceManagement/configurationPolicies/{0}/settings?$expand=settingDefinitions' -f $p.id) -All) }
        catch { Add-Warning ('Impossibile leggere le impostazioni della policy "{0}": {1}' -f $p.name, (Get-ErrorText $_)) }

        $defs = @{}
        foreach ($s in $raw) { foreach ($d in @($s.settingDefinitions)) { if ($d -and $d.id) { $defs[[string]$d.id] = $d } } }
        $instances = @($raw | ForEach-Object { $_.settingInstance } | Where-Object { $_ })

        $note = ''
        if ($generic) {
            $total = $instances.Count
            $instances = @($instances | Where-Object { [string]$_.settingDefinitionId -match $script:Config.DefenderSettingPattern })
            if ($instances.Count -eq 0) { continue }
            $category = 'Settings Catalog (Defender)'
            if ($instances.Count -lt $total) { $note = 'Policy Settings Catalog mista: riportate solo le impostazioni Defender ({0} di {1}).' -f $instances.Count, $total }
        }

        $settings = New-Object System.Collections.Generic.List[object]
        foreach ($i in $instances) { Expand-SettingInstance $i $defs '' $settings }

        $assign = @(Get-PolicyAssignments ('deviceManagement/configurationPolicies/{0}/assignments' -f $p.id) $p.name)
        $template = if ($tplName) { $tplName } else { 'Settings Catalog' }

        $out.Add((New-PolicyRecord -Id $p.id -Name $p.name -Description $p.description -Category $category `
                    -Source 'Endpoint security / Settings Catalog' -Template $template -Platforms ([string]$p.platforms) `
                    -Technologies ([string]$p.technologies) -Created $p.createdDateTime -Modified $p.lastModifiedDateTime `
                    -Assignments $assign -Settings $settings.ToArray() -Note $note))
        Write-Log ('  [{0}] {1} - {2} impostazioni, {3} assegnazioni' -f $category, $p.name, $settings.Count, $assign.Count)
    }
    return $out.ToArray()
}

function Format-IntentValue {
    param([string]$Json)
    if (-not $Json -or $Json -eq 'null') { return $null }
    try { $v = ConvertFrom-Json -InputObject $Json } catch { return $Json }
    return (Format-Scalar $v)
}

function Get-IntentPolicies {
    $out = New-Object System.Collections.Generic.List[object]
    Write-Log 'Lettura profili Endpoint security legacy (intents)...'
    $templates = @{}
    foreach ($t in @(Invoke-Api -Api Graph -Path 'deviceManagement/templates' -All)) { if ($t) { $templates[[string]$t.id] = $t } }
    $intents = @(Invoke-Api -Api Graph -Path 'deviceManagement/intents' -All)

    foreach ($i in $intents) {
        if (-not $i) { continue }
        $t = $templates[[string]$i.templateId]
        if (-not $t) { continue }
        $category = $null
        if ([string]$t.templateType -eq 'advancedThreatProtectionSecurityBaseline') { $category = 'Security Baseline (Defender)' }
        elseif ($t.templateSubtype -and $script:Config.IntentSubtypes.ContainsKey([string]$t.templateSubtype)) { $category = $script:Config.IntentSubtypes[[string]$t.templateSubtype] }
        if (-not $category) { continue }

        $settings = New-Object System.Collections.Generic.List[object]
        try {
            foreach ($c in @(Invoke-Api -Api Graph -Path ('deviceManagement/intents/{0}/categories' -f $i.id) -All)) {
                if (-not $c) { continue }
                $defMap = @{}
                foreach ($d in @(Invoke-Api -Api Graph -Path ('deviceManagement/intents/{0}/categories/{1}/settingDefinitions' -f $i.id, $c.id) -All)) {
                    if ($d) { $defMap[[string]$d.id] = $d }
                }
                foreach ($s in @(Invoke-Api -Api Graph -Path ('deviceManagement/intents/{0}/categories/{1}/settings' -f $i.id, $c.id) -All)) {
                    if (-not $s) { continue }
                    $val = Format-IntentValue $s.valueJson
                    if ($null -eq $val -or $val -eq '' -or $val -eq 'notConfigured') { continue }
                    $d = $defMap[[string]$s.definitionId]
                    $n = if ($d -and $d.displayName) { [string]$d.displayName } else { [string]$s.definitionId }
                    $settings.Add([ordered]@{ path = ('{0} > {1}' -f $c.displayName, $n); id = [string]$s.definitionId; value = (Protect-SensitiveValue $s.definitionId $val) })
                }
            }
        }
        catch {
            $settings.Clear()
            try {
                foreach ($s in @(Invoke-Api -Api Graph -Path ('deviceManagement/intents/{0}/settings' -f $i.id) -All)) {
                    if (-not $s) { continue }
                    $val = Format-IntentValue $s.valueJson
                    if ($null -eq $val -or $val -eq '' -or $val -eq 'notConfigured') { continue }
                    $settings.Add([ordered]@{ path = [string]$s.definitionId; id = [string]$s.definitionId; value = (Protect-SensitiveValue $s.definitionId $val) })
                }
            }
            catch { Add-Warning ('Impossibile leggere le impostazioni del profilo "{0}": {1}' -f $i.displayName, (Get-ErrorText $_)) }
        }

        $assign = @(Get-PolicyAssignments ('deviceManagement/intents/{0}/assignments' -f $i.id) $i.displayName)
        $out.Add((New-PolicyRecord -Id $i.id -Name $i.displayName -Description $i.description -Category $category `
                    -Source 'Endpoint security (template legacy)' -Template ([string]$t.displayName) -Platforms ([string]$t.platformType) `
                    -Technologies 'mdm' -Created $null -Modified $i.lastModifiedDateTime -Assignments $assign -Settings $settings.ToArray()))
        Write-Log ('  [{0}] {1} - {2} impostazioni, {3} assegnazioni' -f $category, $i.displayName, $settings.Count, $assign.Count)
    }
    return $out.ToArray()
}

function Get-LegacyDeviceConfigurations {
    $out = New-Object System.Collections.Generic.List[object]
    Write-Log 'Lettura profili Device configuration legacy (Endpoint protection / Defender ATP)...'
    $all = @(Invoke-Api -Api Graph -Path 'deviceManagement/deviceConfigurations' -All)
    foreach ($c in $all) {
        if (-not $c) { continue }
        $type = [string]$c.'@odata.type'
        if (-not $script:Config.LegacyDeviceConfigTypes.ContainsKey($type)) { continue }
        $full = $c
        try { $full = Invoke-Api -Api Graph -Path ('deviceManagement/deviceConfigurations/{0}' -f $c.id) }
        catch { Add-Warning ('Lettura completa del profilo "{0}" non riuscita, uso i dati parziali: {1}' -f $c.displayName, (Get-ErrorText $_)) }

        $settings = New-Object System.Collections.Generic.List[object]
        foreach ($prop in $full.PSObject.Properties) {
            $n = $prop.Name
            if ($script:Config.LegacyExcludedProps -contains $n -or $n -like '*@odata*') { continue }
            $v = Format-Scalar $prop.Value
            if ($null -eq $v -or $v -eq '' -or $v -eq 'notConfigured') { continue }
            $settings.Add([ordered]@{ path = (ConvertTo-FriendlyName $n); id = $n; value = (Protect-SensitiveValue $n $v) })
        }
        $assign = @(Get-PolicyAssignments ('deviceManagement/deviceConfigurations/{0}/assignments' -f $c.id) $c.displayName)
        $category = $script:Config.LegacyDeviceConfigTypes[$type]
        $out.Add((New-PolicyRecord -Id $c.id -Name $c.displayName -Description $c.description -Category $category `
                    -Source 'Device configuration (legacy)' -Template ($type -replace '#microsoft\.graph\.', '') -Platforms 'windows10' `
                    -Technologies 'mdm' -Created $c.createdDateTime -Modified $c.lastModifiedDateTime -Assignments $assign -Settings $settings.ToArray()))
        Write-Log ('  [{0}] {1} - {2} impostazioni, {3} assegnazioni' -f $category, $c.displayName, $settings.Count, $assign.Count)
    }
    return $out.ToArray()
}

function Get-CountList {
    param($Items, [scriptblock]$Key, [switch]$SkipEmpty)
    $h = @{}
    foreach ($i in @($Items)) {
        if ($null -eq $i) { continue }
        $keys = @(& $Key $i)
        if ($keys.Count -eq 0 -and -not $SkipEmpty) { $keys = @('(nessuno)') }
        foreach ($k in $keys) {
            if (-not $k) { if ($SkipEmpty) { continue } else { $k = '(nessuno)' } }
            $k = [string]$k
            if ($h.ContainsKey($k)) { $h[$k]++ } else { $h[$k] = 1 }
        }
    }
    return @($h.GetEnumerator() | Sort-Object -Property @{ Expression = 'Value'; Descending = $true }, @{ Expression = 'Key'; Descending = $false } |
            ForEach-Object { [ordered]@{ name = [string]$_.Key; count = [int]$_.Value } })
}

function Get-MdeInventory {
    param([bool]$Machines, [bool]$MachineList, [bool]$Indicators)
    $mde = [ordered]@{
        machinesCollected   = $false
        indicatorsCollected = $false
        includeMachineList  = $MachineList
        machineCount        = 0
        deviceGroups        = @()
        tags                = @()
        byOs                = @()
        byHealth            = @()
        byAv                = @()
        byOnboarding        = @()
        machines            = @()
        indicators          = @()
    }
    if ($Machines) {
        try {
            Write-Log 'Lettura inventario dispositivi Defender for Endpoint...'
            $list = @(Invoke-Api -Api Mde -Path 'machines' -All | Where-Object { $_ })
            $mde.machineCount = $list.Count
            $mde.deviceGroups = @(Get-CountList $list { param($m) if ($m.rbacGroupName) { $m.rbacGroupName } else { 'UnassignedGroup' } })
            $mde.tags         = @(Get-CountList $list { param($m) @($m.machineTags) } -SkipEmpty)
            $mde.byOs         = @(Get-CountList $list { param($m) $m.osPlatform })
            $mde.byHealth     = @(Get-CountList $list { param($m) $m.healthStatus })
            $mde.byAv         = @(Get-CountList $list { param($m) $m.defenderAvStatus })
            $mde.byOnboarding = @(Get-CountList $list { param($m) $m.onboardingStatus })
            if ($MachineList) {
                $mde.machines = @($list | ForEach-Object {
                        [ordered]@{
                            name       = [string]$_.computerDnsName
                            os         = [string]$_.osPlatform
                            osVersion  = [string]$(if ($_.osVersion) { $_.osVersion } else { $_.version })
                            group      = [string]$_.rbacGroupName
                            tags       = @($_.machineTags | Where-Object { $_ })
                            onboarding = [string]$_.onboardingStatus
                            health     = [string]$_.healthStatus
                            av         = [string]$_.defenderAvStatus
                            exposure   = [string]$_.exposureLevel
                            lastSeen   = (Format-Scalar $_.lastSeen)
                        }
                    })
            }
            $mde.machinesCollected = $true
            Write-Log ('Dispositivi MDE: {0}, device group: {1}, tag: {2}' -f $list.Count, $mde.deviceGroups.Count, $mde.tags.Count) 'OK'
        }
        catch { Add-Warning ('Impossibile leggere i dispositivi MDE: {0}' -f (Get-ErrorText $_)) }
    }
    if ($Indicators) {
        try {
            Write-Log 'Lettura indicatori personalizzati (IoC)...'
            $ind = @(Invoke-Api -Api Mde -Path 'indicators' -All | Where-Object { $_ })
            $mde.indicators = @($ind | ForEach-Object {
                    [ordered]@{
                        type          = [string]$_.indicatorType
                        value         = [string]$_.indicatorValue
                        action        = [string]$_.action
                        severity      = [string]$_.severity
                        title         = [string]$_.title
                        description   = [string]$_.description
                        generateAlert = (Format-Scalar $_.generateAlert)
                        expiration    = (Format-Scalar $_.expirationTime)
                        groups        = $(if (@($_.rbacGroupNames).Count -gt 0 -and $_.rbacGroupNames) { (@($_.rbacGroupNames) -join ', ') } else { 'Tutti i dispositivi' })
                        createdBy     = [string]$(if ($_.createdByDisplayName) { $_.createdByDisplayName } else { $_.createdBy })
                        created       = (Format-Scalar $_.creationTimeDateTimeUtc)
                        source        = [string]$_.createdBySource
                    }
                } | Sort-Object { $_.type }, { $_.value })
            $mde.indicatorsCollected = $true
            Write-Log ('Indicatori: {0}' -f $ind.Count) 'OK'
        }
        catch { Add-Warning ('Impossibile leggere gli indicatori MDE: {0}' -f (Get-ErrorText $_)) }
    }
    return $mde
}

function Get-Snapshot {
    param([hashtable]$Options)
    $script:Warnings   = New-Object System.Collections.Generic.List[string]
    $script:GroupCache = @{}
    $started = Get-Date
    $policies = New-Object System.Collections.Generic.List[object]

    # Verifica preliminare dell'autenticazione: evita di produrre un report vuoto con credenziali errate
    try { $null = Get-ApiToken $script:Config.GraphScope }
    catch { throw ('Autenticazione non riuscita: {0}' -f (Get-ErrorText $_)) }

    if ($Options.Intune) {
        Initialize-AssignmentFilters
        try { foreach ($p in @(Get-SettingsCatalogPolicies)) { if ($p) { $policies.Add($p) } } }
        catch { Add-Warning ('Lettura policy Settings Catalog fallita: {0}' -f (Get-ErrorText $_)) }
        if ($Options.Legacy) {
            try { foreach ($p in @(Get-IntentPolicies)) { if ($p) { $policies.Add($p) } } }
            catch { Add-Warning ('Lettura profili Endpoint security legacy fallita: {0}' -f (Get-ErrorText $_)) }
            try { foreach ($p in @(Get-LegacyDeviceConfigurations)) { if ($p) { $policies.Add($p) } } }
            catch { Add-Warning ('Lettura profili Device configuration legacy fallita: {0}' -f (Get-ErrorText $_)) }
        }
    }

    $mde = Get-MdeInventory -Machines ([bool]$Options.Machines) -MachineList ([bool]$Options.MachineList) -Indicators ([bool]$Options.Indicators)
    $sorted = @($policies | Sort-Object { $_.category }, { $_.name })

    $snapshot = [ordered]@{
        meta     = [ordered]@{
            tool        = $script:ToolName
            version     = $script:ToolVersion
            tenantId    = $script:Creds.TenantId
            appId       = $script:Creds.AppId
            generatedAt = (Get-Date).ToUniversalTime().ToString('o')
            generatedOn = [Environment]::MachineName
            durationSec = [int]((Get-Date) - $started).TotalSeconds
            options     = [ordered]@{
                Intune      = [bool]$Options.Intune
                Legacy      = [bool]$Options.Legacy
                Machines    = [bool]$Options.Machines
                MachineList = [bool]$Options.MachineList
                Indicators  = [bool]$Options.Indicators
            }
            warnings    = @($script:Warnings.ToArray())
        }
        policies = $sorted
        mde      = $mde
    }
    Write-Log ('Raccolta completata in {0}s: {1} policy, {2} avvisi.' -f $snapshot.meta.durationSec, $sorted.Count, $script:Warnings.Count) 'OK'
    return $snapshot
}
#endregion

#region Export / import HTML -------------------------------------------------------------------
function ConvertTo-EmbeddedJson {
    param($Object)
    $json = ConvertTo-Json -InputObject $Object -Depth 12 -Compress
    # Impedisce la chiusura prematura del tag <script> e l'interpretazione come HTML
    $esc = '\' + 'u00'
    return $json.Replace('<', $esc + '3c').Replace('>', $esc + '3e')
}

function Save-SnapshotHtml {
    param($Snapshot, [string]$Path)
    $title = 'MDE Endpoint Protection - {0} - {1}' -f $Snapshot.meta.tenantId, (Get-Date -Format 'yyyy-MM-dd HH:mm')
    $html = $script:ExportTemplate.Replace('__TITLE__', [System.Net.WebUtility]::HtmlEncode($title))
    $html = $html.Replace('__MDE_DATA__', (ConvertTo-EmbeddedJson $Snapshot))
    [System.IO.File]::WriteAllText($Path, $html, (New-Object System.Text.UTF8Encoding($false)))
}

function Import-SnapshotHtml {
    param([string]$Path)
    $html = [System.IO.File]::ReadAllText($Path, [System.Text.Encoding]::UTF8)
    $marker = '<script type="application/json" id="mde-data">'
    $start = $html.IndexOf($marker)
    if ($start -lt 0) { throw ('Il file "{0}" non e'' un export generato da {1}.' -f (Split-Path $Path -Leaf), $script:ToolName) }
    $start += $marker.Length
    $end = $html.IndexOf('</script>', $start)
    $data = ConvertFrom-Json -InputObject $html.Substring($start, $end - $start)
    if (-not $data.meta -or $data.meta.tool -ne $script:ToolName) { throw 'Formato dati non riconosciuto.' }
    return $data
}

function New-ExportFileName {
    param([string]$TenantId, [string]$Prefix = 'MDE-EP-Config')
    $t = $TenantId -replace '[^\w\.-]', '_'
    return '{0}_{1}_{2}.html' -f $Prefix, $t, (Get-Date -Format 'yyyyMMdd-HHmmss')
}
#endregion

#region Confronto ------------------------------------------------------------------------------
function New-DiffItem {
    param($Change, $Area, $Object, $Setting, $Baseline, $Current)
    return [pscustomobject][ordered]@{
        Change   = [string]$Change
        Area     = [string]$Area
        Object   = [string]$Object
        Setting  = [string]$Setting
        Baseline = [string]$Baseline
        Current  = [string]$Current
    }
}

function ConvertTo-ValueMap {
    param($Items, [scriptblock]$Key, [scriptblock]$Value)
    $map = [ordered]@{}
    foreach ($it in @($Items)) {
        if ($null -eq $it) { continue }
        $k = [string](& $Key $it)
        if (-not $k) { $k = '(senza nome)' }
        $b = $k; $n = 2
        while ($map.Contains($k)) { $k = '{0} (#{1})' -f $b, $n; $n++ }
        $map[$k] = if ($Value) { & $Value $it } else { $it }
    }
    return $map
}

function Compare-ValueMap {
    param($Base, $Curr, [string]$Area, [string]$Object, [string]$Prefix, $Diff)
    $keys = @(@($Base.Keys) + @($Curr.Keys) | Sort-Object -Unique)
    foreach ($k in $keys) {
        $inB = $Base.Contains($k); $inC = $Curr.Contains($k)
        if ($inB -and -not $inC) { $Diff.Add((New-DiffItem 'Rimosso' $Area $Object ($Prefix + $k) $Base[$k] '')) }
        elseif ($inC -and -not $inB) { $Diff.Add((New-DiffItem 'Aggiunto' $Area $Object ($Prefix + $k) '' $Curr[$k])) }
        elseif ([string]$Base[$k] -cne [string]$Curr[$k]) { $Diff.Add((New-DiffItem 'Modificato' $Area $Object ($Prefix + $k) $Base[$k] $Curr[$k])) }
    }
}

function Format-AssignmentText {
    param($A)
    $t = if ($A.intent -eq 'Exclude') { 'Escluso' } else { 'Incluso' }
    $s = '{0}: {1}' -f $t, $A.target
    if ($A.filter) { $s += (' [filtro {0}: {1}]' -f $A.filterMode, $A.filter) }
    return $s
}

function Get-PolicySummary {
    param($P)
    $a = @($P.assignments | Where-Object { $_ } | ForEach-Object { Format-AssignmentText $_ })
    return '{0} impostazioni; assegnazioni: {1}' -f @($P.settings | Where-Object { $_ }).Count, $(if ($a.Count) { $a -join ' | ' } else { 'nessuna' })
}

function Compare-Snapshot {
    param($Base, $Curr)
    $diff = New-Object System.Collections.Generic.List[object]

    $polKey = { param($p) '{0} | {1}' -f $p.category, $p.name }
    $bp = ConvertTo-ValueMap $Base.policies $polKey
    $cp = ConvertTo-ValueMap $Curr.policies $polKey
    $props = { param($p) [ordered]@{ 'Origine' = [string]$p.source; 'Modello' = [string]$p.template; 'Piattaforma' = [string]$p.platforms; 'Gestione' = [string]$p.management; 'Descrizione' = [string]$p.description } }

    foreach ($k in @(@($bp.Keys) + @($cp.Keys) | Sort-Object -Unique)) {
        $b = $bp[$k]; $c = $cp[$k]
        $ref = if ($b) { $b } else { $c }
        $area = [string]$ref.category; $obj = [string]$ref.name
        if ($b -and -not $c) { $diff.Add((New-DiffItem 'Rimosso' $area $obj '(intera policy)' (Get-PolicySummary $b) '')); continue }
        if ($c -and -not $b) { $diff.Add((New-DiffItem 'Aggiunto' $area $obj '(intera policy)' '' (Get-PolicySummary $c))); continue }

        Compare-ValueMap (& $props $b) (& $props $c) $area $obj '[Proprieta] ' $diff
        $ba = ConvertTo-ValueMap $b.assignments { param($a) Format-AssignmentText $a } { param($a) 'assegnata' }
        $ca = ConvertTo-ValueMap $c.assignments { param($a) Format-AssignmentText $a } { param($a) 'assegnata' }
        Compare-ValueMap $ba $ca $area $obj '[Assegnazione] ' $diff
        $bs = ConvertTo-ValueMap $b.settings { param($s) $s.path } { param($s) $s.value }
        $cs = ConvertTo-ValueMap $c.settings { param($s) $s.path } { param($s) $s.value }
        Compare-ValueMap $bs $cs $area $obj '' $diff
    }

    if ($Base.mde.machinesCollected -and $Curr.mde.machinesCollected) {
        $present = { param($x) 'presente' }
        Compare-ValueMap (ConvertTo-ValueMap $Base.mde.deviceGroups { param($g) $g.name } $present) (ConvertTo-ValueMap $Curr.mde.deviceGroups { param($g) $g.name } $present) 'MDE - Device group' 'Device group' '' $diff
        Compare-ValueMap (ConvertTo-ValueMap $Base.mde.tags { param($g) $g.name } $present) (ConvertTo-ValueMap $Curr.mde.tags { param($g) $g.name } $present) 'MDE - Tag dispositivi' 'Tag' '' $diff
    }
    if ($Base.mde.indicatorsCollected -and $Curr.mde.indicatorsCollected) {
        $iKey = { param($i) '{0}: {1}' -f $i.type, $i.value }
        $iVal = { param($i) 'Azione={0}; Gravita={1}; Titolo={2}; Avviso={3}; Scadenza={4}; Gruppi={5}' -f $i.action, $i.severity, $i.title, $i.generateAlert, $i.expiration, $i.groups }
        Compare-ValueMap (ConvertTo-ValueMap $Base.mde.indicators $iKey $iVal) (ConvertTo-ValueMap $Curr.mde.indicators $iKey $iVal) 'MDE - Indicatori (IoC)' 'Indicatore' '' $diff
    }
    return $diff.ToArray()
}

function Get-SnapshotSourceInfo {
    param($Snapshot, [string]$Source)
    return [ordered]@{
        source      = $Source
        tenantId    = [string]$Snapshot.meta.tenantId
        generatedAt = (Format-Scalar $Snapshot.meta.generatedAt)
        policies    = @($Snapshot.policies | Where-Object { $_ }).Count
    }
}

function Save-DiffHtml {
    param($Items, $Meta, [string]$Path)
    $data = [ordered]@{ meta = $Meta; items = @($Items) }
    $html = $script:DiffTemplate.Replace('__TITLE__', 'Confronto configurazioni MDE Endpoint Protection')
    $html = $html.Replace('__DIFF_DATA__', (ConvertTo-EmbeddedJson $data))
    [System.IO.File]::WriteAllText($Path, $html, (New-Object System.Text.UTF8Encoding($false)))
}
#endregion

#region Template HTML --------------------------------------------------------------------------
$script:SharedCss = @'
:root{--bg:#f4f6f9;--panel:#fff;--ink:#1f2937;--muted:#6b7280;--line:#e3e7ed;--accent:#0f6cbd;--accent-soft:#e8f1fb;--ok:#0e7a3e;--bad:#b42318;--mod:#8a5a00}
*{box-sizing:border-box}
body{margin:0;font:14px/1.45 "Segoe UI",system-ui,-apple-system,sans-serif;color:var(--ink);background:var(--bg)}
header{background:#0b3a66;color:#fff;padding:12px 22px;display:flex;align-items:center;gap:22px;flex-wrap:wrap;position:sticky;top:0;z-index:5;min-height:58px}
header h1{font-size:17px;margin:0;font-weight:600}
header .meta{font-size:12px;opacity:.85}
header input{margin-left:auto;padding:7px 10px;border-radius:6px;border:0;width:340px;max-width:100%;font:inherit}
main{flex:1;padding:20px 26px;min-width:0}
h2{margin:0 0 4px;font-size:20px}.sub{color:var(--muted);margin:0 0 16px}
h4{margin:18px 0 6px;font-size:12px;color:var(--muted);text-transform:uppercase;letter-spacing:.05em}
.tiles{display:grid;grid-template-columns:repeat(auto-fill,minmax(180px,1fr));gap:12px;margin-bottom:18px}
.tile{background:var(--panel);border:1px solid var(--line);border-radius:8px;padding:12px 14px}
.tile[data-go],.tile[data-type]{cursor:pointer}.tile[data-go]:hover,.tile[data-type]:hover{border-color:var(--accent)}
.tile .v{font-size:24px;font-weight:600}.tile .l{color:var(--muted);font-size:12px}
.tile.sel{border-color:var(--accent);box-shadow:0 0 0 2px var(--accent-soft)}
.card{background:var(--panel);border:1px solid var(--line);border-radius:8px;margin-bottom:10px}
.card>summary{padding:10px 14px;cursor:pointer;display:flex;gap:8px;align-items:center;flex-wrap:wrap;list-style:none}
.card>summary::-webkit-details-marker{display:none}
.card>summary:before{content:"\25B8";color:var(--muted);width:12px}
.card[open]>summary:before{content:"\25BE"}
.pname{font-weight:600}
.badge{font-size:11px;padding:2px 8px;border-radius:10px;background:var(--bg);border:1px solid var(--line);color:var(--muted);white-space:nowrap}
.b-inc,.b-add{background:#e7f5ec;color:var(--ok);border-color:#bfe3cc}
.b-exc,.b-rem{background:#fdecea;color:var(--bad);border-color:#f5c2bc}
.b-mod{background:#fff4dc;color:var(--mod);border-color:#f0d9a4}
.body{padding:4px 16px 16px;border-top:1px solid var(--line)}
.box{background:var(--panel);border:1px solid var(--line);border-radius:8px;overflow:auto;margin-bottom:14px}
table{width:100%;border-collapse:collapse;font-size:13px}
th,td{text-align:left;padding:6px 10px;border-bottom:1px solid var(--line);vertical-align:top}
tbody tr:last-child td{border-bottom:0}
th{background:#f8fafc;font-weight:600;cursor:pointer;user-select:none;white-space:nowrap}
th:hover{color:var(--accent)}
td.val{font-family:Consolas,"Cascadia Mono",monospace;font-size:12px;word-break:break-word;white-space:pre-wrap}
td.path{word-break:break-word}
.kv td:first-child{width:190px;color:var(--muted)}
.warn{background:#fff8e6;border:1px solid #f3d98b;color:#5c4400;border-radius:8px;padding:10px 14px;margin-bottom:14px}
.muted{color:var(--muted)}
.tools{margin:0 0 12px;display:flex;gap:8px;flex-wrap:wrap;align-items:center}
button,select{font:inherit;padding:5px 12px;border:1px solid var(--line);background:var(--panel);border-radius:6px;cursor:pointer}
button:hover{border-color:var(--accent)}
.empty{color:var(--muted);padding:18px;text-align:center}
a{color:var(--accent)}
@media print{header input,nav,.tools{display:none}.wrap{display:block}header{position:static}details>*{display:block}}
'@

$script:ExportTemplate = @'
<!DOCTYPE html>
<html lang="it"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>__TITLE__</title>
<style>
__CSS__
.wrap{display:flex;min-height:calc(100vh - 58px)}
nav{width:280px;flex:none;background:var(--panel);border-right:1px solid var(--line);padding:10px 0 30px;position:sticky;top:58px;height:calc(100vh - 58px);overflow:auto}
nav .sec{font-size:11px;text-transform:uppercase;letter-spacing:.06em;color:var(--muted);padding:14px 18px 4px}
nav a{display:flex;justify-content:space-between;gap:8px;padding:6px 18px;color:var(--ink);text-decoration:none;border-left:3px solid transparent}
nav a:hover{background:var(--bg)}
nav a.on{background:var(--accent-soft);border-left-color:var(--accent);color:var(--accent);font-weight:600}
nav a .n{color:var(--muted);font-size:12px}
</style></head>
<body>
<header><h1>Defender for Endpoint &ndash; Endpoint Protection</h1><div class="meta" id="hmeta"></div><input id="q" type="search" placeholder="Cerca policy, impostazioni, gruppi, valori..."></header>
<div class="wrap"><nav id="nav"></nav><main id="main"></main></div>
<script type="application/json" id="mde-data">__MDE_DATA__</script>
<script>
(function(){
'use strict';
var D=JSON.parse(document.getElementById('mde-data').textContent);
function arr(x){return Array.isArray(x)?x:(x==null?[]:[x]);}
function esc(s){return (s==null?'':String(s)).replace(/[&<>"']/g,function(c){return {'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c];});}
function fd(s){if(!s)return '';var d=new Date(s);return isNaN(d)?String(s):d.toLocaleString('it-IT');}
var meta=D.meta||{},P=arr(D.policies),M=D.mde||{},W=arr(meta.warnings);
P.forEach(function(p){p.assignments=arr(p.assignments);p.settings=arr(p.settings);});
var cats=Array.from(new Set(P.map(function(p){return p.category;}))).sort(function(a,b){return a.localeCompare(b);});
var unassigned=P.filter(function(p){return !p.assignments.length;});
var targets={};
P.forEach(function(p){p.assignments.forEach(function(a){var k=a.target||'(sconosciuto)';(targets[k]=targets[k]||{type:a.targetType,items:[]}).items.push({p:p,a:a});});});
var tKeys=Object.keys(targets).sort(function(a,b){return a.localeCompare(b);});
var main=document.getElementById('main');
function byCat(c){return P.filter(function(p){return p.category===c;});}

function tbl(cols,rows,cls){
  if(!rows.length)return '<div class="empty">Nessun elemento</div>';
  return '<div class="box"><table class="'+(cls||'flt')+'"><thead><tr>'+cols.map(function(c){return '<th>'+esc(c.h)+'</th>';}).join('')+'</tr></thead><tbody>'+
    rows.map(function(r){return '<tr>'+cols.map(function(c){return '<td'+(c.c?' class="'+c.c+'"':'')+'>'+(c.f?c.f(r):esc(r[c.k]))+'</td>';}).join('')+'</tr>';}).join('')+'</tbody></table></div>';
}
function kvTable(rows){return '<div class="box"><table class="kv"><tbody>'+rows.filter(function(x){return x[1]!=null&&x[1]!=='';}).map(function(x){return '<tr><td>'+esc(x[0])+'</td><td>'+esc(x[1])+'</td></tr>';}).join('')+'</tbody></table></div>';}
function incBadge(a){return a.intent==='Exclude'?'<span class="badge b-exc">Escluso</span>':'<span class="badge b-inc">Incluso</span>';}
function filt(a){return a.filter?esc(a.filter)+' <span class="muted">('+esc(a.filterMode)+')</span>':'<span class="muted">&mdash;</span>';}
function head(t,s){return '<h2>'+esc(t)+'</h2><p class="sub">'+(s||'')+'</p>';}
function tile(v,l,go){return '<div class="tile"'+(go?' data-go="'+esc(go)+'"':'')+'><div class="v">'+esc(v)+'</div><div class="l">'+esc(l)+'</div></div>';}
var tools='<div class="tools"><button data-act="open">Espandi tutto</button><button data-act="close">Comprimi tutto</button></div>';

function card(p,open){
  var A=p.assignments,S=p.settings;
  return '<details class="card"'+(open?' open':'')+' data-title="'+esc((p.name+' '+p.category).toLowerCase())+'"><summary><span class="pname">'+esc(p.name)+'</span>'+
   '<span class="badge">'+esc(p.category)+'</span><span class="badge">'+esc(p.management||p.source)+'</span>'+
   '<span class="muted">'+S.length+' impostazioni &middot; '+(A.length?A.length+' assegnazioni':'<b style="color:var(--bad)">non assegnata</b>')+'</span></summary><div class="body">'+
   '<h4>Dettagli</h4>'+kvTable([['Categoria',p.category],['Origine',p.source],['Modello / template',p.template],['Piattaforma',p.platforms],['Gestione',p.management],['Tecnologie',p.technologies],['Descrizione',p.description],['Note',p.note],['Creata',fd(p.created)],['Ultima modifica',fd(p.modified)],['ID',p.id]])+
   '<h4>Assegnazioni</h4>'+tbl([{h:'Tipo',f:incBadge},{h:'Destinazione',f:function(a){return esc(a.target)+(a.targetType&&a.targetType!=='Gruppo'?' <span class="muted">('+esc(a.targetType)+')</span>':'');}},{h:'Filtro',f:filt}],A,'in')+
   '<h4>Impostazioni configurate</h4>'+tbl([{h:'Impostazione',c:'path',f:function(s){return '<span title="'+esc(s.id)+'">'+esc(s.path)+'</span>';}},{h:'Valore',k:'value',c:'val'}],S,'in')+
   '</div></details>';
}

var V={
 summary:function(){
  var h=head('Riepilogo configurazione','Tenant <b>'+esc(meta.tenantId)+'</b> &middot; generato il '+esc(fd(meta.generatedAt)));
  if(W.length)h+='<div class="warn"><b>'+W.length+' avvisi durante la raccolta</b>: alcune informazioni potrebbero essere incomplete. <a href="#warnings">Vedi dettagli</a></div>';
  h+='<div class="tiles">'+tile(P.length,'Policy Endpoint Protection','all')+tile(tKeys.length,'Destinazioni di assegnazione','groups')+tile(unassigned.length,'Policy non assegnate','unassigned');
  if(M.machinesCollected)h+=tile(M.machineCount,'Dispositivi MDE','machines')+tile(arr(M.deviceGroups).length,'Device group MDE','devgroups');
  if(M.indicatorsCollected)h+=tile(arr(M.indicators).length,'Indicatori (IoC)','indicators');
  h+='</div><h4>Policy per categoria</h4><div class="tiles">'+cats.map(function(c){return tile(byCat(c).length,c,'cat:'+c);}).join('')+'</div>';
  var o=meta.options||{};
  h+='<h4>Dettagli export</h4>'+kvTable([['Tenant ID',meta.tenantId],['Application (client) ID',meta.appId],['Generato il',fd(meta.generatedAt)],['Generato da',meta.generatedOn],['Durata raccolta',meta.durationSec!=null?meta.durationSec+' s':''],['Strumento',meta.tool+' v'+meta.version],['Contenuti raccolti',Object.keys(o).filter(function(k){return o[k];}).join(', ')]]);
  return h;
 },
 all:function(){return head('Tutte le policy',P.length+' policy')+tools+P.map(function(p){return card(p);}).join('');},
 cat:function(c){var L=byCat(c);return head(c,L.length+' policy')+tools+L.map(function(p){return card(p);}).join('');},
 unassigned:function(){return head('Policy non assegnate','Policy presenti nel tenant ma senza alcuna assegnazione: non vengono applicate a nessun dispositivo.')+tools+(unassigned.length?unassigned.map(function(p){return card(p);}).join(''):'<div class="empty">Nessuna</div>');},
 groups:function(){
  return head('Assegnazioni per gruppo','Per ogni gruppo o destinazione: le policy Endpoint Protection incluse o escluse.')+tools+(tKeys.length?tKeys.map(function(k){var t=targets[k];
   return '<details class="card" data-title="'+esc(k.toLowerCase())+'"><summary><span class="pname">'+esc(k)+'</span><span class="badge">'+esc(t.type||'')+'</span><span class="muted">'+t.items.length+' policy</span></summary><div class="body">'+
    tbl([{h:'Tipo',f:function(x){return incBadge(x.a);}},{h:'Categoria',f:function(x){return esc(x.p.category);}},{h:'Policy',f:function(x){return '<a href="#'+encodeURIComponent('policy:'+x.p.id)+'">'+esc(x.p.name)+'</a>';}},{h:'Filtro',f:function(x){return filt(x.a);}}],t.items,'in')+'</div></details>';}).join(''):'<div class="empty">Nessuna assegnazione</div>');
 },
 policy:function(id){var p=P.filter(function(x){return x.id===id;})[0];if(!p)return '<div class="empty">Policy non trovata</div>';return head(p.name,esc(p.category))+card(p,true);},
 devgroups:function(){
  if(!M.machinesCollected)return head('Device group e tag')+'<div class="warn">Inventario dispositivi MDE non raccolto in questo export.</div>';
  var c=[{h:'Nome',k:'name'},{h:'Dispositivi',k:'count'}];
  return head('Device group e tag','Device group (RBAC) e tag ricavati dall\'inventario dispositivi di Defender for Endpoint.')+
   '<div class="tiles">'+tile(M.machineCount,'Dispositivi','machines')+tile(arr(M.deviceGroups).length,'Device group')+tile(arr(M.tags).length,'Tag')+'</div>'+
   '<h4>Device group</h4>'+tbl(c,arr(M.deviceGroups))+'<h4>Tag dispositivi</h4>'+tbl(c,arr(M.tags))+'<h4>Stato antivirus Defender</h4>'+tbl(c,arr(M.byAv))+
   '<h4>Stato onboarding</h4>'+tbl(c,arr(M.byOnboarding))+'<h4>Stato sensore</h4>'+tbl(c,arr(M.byHealth))+'<h4>Sistema operativo</h4>'+tbl(c,arr(M.byOs));
 },
 machines:function(){
  if(!M.machinesCollected)return head('Dispositivi')+'<div class="warn">Inventario dispositivi MDE non raccolto in questo export.</div>';
  if(!M.includeMachineList)return head('Dispositivi',M.machineCount+' dispositivi')+'<div class="warn">L\'elenco dettagliato dei dispositivi non e\' stato incluso in questo export (sono presenti solo i riepiloghi).</div>';
  var L=arr(M.machines);
  return head('Dispositivi',L.length+' dispositivi')+tbl([{h:'Nome',k:'name'},{h:'OS',k:'os'},{h:'Versione',k:'osVersion'},{h:'Device group',k:'group'},{h:'Tag',f:function(m){return esc(arr(m.tags).join(', '));}},{h:'Onboarding',k:'onboarding'},{h:'Sensore',k:'health'},{h:'Antivirus',k:'av'},{h:'Esposizione',k:'exposure'},{h:'Ultimo contatto',f:function(m){return esc(fd(m.lastSeen));}}],L);
 },
 indicators:function(){
  if(!M.indicatorsCollected)return head('Indicatori (IoC)')+'<div class="warn">Indicatori non raccolti in questo export.</div>';
  var L=arr(M.indicators);
  return head('Indicatori (IoC)',L.length+' indicatori personalizzati')+tbl([{h:'Tipo',k:'type'},{h:'Valore',k:'value',c:'val'},{h:'Azione',k:'action'},{h:'Gravità',k:'severity'},{h:'Titolo',k:'title'},{h:'Avviso',k:'generateAlert'},{h:'Device group',k:'groups'},{h:'Scadenza',f:function(i){return esc(fd(i.expiration));}},{h:'Creato da',k:'createdBy'},{h:'Creato il',f:function(i){return esc(fd(i.created));}}],L);
 },
 warnings:function(){return head('Avvisi di raccolta','Errori o limitazioni incontrati durante la raccolta dei dati.')+tbl([{h:'Messaggio',f:function(w){return esc(w);}}],W);}
};

var navItems=[['h','Panoramica'],['summary','Riepilogo',''],['all','Tutte le policy',P.length],['groups','Assegnazioni per gruppo',tKeys.length],['unassigned','Policy non assegnate',unassigned.length],['h','Policy per categoria']];
cats.forEach(function(c){navItems.push(['cat:'+c,c,byCat(c).length]);});
navItems.push(['h','Defender for Endpoint'],['devgroups','Device group e tag',M.machinesCollected?arr(M.deviceGroups).length:'–'],['machines','Dispositivi',M.machinesCollected?M.machineCount:'–'],['indicators','Indicatori (IoC)',M.indicatorsCollected?arr(M.indicators).length:'–']);
if(W.length)navItems.push(['h','Raccolta'],['warnings','Avvisi',W.length]);
document.getElementById('nav').innerHTML=navItems.map(function(n){return n[0]==='h'?'<div class="sec">'+esc(n[1])+'</div>':'<a href="#'+encodeURIComponent(n[0])+'" data-key="'+esc(n[0])+'"><span>'+esc(n[1])+'</span><span class="n">'+esc(n[2])+'</span></a>';}).join('');
document.getElementById('hmeta').textContent='Tenant '+(meta.tenantId||'')+' · '+fd(meta.generatedAt);

function applyFilter(){
  var q=document.getElementById('q').value.trim().toLowerCase();
  Array.prototype.forEach.call(main.querySelectorAll('details.card'),function(card){
    var tm=!q||(card.getAttribute('data-title')||'').indexOf(q)>=0,any=false;
    Array.prototype.forEach.call(card.querySelectorAll('tbody tr'),function(tr){var m=tm||tr.textContent.toLowerCase().indexOf(q)>=0;tr.style.display=m?'':'none';if(m)any=true;});
    card.style.display=(tm||any)?'':'none';
    if(q&&any&&!tm)card.open=true;
  });
  Array.prototype.forEach.call(main.querySelectorAll('table.flt tbody tr'),function(tr){tr.style.display=!q||tr.textContent.toLowerCase().indexOf(q)>=0?'':'none';});
}
function route(){
  var raw=decodeURIComponent(location.hash.slice(1))||'summary',i=raw.indexOf(':');
  var v=i<0?raw:raw.slice(0,i),arg=i<0?null:raw.slice(i+1);
  main.innerHTML=(V[v]||V.summary)(arg);
  Array.prototype.forEach.call(document.querySelectorAll('nav a'),function(a){a.classList.toggle('on',a.getAttribute('data-key')===raw);});
  applyFilter();window.scrollTo(0,0);
}
main.addEventListener('click',function(e){
  var t=e.target.closest('[data-go]');if(t){location.hash=encodeURIComponent(t.getAttribute('data-go'));return;}
  var b=e.target.closest('[data-act]');if(b){var o=b.getAttribute('data-act')==='open';Array.prototype.forEach.call(main.querySelectorAll('details.card'),function(d){if(d.style.display!=='none')d.open=o;});return;}
  var th=e.target.closest('th');if(!th)return;
  var tb=th.closest('table').tBodies[0],idx=Array.prototype.indexOf.call(th.parentNode.children,th),asc=th.getAttribute('data-asc')!=='1';
  Array.prototype.forEach.call(th.parentNode.children,function(x){x.removeAttribute('data-asc');});th.setAttribute('data-asc',asc?'1':'0');
  Array.prototype.slice.call(tb.rows).sort(function(a,b){var r=a.cells[idx].textContent.trim().localeCompare(b.cells[idx].textContent.trim(),'it',{numeric:true});return asc?r:-r;}).forEach(function(r){tb.appendChild(r);});
});
var tmr;document.getElementById('q').addEventListener('input',function(){clearTimeout(tmr);tmr=setTimeout(applyFilter,200);});
window.addEventListener('hashchange',route);route();
})();
</script></body></html>
'@.Replace('__CSS__', $script:SharedCss)

$script:DiffTemplate = @'
<!DOCTYPE html>
<html lang="it"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>__TITLE__</title>
<style>
__CSS__
main{max-width:1500px;margin:0 auto}
</style></head>
<body>
<header><h1>Confronto configurazioni &ndash; Endpoint Protection</h1><div class="meta" id="hmeta"></div><input id="q" type="search" placeholder="Filtra per policy, impostazione, valore..."></header>
<main id="main"></main>
<script type="application/json" id="diff-data">__DIFF_DATA__</script>
<script>
(function(){
'use strict';
var D=JSON.parse(document.getElementById('diff-data').textContent);
function arr(x){return Array.isArray(x)?x:(x==null?[]:[x]);}
function esc(s){return (s==null?'':String(s)).replace(/[&<>"']/g,function(c){return {'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c];});}
function fd(s){if(!s)return '';var d=new Date(s);return isNaN(d)?String(s):d.toLocaleString('it-IT');}
var items=arr(D.items),m=D.meta||{},b=m.baseline||{},c=m.current||{},sel='',main=document.getElementById('main');
var cls={'Aggiunto':'b-add','Rimosso':'b-rem','Modificato':'b-mod'};
document.getElementById('hmeta').textContent='Baseline: '+(b.tenantId||'')+' ('+fd(b.generatedAt)+')  →  Confronto: '+(c.tenantId||'')+' ('+fd(c.generatedAt)+')';
function count(t){return items.filter(function(i){return !t||i.Change===t;}).length;}
function render(){
  var q=document.getElementById('q').value.trim().toLowerCase();
  var L=items.filter(function(i){return (!sel||i.Change===sel)&&(!q||[i.Area,i.Object,i.Setting,i.Baseline,i.Current].join(' ').toLowerCase().indexOf(q)>=0);});
  var h='<h2>Differenze rilevate</h2><p class="sub">Baseline <b>'+esc(b.source)+'</b> &middot; tenant '+esc(b.tenantId)+' &middot; '+esc(fd(b.generatedAt))+'<br>Confronto <b>'+esc(c.source)+'</b> &middot; tenant '+esc(c.tenantId)+' &middot; '+esc(fd(c.generatedAt))+'<br>Report generato il '+esc(fd(m.generatedAt))+'</p>';
  if(b.tenantId&&c.tenantId&&b.tenantId!==c.tenantId)h+='<div class="warn">Attenzione: i due export appartengono a tenant diversi.</div>';
  h+='<div class="tiles">'+[['','Totale differenze'],['Aggiunto','Aggiunti'],['Rimosso','Rimossi'],['Modificato','Modificati']].map(function(t){return '<div class="tile'+(sel===t[0]?' sel':'')+'" data-type="'+t[0]+'"><div class="v">'+count(t[0])+'</div><div class="l">'+t[1]+'</div></div>';}).join('')+'</div>';
  if(!items.length){main.innerHTML=h+'<div class="empty">Nessuna differenza: le configurazioni coincidono.</div>';return;}
  var areas={};L.forEach(function(i){(areas[i.Area]=areas[i.Area]||[]).push(i);});
  var keys=Object.keys(areas).sort(function(x,y){return x.localeCompare(y);});
  h+=keys.length?keys.map(function(a){var R=areas[a];return '<details class="card" open><summary><span class="pname">'+esc(a)+'</span><span class="muted">'+R.length+' differenze</span></summary><div class="body"><div class="box"><table><thead><tr><th>Modifica</th><th>Oggetto</th><th>Impostazione</th><th>Baseline</th><th>Attuale</th></tr></thead><tbody>'+
    R.map(function(i){return '<tr><td><span class="badge '+(cls[i.Change]||'')+'">'+esc(i.Change)+'</span></td><td>'+esc(i.Object)+'</td><td class="path">'+esc(i.Setting)+'</td><td class="val">'+esc(i.Baseline)+'</td><td class="val">'+esc(i.Current)+'</td></tr>';}).join('')+'</tbody></table></div></div></details>';}).join(''):'<div class="empty">Nessun risultato per il filtro impostato.</div>';
  main.innerHTML=h;
}
main.addEventListener('click',function(e){var t=e.target.closest('[data-type]');if(t){sel=t.getAttribute('data-type');render();return;}
  var th=e.target.closest('th');if(!th)return;var tb=th.closest('table').tBodies[0],idx=Array.prototype.indexOf.call(th.parentNode.children,th),asc=th.getAttribute('data-asc')!=='1';
  th.setAttribute('data-asc',asc?'1':'0');Array.prototype.slice.call(tb.rows).sort(function(a,b){var r=a.cells[idx].textContent.localeCompare(b.cells[idx].textContent,'it',{numeric:true});return asc?r:-r;}).forEach(function(r){tb.appendChild(r);});});
var tmr;document.getElementById('q').addEventListener('input',function(){clearTimeout(tmr);tmr=setTimeout(render,200);});
render();
})();
</script></body></html>
'@.Replace('__CSS__', $script:SharedCss)

$script:PermissionsText = @'
PERMESSI API RICHIESTI  (tipo: Application permissions + "Grant admin consent")
==========================================================================================

Microsoft Graph
  - DeviceManagementConfiguration.Read.All
      Policy Endpoint security (Antivirus, Firewall, ASR, EDR, App Control), policy Settings
      Catalog con impostazioni Defender, baseline Defender, profili legacy (intents e Device
      configuration Endpoint protection / Defender ATP), assegnazioni e filtri di assegnazione.
  - Group.Read.All   (in alternativa: GroupMember.Read.All)
      Necessario per tradurre gli ID dei gruppi assegnati nel loro nome.

WindowsDefenderATP  (API di Microsoft Defender for Endpoint)
  - Machine.Read.All
      Inventario dispositivi: device group (RBAC), tag, stato onboarding, sensore e antivirus.
  - Ti.Read.All
      Indicatori personalizzati (IoC): file, IP, URL/domini, certificati con azione e scope.

Tutti i permessi sono in sola lettura: lo script esegue esclusivamente chiamate GET.


CONFIGURAZIONE DELL'APP REGISTRATION
==========================================================================================
 1. Microsoft Entra admin center > Identity > Applications > App registrations > New registration
      Nome: es. "MDE-EPConfigExplorer"  -  Account types: Single tenant  -  Redirect URI: nessuno
 2. Annotare dalla pagina Overview:
      - Directory (tenant) ID      -> campo "Tenant ID"
      - Application (client) ID    -> campo "Application (client) ID"
 3. API permissions > Add a permission
      a) Microsoft Graph > Application permissions:
           DeviceManagementConfiguration.Read.All, Group.Read.All
      b) APIs my organization uses > cercare "WindowsDefenderATP" > Application permissions:
           Machine.Read.All, Ti.Read.All
 4. Premere "Grant admin consent for <tenant>" (serve Global Administrator o
    Privileged Role Administrator). Verificare che tutti i permessi siano "Granted".
 5. Certificates & secrets > Client secrets > New client secret
      Copiare subito il campo "Value" (non il "Secret ID") -> campo "Client Secret".
 6. Nello script usare "Verifica connessione e permessi": per ogni API vengono mostrati i ruoli
    presenti nel token e quelli mancanti.

Nota: dopo aver concesso nuovi permessi possono servire alcuni minuti prima che compaiano nel token.


COSA VIENE RACCOLTO  (solo componente Endpoint Protection)
==========================================================================================
  - Endpoint security (Intune / MDE Security Settings Management):
      Antivirus (incl. esclusioni, Defender Update controls, Security experience), Firewall
      (incl. regole), Attack Surface Reduction (regole ASR, Device control, Exploit protection,
      Web protection, App & browser isolation), EDR, App Control for Business.
  - Security Baseline per Microsoft Defender for Endpoint.
  - Policy Settings Catalog "generiche": solo le impostazioni Defender/Firewall/SmartScreen.
  - Profili legacy: template Endpoint security precedenti e profili Device configuration
    "Endpoint protection" e "Microsoft Defender for Endpoint".
  - Per ogni policy: impostazioni configurate con valore, gruppi inclusi/esclusi, filtri,
    piattaforma, canale di gestione (Intune MDM o MDE Security Settings Management).
  - Defender for Endpoint: device group, tag, stato AV/sensore/onboarding, elenco dispositivi,
    indicatori personalizzati (IoC).

Esclusi volutamente (non Endpoint Protection): Disk encryption, Account protection,
Endpoint Privilege Management. Si possono aggiungere modificando $script:Config.TemplateFamilies.


LIMITI DELLE API PUBBLICHE
==========================================================================================
Alcune impostazioni del portale Microsoft Defender non sono esposte da API pubbliche e quindi
non possono essere esportate: regole di appartenenza e priorita' dei device group, Advanced
features, livello di automazione AIR, Web content filtering, impostazioni di notifica e RBAC.
I device group vengono quindi ricostruiti dall'inventario dispositivi (nome e numero di membri).
I blob di onboarding/offboarding vengono nascosti nel report e sostituiti da un hash, che
permette comunque di rilevarne la variazione nel confronto.
'@
#endregion

#region Modalita' riga di comando --------------------------------------------------------------
function Get-DefaultOutputFolder {
    $docs = if ($script:OnWindows) { [Environment]::GetFolderPath('MyDocuments') } else { Join-Path $HOME 'Documents' }
    return (Join-Path $docs 'MDE-EP-Exports')
}

function Initialize-CliCredentials {
    $t = if ($TenantId) { $TenantId } elseif ($env:MDE_TENANT_ID) { $env:MDE_TENANT_ID } else { Read-Host -Prompt 'Tenant ID' }
    $a = if ($AppId) { $AppId } elseif ($env:MDE_APP_ID) { $env:MDE_APP_ID } else { Read-Host -Prompt 'Application (client) ID' }
    if ($ClientSecret) { $s = ConvertTo-SecureString $ClientSecret -AsPlainText -Force }
    elseif ($env:MDE_CLIENT_SECRET) { $s = ConvertTo-SecureString $env:MDE_CLIENT_SECRET -AsPlainText -Force }
    else { $s = Read-Host -Prompt 'Client Secret' -AsSecureString }
    if (-not $t -or -not $a -or -not $s -or $s.Length -eq 0) { throw 'Tenant ID, Application ID e Client Secret sono obbligatori.' }
    Set-ApiCredentials -TenantId $t.Trim() -AppId $a.Trim() -Secret $s
}

function Get-CliOutputFolder {
    $f = if ($OutputFolder) { $OutputFolder } else { Get-DefaultOutputFolder }
    if (-not (Test-Path -LiteralPath $f)) { $null = New-Item -ItemType Directory -Path $f -Force }
    return (Convert-Path -LiteralPath $f)
}

function Get-CliOptions {
    return @{
        Intune      = $true
        Legacy      = (-not $NoLegacy)
        Machines    = (-not $NoMachines)
        MachineList = (-not $NoMachines -and -not $NoMachineList)
        Indicators  = (-not $NoIndicators)
    }
}

function Open-Report {
    param([string]$Path)
    if (-not $Open) { return }
    if ($script:OnWindows) { Start-Process $Path }
    elseif ($IsMacOS) { & open $Path }
    else { & xdg-open $Path }
}

if ($script:CliMode) {
    $exitCode = 0
    try {
        Write-Log ('{0} v{1} - modalita'' riga di comando ({2}), PowerShell {3}' -f $script:ToolName, $script:ToolVersion, $PSCmdlet.ParameterSetName, $PSVersionTable.PSVersion)
        switch ($PSCmdlet.ParameterSetName) {
            'Test' {
                Initialize-CliCredentials
                Test-ApiAccess
            }
            'Export' {
                Initialize-CliCredentials
                $folder = Get-CliOutputFolder
                $snap = Get-Snapshot (Get-CliOptions)
                $file = Join-Path $folder (New-ExportFileName $snap.meta.tenantId)
                Save-SnapshotHtml $snap $file
                Write-Log ('Export salvato: {0}' -f $file) 'OK'
                Open-Report $file
            }
            'Compare' {
                $basePath = Convert-Path -LiteralPath $Baseline -ErrorAction Stop
                Write-Log ('Caricamento baseline: {0}' -f $basePath)
                $base = Import-SnapshotHtml $basePath
                Write-Log ('Baseline: tenant {0}, generata il {1}, {2} policy' -f $base.meta.tenantId, $base.meta.generatedAt, @($base.policies).Count) 'OK'
                $folder = Get-CliOutputFolder

                if ($Other) {
                    $otherPath = Convert-Path -LiteralPath $Other -ErrorAction Stop
                    $curr = Import-SnapshotHtml $otherPath
                    $currSource = Split-Path $otherPath -Leaf
                    Write-Log ('Confronto: tenant {0}, generato il {1}, {2} policy' -f $curr.meta.tenantId, $curr.meta.generatedAt, @($curr.policies).Count) 'OK'
                }
                else {
                    Initialize-CliCredentials
                    $o = $base.meta.options
                    $opts = if ($o) { @{ Intune = [bool]$o.Intune; Legacy = [bool]$o.Legacy; Machines = [bool]$o.Machines; MachineList = [bool]$o.MachineList; Indicators = [bool]$o.Indicators } } else { Get-CliOptions }
                    Write-Log 'Raccolta della configurazione attuale del tenant (stessi contenuti della baseline)...'
                    $live = Get-Snapshot $opts
                    if ($live.meta.tenantId -ne $base.meta.tenantId) { Write-Log 'Attenzione: il tenant attuale e'' diverso da quello della baseline.' 'WARN' }
                    $liveFile = Join-Path $folder (New-ExportFileName $live.meta.tenantId)
                    Save-SnapshotHtml $live $liveFile
                    Write-Log ('Export attuale salvato: {0}' -f $liveFile) 'OK'
                    $curr = ConvertFrom-Json -InputObject (ConvertTo-Json -InputObject $live -Depth 12 -Compress)
                    $currSource = 'Tenant live'
                }

                foreach ($k in @('Intune', 'Machines', 'Indicators')) {
                    if ($base.meta.options -and $curr.meta.options -and [bool]$base.meta.options.$k -ne [bool]$curr.meta.options.$k) {
                        Write-Log ('Attenzione: i due export hanno contenuti diversi per "{0}": il confronto di quell''area non e'' significativo.' -f $k) 'WARN'
                    }
                }

                $diff = @(Compare-Snapshot $base $curr)
                $meta = [ordered]@{
                    generatedAt = (Get-Date).ToUniversalTime().ToString('o')
                    baseline    = (Get-SnapshotSourceInfo $base (Split-Path $basePath -Leaf))
                    current     = (Get-SnapshotSourceInfo $curr $currSource)
                }
                $diffFile = Join-Path $folder (New-ExportFileName $meta.current.tenantId 'MDE-EP-Diff')
                Save-DiffHtml $diff $meta $diffFile

                $add = @($diff | Where-Object { $_.Change -eq 'Aggiunto' }).Count
                $rem = @($diff | Where-Object { $_.Change -eq 'Rimosso' }).Count
                $mod = @($diff | Where-Object { $_.Change -eq 'Modificato' }).Count
                if ($diff.Count) {
                    $diff | Format-Table -Property Change, Area, Object, Setting, Baseline, Current -Wrap | Out-String -Width 220 | Write-Host
                    $exitCode = 2
                }
                Write-Log ('Differenze: {0} (aggiunti {1}, rimossi {2}, modificati {3})' -f $diff.Count, $add, $rem, $mod) $(if ($diff.Count) { 'WARN' } else { 'OK' })
                Write-Log ('Report differenze salvato: {0}' -f $diffFile) 'OK'
                Open-Report $diffFile
            }
        }
    }
    catch {
        Write-Log ('Errore: {0}' -f (Get-ErrorText $_)) 'ERR'
        $exitCode = 1
    }
    finally {
        $script:Tokens = @{}
        $script:Creds = $null
    }
    exit $exitCode
}
#endregion

#region Interfaccia grafica --------------------------------------------------------------------
Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing
[System.Windows.Forms.Application]::EnableVisualStyles()

function New-Ctl {
    param([string]$Type, $Parent, [int]$X, [int]$Y, [int]$W, [int]$H, [string]$Text, [string]$Anchor)
    $c = New-Object ("System.Windows.Forms.$Type")
    $c.Location = New-Object System.Drawing.Point($X, $Y)
    if ($W -gt 0 -and $H -gt 0) { $c.Size = New-Object System.Drawing.Size($W, $H) }
    if ($Text) { $c.Text = $Text }
    if ($Anchor) { $c.Anchor = $Anchor }
    if ($Parent) { $Parent.Controls.Add($c) }
    return $c
}

$form = New-Object System.Windows.Forms.Form
$form.Text = 'MDE Endpoint Protection Config Explorer  v{0}' -f $script:ToolVersion
$form.Size = New-Object System.Drawing.Size(1140, 820)
$form.MinimumSize = New-Object System.Drawing.Size(1000, 700)
$form.StartPosition = 'CenterScreen'
$form.Font = New-Object System.Drawing.Font('Segoe UI', 9)

$tabs = New-Object System.Windows.Forms.TabControl
$tabs.Dock = 'Fill'
$form.Controls.Add($tabs)

# --- Pannello log condiviso --------------------------------------------------------------------
$logPanel = New-Object System.Windows.Forms.Panel
$logPanel.Dock = 'Bottom'
$logPanel.Height = 190
$logPanel.Padding = New-Object System.Windows.Forms.Padding(8, 4, 8, 8)
$form.Controls.Add($logPanel)
$tabs.BringToFront()

$logHeader = New-Object System.Windows.Forms.Panel
$logHeader.Dock = 'Top'; $logHeader.Height = 24
$logPanel.Controls.Add($logHeader)
$null = New-Ctl Label $logHeader 0 4 120 18 'Log attivita'''
$progress = New-Ctl ProgressBar $logHeader 130 4 220 14 '' ''
$progress.Visible = $false
$btnClearLog = New-Ctl Button $logHeader 0 0 90 22 'Pulisci log' 'Top,Right'
$btnClearLog.Left = $logHeader.Width - 90

$logBox = New-Object System.Windows.Forms.TextBox
$logBox.Multiline = $true; $logBox.ReadOnly = $true; $logBox.ScrollBars = 'Vertical'; $logBox.WordWrap = $false
$logBox.Font = New-Object System.Drawing.Font('Consolas', 9)
$logBox.BackColor = [System.Drawing.Color]::White
$logBox.Dock = 'Fill'
$logPanel.Controls.Add($logBox)
$logBox.BringToFront()
$script:LogBox = $logBox

# --- Tab 1: Export -------------------------------------------------------------------------------
$tabExport = New-Object System.Windows.Forms.TabPage
$tabExport.Text = '  Export configurazione  '
$tabExport.Padding = New-Object System.Windows.Forms.Padding(10)
$tabs.TabPages.Add($tabExport)

$grpCred = New-Ctl GroupBox $tabExport 15 12 540 150 'Credenziali App Registration'
$null = New-Ctl Label $grpCred 15 32 160 20 'Tenant ID'
$txtTenant = New-Ctl TextBox $grpCred 180 29 340 24
$null = New-Ctl Label $grpCred 15 67 160 20 'Application (client) ID'
$txtApp = New-Ctl TextBox $grpCred 180 64 340 24
$null = New-Ctl Label $grpCred 15 102 160 20 'Client Secret'
$txtSecret = New-Ctl TextBox $grpCred 180 99 340 24
$txtSecret.UseSystemPasswordChar = $true

$grpOpt = New-Ctl GroupBox $tabExport 570 12 520 150 'Contenuti da raccogliere' 'Top,Left,Right'
$chkIntune = New-Ctl CheckBox $grpOpt 15 24 490 20 'Policy Endpoint security / Settings Catalog / Baseline Defender (Graph)'
$chkLegacy = New-Ctl CheckBox $grpOpt 15 48 490 20 'Profili legacy (template Endpoint security e Device configuration)'
$chkMachines = New-Ctl CheckBox $grpOpt 15 72 490 20 'Defender for Endpoint: device group, tag, stato AV/sensore'
$chkMachineList = New-Ctl CheckBox $grpOpt 35 96 470 20 'Includi l''elenco completo dei dispositivi nel report'
$chkIndicators = New-Ctl CheckBox $grpOpt 15 120 490 20 'Defender for Endpoint: indicatori personalizzati (IoC)'
foreach ($c in @($chkIntune, $chkLegacy, $chkMachines, $chkMachineList, $chkIndicators)) { $c.Checked = $true }
$chkIntune.Add_CheckedChanged({ $chkLegacy.Enabled = $chkIntune.Checked })
$chkMachines.Add_CheckedChanged({ $chkMachineList.Enabled = $chkMachines.Checked })

$null = New-Ctl Label $tabExport 15 182 160 20 'Cartella di destinazione'
$txtOut = New-Ctl TextBox $tabExport 180 179 790 24 '' 'Top,Left,Right'
$txtOut.Text = Join-Path ([Environment]::GetFolderPath('MyDocuments')) 'MDE-EP-Exports'
$btnOut = New-Ctl Button $tabExport 980 177 110 27 'Sfoglia...' 'Top,Right'
$chkOpen = New-Ctl CheckBox $tabExport 180 210 400 22 'Apri il report nel browser al termine'
$chkOpen.Checked = $true

$btnTest = New-Ctl Button $tabExport 180 245 260 36 'Verifica connessione e permessi'
$btnExport = New-Ctl Button $tabExport 450 245 260 36 'Genera export HTML'
$btnExport.Font = New-Object System.Drawing.Font('Segoe UI', 9, [System.Drawing.FontStyle]::Bold)

$lblInfo = New-Ctl Label $tabExport 15 300 1075 120 '' 'Top,Left,Right'
$lblInfo.ForeColor = [System.Drawing.Color]::DimGray
$lblInfo.Text = "L'export genera un unico file HTML autonomo (nessuna dipendenza esterna) navigabile per categoria, per gruppo assegnato e con ricerca full-text. " +
"Il file contiene anche i dati strutturati della raccolta: puo' essere importato nella scheda 'Confronto' come baseline.`r`n`r`n" +
"Lo script esegue solo letture (GET). Il client secret resta in memoria solo durante la sessione e non viene salvato. " +
"I permessi necessari e la procedura di configurazione sono descritti nella scheda 'Permessi API'."

# --- Tab 2: Confronto ----------------------------------------------------------------------------
$tabCompare = New-Object System.Windows.Forms.TabPage
$tabCompare.Text = '  Confronto configurazioni  '
$tabs.TabPages.Add($tabCompare)

$null = New-Ctl Label $tabCompare 15 20 180 20 'Baseline (export HTML)'
$txtBase = New-Ctl TextBox $tabCompare 200 17 770 24 '' 'Top,Left,Right'
$btnBase = New-Ctl Button $tabCompare 980 15 110 27 'Sfoglia...' 'Top,Right'

$null = New-Ctl Label $tabCompare 15 54 180 20 'Confronta con'
$rbLive = New-Ctl RadioButton $tabCompare 200 51 600 22 'Configurazione attuale del tenant (usa le credenziali della scheda Export)'
$rbFile = New-Ctl RadioButton $tabCompare 200 79 200 22 'Un altro export HTML:'
$rbLive.Checked = $true
$txtOther = New-Ctl TextBox $tabCompare 400 79 570 24 '' 'Top,Left,Right'
$btnOther = New-Ctl Button $tabCompare 980 77 110 27 'Sfoglia...' 'Top,Right'
$chkSaveLive = New-Ctl CheckBox $tabCompare 200 108 600 22 'Salva anche l''export della configurazione attuale (nella cartella di destinazione)'
$chkSaveLive.Checked = $true

$btnCompare = New-Ctl Button $tabCompare 200 138 220 34 'Esegui confronto'
$btnCompare.Font = New-Object System.Drawing.Font('Segoe UI', 9, [System.Drawing.FontStyle]::Bold)
$btnExportDiff = New-Ctl Button $tabCompare 430 138 220 34 'Esporta differenze in HTML'
$btnExportDiff.Enabled = $false

$null = New-Ctl Label $tabCompare 15 190 50 20 'Filtro'
$txtFilter = New-Ctl TextBox $tabCompare 70 187 300 24
$cmbChange = New-Ctl ComboBox $tabCompare 380 187 150 24
$cmbChange.DropDownStyle = 'DropDownList'
foreach ($i in @('Tutte le modifiche', 'Aggiunto', 'Rimosso', 'Modificato')) { $null = $cmbChange.Items.Add($i) }
$cmbChange.SelectedIndex = 0
$lblSummary = New-Ctl Label $tabCompare 545 190 545 20 'Nessun confronto eseguito.' 'Top,Left,Right'

$grid = New-Ctl DataGridView $tabCompare 15 220 1075 270 '' 'Top,Bottom,Left,Right'
$grid.ReadOnly = $true
$grid.AllowUserToAddRows = $false
$grid.AllowUserToDeleteRows = $false
$grid.RowHeadersVisible = $false
$grid.SelectionMode = 'FullRowSelect'
$grid.AutoSizeColumnsMode = 'Fill'
$grid.BackgroundColor = [System.Drawing.Color]::White
$grid.BorderStyle = 'FixedSingle'
foreach ($col in @(@('Change', 'Modifica', 9), @('Area', 'Area', 14), @('Object', 'Policy / oggetto', 20), @('Setting', 'Impostazione', 27), @('Baseline', 'Valore baseline', 15), @('Current', 'Valore attuale', 15))) {
    $i = $grid.Columns.Add($col[0], $col[1])
    $grid.Columns[$i].FillWeight = $col[2]
}

# --- Tab 3: Permessi -----------------------------------------------------------------------------
$tabPerm = New-Object System.Windows.Forms.TabPage
$tabPerm.Text = '  Permessi API  '
$tabPerm.Padding = New-Object System.Windows.Forms.Padding(10)
$tabs.TabPages.Add($tabPerm)
$rtPerm = New-Object System.Windows.Forms.RichTextBox
$rtPerm.Dock = 'Fill'; $rtPerm.ReadOnly = $true; $rtPerm.BackColor = [System.Drawing.Color]::White
$rtPerm.Font = New-Object System.Drawing.Font('Consolas', 9.5)
$rtPerm.Text = $script:PermissionsText
$tabPerm.Controls.Add($rtPerm)

# --- Logica UI -----------------------------------------------------------------------------------
$script:ActionButtons = @($btnTest, $btnExport, $btnCompare, $btnExportDiff, $btnBase, $btnOther, $btnOut)

function Set-Busy {
    param([bool]$Busy)
    foreach ($b in $script:ActionButtons) { $b.Enabled = -not $Busy }
    if (-not $Busy) { $btnExportDiff.Enabled = (@($script:DiffResults).Count -gt 0 -or $null -ne $script:DiffMeta) }
    $progress.Style = if ($Busy) { 'Marquee' } else { 'Blocks' }
    $progress.Visible = $Busy
    $form.Cursor = if ($Busy) { [System.Windows.Forms.Cursors]::WaitCursor } else { [System.Windows.Forms.Cursors]::Default }
    [System.Windows.Forms.Application]::DoEvents()
}

function Invoke-UiAction {
    param([scriptblock]$Action)
    Set-Busy $true
    try { & $Action }
    catch {
        $msg = Get-ErrorText $_
        Write-Log ('Errore: {0}' -f $msg) 'ERR'
        [void][System.Windows.Forms.MessageBox]::Show($form, $msg, 'Errore', 'OK', 'Error')
    }
    finally { Set-Busy $false }
}

function Set-UiCredentials {
    $t = $txtTenant.Text.Trim(); $a = $txtApp.Text.Trim(); $s = $txtSecret.Text
    if (-not $t -or -not $a -or -not $s) { throw 'Compilare Tenant ID, Application (client) ID e Client Secret nella scheda "Export configurazione".' }
    Set-ApiCredentials -TenantId $t -AppId $a -Secret (ConvertTo-SecureString $s -AsPlainText -Force)
}

function Get-UiOptions {
    return @{
        Intune      = $chkIntune.Checked
        Legacy      = ($chkIntune.Checked -and $chkLegacy.Checked)
        Machines    = $chkMachines.Checked
        MachineList = ($chkMachines.Checked -and $chkMachineList.Checked)
        Indicators  = $chkIndicators.Checked
    }
}

function Get-OutputFolder {
    $folder = $txtOut.Text.Trim()
    if (-not $folder) { throw 'Specificare la cartella di destinazione.' }
    if (-not (Test-Path -LiteralPath $folder)) { $null = New-Item -ItemType Directory -Path $folder -Force }
    return $folder
}

function Select-HtmlFile {
    param([string]$Title)
    $dlg = New-Object System.Windows.Forms.OpenFileDialog
    $dlg.Title = $Title
    $dlg.Filter = 'Export HTML (*.html;*.htm)|*.html;*.htm|Tutti i file (*.*)|*.*'
    if (Test-Path -LiteralPath $txtOut.Text) { $dlg.InitialDirectory = $txtOut.Text }
    if ($dlg.ShowDialog($form) -eq 'OK') { return $dlg.FileName }
    return $null
}

function Update-DiffGrid {
    $q = $txtFilter.Text.Trim()
    $type = if ($cmbChange.SelectedIndex -gt 0) { [string]$cmbChange.SelectedItem } else { '' }
    $grid.SuspendLayout()
    $grid.Rows.Clear()
    $shown = 0
    foreach ($d in @($script:DiffResults)) {
        if (-not $d) { continue }
        if ($type -and $d.Change -ne $type) { continue }
        if ($q -and ('{0} {1} {2} {3} {4}' -f $d.Area, $d.Object, $d.Setting, $d.Baseline, $d.Current) -notlike ('*{0}*' -f $q)) { continue }
        $idx = $grid.Rows.Add($d.Change, $d.Area, $d.Object, $d.Setting, $d.Baseline, $d.Current)
        $color = switch ($d.Change) {
            'Aggiunto'   { [System.Drawing.Color]::FromArgb(231, 245, 236) }
            'Rimosso'    { [System.Drawing.Color]::FromArgb(253, 236, 234) }
            'Modificato' { [System.Drawing.Color]::FromArgb(255, 244, 220) }
        }
        if ($color) { $grid.Rows[$idx].DefaultCellStyle.BackColor = $color }
        $shown++
    }
    $grid.ResumeLayout()
    $all = @($script:DiffResults | Where-Object { $_ })
    if ($null -ne $script:DiffMeta) {
        $lblSummary.Text = 'Differenze: {0} (aggiunti {1}, rimossi {2}, modificati {3}) - visualizzate {4}' -f $all.Count,
        @($all | Where-Object { $_.Change -eq 'Aggiunto' }).Count, @($all | Where-Object { $_.Change -eq 'Rimosso' }).Count,
        @($all | Where-Object { $_.Change -eq 'Modificato' }).Count, $shown
    }
}

# --- Eventi --------------------------------------------------------------------------------------
$btnClearLog.Add_Click({ $logBox.Clear() })

$btnOut.Add_Click({
        $dlg = New-Object System.Windows.Forms.FolderBrowserDialog
        $dlg.Description = 'Cartella in cui salvare gli export HTML'
        if (Test-Path -LiteralPath $txtOut.Text) { $dlg.SelectedPath = $txtOut.Text }
        if ($dlg.ShowDialog($form) -eq 'OK') { $txtOut.Text = $dlg.SelectedPath }
    })
$btnBase.Add_Click({ $f = Select-HtmlFile 'Seleziona l''export HTML di baseline'; if ($f) { $txtBase.Text = $f } })
$btnOther.Add_Click({ $f = Select-HtmlFile 'Seleziona l''export HTML da confrontare'; if ($f) { $txtOther.Text = $f; $rbFile.Checked = $true } })
$txtOther.Add_TextChanged({ if ($txtOther.Text) { $rbFile.Checked = $true } })

$btnTest.Add_Click({
        Invoke-UiAction {
            Set-UiCredentials
            Test-ApiAccess
        }
    })

$btnExport.Add_Click({
        Invoke-UiAction {
            Set-UiCredentials
            $folder = Get-OutputFolder
            Write-Log '=== Avvio export configurazione ==='
            $snap = Get-Snapshot (Get-UiOptions)
            $file = Join-Path $folder (New-ExportFileName $snap.meta.tenantId)
            Save-SnapshotHtml $snap $file
            Write-Log ('Export salvato: {0}' -f $file) 'OK'
            if ($chkOpen.Checked) { Start-Process $file }
        }
    })

$btnCompare.Add_Click({
        Invoke-UiAction {
            $basePath = $txtBase.Text.Trim()
            if (-not $basePath -or -not (Test-Path -LiteralPath $basePath)) { throw 'Selezionare un file di baseline valido.' }
            Write-Log '=== Avvio confronto ==='
            Write-Log ('Caricamento baseline: {0}' -f $basePath)
            $base = Import-SnapshotHtml $basePath
            Write-Log ('Baseline: tenant {0}, generata il {1}, {2} policy' -f $base.meta.tenantId, $base.meta.generatedAt, @($base.policies).Count) 'OK'

            if ($rbLive.Checked) {
                Set-UiCredentials
                # Stessi contenuti della baseline, per evitare differenze dovute a opzioni diverse
                $o = $base.meta.options
                $opts = if ($o) { @{ Intune = [bool]$o.Intune; Legacy = [bool]$o.Legacy; Machines = [bool]$o.Machines; MachineList = [bool]$o.MachineList; Indicators = [bool]$o.Indicators } } else { Get-UiOptions }
                Write-Log 'Raccolta della configurazione attuale del tenant (stessi contenuti della baseline)...'
                $live = Get-Snapshot $opts
                if ($live.meta.tenantId -ne $base.meta.tenantId) { Write-Log 'Attenzione: il tenant attuale e'' diverso da quello della baseline.' 'WARN' }
                if ($chkSaveLive.Checked) {
                    $file = Join-Path (Get-OutputFolder) (New-ExportFileName $live.meta.tenantId)
                    Save-SnapshotHtml $live $file
                    Write-Log ('Export attuale salvato: {0}' -f $file) 'OK'
                }
                $curr = ConvertFrom-Json -InputObject (ConvertTo-Json -InputObject $live -Depth 12 -Compress)
                $currSource = 'Tenant live'
            }
            else {
                $otherPath = $txtOther.Text.Trim()
                if (-not $otherPath -or -not (Test-Path -LiteralPath $otherPath)) { throw 'Selezionare il secondo export HTML da confrontare.' }
                $curr = Import-SnapshotHtml $otherPath
                $currSource = Split-Path $otherPath -Leaf
                Write-Log ('Confronto: tenant {0}, generato il {1}, {2} policy' -f $curr.meta.tenantId, $curr.meta.generatedAt, @($curr.policies).Count) 'OK'
            }

            foreach ($k in @('Intune', 'Machines', 'Indicators')) {
                if ($base.meta.options -and $curr.meta.options -and [bool]$base.meta.options.$k -ne [bool]$curr.meta.options.$k) {
                    Write-Log ('Attenzione: i due export hanno contenuti diversi per "{0}": il confronto di quell''area non e'' significativo.' -f $k) 'WARN'
                }
            }

            $script:DiffResults = @(Compare-Snapshot $base $curr)
            $script:DiffMeta = [ordered]@{
                generatedAt = (Get-Date).ToUniversalTime().ToString('o')
                baseline    = (Get-SnapshotSourceInfo $base (Split-Path $basePath -Leaf))
                current     = (Get-SnapshotSourceInfo $curr $currSource)
            }
            Update-DiffGrid
            Write-Log ('Confronto completato: {0} differenze.' -f $script:DiffResults.Count) 'OK'
        }
    })

$btnExportDiff.Add_Click({
        Invoke-UiAction {
            if ($null -eq $script:DiffMeta) { throw 'Eseguire prima un confronto.' }
            $dlg = New-Object System.Windows.Forms.SaveFileDialog
            $dlg.Filter = 'HTML (*.html)|*.html'
            $dlg.FileName = New-ExportFileName $script:DiffMeta.current.tenantId 'MDE-EP-Diff'
            if (Test-Path -LiteralPath $txtOut.Text) { $dlg.InitialDirectory = $txtOut.Text }
            if ($dlg.ShowDialog($form) -ne 'OK') { return }
            Save-DiffHtml $script:DiffResults $script:DiffMeta $dlg.FileName
            Write-Log ('Report differenze salvato: {0}' -f $dlg.FileName) 'OK'
            if ($chkOpen.Checked) { Start-Process $dlg.FileName }
        }
    })

$txtFilter.Add_TextChanged({ Update-DiffGrid })
$cmbChange.Add_SelectedIndexChanged({ Update-DiffGrid })

$grid.Add_CellDoubleClick({
        param($s, $e)
        if ($e.RowIndex -lt 0) { return }
        $r = $grid.Rows[$e.RowIndex]
        $msg = "Modifica: {0}`r`nArea: {1}`r`nPolicy / oggetto: {2}`r`nImpostazione: {3}`r`n`r`nValore baseline:`r`n{4}`r`n`r`nValore attuale:`r`n{5}" -f `
            $r.Cells[0].Value, $r.Cells[1].Value, $r.Cells[2].Value, $r.Cells[3].Value, $r.Cells[4].Value, $r.Cells[5].Value
        [void][System.Windows.Forms.MessageBox]::Show($form, $msg, 'Dettaglio differenza', 'OK', 'Information')
    })

$form.Add_FormClosed({
        $txtSecret.Text = ''
        $script:Tokens = @{}
        $script:Creds = $null
    })

Write-Log ('{0} v{1} pronto. PowerShell {2}.' -f $script:ToolName, $script:ToolVersion, $PSVersionTable.PSVersion)
[void]$form.ShowDialog()
$form.Dispose()
#endregion
