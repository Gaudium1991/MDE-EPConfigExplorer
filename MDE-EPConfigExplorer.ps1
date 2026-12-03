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
$script:ToolVersion = '1.1.0'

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
:root{--bg:#f2f4f8;--bg2:#e9edf3;--panel:#ffffff;--panel2:#f8fafc;--ink:#0f172a;--ink2:#334155;--muted:#64748b;--line:#e2e8f0;
--accent:#2563eb;--accent-soft:rgba(37,99,235,.10);--ok:#047857;--ok-soft:rgba(16,185,129,.14);--bad:#b91c1c;--bad-soft:rgba(239,68,68,.12);
--warn:#b45309;--warn-soft:rgba(245,158,11,.16);--off:#475569;--off-soft:rgba(100,116,139,.14);--info:#1d4ed8;--info-soft:rgba(59,130,246,.13);
--shadow:0 1px 2px rgba(15,23,42,.05),0 6px 20px rgba(15,23,42,.06);--radius:14px;--mono:ui-monospace,"Cascadia Code",Consolas,Menlo,monospace}
[data-theme=dark]{--bg:#0a0f1d;--bg2:#141c30;--panel:#0f172a;--panel2:#111b31;--ink:#e2e8f0;--ink2:#cbd5e1;--muted:#8b9ab3;--line:#1f2a44;
--accent:#60a5fa;--accent-soft:rgba(96,165,250,.14);--ok:#34d399;--ok-soft:rgba(52,211,153,.15);--bad:#f87171;--bad-soft:rgba(248,113,113,.15);
--warn:#fbbf24;--warn-soft:rgba(251,191,36,.15);--off:#94a3b8;--off-soft:rgba(148,163,184,.15);--info:#93c5fd;--info-soft:rgba(147,197,253,.15);
--shadow:0 1px 2px rgba(0,0,0,.5),0 10px 30px rgba(0,0,0,.25)}
*{box-sizing:border-box}html,body{margin:0}
body{font:14px/1.5 "Segoe UI Variable Text","Segoe UI",system-ui,-apple-system,"Helvetica Neue",sans-serif;color:var(--ink);background:var(--bg);-webkit-font-smoothing:antialiased}
a{color:var(--accent);text-decoration:none}a:hover{text-decoration:underline}
.muted{color:var(--muted)}b{font-weight:650}
.top{position:sticky;top:0;z-index:30;display:flex;align-items:center;gap:14px;padding:0 22px;height:64px;color:#fff;
background:linear-gradient(100deg,#0a1a40 0%,#173a8a 52%,#4c1d95 100%);box-shadow:0 2px 14px rgba(2,6,23,.28)}
.brand{display:flex;align-items:center;gap:12px;min-width:0}
.logo{width:38px;height:38px;border-radius:11px;background:rgba(255,255,255,.15);display:grid;place-items:center;flex:none;box-shadow:inset 0 0 0 1px rgba(255,255,255,.2)}
.brand h1{font-size:16px;margin:0;font-weight:650;white-space:nowrap}
.brand small{display:block;font-size:12px;opacity:.72}
.pill{font-size:12px;padding:4px 11px;border-radius:999px;background:rgba(255,255,255,.13);white-space:nowrap;max-width:280px;overflow:hidden;text-overflow:ellipsis}
.search{margin-left:auto;position:relative;flex:0 1 430px}
.search input{width:100%;height:38px;border-radius:10px;border:1px solid rgba(255,255,255,.22);background:rgba(255,255,255,.11);color:#fff;padding:0 36px 0 36px;font:inherit;outline:none;transition:.15s}
.search input::placeholder{color:rgba(255,255,255,.68)}
.search input:focus{background:rgba(255,255,255,.2);border-color:rgba(255,255,255,.55)}
.search .si{position:absolute;left:11px;top:11px;opacity:.85;pointer-events:none}
.search kbd{position:absolute;right:9px;top:9px;font:11px/18px var(--mono);padding:0 6px;border-radius:5px;background:rgba(255,255,255,.16);opacity:.85;pointer-events:none}
.search input:focus+kbd{display:none}
.iconbtn{width:38px;height:38px;border-radius:10px;border:1px solid rgba(255,255,255,.22);background:rgba(255,255,255,.1);color:#fff;display:grid;place-items:center;cursor:pointer;flex:none;transition:.15s}
.iconbtn:hover{background:rgba(255,255,255,.22)}
.layout{display:flex;align-items:flex-start}
.side{width:272px;flex:none;position:sticky;top:64px;height:calc(100vh - 64px);overflow:auto;padding:12px 12px 40px;border-right:1px solid var(--line);background:var(--panel)}
.side .sec{font-size:10.5px;font-weight:700;letter-spacing:.09em;text-transform:uppercase;color:var(--muted);padding:18px 12px 6px}
.side a{display:flex;align-items:center;gap:10px;padding:7px 12px;border-radius:9px;color:var(--ink2);font-weight:500;margin:1px 0;transition:background .12s}
.side a svg{flex:none;opacity:.85}
.side a:hover{background:var(--bg);text-decoration:none}
.side a.on{background:var(--accent-soft);color:var(--accent);font-weight:600}
.side .dot{width:10px;height:10px;border-radius:3px;flex:none;margin:0 3px}
.side .nl{min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.side .n{margin-left:auto;font-size:11px;font-weight:650;padding:1px 8px;border-radius:999px;background:var(--bg2);color:var(--muted)}
.side a.on .n{background:var(--accent);color:#fff}
.content{flex:1;min-width:0;padding:26px 32px 30px;max-width:1640px}
.ph{display:flex;align-items:center;gap:16px;flex-wrap:wrap;margin-bottom:20px}
.phi{width:48px;height:48px;border-radius:14px;display:grid;place-items:center;color:#fff;flex:none;box-shadow:0 6px 16px rgba(37,99,235,.25)}
.ph h2{margin:0;font-size:23px;font-weight:700;letter-spacing:-.3px}
.ph p{margin:3px 0 0;color:var(--muted)}
.ph .act{margin-left:auto;display:flex;gap:8px;flex-wrap:wrap}
.st{display:flex;align-items:center;gap:8px;font-size:15px;margin:26px 0 12px}
.kpis{display:grid;grid-template-columns:repeat(auto-fill,minmax(190px,1fr));gap:14px;margin-bottom:18px}
.kpi{position:relative;overflow:hidden;background:var(--panel);border:1px solid var(--line);border-radius:var(--radius);padding:16px 18px;box-shadow:var(--shadow);transition:transform .15s,border-color .15s}
.kpi[data-go],.kpi[data-k]{cursor:pointer}.kpi[data-go]:hover,.kpi[data-k]:hover{transform:translateY(-2px);border-color:var(--accent)}
.kpi.kon{border-color:var(--accent);box-shadow:0 0 0 3px var(--accent-soft),var(--shadow)}
.kpi .ic{width:38px;height:38px;border-radius:11px;display:grid;place-items:center;margin-bottom:12px;color:#fff}
.kpi .v{font-size:28px;font-weight:750;line-height:1.1;letter-spacing:-.5px}
.kpi .l{color:var(--muted);font-size:12.5px;margin-top:3px}
.kpi:after{content:"";position:absolute;right:-30px;top:-30px;width:110px;height:110px;border-radius:50%;background:var(--accent-soft);opacity:.5}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(340px,1fr));gap:16px;margin-bottom:16px}
.panel{background:var(--panel);border:1px solid var(--line);border-radius:var(--radius);box-shadow:var(--shadow);padding:18px 20px;min-width:0}
.panel h3{margin:0 0 16px;font-size:14px;font-weight:650;display:flex;align-items:center;gap:8px}
.panel h3 .sub{margin-left:auto;font-weight:500;font-size:12.5px}
.lbl{font-size:11.5px;font-weight:650;text-transform:uppercase;letter-spacing:.06em;color:var(--muted);margin:4px 0 2px}
.donut{display:flex;align-items:center;gap:24px;flex-wrap:wrap}
.dn-v{font-size:26px;font-weight:750;fill:var(--ink)}.dn-l{font-size:11px;fill:var(--muted)}
.legend{display:flex;flex-direction:column;gap:2px;flex:1;min-width:190px}
.legend a{display:flex;align-items:center;gap:9px;color:var(--ink2);padding:5px 8px;border-radius:8px}
.legend a:hover{background:var(--bg);text-decoration:none}
.legend .c{margin-left:auto;font-weight:650;color:var(--ink)}
.sw{width:10px;height:10px;border-radius:3px;flex:none;display:inline-block}
.bars{display:flex;flex-direction:column;gap:11px}
.bar .t{display:flex;justify-content:space-between;font-size:12.5px;margin-bottom:4px;gap:10px}
.bar .t>span:first-child{overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.bar .tr{height:8px;border-radius:99px;background:var(--bg2);overflow:hidden}
.bar .fl{height:100%;border-radius:99px}
.bar[data-go]{cursor:pointer}.bar[data-go]:hover .t{color:var(--accent)}
.stack{display:flex;height:12px;border-radius:99px;overflow:hidden;background:var(--bg2);margin:6px 0 8px}
.stack>div{height:100%}
.slegend{display:flex;gap:14px;flex-wrap:wrap;font-size:12.5px;color:var(--ink2);margin-bottom:14px}
.slegend i{display:inline-block;width:9px;height:9px;border-radius:3px;margin-right:6px}
.rlist{display:flex;flex-direction:column}
.rlist a{display:flex;align-items:center;gap:10px;padding:8px 6px;border-bottom:1px solid var(--line);color:var(--ink2)}
.rlist a:last-child{border-bottom:0}.rlist a:hover{background:var(--bg);text-decoration:none}
.rlist .rn{flex:1;min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;color:var(--ink);font-weight:500}
.callout{display:flex;gap:12px;align-items:flex-start;padding:13px 16px;border-radius:12px;border:1px solid;margin-bottom:18px}
.callout.warn{background:var(--warn-soft);border-color:rgba(245,158,11,.4);color:var(--ink)}
.callout.warn svg{color:var(--warn);flex:none;margin-top:1px}
.callout.info{background:var(--info-soft);border-color:rgba(59,130,246,.35)}
.fbar{background:var(--panel);border:1px solid var(--line);border-radius:var(--radius);padding:12px 14px;margin-bottom:16px;display:flex;flex-wrap:wrap;gap:10px;align-items:center;box-shadow:var(--shadow);position:sticky;top:76px;z-index:10}
.fin{position:relative;flex:1 1 260px;min-width:200px}
.fin input{width:100%;height:36px;border:1px solid var(--line);border-radius:9px;background:var(--panel2);color:var(--ink);padding:0 10px 0 33px;font:inherit;outline:none;transition:.15s}
.fin input:focus{border-color:var(--accent);box-shadow:0 0 0 3px var(--accent-soft)}
.fin svg{position:absolute;left:10px;top:10px;color:var(--muted);pointer-events:none}
.sel{height:36px;border:1px solid var(--line);border-radius:9px;background:var(--panel2);color:var(--ink);padding:0 8px;font:inherit;max-width:260px;cursor:pointer}
.sel:focus{outline:none;border-color:var(--accent)}
.chips{display:flex;flex-wrap:wrap;gap:6px;width:100%}
.chip{display:inline-flex;align-items:center;gap:7px;height:30px;padding:0 12px;border-radius:999px;border:1px solid var(--line);background:var(--panel2);color:var(--ink2);font:inherit;font-size:12.5px;cursor:pointer;user-select:none;transition:.12s}
.chip:hover{border-color:var(--accent)}
.chip.on{background:var(--accent);border-color:var(--accent);color:#fff}
.chip .c{opacity:.7;font-size:11px;font-weight:650}
.seg{display:inline-flex;border:1px solid var(--line);border-radius:9px;overflow:hidden;background:var(--panel2)}
.seg button{height:34px;border:0;background:transparent;color:var(--ink2);padding:0 12px;font:inherit;cursor:pointer;display:inline-flex;align-items:center;gap:6px}
.seg button+button{border-left:1px solid var(--line)}
.seg button.on{background:var(--accent);color:#fff}
.btn{display:inline-flex;align-items:center;gap:6px;height:36px;padding:0 14px;border-radius:9px;border:1px solid var(--line);background:var(--panel);color:var(--ink2);font:inherit;font-weight:500;cursor:pointer;transition:.12s;white-space:nowrap}
.btn:hover:not([disabled]){border-color:var(--accent);color:var(--accent)}
.btn[disabled]{opacity:.45;cursor:default}
.count{color:var(--muted);font-size:12.5px;margin-left:auto;white-space:nowrap}
.pcard{background:var(--panel);border:1px solid var(--line);border-left:4px solid var(--c,#94a3b8);border-radius:12px;margin-bottom:10px;box-shadow:var(--shadow);overflow:hidden;transition:border-color .12s}
.pcard:hover{border-color:var(--c,#94a3b8)}
.pcard>summary{list-style:none;cursor:pointer;padding:13px 18px;display:flex;align-items:center;gap:13px;flex-wrap:wrap}
.pcard>summary::-webkit-details-marker{display:none}
.chev{transition:transform .15s;color:var(--muted);flex:none;display:grid}
.pcard[open]>summary .chev{transform:rotate(90deg)}
.pic{width:36px;height:36px;border-radius:10px;display:grid;place-items:center;flex:none}
.pt{min-width:0;flex:1 1 260px}
.ttl{font-weight:650;font-size:14.5px}
.psub{color:var(--muted);font-size:12.5px}
.meta{display:flex;gap:6px;flex-wrap:wrap;align-items:center}
.tag{display:inline-flex;align-items:center;gap:5px;font-size:11.5px;font-weight:600;padding:2px 9px;border-radius:999px;background:var(--bg2);color:var(--ink2);white-space:nowrap;line-height:18px}
.tag.ok{background:var(--ok-soft);color:var(--ok)}.tag.bad{background:var(--bad-soft);color:var(--bad)}
.tag.warn{background:var(--warn-soft);color:var(--warn)}.tag.info{background:var(--info-soft);color:var(--info)}.tag.off{background:var(--off-soft);color:var(--off)}
.pbody{padding:2px 18px 18px;border-top:1px solid var(--line);background:var(--panel2)}
.pgrid{display:grid;grid-template-columns:minmax(280px,1fr) minmax(320px,1.5fr);gap:16px;margin-top:16px;align-items:start}
.pcol{display:flex;flex-direction:column;gap:16px;min-width:0}
.sect{background:var(--panel);border:1px solid var(--line);border-radius:11px;overflow:hidden;min-width:0}
.sect>h4{margin:0;padding:10px 14px;font-size:11.5px;letter-spacing:.07em;text-transform:uppercase;color:var(--muted);border-bottom:1px solid var(--line);display:flex;gap:8px;align-items:center}
.sect>h4 .n{margin-left:auto;font-size:11px;padding:0 8px;border-radius:99px;background:var(--bg2)}
.kv{display:grid;grid-template-columns:130px 1fr;gap:7px 12px;padding:12px 14px;margin:0;font-size:13px}
.kv dt{color:var(--muted)}.kv dd{margin:0;word-break:break-word}
.desc{padding:12px 14px;border-bottom:1px solid var(--line);color:var(--ink2);font-size:13px}
.nmbar{display:flex;align-items:center;gap:10px;padding:8px 14px;background:var(--warn-soft);font-size:12.5px;border-bottom:1px solid var(--line)}
.nmbar .btn{height:28px;padding:0 10px;margin-left:auto}
.pcard tr.nm{display:none}.pcard.showall tr.nm{display:table-row}
table{width:100%;border-collapse:collapse;font-size:13px}
th,td{text-align:left;padding:9px 14px;border-bottom:1px solid var(--line);vertical-align:top}
tbody tr:last-child td{border-bottom:0}
tbody tr:hover td{background:var(--accent-soft)}
th{font-size:11px;font-weight:700;text-transform:uppercase;letter-spacing:.06em;color:var(--muted);background:var(--panel2);white-space:nowrap;position:sticky;top:0;z-index:1}
th.s{cursor:pointer;user-select:none}th.s:hover{color:var(--accent)}
th .ar{opacity:.35;margin-left:5px;font-size:10px}th.asc .ar,th.desc .ar{opacity:1;color:var(--accent)}
td.path{word-break:break-word;min-width:220px}td.pol{min-width:170px}
.crumb{color:var(--muted)}.sep{color:var(--muted);opacity:.6;margin:0 5px}
.mono{font-family:var(--mono);font-size:12px;word-break:break-all}
.val{display:inline-block;padding:2px 9px;border-radius:7px;font-size:12.5px;font-weight:600;background:var(--bg2);color:var(--ink2);white-space:nowrap}
.val.on{background:var(--ok-soft);color:var(--ok)}.val.audit{background:var(--warn-soft);color:var(--warn)}.val.off{background:var(--off-soft);color:var(--off)}
.val.long{display:block;font-family:var(--mono);font-size:11.5px;font-weight:400;white-space:pre-wrap;border-radius:8px;padding:6px 9px;max-height:220px;overflow:auto}
mark{background:rgba(250,204,21,.5);color:inherit;border-radius:3px;padding:0 1px}
.tbl{background:var(--panel);border:1px solid var(--line);border-radius:var(--radius);box-shadow:var(--shadow);overflow:hidden;margin-bottom:16px}
.tbl .tools{display:flex;flex-wrap:wrap;gap:10px;align-items:center;padding:12px 14px;border-bottom:1px solid var(--line)}
.tbl .scroll{overflow:auto;max-height:72vh}
.pager{display:flex;align-items:center;gap:8px;padding:10px 14px;border-top:1px solid var(--line);color:var(--muted);font-size:12.5px;flex-wrap:wrap}
.pager .btn{height:30px;padding:0 11px}.pager .sel{height:30px}
.empty{padding:44px 20px;text-align:center;color:var(--muted)}
.empty .ei{width:56px;height:56px;border-radius:16px;background:var(--bg2);display:grid;place-items:center;margin:0 auto 12px;color:var(--muted)}
.empty.small{padding:16px}
.more{font-size:12.5px;color:var(--muted)}
.gdots{display:inline-flex;gap:3px}.gdots i{width:8px;height:8px;border-radius:50%;display:inline-block}
.cmp{display:grid;grid-template-columns:1fr auto 1fr;gap:14px;align-items:stretch;margin-bottom:18px}
.cmp .panel{padding:16px 18px}.cmp .arrow{display:grid;place-items:center;color:var(--muted)}
.cmp h5{margin:0 0 6px;font-size:11px;text-transform:uppercase;letter-spacing:.08em;color:var(--muted)}
.cmp .big{font-size:16px;font-weight:650;word-break:break-all}
.dv{display:block;padding:4px 9px;border-radius:7px;font-family:var(--mono);font-size:12px;word-break:break-word;white-space:pre-wrap}
.dv.old{background:var(--bad-soft);color:var(--bad)}.dv.new{background:var(--ok-soft);color:var(--ok)}
.dv.none{color:var(--muted);font-style:italic;padding-left:0}
.dv.long{font-family:var(--mono);font-size:11.5px;max-height:200px;overflow:auto}
footer{color:var(--muted);font-size:12px;text-align:center;padding:34px 0 6px}
@media(max-width:980px){.side{display:none}.content{padding:18px}.brand small,.pill{display:none}.pgrid{grid-template-columns:1fr}.cmp{grid-template-columns:1fr}.cmp .arrow{transform:rotate(90deg)}}
@media print{.top{position:static;-webkit-print-color-adjust:exact;print-color-adjust:exact}.side,.fbar,.search,.iconbtn,.ph .act,.tbl .tools,.pager,.nmbar{display:none!important}
.layout{display:block}.content{padding:0;max-width:none}.pcard,.panel,.kpi{break-inside:avoid;box-shadow:none}.tbl .scroll{max-height:none}.pcard tr.nm{display:table-row}body{background:#fff}}
'@

$script:CoreJs = @'
'use strict';
function arr(x){return Array.isArray(x)?x:(x==null?[]:[x]);}
function esc(s){return (s==null?'':String(s)).replace(/[&<>"']/g,function(c){return {'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c];});}
function reEsc(s){return s.replace(/[.*+?^${}()|[\]\\]/g,'\\$&');}
function hl(t,q){var e=esc(t);if(!q)return e;var k=esc(q);if(!k)return e;return e.replace(new RegExp(reEsc(k),'gi'),function(m){return '<mark>'+m+'</mark>';});}
function fd(s,d){if(!s)return '';var x=new Date(s);if(isNaN(x.getTime()))return String(s);
  return d?x.toLocaleDateString('it-IT',{day:'2-digit',month:'short',year:'numeric'}):x.toLocaleString('it-IT',{day:'2-digit',month:'short',year:'numeric',hour:'2-digit',minute:'2-digit'});}
function num(n){return Number(n||0).toLocaleString('it-IT');}
function pct(a,b){return b?Math.round(a*100/b):0;}
function rgba(hex,a){var n=parseInt(String(hex).slice(1),16);if(isNaN(n))return hex;return 'rgba('+(n>>16&255)+','+(n>>8&255)+','+(n&255)+','+a+')';}
function cmp(a,b){if(typeof a==='number'&&typeof b==='number')return a-b;return String(a==null?'':a).localeCompare(String(b==null?'':b),'it',{numeric:true,sensitivity:'base'});}
function debounce(fn,ms){var t;return function(){var a=arguments,s=this;clearTimeout(t);t=setTimeout(function(){fn.apply(s,a);},ms);};}
function each(list,fn){Array.prototype.forEach.call(list||[],fn);}
function uniqCount(vals){var m={};vals.forEach(function(v){m[v]=(m[v]||0)+1;});return Object.keys(m).sort(function(a,b){return cmp(a,b);}).map(function(k){return [k,m[k]];});}
function countBy(list,fn){var m={},o=[];list.forEach(function(x){var k=fn(x);arr(k).forEach(function(v){if(!(v in m)){m[v]=0;o.push(v);}m[v]++;});});return o.map(function(k){return {name:k,count:m[k]};}).sort(function(a,b){return b.count-a.count||cmp(a.name,b.name);});}
var ICONS={
 shield:'<path d="M12 3l7 3v5c0 4.5-3 8-7 10-4-2-7-5.5-7-10V6z"/>',
 shieldok:'<path d="M12 3l7 3v5c0 4.5-3 8-7 10-4-2-7-5.5-7-10V6z"/><path d="M9 12l2 2 4-4.5"/>',
 dash:'<rect x="3" y="3" width="7" height="9" rx="1.5"/><rect x="14" y="3" width="7" height="5" rx="1.5"/><rect x="14" y="12" width="7" height="9" rx="1.5"/><rect x="3" y="16" width="7" height="5" rx="1.5"/>',
 list:'<path d="M9 6h12M9 12h12M9 18h12"/><circle cx="4.5" cy="6" r="1"/><circle cx="4.5" cy="12" r="1"/><circle cx="4.5" cy="18" r="1"/>',
 sliders:'<path d="M4 6h9M17 6h3M4 12h3M11 12h9M4 18h11M19 18h1"/><circle cx="15" cy="6" r="2"/><circle cx="9" cy="12" r="2"/><circle cx="17" cy="18" r="2"/>',
 users:'<circle cx="9" cy="8" r="3.5"/><path d="M2.5 20c.8-3.5 3.4-5.5 6.5-5.5s5.7 2 6.5 5.5"/><path d="M16 4.6a3.5 3.5 0 0 1 0 6.8M18 14.6c1.9.7 3 2.5 3.5 5.4"/>',
 off:'<circle cx="12" cy="12" r="9"/><path d="M5.7 5.7l12.6 12.6"/>',
 monitor:'<rect x="3" y="4" width="18" height="12" rx="2"/><path d="M8 20h8M12 16v4"/>',
 tag:'<path d="M3 12V4h8l10 10-8 8z"/><circle cx="7.5" cy="8.5" r="1.5"/>',
 target:'<circle cx="12" cy="12" r="9"/><circle cx="12" cy="12" r="5"/><circle cx="12" cy="12" r="1"/>',
 alert:'<path d="M12 3.5l9.5 17h-19z"/><path d="M12 10v4.5M12 17.5v.01"/>',
 search:'<circle cx="11" cy="11" r="7"/><path d="M20 20l-4-4"/>',
 sun:'<circle cx="12" cy="12" r="4"/><path d="M12 2v2M12 20v2M4.9 4.9l1.4 1.4M17.7 17.7l1.4 1.4M2 12h2M20 12h2M4.9 19.1l1.4-1.4M17.7 6.3l1.4-1.4"/>',
 moon:'<path d="M20 14.5A8 8 0 1 1 9.5 4a6.5 6.5 0 0 0 10.5 10.5z"/>',
 print:'<path d="M6 9V3h12v6"/><rect x="3" y="9" width="18" height="8" rx="2"/><path d="M7 14h10v7H7z"/>',
 download:'<path d="M12 3v12M7 10l5 5 5-5M4 21h16"/>',
 chev:'<path d="M9 6l6 6-6 6"/>',
 flame:'<path d="M12 3c1 4 5 5.5 5 10a5 5 0 0 1-10 0c0-2.5 1.5-4 2.5-5 .3 1.5 1 2.5 2 3 0-3-1-5.5.5-8z"/>',
 radar:'<circle cx="12" cy="12" r="9"/><circle cx="12" cy="12" r="4.5"/><path d="M12 12l6.4-6.4"/>',
 layers:'<path d="M12 3l9 5-9 5-9-5z"/><path d="M3 13l9 5 9-5"/>',
 archive:'<rect x="3" y="4" width="18" height="5" rx="1"/><path d="M5 9v10h14V9M10 13h4"/>',
 filter:'<path d="M3 5h18l-7 8v6l-4 2v-8z"/>',
 expand:'<path d="M7 10l5 5 5-5"/>',collapse:'<path d="M7 14l5-5 5 5"/>',
 tick:'<path d="M5 12.5l4.5 4.5L19 7.5"/>',
 x:'<path d="M6 6l12 12M18 6L6 18"/>',
 plus:'<path d="M12 5v14M5 12h14"/>',minus:'<path d="M5 12h14"/>',
 edit:'<path d="M4 20h4L19 9l-4-4L4 16z"/><path d="M13.5 6.5l4 4"/>',
 diff:'<path d="M6 3v12M6 15a3 3 0 1 0 0 6 3 3 0 0 0 0-6zM18 21V9M18 9a3 3 0 1 0 0-6 3 3 0 0 0 0 6zM6 7h5a3 3 0 0 1 3 3v1"/>',
 arrow:'<path d="M4 12h16M14 6l6 6-6 6"/>',
 info:'<circle cx="12" cy="12" r="9"/><path d="M12 11v6M12 7.5v.01"/>',
 clock:'<circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2"/>',
 cube:'<path d="M12 3l8 4.5v9L12 21l-8-4.5v-9z"/><path d="M12 12l8-4.5M12 12v9M12 12L4 7.5"/>'
};
function ico(n,s){s=s||16;return '<svg width="'+s+'" height="'+s+'" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">'+(ICONS[n]||'')+'</svg>';}
function emptyState(t,icon){return '<div class="empty"><div class="ei">'+ico(icon||'search',26)+'</div>'+esc(t)+'</div>';}
function pageHead(t,sub,icon,c1,c2,act){return '<div class="ph"><div class="phi" style="background:linear-gradient(135deg,'+c1+','+(c2||c1)+')">'+ico(icon,22)+'</div><div><h2>'+t+'</h2>'+(sub?'<p>'+sub+'</p>':'')+'</div>'+(act?'<div class="act">'+act+'</div>':'')+'</div>';}
function kpi(icon,c1,c2,v,l,attr){return '<div class="kpi"'+(attr||'')+'><div class="ic" style="background:linear-gradient(135deg,'+c1+','+c2+')">'+ico(icon,18)+'</div><div class="v">'+v+'</div><div class="l">'+esc(l)+'</div></div>';}
function panel(t,icon,body,sub){return '<div class="panel"><h3>'+ico(icon)+esc(t)+(sub?'<span class="sub">'+sub+'</span>':'')+'</h3>'+body+'</div>';}
function bars(list,o){o=o||{};var mx=o.max||10;if(!list.length)return '<div class="empty small">Nessun dato</div>';
 var top=list.reduce(function(m,x){return Math.max(m,x.count);},0)||1,tot=o.total||list.reduce(function(s,x){return s+x.count;},0)||1;
 return '<div class="bars">'+list.slice(0,mx).map(function(x){var c=x.color||o.color||'var(--accent)';
  return '<div class="bar"'+(x.go?' data-go="'+esc(x.go)+'"':'')+' title="'+esc(x.name)+'"><div class="t"><span>'+esc(x.name)+'</span><span><b>'+num(x.count)+'</b> <span class="muted">'+pct(x.count,tot)+'%</span></span></div><div class="tr"><div class="fl" style="width:'+(x.count*100/top).toFixed(1)+'%;background:'+c+'"></div></div></div>';}).join('')+
  (list.length>mx?'<div class="more">+ altri '+(list.length-mx)+'</div>':'')+'</div>';}
function donut(list,center,sub){var tot=list.reduce(function(s,x){return s+x.count;},0),r=54,C=2*Math.PI*r,off=0;
 var segs=tot?list.map(function(x){var len=x.count/tot*C,d=Math.max(len-(list.length>1?2:0),0.5);
  var g='<circle r="'+r+'" cx="70" cy="70" fill="none" stroke="'+x.color+'" stroke-width="18" stroke-dasharray="'+d.toFixed(2)+' '+(C-d).toFixed(2)+'" stroke-dashoffset="'+(-off).toFixed(2)+'"><title>'+esc(x.name)+': '+x.count+'</title></circle>';off+=len;return g;}).join(''):'';
 return '<svg width="150" height="150" viewBox="0 0 140 140"><circle r="'+r+'" cx="70" cy="70" fill="none" stroke="var(--bg2)" stroke-width="18"/><g transform="rotate(-90 70 70)">'+segs+'</g><text x="70" y="70" text-anchor="middle" class="dn-v">'+esc(center)+'</text><text x="70" y="89" text-anchor="middle" class="dn-l">'+esc(sub||'')+'</text></svg>';}
function stack(list){var tot=list.reduce(function(s,x){return s+x.count;},0)||1;
 return '<div class="stack">'+list.map(function(x){return x.count?'<div style="width:'+(x.count*100/tot).toFixed(2)+'%;background:'+x.color+'" title="'+esc(x.name)+': '+x.count+'"></div>':'';}).join('')+'</div><div class="slegend">'+list.map(function(x){return '<span><i style="background:'+x.color+'"></i>'+esc(x.name)+' <b>'+num(x.count)+'</b></span>';}).join('')+'</div>';}
function csvDownload(name,cols,rows){function q(v){v=v==null?'':String(v);return /[";\r\n]/.test(v)?'"'+v.replace(/"/g,'""')+'"':v;}
 var lines=[cols.map(function(c){return q(c.h);}).join(';')].concat(rows.map(function(r){return cols.map(function(c){return q(c.v(r));}).join(';');}));
 var blob=new Blob([String.fromCharCode(0xFEFF)+lines.join('\r\n')],{type:'text/csv;charset=utf-8'});
 var a=document.createElement('a');a.href=URL.createObjectURL(blob);a.download=name+'.csv';document.body.appendChild(a);a.click();
 setTimeout(function(){URL.revokeObjectURL(a.href);a.parentNode.removeChild(a);},1000);}
function makeTable(host,o){
 var cols=o.cols.map(function(c){var x={};for(var k in c)x[k]=c[k];if(!x.v)x.v=function(r){var v=r[x.k];return v==null?'':String(v);};return x;});
 var defPs=o.page||50,rows=o.rows,s={q:o.q||'',f:{},sk:o.sortIdx==null?-1:o.sortIdx,sd:o.sortDir||1,pg:0,ps:defPs};
 var t='<div class="tbl"><div class="tools"><div class="fin">'+ico('search')+'<input type="search" data-q placeholder="'+esc(o.ph||'Filtra la tabella...')+'" value="'+esc(s.q)+'"></div>';
 cols.forEach(function(c,i){if(!c.filter)return;t+='<select class="sel" data-f="'+i+'"><option value="">'+esc(c.h)+': tutti</option>'+uniqCount(rows.map(function(r){return c.v(r);})).map(function(e){return '<option value="'+esc(e[0])+'">'+esc(e[0]||'(vuoto)')+' ('+e[1]+')</option>';}).join('')+'</select>';});
 t+='<span class="count" data-c></span>'+(o.csv?'<button class="btn" data-csv title="Esporta le righe filtrate in CSV">'+ico('download')+'CSV</button>':'')+'</div>'+
  '<div class="scroll"><table><thead><tr>'+cols.map(function(c,i){return '<th class="s" data-s="'+i+'">'+esc(c.h)+'<span class="ar"></span></th>';}).join('')+'</tr></thead><tbody></tbody></table></div><div class="pager" data-p></div></div>';
 host.innerHTML=t;
 var tb=host.querySelector('tbody'),cnt=host.querySelector('[data-c]'),pg=host.querySelector('[data-p]');
 function data(){var q=s.q.toLowerCase();
  var L=rows.filter(function(r){for(var i in s.f){if(s.f[i]!==''&&cols[i].v(r)!==s.f[i])return false;}if(!q)return true;for(var j=0;j<cols.length;j++){if(String(cols[j].v(r)).toLowerCase().indexOf(q)>=0)return true;}return false;});
  if(s.sk>=0){var g=cols[s.sk].sv||cols[s.sk].v;L=L.slice().sort(function(a,b){return cmp(g(a),g(b))*s.sd;});}return L;}
 function draw(){var L=data(),ps=s.ps>0?s.ps:(L.length||1),pages=Math.max(1,Math.ceil(L.length/ps));if(s.pg>=pages)s.pg=pages-1;if(s.pg<0)s.pg=0;
  var from=s.pg*ps,V=L.slice(from,from+ps);
  tb.innerHTML=V.length?V.map(function(r){return '<tr>'+cols.map(function(c){return '<td'+(c.cls?' class="'+c.cls+'"':'')+'>'+(c.f?c.f(r,s.q):hl(c.v(r),s.q))+'</td>';}).join('')+'</tr>';}).join(''):'<tr><td colspan="'+cols.length+'">'+emptyState('Nessun risultato per i filtri impostati')+'</td></tr>';
  cnt.textContent=(L.length===rows.length?num(rows.length):num(L.length)+' di '+num(rows.length))+' elementi';
  var showPager=L.length>defPs||s.ps!==defPs;
  pg.innerHTML=showPager?'<button class="btn" data-pg="-1"'+(s.pg<=0?' disabled':'')+'>&lsaquo; Precedente</button><span>'+num(L.length?from+1:0)+'&ndash;'+num(Math.min(from+ps,L.length))+' di '+num(L.length)+'</span><button class="btn" data-pg="1"'+(s.pg>=pages-1?' disabled':'')+'>Successiva &rsaquo;</button><span style="margin-left:auto">Righe per pagina</span><select class="sel" data-ps>'+[25,50,100,250,0].map(function(n){return '<option value="'+n+'"'+(n===s.ps?' selected':'')+'>'+(n||'Tutte')+'</option>';}).join('')+'</select>':'';
  pg.style.display=showPager?'':'none';
  each(host.querySelectorAll('th[data-s]'),function(th,i){th.className='s'+(i===s.sk?(s.sd===1?' asc':' desc'):'');var a=th.querySelector('.ar');if(a)a.innerHTML=i===s.sk?(s.sd===1?'&#9650;':'&#9660;'):'&#8645;';});}
 host.querySelector('[data-q]').addEventListener('input',debounce(function(e){s.q=e.target.value.trim();s.pg=0;draw();},180));
 host.addEventListener('change',function(e){var el=e.target;if(el.hasAttribute('data-f')){s.f[el.getAttribute('data-f')]=el.value;s.pg=0;draw();}else if(el.hasAttribute('data-ps')){s.ps=parseInt(el.value,10);s.pg=0;draw();}});
 host.addEventListener('click',function(e){var th=e.target.closest('th[data-s]');if(th){var i=+th.getAttribute('data-s');if(s.sk===i)s.sd=-s.sd;else{s.sk=i;s.sd=1;}draw();return;}
  var b=e.target.closest('[data-pg]');if(b&&!b.disabled){s.pg+=+b.getAttribute('data-pg');draw();var sc=host.querySelector('.scroll');if(sc)sc.scrollTop=0;return;}
  if(e.target.closest('[data-csv]'))csvDownload(o.csv,cols,data());});
 draw();
}
function initChrome(){
 var root=document.documentElement,th=null;try{th=localStorage.getItem('mdeep-theme');}catch(e){}
 if(!th)th=(window.matchMedia&&window.matchMedia('(prefers-color-scheme: dark)').matches)?'dark':'light';
 root.setAttribute('data-theme',th);
 var bt=document.getElementById('btnTheme');function setIco(){bt.innerHTML=ico(root.getAttribute('data-theme')==='dark'?'sun':'moon',18);}setIco();
 bt.addEventListener('click',function(){var n=root.getAttribute('data-theme')==='dark'?'light':'dark';root.setAttribute('data-theme',n);try{localStorage.setItem('mdeep-theme',n);}catch(e){}setIco();});
 var bp=document.getElementById('btnPrint');bp.innerHTML=ico('print',18);bp.addEventListener('click',function(){window.print();});
 document.getElementById('logo').innerHTML='<svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="#fff" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">'+ICONS.shieldok+'</svg>';
 var si=document.getElementById('sIco');if(si)si.innerHTML=ico('search');
 window.addEventListener('beforeprint',function(){each(document.querySelectorAll('details'),function(d){d.setAttribute('data-wo',d.open?'1':'0');d.open=true;});});
 window.addEventListener('afterprint',function(){each(document.querySelectorAll('details[data-wo]'),function(d){d.open=d.getAttribute('data-wo')==='1';d.removeAttribute('data-wo');});});
}
'@

$script:ExportTemplate = @'
<!DOCTYPE html>
<html lang="it"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>__TITLE__</title>
<style>__CSS__</style></head>
<body>
<header class="top">
 <div class="brand"><div class="logo" id="logo"></div><div><h1>Endpoint Protection Configuration</h1><small>Microsoft Defender for Endpoint</small></div></div>
 <span class="pill" id="pTenant"></span><span class="pill" id="pDate"></span>
 <div class="search"><span class="si" id="sIco"></span><input id="gq" type="search" placeholder="Cerca in tutto il report: policy, impostazioni, gruppi, IoC..." autocomplete="off"><kbd>/</kbd></div>
 <button class="iconbtn" id="btnTheme" title="Tema chiaro / scuro"></button><button class="iconbtn" id="btnPrint" title="Stampa o salva in PDF"></button>
</header>
<div class="layout"><nav class="side" id="nav"></nav><main class="content" id="main"></main></div>
<script type="application/json" id="mde-data">__MDE_DATA__</script>
<script>
__CORE_JS__
(function(){
var D=JSON.parse(document.getElementById('mde-data').textContent);
var meta=D.meta||{},P=arr(D.policies),M=D.mde||{},W=arr(meta.warnings),main=document.getElementById('main');
var CAT={'Antivirus':['#2563eb','shield'],'Firewall':['#dc2626','flame'],'Attack Surface Reduction':['#7c3aed','target'],'Endpoint Detection and Response':['#0891b2','radar'],
 'App Control for Business':['#059669','shieldok'],'Security Baseline (Defender)':['#d97706','layers'],'Settings Catalog (Defender)':['#4f46e5','sliders'],'Endpoint Protection (profilo legacy)':['#64748b','archive']};
var PAL=['#2563eb','#7c3aed','#0891b2','#059669','#d97706','#db2777','#4f46e5','#64748b'];
function catC(c){if(CAT[c])return CAT[c][0];var h=0;for(var i=0;i<String(c).length;i++)h=(h*31+String(c).charCodeAt(i))>>>0;return PAL[h%PAL.length];}
function catI(c){return CAT[c]?CAT[c][1]:'cube';}
function catTag(c){var k=catC(c);return '<span class="tag" style="background:'+rgba(k,.13)+';color:'+k+'">'+ico(catI(c),12)+esc(c)+'</span>';}
var PLAT={windows10:'Windows',windows:'Windows',windows10x:'Windows',macos:'macOS',linux:'Linux',ios:'iOS',android:'Android'};
function platList(p){var o=[];String(p||'').split(/[,;\s]+/).forEach(function(x){if(!x)return;var v=PLAT[x.toLowerCase()]||x;if(o.indexOf(v)<0)o.push(v);});return o.length?o:['n/d'];}
function mgmtShort(m){m=m||'';if(/Intune \+/.test(m))return 'Intune + MDE';if(/MDE/.test(m))return 'MDE Security Settings';return 'Intune';}
var SET=[],ASG=[];
P.forEach(function(p){p.assignments=arr(p.assignments);p.settings=arr(p.settings);p._plat=platList(p.platforms);p._mgmt=mgmtShort(p.management);
 p._legacy=/legacy/i.test(p.source||'');p._s=[p.name,p.category,p.description,p.template,p.source].join(' ').toLowerCase();
 p.settings.forEach(function(s){SET.push({p:p,s:s});});p.assignments.forEach(function(a){ASG.push({p:p,a:a});});});
var cats=countBy(P,function(p){return p.category;}).map(function(x){return x.name;}).sort(cmp);
function byCat(c){return P.filter(function(p){return p.category===c;});}
var unassigned=P.filter(function(p){return !p.assignments.length;});
var TM={};ASG.forEach(function(x){var k=x.a.target||'(sconosciuto)';var t=TM[k]||(TM[k]={name:k,type:x.a.targetType,items:[],inc:0,exc:0});t.items.push(x);if(x.a.intent==='Exclude')t.exc++;else t.inc++;});
var T=Object.keys(TM).map(function(k){return TM[k];}).sort(function(a,b){return b.items.length-a.items.length||cmp(a.name,b.name);});
var AVC={Updated:'#10b981',NotUpdated:'#f59e0b',Disabled:'#ef4444'},ONB={Onboarded:'#10b981',CanBeOnboarded:'#f59e0b'},HLT={Active:'#10b981',Inactive:'#94a3b8',ImpairedCommunication:'#f59e0b',NoSensorData:'#ef4444',NoSensorDataImpairedCommunication:'#ef4444'};
var AVT={Updated:'ok',NotUpdated:'warn',Disabled:'bad'},ONT={Onboarded:'ok',CanBeOnboarded:'warn',Unsupported:'off',InsufficientInfo:'off'},HLTT={Active:'ok',Inactive:'off',ImpairedCommunication:'warn',NoSensorData:'bad',NoSensorDataImpairedCommunication:'bad'},
    EXT={Low:'ok',Medium:'warn',High:'bad',None:'off'},ACT={Block:'bad',BlockAndRemediate:'bad',AlertAndBlock:'bad',Allowed:'ok',Allow:'ok',Audit:'warn',Warn:'warn',Alert:'info'},SEV={High:'bad',Medium:'warn',Low:'info',Informational:'off'};
function colorize(list,map){return arr(list).map(function(x){return {name:x.name,count:x.count,color:map[x.name]||'#6366f1'};});}
function tg(v,map){return v?'<span class="tag '+((map&&map[v])||'')+'">'+esc(v)+'</span>':'<span class="muted">&mdash;</span>';}
function pathHtml(p,q){var parts=String(p||'').split(' > ');return parts.slice(0,-1).map(function(x){return '<span class="crumb">'+hl(x,q)+'</span><span class="sep">&rsaquo;</span>';}).join('')+'<b>'+hl(parts[parts.length-1],q)+'</b>';}
function valCls(v){var t=String(v==null?'':v).trim().toLowerCase();
 if(/^(true|enabled?|on|yes|block(ed)?|allowed|required|enforced?|1|turn on)$/.test(t)||/^(block|enable|turn on)\b/.test(t))return 'on';
 if(/^audit\b/.test(t)||/^(warn|warning)$/.test(t))return 'audit';
 if(/^(false|disabled?|off|no|not allowed|not configured|0|never|turn off|none)$/.test(t)||/^(disable|turn off|off)\b/.test(t))return 'off';return '';}
function valHtml(v,q){var s=v==null?'':String(v);if(s.length>40||/[\n{]/.test(s))return '<span class="val long">'+hl(s,q)+'</span>';return '<span class="val '+valCls(s)+'">'+hl(s,q)+'</span>';}
function asgType(a){return a.intent==='Exclude'?'<span class="tag bad">'+ico('x',12)+'Escluso</span>':'<span class="tag ok">'+ico('tick',12)+'Incluso</span>';}
function asgFilter(a){return a.filter?'<span class="tag">'+ico('filter',12)+esc(a.filter)+' &middot; '+esc(a.filterMode)+'</span>':'<span class="muted">&mdash;</span>';}
function pLink(p,q){return '<a href="#'+encodeURIComponent('policy:'+p.id)+'">'+hl(p.name,q)+'</a>';}
function go(h){return '#'+encodeURIComponent(h);}

/* ---------- policy card ---------- */
function polSearch(p,q){if(!q)return {all:true};if(p._s.indexOf(q)>=0)return {all:true};
 var rows=p.settings.filter(function(s){return (s.path+' '+s.value+' '+s.id).toLowerCase().indexOf(q)>=0;});
 var as=p.assignments.some(function(a){return ((a.target||'')+' '+(a.filter||'')).toLowerCase().indexOf(q)>=0;});
 return (rows.length||as)?{all:false,rows:rows,asg:as}:null;}
function card(p,q,m,open){m=m||{all:true};q=q||'';var c=catC(p.category),A=p.assignments,S=p.settings,inc=A.filter(function(a){return a.intent!=='Exclude';}).length,exc=A.length-inc;
 var h='<details class="pcard" data-id="'+esc(p.id)+'" style="--c:'+c+'"'+(open?' open':'')+'><summary><span class="chev">'+ico('chev')+'</span>'+
  '<span class="pic" style="background:'+rgba(c,.13)+';color:'+c+'">'+ico(catI(p.category),18)+'</span>'+
  '<div class="pt"><div class="ttl">'+hl(p.name,q)+'</div><div class="psub">'+esc(p.template||p.source)+(p.modified?' &middot; modificata il '+esc(fd(p.modified,1)):'')+'</div></div>'+
  '<div class="meta">'+catTag(p.category)+p._plat.map(function(x){return '<span class="tag">'+esc(x)+'</span>';}).join('')+'<span class="tag info">'+esc(p._mgmt)+'</span>'+
  '<span class="tag" title="Impostazioni configurate">'+ico('sliders',12)+S.length+'</span>'+
  (A.length?'<span class="tag ok" title="Inclusioni">'+ico('users',12)+inc+'</span>'+(exc?'<span class="tag bad" title="Esclusioni">'+ico('x',12)+exc+'</span>':''):'<span class="tag warn">'+ico('off',12)+'Non assegnata</span>')+
  '</div></summary><div class="pbody"><div class="pgrid"><div class="pcol">';
 h+='<div class="sect"><h4>'+ico('info',13)+'Dettagli</h4>'+(p.description?'<div class="desc">'+hl(p.description,q)+'</div>':'')+'<dl class="kv">'+
  [['Categoria',esc(p.category)],['Origine',esc(p.source)],['Template',esc(p.template)],['Piattaforma',esc(p._plat.join(', '))],['Gestione',esc(p.management)],['Tecnologie',esc(p.technologies)],['Creata',esc(fd(p.created))],['Modificata',esc(fd(p.modified))],['Note',esc(p.note)],['ID','<span class="mono">'+esc(p.id)+'</span>']]
  .filter(function(x){return x[1]&&x[1]!=='<span class="mono"></span>';}).map(function(x){return '<dt>'+x[0]+'</dt><dd>'+x[1]+'</dd>';}).join('')+'</dl></div>';
 h+='<div class="sect"><h4>'+ico('users',13)+'Assegnazioni<span class="n">'+A.length+'</span></h4>'+(A.length?'<table><tbody>'+A.map(function(a){return '<tr><td>'+asgType(a)+'</td><td>'+hl(a.target,q)+(a.targetType&&a.targetType!=='Gruppo'?' <span class="muted">('+esc(a.targetType)+')</span>':'')+'</td><td>'+asgFilter(a)+'</td></tr>';}).join('')+'</tbody></table>':'<div class="empty small">Policy non assegnata: non viene applicata ad alcun dispositivo.</div>')+'</div>';
 h+='</div><div class="sect"><h4>'+ico('sliders',13)+'Impostazioni configurate<span class="n">'+S.length+'</span></h4>';
 var matched=m.all?null:m.rows;
 if(matched&&matched.length<S.length)h+='<div class="nmbar">'+ico('filter',14)+'<span>'+matched.length+' impostazioni corrispondono alla ricerca su '+S.length+'</span><button class="btn" data-act="showall">Mostra tutte</button></div>';
 h+=S.length?'<table><thead><tr><th>Impostazione</th><th>Valore</th></tr></thead><tbody>'+S.map(function(s){var nm=matched&&matched.indexOf(s)<0;return '<tr'+(nm?' class="nm"':'')+'><td class="path" title="'+esc(s.id)+'">'+pathHtml(s.path,q)+'</td><td>'+valHtml(s.value,q)+'</td></tr>';}).join('')+'</tbody></table>':'<div class="empty small">Nessuna impostazione configurata</div>';
 return h+'</div></div></div></details>';}

/* ---------- views ---------- */
var V={};
V.dashboard=function(){
 var h=pageHead('Panoramica','Tenant <b>'+esc(meta.tenantId)+'</b> &middot; export del '+esc(fd(meta.generatedAt)),'dash','#2563eb','#7c3aed');
 if(W.length)h+='<div class="callout warn">'+ico('alert',18)+'<div><b>'+(W.length===1?'1 avviso':W.length+' avvisi')+' durante la raccolta.</b> Alcune informazioni potrebbero essere incomplete. <a href="#warnings">Vedi i dettagli</a></div></div>';
 h+='<div class="kpis">'+kpi('shield','#2563eb','#4f46e5',num(P.length),'Policy Endpoint Protection',' data-go="policies"')+kpi('sliders','#7c3aed','#a855f7',num(SET.length),'Impostazioni configurate',' data-go="settings"')+
  kpi('users','#0891b2','#06b6d4',num(T.length),'Gruppi e destinazioni',' data-go="groups"')+
  kpi(unassigned.length?'alert':'tick',unassigned.length?'#d97706':'#059669',unassigned.length?'#f59e0b':'#10b981',num(unassigned.length),'Policy non assegnate',' data-go="unassigned"')+
  (M.machinesCollected?kpi('monitor','#0f766e','#14b8a6',num(M.machineCount),'Dispositivi MDE',' data-go="machines"')+kpi('layers','#4338ca','#6366f1',num(arr(M.deviceGroups).length),'Device group',' data-go="devgroups"'):'')+
  (M.indicatorsCollected?kpi('target','#be123c','#f43f5e',num(arr(M.indicators).length),'Indicatori (IoC)',' data-go="indicators"'):'')+'</div>';
 var cl=cats.map(function(c){return {name:c,count:byCat(c).length,color:catC(c)};});
 h+='<div class="grid">'+panel('Policy per categoria','shield','<div class="donut">'+donut(cl,num(P.length),'policy')+'<div class="legend">'+cl.map(function(x){return '<a href="'+go('cat:'+x.name)+'"><span class="sw" style="background:'+x.color+'"></span>'+esc(x.name)+'<span class="c">'+x.count+'</span></a>';}).join('')+'</div></div>');
 var MC={'Intune':'#2563eb','Intune + MDE':'#7c3aed','MDE Security Settings':'#0891b2'},PC={Windows:'#2563eb',macOS:'#64748b',Linux:'#d97706'};
 h+=panel('Copertura e gestione','users','<div class="lbl">Stato di assegnazione</div>'+stack([{name:'Assegnate',count:P.length-unassigned.length,color:'#10b981'},{name:'Non assegnate',count:unassigned.length,color:'#f59e0b'}])+
  '<div class="lbl">Canale di gestione</div>'+stack(countBy(P,function(p){return p._mgmt;}).map(function(x){x.color=MC[x.name]||'#94a3b8';return x;}))+
  '<div class="lbl">Piattaforma</div>'+stack(countBy(P,function(p){return p._plat;}).map(function(x){x.color=PC[x.name]||'#94a3b8';return x;}))+
  '<div class="lbl">Tipo di profilo</div>'+stack([{name:'Moderni',count:P.filter(function(p){return !p._legacy;}).length,color:'#6366f1'},{name:'Legacy',count:P.filter(function(p){return p._legacy;}).length,color:'#94a3b8'}]));
 h+=panel('Destinazioni con più policy','users',bars(T.map(function(t){return {name:t.name,count:t.items.length,go:'groups:'+t.name,color:'linear-gradient(90deg,#0891b2,#22d3ee)'};}),{max:8,total:P.length}),'<a href="#groups">Vedi tutte</a>');
 var rec=P.filter(function(p){return p.modified;}).sort(function(a,b){return cmp(b.modified,a.modified);}).slice(0,8);
 h+=panel('Ultime modifiche','clock',rec.length?'<div class="rlist">'+rec.map(function(p){return '<a href="'+go('policy:'+p.id)+'"><span class="sw" style="background:'+catC(p.category)+'"></span><span class="rn">'+esc(p.name)+'</span><span class="muted">'+esc(fd(p.modified,1))+'</span></a>';}).join('')+'</div>':'<div class="empty small">Nessuna data disponibile</div>')+'</div>';
 if(M.machinesCollected){
  h+='<h3 class="st">'+ico('monitor')+'Defender for Endpoint</h3><div class="grid">'+panel('Stato antivirus','shieldok',bars(colorize(M.byAv,AVC)))+panel('Stato onboarding','tick',bars(colorize(M.byOnboarding,ONB)))+
   panel('Stato sensore','radar',bars(colorize(M.byHealth,HLT)))+panel('Device group','layers',bars(arr(M.deviceGroups).map(function(g){return {name:g.name,count:g.count,color:'linear-gradient(90deg,#4338ca,#818cf8)',go:'machines:'+g.name};}),{max:8}),'<a href="#devgroups">Dettagli</a>')+'</div>';}
 var o=meta.options||{};
 h+='<h3 class="st">'+ico('info')+'Informazioni sull&#39;export</h3><div class="panel"><dl class="kv">'+[['Tenant ID',meta.tenantId],['Application ID',meta.appId],['Generato il',fd(meta.generatedAt)],['Generato da',meta.generatedOn],['Durata raccolta',meta.durationSec!=null?meta.durationSec+' secondi':''],['Strumento',(meta.tool||'')+' v'+(meta.version||'')],['Contenuti',Object.keys(o).filter(function(k){return o[k];}).join(', ')]]
  .filter(function(x){return x[1];}).map(function(x){return '<dt>'+esc(x[0])+'</dt><dd>'+esc(x[1])+'</dd>';}).join('')+'</dl></div>';
 return h;};

var PF={q:'',cats:[],plat:'',mgmt:'',src:'',asg:'',sort:'cat'};
function sel(id,label,opts,val){return '<select class="sel" id="'+id+'">'+(label?'<option value="">'+esc(label)+'</option>':'')+opts.map(function(o){return '<option value="'+esc(o[0])+'"'+(o[0]===val?' selected':'')+'>'+esc(o[1])+'</option>';}).join('')+'</select>';}
function vPolicies(preset){
 PF={q:PF.q,cats:preset.cats||[],plat:'',mgmt:'',src:'',asg:preset.asg||'',sort:'cat'};
 var one=PF.cats.length===1?PF.cats[0]:null,c=one?catC(one):'#2563eb';
 var title=one?esc(one):(PF.asg==='no'?'Policy non assegnate':'Policy Endpoint Protection');
 var sub=one?byCat(one).length+' policy in questa categoria':(PF.asg==='no'?'Policy presenti nel tenant ma non applicate ad alcun dispositivo':P.length+' policy &middot; '+num(SET.length)+' impostazioni configurate');
 var h=pageHead(title,sub,one?catI(one):(PF.asg==='no'?'off':'shield'),c,one?c:'#7c3aed','<button class="btn" data-act="open">'+ico('expand')+'Espandi tutto</button><button class="btn" data-act="close">'+ico('collapse')+'Comprimi tutto</button>');
 var plats=countBy(P,function(p){return p._plat;}).map(function(x){return [x.name,x.name];}),mg=countBy(P,function(p){return p._mgmt;}).map(function(x){return [x.name,x.name];});
 h+='<div class="fbar"><div class="fin">'+ico('search')+'<input type="search" id="pq" placeholder="Cerca per nome, impostazione, valore, gruppo..." value="'+esc(PF.q)+'"></div>'+
  sel('pplat','Tutte le piattaforme',plats,PF.plat)+sel('pmgmt','Ogni canale di gestione',mg,PF.mgmt)+sel('psrc','Moderni e legacy',[['modern','Solo profili moderni'],['legacy','Solo profili legacy']],PF.src)+
  sel('pasg','Assegnate e non',[['yes','Solo assegnate'],['no','Solo non assegnate']],PF.asg)+sel('psort','',[['cat','Ordina per categoria'],['name','Ordina per nome'],['mod','Ultime modificate'],['nset','Più impostazioni']],PF.sort)+
  '<span class="count" id="pcount"></span><div class="chips" id="pchips"><button class="chip" data-cat="">Tutte le categorie</button>'+cats.map(function(k){return '<button class="chip" data-cat="'+esc(k)+'"><span class="sw" style="background:'+catC(k)+'"></span>'+esc(k)+'<span class="c">'+byCat(k).length+'</span></button>';}).join('')+'</div></div><div id="plist"></div>';
 return {h:h,m:function(){
  var draw=function(){var q=PF.q.trim().toLowerCase(),L=[];
   P.forEach(function(p){if(PF.cats.length&&PF.cats.indexOf(p.category)<0)return;if(PF.plat&&p._plat.indexOf(PF.plat)<0)return;if(PF.mgmt&&p._mgmt!==PF.mgmt)return;
    if(PF.src==='modern'&&p._legacy)return;if(PF.src==='legacy'&&!p._legacy)return;if(PF.asg==='yes'&&!p.assignments.length)return;if(PF.asg==='no'&&p.assignments.length)return;
    var m=polSearch(p,q);if(m)L.push({p:p,m:m});});
   var so={cat:function(a,b){return cmp(a.p.category,b.p.category)||cmp(a.p.name,b.p.name);},name:function(a,b){return cmp(a.p.name,b.p.name);},mod:function(a,b){return cmp(b.p.modified||'',a.p.modified||'');},nset:function(a,b){return b.p.settings.length-a.p.settings.length;}};
   L.sort(so[PF.sort]||so.cat);
   each(document.querySelectorAll('#pchips .chip'),function(ch){var k=ch.getAttribute('data-cat');ch.classList.toggle('on',k?PF.cats.indexOf(k)>=0:!PF.cats.length);});
   document.getElementById('pcount').textContent=L.length+' di '+P.length+' policy';
   document.getElementById('plist').innerHTML=L.length?L.map(function(x){return card(x.p,PF.q.trim(),x.m,!!q&&!x.m.all);}).join(''):emptyState('Nessuna policy corrisponde ai filtri impostati','filter');};
  document.getElementById('pq').addEventListener('input',debounce(function(e){PF.q=e.target.value;draw();},200));
  [['pplat','plat'],['pmgmt','mgmt'],['psrc','src'],['pasg','asg'],['psort','sort']].forEach(function(x){document.getElementById(x[0]).addEventListener('change',function(e){PF[x[1]]=e.target.value;draw();});});
  document.getElementById('pchips').addEventListener('click',function(e){var ch=e.target.closest('.chip');if(!ch)return;var k=ch.getAttribute('data-cat');
   if(!k)PF.cats=[];else{var i=PF.cats.indexOf(k);if(i>=0)PF.cats.splice(i,1);else PF.cats.push(k);}draw();});
  draw();}};}
V.policies=function(){return vPolicies({});};
V.cat=function(c){return vPolicies({cats:[c]});};
V.unassigned=function(){return vPolicies({asg:'no'});};
V.policy=function(id){var p=P.filter(function(x){return x.id===id;})[0];if(!p)return emptyState('Policy non trovata','alert');
 return pageHead(esc(p.name),catTag(p.category)+' &nbsp;<a href="'+go('cat:'+p.category)+'">Altre policy della categoria</a>',catI(p.category),catC(p.category),catC(p.category))+card(p,'',null,true);};

V.settings=function(q){
 var h=pageHead('Tutte le impostazioni',num(SET.length)+' impostazioni configurate in '+P.length+' policy &middot; filtra, ordina ed esporta in CSV','sliders','#7c3aed','#a855f7')+'<div id="tset"></div>';
 return {h:h,m:function(){makeTable(document.getElementById('tset'),{rows:SET,page:100,csv:'impostazioni-endpoint-protection',q:q||'',ph:'Filtra impostazioni, valori, policy...',cols:[
  {h:'Categoria',v:function(x){return x.p.category;},f:function(x){return catTag(x.p.category);},filter:true},
  {h:'Policy',v:function(x){return x.p.name;},f:function(x,q){return pLink(x.p,q);},cls:'pol',filter:true},
  {h:'Impostazione',v:function(x){return x.s.path;},f:function(x,q){return pathHtml(x.s.path,q);},cls:'path'},
  {h:'Valore',v:function(x){return x.s.value==null?'':String(x.s.value);},f:function(x,q){return valHtml(x.s.value,q);}},
  {h:'Piattaforma',v:function(x){return x.p._plat.join(', ');},filter:true},
  {h:'Gestione',v:function(x){return x.p._mgmt;},filter:true}]});}};};

var GF={q:'',type:'',mode:'cards'};
V.groups=function(preset){GF.q=preset||'';
 var h=pageHead('Assegnazioni per gruppo',T.length+' destinazioni &middot; '+ASG.length+' assegnazioni totali','users','#0891b2','#22d3ee',
  '<div class="seg" id="gmode"><button data-m="cards">'+ico('dash',14)+'Schede</button><button data-m="table">'+ico('list',14)+'Tabella</button></div>');
 h+='<div id="gwrap"></div>';
 return {h:h,m:function(){
  var wrap=document.getElementById('gwrap');
  function render(){each(document.querySelectorAll('#gmode button'),function(b){b.classList.toggle('on',b.getAttribute('data-m')===GF.mode);});
   if(GF.mode==='table'){makeTable(wrap,{rows:ASG,page:100,csv:'assegnazioni-endpoint-protection',q:GF.q,cols:[
    {h:'Destinazione',v:function(x){return x.a.target;},filter:true},{h:'Tipo',v:function(x){return x.a.intent==='Exclude'?'Escluso':'Incluso';},f:function(x){return asgType(x.a);},filter:true},
    {h:'Categoria',v:function(x){return x.p.category;},f:function(x){return catTag(x.p.category);},filter:true},{h:'Policy',v:function(x){return x.p.name;},f:function(x,q){return pLink(x.p,q);},cls:'pol'},
    {h:'Filtro',v:function(x){return x.a.filter?x.a.filter+' ('+x.a.filterMode+')':'';},filter:true}]});return;}
   wrap.innerHTML='<div class="fbar"><div class="fin">'+ico('search')+'<input type="search" id="gq2" placeholder="Cerca gruppo o policy..." value="'+esc(GF.q)+'"></div><div class="seg" id="gtype"><button data-t="">Tutte</button><button data-t="inc">Con inclusioni</button><button data-t="exc">Con esclusioni</button></div><span class="count" id="gcount"></span></div><div id="glist"></div>';
   function draw(){var q=GF.q.trim().toLowerCase(),L=[];
    each(document.querySelectorAll('#gtype button'),function(b){b.classList.toggle('on',b.getAttribute('data-t')===GF.type);});
    T.forEach(function(t){if(GF.type==='inc'&&!t.inc)return;if(GF.type==='exc'&&!t.exc)return;var nm=!q||t.name.toLowerCase().indexOf(q)>=0;
     var items=nm?t.items:t.items.filter(function(x){return x.p.name.toLowerCase().indexOf(q)>=0||x.p.category.toLowerCase().indexOf(q)>=0;});if(!items.length)return;L.push({t:t,items:items,open:!nm});});
    document.getElementById('gcount').textContent=L.length+' di '+T.length+' destinazioni';
    document.getElementById('glist').innerHTML=L.length?L.map(function(x){var t=x.t,cs=countBy(t.items,function(i){return i.p.category;});
     return '<details class="pcard" style="--c:#0891b2"'+(x.open?' open':'')+'><summary><span class="chev">'+ico('chev')+'</span><span class="pic" style="background:'+rgba('#0891b2',.13)+';color:#0891b2">'+ico(t.type==='Tutti'?'cube':'users',18)+'</span>'+
      '<div class="pt"><div class="ttl">'+hl(t.name,GF.q.trim())+'</div><div class="psub">'+esc(t.type||'')+' &middot; '+t.items.length+' policy</div></div><div class="meta"><span class="gdots">'+cs.map(function(c){return '<i title="'+esc(c.name)+': '+c.count+'" style="background:'+catC(c.name)+'"></i>';}).join('')+'</span>'+
      (t.inc?'<span class="tag ok">'+ico('tick',12)+t.inc+' incluse</span>':'')+(t.exc?'<span class="tag bad">'+ico('x',12)+t.exc+' escluse</span>':'')+'</div></summary>'+
      '<div class="pbody"><div class="sect" style="margin-top:16px"><table><thead><tr><th>Tipo</th><th>Categoria</th><th>Policy</th><th>Piattaforma</th><th>Filtro</th></tr></thead><tbody>'+
      x.items.map(function(i){return '<tr><td>'+asgType(i.a)+'</td><td>'+catTag(i.p.category)+'</td><td>'+pLink(i.p,GF.q.trim())+'</td><td>'+esc(i.p._plat.join(', '))+'</td><td>'+asgFilter(i.a)+'</td></tr>';}).join('')+'</tbody></table></div></div></details>';}).join(''):emptyState('Nessuna destinazione corrisponde ai filtri','users');}
   document.getElementById('gq2').addEventListener('input',debounce(function(e){GF.q=e.target.value;draw();},200));
   document.getElementById('gtype').addEventListener('click',function(e){var b=e.target.closest('button');if(b){GF.type=b.getAttribute('data-t');draw();}});
   draw();}
  document.getElementById('gmode').addEventListener('click',function(e){var b=e.target.closest('button');if(b){GF.mode=b.getAttribute('data-m');render();}});
  render();}};};

function mdeMissing(t,icon){return pageHead(t,'','monitor','#0f766e','#14b8a6')+'<div class="callout info">'+ico('info',18)+'<div>Questi dati non sono stati raccolti in questo export (opzione disattivata o permessi WindowsDefenderATP mancanti).</div></div>';}
V.devgroups=function(){if(!M.machinesCollected)return mdeMissing('Device group e tag');
 var h=pageHead('Device group e tag','Ricavati dall&#39;inventario dispositivi di Defender for Endpoint','layers','#4338ca','#818cf8')+
  '<div class="kpis">'+kpi('monitor','#0f766e','#14b8a6',num(M.machineCount),'Dispositivi',' data-go="machines"')+kpi('layers','#4338ca','#6366f1',num(arr(M.deviceGroups).length),'Device group')+kpi('tag','#be185d','#ec4899',num(arr(M.tags).length),'Tag')+'</div>'+
  '<div class="grid">'+panel('Dispositivi per device group','layers',bars(arr(M.deviceGroups).map(function(g){return {name:g.name,count:g.count,go:'machines:'+g.name,color:'linear-gradient(90deg,#4338ca,#818cf8)'};}),{max:15}))+
  panel('Dispositivi per tag','tag',bars(arr(M.tags).map(function(g){return {name:g.name,count:g.count,go:'machines:'+g.name,color:'linear-gradient(90deg,#be185d,#f472b6)'};}),{max:15,total:M.machineCount}))+
  panel('Sistema operativo','monitor',bars(arr(M.byOs).map(function(g){return {name:g.name,count:g.count,color:'linear-gradient(90deg,#0f766e,#2dd4bf)'};})))+
  panel('Stato antivirus','shieldok',bars(colorize(M.byAv,AVC)))+'</div><div class="grid"><div id="tdg"></div><div id="ttg"></div></div>';
 return {h:h,m:function(){var c=[{h:'Nome',k:'name'},{h:'Dispositivi',k:'count',sv:function(r){return r.count;}}];
  makeTable(document.getElementById('tdg'),{rows:arr(M.deviceGroups),cols:c,csv:'device-group',ph:'Filtra device group...',sortIdx:1,sortDir:-1});
  makeTable(document.getElementById('ttg'),{rows:arr(M.tags),cols:c,csv:'tag-dispositivi',ph:'Filtra tag...',sortIdx:1,sortDir:-1});}};};
V.machines=function(q){if(!M.machinesCollected)return mdeMissing('Dispositivi');
 if(!M.includeMachineList)return pageHead('Dispositivi',num(M.machineCount)+' dispositivi','monitor','#0f766e','#14b8a6')+'<div class="callout info">'+ico('info',18)+'<div>L&#39;elenco dettagliato dei dispositivi non &egrave; stato incluso in questo export: sono disponibili solo i riepiloghi nella sezione <a href="#devgroups">Device group e tag</a>.</div></div>';
 var L=arr(M.machines);
 return {h:pageHead('Dispositivi',num(L.length)+' dispositivi nell&#39;inventario Defender for Endpoint','monitor','#0f766e','#14b8a6')+'<div id="tm"></div>',m:function(){
  makeTable(document.getElementById('tm'),{rows:L,page:50,csv:'dispositivi-mde',q:q||'',ph:'Filtra per nome, tag, gruppo...',cols:[
   {h:'Nome',k:'name',f:function(r,q){return '<b>'+hl(r.name,q)+'</b>';}},{h:'OS',k:'os',filter:true},{h:'Versione',k:'osVersion'},{h:'Device group',k:'group',filter:true},
   {h:'Tag',v:function(r){return arr(r.tags).join(', ');},f:function(r,q){return arr(r.tags).map(function(t){return '<span class="tag">'+hl(t,q)+'</span>';}).join(' ');}},
   {h:'Onboarding',k:'onboarding',f:function(r){return tg(r.onboarding,ONT);},filter:true},{h:'Sensore',k:'health',f:function(r){return tg(r.health,HLTT);},filter:true},
   {h:'Antivirus',k:'av',f:function(r){return tg(r.av,AVT);},filter:true},{h:'Esposizione',k:'exposure',f:function(r){return tg(r.exposure,EXT);},filter:true},
   {h:'Ultimo contatto',k:'lastSeen',f:function(r){return esc(fd(r.lastSeen));}}]});}};};
V.indicators=function(q){if(!M.indicatorsCollected)return mdeMissing('Indicatori (IoC)');
 var L=arr(M.indicators),byA=countBy(L,function(i){return i.action;}),byT=countBy(L,function(i){return i.type;});
 var AC={Block:'#ef4444',BlockAndRemediate:'#b91c1c',AlertAndBlock:'#dc2626',Allowed:'#10b981',Allow:'#10b981',Audit:'#f59e0b',Warn:'#f59e0b',Alert:'#3b82f6'};
 var h=pageHead('Indicatori personalizzati (IoC)',L.length+' indicatori: file, IP, URL/domini e certificati','target','#be123c','#f43f5e')+
  '<div class="grid">'+panel('Per azione','target',bars(byA.map(function(x){return {name:x.name,count:x.count,color:AC[x.name]||'#6366f1'};})))+panel('Per tipo','list',bars(byT.map(function(x){return {name:x.name,count:x.count,color:'linear-gradient(90deg,#be123c,#fb7185)'};})))+'</div><div id="ti"></div>';
 return {h:h,m:function(){makeTable(document.getElementById('ti'),{rows:L,page:50,csv:'indicatori-mde',q:q||'',ph:'Filtra per valore, titolo, gruppo...',cols:[
  {h:'Tipo',k:'type',filter:true},{h:'Valore',k:'value',f:function(r,q){return '<span class="mono">'+hl(r.value,q)+'</span>';}},{h:'Azione',k:'action',f:function(r){return tg(r.action,ACT);},filter:true},
  {h:'Gravità',k:'severity',f:function(r){return tg(r.severity,SEV);},filter:true},{h:'Titolo',k:'title'},{h:'Avviso',k:'generateAlert',filter:true},
  {h:'Device group',k:'groups',filter:true},{h:'Scadenza',k:'expiration',f:function(r){return esc(fd(r.expiration,1))||'<span class="muted">mai</span>';}},{h:'Creato da',k:'createdBy',filter:true},{h:'Creato il',k:'created',f:function(r){return esc(fd(r.created,1));}}]});}};};
V.warnings=function(){return pageHead('Avvisi di raccolta',W.length+' avvisi','alert','#d97706','#f59e0b')+(W.length?W.map(function(w){return '<div class="callout warn">'+ico('alert',18)+'<div>'+esc(w)+'</div></div>';}).join(''):emptyState('Nessun avviso','tick'));};
V.search=function(q){var ql=q.toLowerCase();
 var pol=P.filter(function(p){return polSearch(p,ql);}),st=SET.filter(function(x){return (x.p.name+' '+x.s.path+' '+x.s.value).toLowerCase().indexOf(ql)>=0;}),
  tgt=T.filter(function(t){return t.name.toLowerCase().indexOf(ql)>=0;}),
  ind=arr(M.indicators).filter(function(i){return [i.type,i.value,i.title,i.description,i.groups,i.action].join(' ').toLowerCase().indexOf(ql)>=0;}),
  mac=arr(M.machines).filter(function(m){return [m.name,m.group,arr(m.tags).join(' '),m.os].join(' ').toLowerCase().indexOf(ql)>=0;});
 var tot=pol.length+st.length+tgt.length+ind.length+mac.length;
 var h=pageHead('Risultati per &ldquo;'+esc(q)+'&rdquo;',tot?(pol.length+' policy &middot; '+st.length+' impostazioni &middot; '+tgt.length+' destinazioni &middot; '+ind.length+' indicatori &middot; '+mac.length+' dispositivi'):'Nessun risultato','search','#2563eb','#7c3aed');
 if(!tot)return h+emptyState('Nessun elemento corrisponde alla ricerca. Prova con un termine diverso.','search');
 if(pol.length)h+='<h3 class="st">'+ico('shield')+'Policy <span class="tag">'+pol.length+'</span></h3><div class="panel"><div class="rlist">'+pol.slice(0,30).map(function(p){var m=polSearch(p,ql);return '<a href="'+go('policy:'+p.id)+'"><span class="sw" style="background:'+catC(p.category)+'"></span><span class="rn">'+hl(p.name,q)+'</span>'+(m.all?'':'<span class="tag warn">'+m.rows.length+' impostazioni</span>')+catTag(p.category)+'</a>';}).join('')+'</div>'+(pol.length>30?'<div class="more">+ altre '+(pol.length-30)+'</div>':'')+'</div>';
 if(tgt.length)h+='<h3 class="st">'+ico('users')+'Destinazioni <span class="tag">'+tgt.length+'</span></h3><div class="panel"><div class="rlist">'+tgt.map(function(t){return '<a href="'+go('groups:'+t.name)+'">'+ico('users')+'<span class="rn">'+hl(t.name,q)+'</span><span class="muted">'+t.items.length+' policy</span></a>';}).join('')+'</div></div>';
 if(st.length)h+='<h3 class="st">'+ico('sliders')+'Impostazioni <span class="tag">'+st.length+'</span></h3><div id="rs"></div>';
 if(ind.length)h+='<h3 class="st">'+ico('target')+'Indicatori <span class="tag">'+ind.length+'</span></h3><div class="panel"><a href="'+go('indicators:'+q)+'">Apri gli indicatori filtrati per &ldquo;'+esc(q)+'&rdquo; &rsaquo;</a></div>';
 if(mac.length)h+='<h3 class="st">'+ico('monitor')+'Dispositivi <span class="tag">'+mac.length+'</span></h3><div class="panel"><a href="'+go('machines:'+q)+'">Apri i dispositivi filtrati per &ldquo;'+esc(q)+'&rdquo; &rsaquo;</a></div>';
 return {h:h,m:function(){var el=document.getElementById('rs');if(el)makeTable(el,{rows:st,page:25,csv:'ricerca-impostazioni',q:'',cols:[
  {h:'Policy',v:function(x){return x.p.name;},f:function(x){return pLink(x.p,q);},cls:'pol',filter:true},{h:'Impostazione',v:function(x){return x.s.path;},f:function(x){return pathHtml(x.s.path,q);},cls:'path'},
  {h:'Valore',v:function(x){return x.s.value==null?'':String(x.s.value);},f:function(x){return valHtml(x.s.value,q);}}]});}};};

/* ---------- navigation ---------- */
function navLink(key,label,count,icon,color){return '<a href="'+go(key)+'" data-key="'+esc(key)+'">'+(color?'<span class="dot" style="background:'+color+'"></span>':ico(icon))+'<span class="nl">'+esc(label)+'</span>'+(count!=null&&count!==''?'<span class="n">'+esc(count)+'</span>':'')+'</a>';}
var nh='<div class="sec">Panoramica</div>'+navLink('dashboard','Dashboard','','dash')+navLink('policies','Tutte le policy',P.length,'shield')+navLink('settings','Tutte le impostazioni',num(SET.length),'sliders')+navLink('groups','Assegnazioni per gruppo',T.length,'users')+navLink('unassigned','Policy non assegnate',unassigned.length,'off')+
 '<div class="sec">Categorie</div>'+cats.map(function(c){return navLink('cat:'+c,c,byCat(c).length,null,catC(c));}).join('')+
 '<div class="sec">Defender for Endpoint</div>'+navLink('devgroups','Device group e tag',M.machinesCollected?arr(M.deviceGroups).length:'-','layers')+navLink('machines','Dispositivi',M.machinesCollected?num(M.machineCount):'-','monitor')+navLink('indicators','Indicatori (IoC)',M.indicatorsCollected?arr(M.indicators).length:'-','target')+
 (W.length?'<div class="sec">Raccolta</div>'+navLink('warnings','Avvisi',W.length,'alert'):'');
document.getElementById('nav').innerHTML=nh;
document.getElementById('pTenant').textContent=meta.tenantId||'';
document.getElementById('pDate').textContent=fd(meta.generatedAt);
var footer='<footer>Generato con <b>MDE-EPConfigExplorer</b> v'+esc(meta.version)+' &middot; '+esc(fd(meta.generatedAt))+' &middot; tenant '+esc(meta.tenantId)+'</footer>';
function cur(){return decodeURIComponent(location.hash.slice(1))||'dashboard';}
function route(){var raw=cur(),i=raw.indexOf(':'),v=i<0?raw:raw.slice(0,i),arg=i<0?'':raw.slice(i+1);
 var r=(V[v]||V.dashboard)(arg);if(typeof r==='string')r={h:r};
 main.innerHTML=r.h+footer;if(r.m)r.m();
 var key=v==='cat'?raw:(v==='policy'?'policies':v);
 each(document.querySelectorAll('#nav a'),function(a){a.classList.toggle('on',a.getAttribute('data-key')===key);});
 var gq=document.getElementById('gq');if(v!=='search'&&document.activeElement!==gq)gq.value='';
 window.scrollTo(0,0);}
main.addEventListener('click',function(e){var t=e.target.closest('[data-go]');if(t&&!e.target.closest('a')){location.hash=go(t.getAttribute('data-go'));return;}
 var b=e.target.closest('[data-act]');if(!b)return;var a=b.getAttribute('data-act');
 if(a==='open'||a==='close'){each(main.querySelectorAll('details.pcard'),function(d){d.open=a==='open';});}
 else if(a==='showall'){var c=b.closest('.pcard');c.classList.toggle('showall');b.textContent=c.classList.contains('showall')?'Solo corrispondenze':'Mostra tutte';}});
var gq=document.getElementById('gq');
gq.addEventListener('input',debounce(function(){var q=gq.value.trim(),c=cur();
 if(q.length>=2){var h=go('search:'+q);if(c.indexOf('search:')===0){history.replaceState(null,'',h);route();}else location.hash=h;}
 else if(!q&&c.indexOf('search:')===0)location.hash='dashboard';},300));
gq.addEventListener('keydown',function(e){if(e.key==='Escape'){gq.value='';gq.blur();if(cur().indexOf('search:')===0)location.hash='dashboard';}});
document.addEventListener('keydown',function(e){var t=document.activeElement&&document.activeElement.tagName;if(e.key==='/'&&!/INPUT|TEXTAREA|SELECT/.test(t||'')){e.preventDefault();gq.focus();}});
initChrome();
window.addEventListener('hashchange',route);route();
})();
</script></body></html>
'@.Replace('__CSS__', $script:SharedCss).Replace('__CORE_JS__', $script:CoreJs)

$script:DiffTemplate = @'
<!DOCTYPE html>
<html lang="it"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>__TITLE__</title>
<style>__CSS__
.content{margin:0 auto}
</style></head>
<body>
<header class="top">
 <div class="brand"><div class="logo" id="logo"></div><div><h1>Confronto configurazioni</h1><small>Endpoint Protection &middot; Microsoft Defender for Endpoint</small></div></div>
 <div class="search"><span class="si" id="sIco"></span><input id="gq" type="search" placeholder="Filtra per policy, impostazione, valore..." autocomplete="off"><kbd>/</kbd></div>
 <button class="iconbtn" id="btnTheme" title="Tema chiaro / scuro"></button><button class="iconbtn" id="btnPrint" title="Stampa o salva in PDF"></button>
</header>
<main class="content" id="main"></main>
<script type="application/json" id="diff-data">__DIFF_DATA__</script>
<script>
__CORE_JS__
(function(){
var D=JSON.parse(document.getElementById('diff-data').textContent);
var items=arr(D.items),m=D.meta||{},b=m.baseline||{},c=m.current||{},main=document.getElementById('main');
var TY={'Aggiunto':['ok','plus','#10b981'],'Rimosso':['bad','minus','#ef4444'],'Modificato':['warn','edit','#f59e0b']};
var F={q:'',types:[],area:'',obj:'',group:'area'};
var areas=countBy(items,function(i){return i.Area;});
function typeTag(t){var x=TY[t]||['',''];return '<span class="tag '+x[0]+'">'+ico(x[1],12)+esc(t)+'</span>';}
function setHtml(s,q){var mm=/^\[(Assegnazione|Proprieta)\]\s*(.*)$/.exec(s||'');if(mm)return '<span class="tag info">'+(mm[1]==='Proprieta'?'Propriet&agrave;':'Assegnazione')+'</span> '+hl(mm[2],q);
 var parts=String(s||'').split(' > ');return parts.slice(0,-1).map(function(x){return '<span class="crumb">'+hl(x,q)+'</span><span class="sep">&rsaquo;</span>';}).join('')+'<b>'+hl(parts[parts.length-1],q)+'</b>';}
function dv(v,cls,q){if(v==null||v==='')return '<span class="dv none">&mdash;</span>';var s=String(v);return '<span class="dv '+cls+(s.length>80?' long':'')+'">'+hl(s,q)+'</span>';}
function srcCard(t,x){return '<div class="panel"><h5>'+t+'</h5><div class="big">'+esc(x.source||'')+'</div><div class="muted" style="margin-top:6px">Tenant <b>'+esc(x.tenantId||'')+'</b><br>'+esc(fd(x.generatedAt))+' &middot; '+num(x.policies)+' policy</div></div>';}
var h=pageHead('Differenze rilevate',items.length?num(items.length)+' differenze tra baseline e configurazione confrontata':'Le configurazioni coincidono','diff','#7c3aed','#2563eb','<button class="btn" id="bcsv">'+ico('download')+'Esporta CSV</button>');
h+='<div class="cmp">'+srcCard('Baseline',b)+'<div class="arrow">'+ico('arrow',28)+'</div>'+srcCard('Confronto',c)+'</div>';
if(b.tenantId&&c.tenantId&&b.tenantId!==c.tenantId)h+='<div class="callout warn">'+ico('alert',18)+'<div><b>Tenant diversi.</b> I due export appartengono a tenant differenti: il confronto evidenzia le differenze di configurazione tra i due ambienti.</div></div>';
if(!items.length){main.innerHTML=h+'<div class="panel">'+emptyState('Nessuna differenza: le configurazioni Endpoint Protection coincidono.','tick')+'</div><footer>Report generato il '+esc(fd(m.generatedAt))+' con <b>MDE-EPConfigExplorer</b></footer>';initChrome();return;}
function cnt(t){return items.filter(function(i){return i.Change===t;}).length;}
h+='<div class="kpis">'+kpi('diff','#7c3aed','#a855f7',num(items.length),'Differenze totali',' data-k=""')+kpi('plus','#059669','#10b981',num(cnt('Aggiunto')),'Aggiunti',' data-k="Aggiunto"')+kpi('minus','#dc2626','#f87171',num(cnt('Rimosso')),'Rimossi',' data-k="Rimosso"')+kpi('edit','#d97706','#fbbf24',num(cnt('Modificato')),'Modificati',' data-k="Modificato"')+'</div>';
h+='<div class="grid">'+panel('Differenze per area','layers','<div class="bars">'+areas.map(function(a){var L=items.filter(function(i){return i.Area===a.name;});
 return '<div class="bar" data-area="'+esc(a.name)+'" style="cursor:pointer"><div class="t"><span>'+esc(a.name)+'</span><span><b>'+a.count+'</b></span></div>'+stackBar(L)+'</div>';}).join('')+'</div>')+
 panel('Oggetti con più differenze','list',bars(countBy(items,function(i){return i.Object;}).map(function(x){return {name:x.name,count:x.count,color:'linear-gradient(90deg,#7c3aed,#a78bfa)'};}),{max:8}))+'</div>';
function stackBar(L){var t=L.length||1;return '<div class="tr" style="display:flex">'+['Aggiunto','Rimosso','Modificato'].map(function(k){var n=L.filter(function(i){return i.Change===k;}).length;return n?'<div style="width:'+(n*100/t)+'%;background:'+TY[k][2]+'" title="'+k+': '+n+'"></div>':'';}).join('')+'</div>';}
h+='<div class="fbar"><div class="fin">'+ico('search')+'<input type="search" id="fq" placeholder="Filtra le differenze..."></div>'+
 '<select class="sel" id="farea"><option value="">Tutte le aree</option>'+areas.map(function(a){return '<option value="'+esc(a.name)+'">'+esc(a.name)+' ('+a.count+')</option>';}).join('')+'</select>'+
 '<select class="sel" id="fobj"><option value="">Tutti gli oggetti</option>'+countBy(items,function(i){return i.Object;}).sort(function(x,y){return cmp(x.name,y.name);}).map(function(a){return '<option value="'+esc(a.name)+'">'+esc(a.name)+' ('+a.count+')</option>';}).join('')+'</select>'+
 '<div class="seg" id="fgrp"><button data-g="area">Per area</button><button data-g="obj">Per oggetto</button><button data-g="none">Elenco</button></div>'+
 '<span class="count" id="fcount"></span><div class="chips" id="fchips">'+['Aggiunto','Rimosso','Modificato'].map(function(k){return '<button class="chip" data-t="'+k+'"><span class="sw" style="background:'+TY[k][2]+'"></span>'+k+'<span class="c">'+cnt(k)+'</span></button>';}).join('')+'</div></div><div id="dlist"></div>';
h+='<footer>Report generato il '+esc(fd(m.generatedAt))+' con <b>MDE-EPConfigExplorer</b></footer>';
main.innerHTML=h;
function filtered(){var q=F.q.trim().toLowerCase();return items.filter(function(i){if(F.types.length&&F.types.indexOf(i.Change)<0)return false;if(F.area&&i.Area!==F.area)return false;if(F.obj&&i.Object!==F.obj)return false;
 return !q||[i.Area,i.Object,i.Setting,i.Baseline,i.Current,i.Change].join(' ').toLowerCase().indexOf(q)>=0;});}
function rowHtml(i,q,showObj){return '<tr><td>'+typeTag(i.Change)+'</td>'+(showObj?'<td><b>'+hl(i.Object,q)+'</b><div class="psub">'+esc(i.Area)+'</div></td>':'')+'<td class="path">'+setHtml(i.Setting,q)+'</td><td>'+dv(i.Baseline,'old',q)+'</td><td>'+dv(i.Current,'new',q)+'</td></tr>';}
function tableHtml(L,q,showObj){return '<table><thead><tr><th>Modifica</th>'+(showObj?'<th>Oggetto</th>':'')+'<th>Impostazione</th><th>Baseline</th><th>Attuale</th></tr></thead><tbody>'+L.map(function(i){return rowHtml(i,q,showObj);}).join('')+'</tbody></table>';}
function draw(){var L=filtered(),q=F.q.trim();
 each(document.querySelectorAll('#fchips .chip'),function(ch){ch.classList.toggle('on',F.types.indexOf(ch.getAttribute('data-t'))>=0);});
 each(document.querySelectorAll('.kpi[data-k]'),function(k){var t=k.getAttribute('data-k');k.classList.toggle('kon',t?(F.types.length===1&&F.types[0]===t):!F.types.length);});
 each(document.querySelectorAll('#fgrp button'),function(x){x.classList.toggle('on',x.getAttribute('data-g')===F.group);});
 document.getElementById('farea').value=F.area;document.getElementById('fobj').value=F.obj;
 document.getElementById('fcount').textContent=L.length+' di '+items.length+' differenze';
 var out=document.getElementById('dlist');
 if(!L.length){out.innerHTML='<div class="panel">'+emptyState('Nessuna differenza corrisponde ai filtri','filter')+'</div>';return;}
 if(F.group==='none'){out.innerHTML='<div class="tbl"><div class="scroll">'+tableHtml(L,q,true)+'</div></div>';return;}
 var key=F.group==='area'?function(i){return i.Area;}:function(i){return i.Object+'||'+i.Area;},G={},order=[];
 L.forEach(function(i){var k=key(i);if(!G[k]){G[k]=[];order.push(k);}G[k].push(i);});order.sort(cmp);
 out.innerHTML=order.map(function(k){var R=G[k],n={};R.forEach(function(i){n[i.Change]=(n[i.Change]||0)+1;});var title=F.group==='area'?k:k.split('||')[0],sub=F.group==='area'?'':k.split('||')[1];
  return '<details class="pcard" open style="--c:#7c3aed"><summary><span class="chev">'+ico('chev')+'</span><span class="pic" style="background:'+rgba('#7c3aed',.13)+';color:#7c3aed">'+ico(F.group==='area'?'layers':'shield',18)+'</span><div class="pt"><div class="ttl">'+hl(title,q)+'</div>'+(sub?'<div class="psub">'+esc(sub)+'</div>':'')+'</div><div class="meta">'+
   ['Aggiunto','Rimosso','Modificato'].map(function(t){return n[t]?'<span class="tag '+TY[t][0]+'">'+ico(TY[t][1],12)+n[t]+'</span>':'';}).join('')+'</div></summary><div class="pbody"><div class="sect" style="margin-top:16px;overflow:auto">'+tableHtml(R,q,F.group==='area')+'</div></div></details>';}).join('');}
document.getElementById('fq').addEventListener('input',debounce(function(e){F.q=e.target.value;document.getElementById('gq').value=F.q;draw();},200));
document.getElementById('gq').addEventListener('input',debounce(function(e){F.q=e.target.value;document.getElementById('fq').value=F.q;draw();},200));
document.getElementById('farea').addEventListener('change',function(e){F.area=e.target.value;draw();});
document.getElementById('fobj').addEventListener('change',function(e){F.obj=e.target.value;draw();});
document.getElementById('fgrp').addEventListener('click',function(e){var x=e.target.closest('button');if(x){F.group=x.getAttribute('data-g');draw();}});
document.getElementById('fchips').addEventListener('click',function(e){var ch=e.target.closest('.chip');if(!ch)return;var t=ch.getAttribute('data-t'),i=F.types.indexOf(t);if(i>=0)F.types.splice(i,1);else F.types.push(t);draw();});
main.addEventListener('click',function(e){var k=e.target.closest('.kpi[data-k]');if(k){var t=k.getAttribute('data-k');F.types=t?[t]:[];draw();return;}
 var a=e.target.closest('[data-area]');if(a){F.area=F.area===a.getAttribute('data-area')?'':a.getAttribute('data-area');draw();document.getElementById('dlist').scrollIntoView({behavior:'smooth'});}});
document.getElementById('bcsv').addEventListener('click',function(){csvDownload('differenze-endpoint-protection',[{h:'Modifica',v:function(i){return i.Change;}},{h:'Area',v:function(i){return i.Area;}},{h:'Oggetto',v:function(i){return i.Object;}},{h:'Impostazione',v:function(i){return i.Setting;}},{h:'Baseline',v:function(i){return i.Baseline;}},{h:'Attuale',v:function(i){return i.Current;}}],filtered());});
document.addEventListener('keydown',function(e){var t=document.activeElement&&document.activeElement.tagName;if(e.key==='/'&&!/INPUT|TEXTAREA|SELECT/.test(t||'')){e.preventDefault();document.getElementById('gq').focus();}});
initChrome();draw();
})();
</script></body></html>
'@.Replace('__CSS__', $script:SharedCss).Replace('__CORE_JS__', $script:CoreJs)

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

# --- Intestazione -------------------------------------------------------------------------------
$header = New-Object System.Windows.Forms.Panel
$header.Dock = 'Top'
$header.Height = 66
$header.BackColor = [System.Drawing.Color]::FromArgb(23, 58, 138)
$header.Add_Paint({
        param($s, $e)
        $r = $s.ClientRectangle
        if ($r.Width -le 0 -or $r.Height -le 0) { return }
        $br = New-Object System.Drawing.Drawing2D.LinearGradientBrush($r, [System.Drawing.Color]::FromArgb(10, 26, 64), [System.Drawing.Color]::FromArgb(76, 29, 149), [single]0)
        $e.Graphics.FillRectangle($br, $r)
        $br.Dispose()
    })
$header.Add_Resize({ $header.Invalidate() })
$lblTitle = New-Ctl Label $header 18 8 700 30 'MDE Endpoint Protection Config Explorer'
$lblTitle.Font = New-Object System.Drawing.Font('Segoe UI Semibold', 15)
$lblTitle.ForeColor = [System.Drawing.Color]::White
$lblTitle.BackColor = [System.Drawing.Color]::Transparent
$lblSub = New-Ctl Label $header 20 39 800 20 'Export HTML e confronto delle configurazioni Endpoint Protection di Microsoft Defender for Endpoint'
$lblSub.ForeColor = [System.Drawing.Color]::FromArgb(200, 212, 240)
$lblSub.BackColor = [System.Drawing.Color]::Transparent
$lblVer = New-Ctl Label $header 0 24 90 20 ('v' + $script:ToolVersion) 'Top,Right'
$lblVer.Left = $header.Width - 100
$lblVer.TextAlign = 'MiddleRight'
$lblVer.ForeColor = [System.Drawing.Color]::FromArgb(200, 212, 240)
$lblVer.BackColor = [System.Drawing.Color]::Transparent
$form.Controls.Add($header)
$tabs.BringToFront()

function Set-ButtonStyle {
    param($Button, [switch]$Primary)
    $Button.FlatStyle = 'Flat'
    $Button.Cursor = [System.Windows.Forms.Cursors]::Hand
    if ($Primary) {
        $Button.FlatAppearance.BorderSize = 0
        $Button.BackColor = [System.Drawing.Color]::FromArgb(37, 99, 235)
        $Button.ForeColor = [System.Drawing.Color]::White
        $Button.FlatAppearance.MouseOverBackColor = [System.Drawing.Color]::FromArgb(29, 78, 216)
    }
    else {
        $Button.FlatAppearance.BorderColor = [System.Drawing.Color]::FromArgb(203, 213, 225)
        $Button.BackColor = [System.Drawing.Color]::White
        $Button.ForeColor = [System.Drawing.Color]::FromArgb(30, 41, 59)
        $Button.FlatAppearance.MouseOverBackColor = [System.Drawing.Color]::FromArgb(232, 241, 251)
    }
}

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
foreach ($b in @($btnExport, $btnCompare)) { Set-ButtonStyle $b -Primary }
foreach ($b in @($btnTest, $btnExportDiff, $btnBase, $btnOther, $btnOut, $btnClearLog)) { Set-ButtonStyle $b }
foreach ($tp in @($tabExport, $tabCompare, $tabPerm)) { $tp.BackColor = [System.Drawing.Color]::White }
$grid.EnableHeadersVisualStyles = $false
$grid.ColumnHeadersDefaultCellStyle.BackColor = [System.Drawing.Color]::FromArgb(241, 245, 249)
$grid.ColumnHeadersDefaultCellStyle.ForeColor = [System.Drawing.Color]::FromArgb(51, 65, 85)
$grid.ColumnHeadersDefaultCellStyle.Font = New-Object System.Drawing.Font('Segoe UI Semibold', 9)
$grid.ColumnHeadersHeight = 32
$grid.RowTemplate.Height = 26
$grid.GridColor = [System.Drawing.Color]::FromArgb(226, 232, 240)
$grid.CellBorderStyle = 'SingleHorizontal'
$grid.DefaultCellStyle.SelectionBackColor = [System.Drawing.Color]::FromArgb(191, 219, 254)
$grid.DefaultCellStyle.SelectionForeColor = [System.Drawing.Color]::FromArgb(15, 23, 42)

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
