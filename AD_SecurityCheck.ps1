<#
.SYNOPSIS
    Performs Active Directory security checks and generates an HTML report.

.DESCRIPTION
    Collects Active Directory forest and domain configuration, user account security flags,
    default domain password policy, tombstone lifetime and partition backup timestamps,
    unconstrained Kerberos delegation, SYSVOL Group Policy Preferences (GPP) cPassword files,
    KRBTGT account status, and recursive privileged group memberships.

    Generates a self-contained HTML report with an interactive English/Bulgarian switcher
    and a timestamped log file. Optionally sends the report by email via SMTP.

.PARAMETER ConfigPath
    Path to the INI configuration file. Defaults to Config.ini in the script directory.

.PARAMETER OutputDir
    Directory where the HTML report and log file are saved. Defaults to the script directory.

.PARAMETER Language
    Output language for console logs and default HTML report view ('en' or 'bg').
    Defaults to 'en'.

.PARAMETER Credential
    Optional SMTP credentials used when SendEmail=Yes in Config.ini.

.EXAMPLE
    .\AD_SecurityCheck.ps1

.EXAMPLE
    .\AD_SecurityCheck.ps1 -Language bg

.EXAMPLE
    .\AD_SecurityCheck.ps1 -ConfigPath .\Config.ini -OutputDir C:\Reports -Language en
#>

[CmdletBinding()]
param(
    [Parameter()]
    [string]$ConfigPath,

    [Parameter()]
    [string]$OutputDir,

    [Parameter()]
    [ValidateSet('en', 'bg')]
    [string]$Language = 'en',

    [Parameter()]
    [pscredential]$Credential
)

# Resolve script directory safely across Windows PowerShell 5.1 and PowerShell 7+
$ScriptDir = $PSScriptRoot
if ([string]::IsNullOrWhiteSpace($ScriptDir)) {
    $ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
}
if ([string]::IsNullOrWhiteSpace($ConfigPath)) {
    $ConfigPath = Join-Path $ScriptDir 'Config.ini'
}
if ([string]::IsNullOrWhiteSpace($OutputDir)) {
    $OutputDir = $ScriptDir
}

#-------------------------------------------------------------------------------
# Localization Strings (English default, Bulgarian optional)
#-------------------------------------------------------------------------------
$Strings = @{
    en = @{
        StartingAssessment      = 'Starting Active Directory security assessment...'
        ConfigNotFound          = 'Configuration file not found: {0}'
        ADModuleLoadFailed      = 'Failed to import the ActiveDirectory module. Install RSAT Active Directory tools and try again.'
        DomainConnectFailed     = 'Cannot connect to the current Active Directory domain.'
        NoDCFound               = 'No Domain Controller found. Run this script on a domain-joined machine with AD access.'
        DCsDiscovered           = 'Domain Controllers discovered:'
        CheckingDomainInfo      = 'Collecting forest and domain information...'
        CheckingDomainUsers     = 'Validating domain user accounts...'
        CheckingPasswordPolicy  = 'Checking default domain password policy...'
        CheckingTombstoneBackup = 'Checking tombstone lifetime and partition backups...'
        PartitionBackedUp       = 'Partition {0} last backed up: {1}'
        PartitionBackupFailed   = 'Unable to read backup metadata for partition {0}: {1}'
        CheckingDelegation      = 'Checking unconstrained Kerberos delegation...'
        CheckingSysvolGpp       = 'Scanning SYSVOL for Group Policy Preference passwords (cPassword)...'
        SysvolScanFailed        = 'Unable to scan SYSVOL path {0}: {1}'
        CheckingKrbtgt          = 'Checking KRBTGT account status...'
        CheckingPrivGroups      = 'Auditing privileged Active Directory groups...'
        ReportSaved             = 'HTML report saved to: {0}'
        EmailSent               = 'AD Security Check report emailed successfully to {0}.'
        EmailSendError          = 'Error sending AD Security Check report email: {0}'
        ErrorEmailSendFailed    = 'Unable to send error notification email: {0}'
        EmailSkipped            = 'SendEmail is not set to Yes; skipping email delivery. Report saved locally.'
        EmailBodySuccess        = 'Please find the AD Security Check report attached.'
        EmailBodyMissing        = 'ERROR: AD Security Check report was not generated.'
    }
    bg = @{
        StartingAssessment      = 'Стартиране на проверката за сигурност на Active Directory...'
        ConfigNotFound          = 'Конфигурационният файл не е намерен: {0}'
        ADModuleLoadFailed      = 'Неуспешно зареждане на модула ActiveDirectory. Инсталирайте RSAT инструментите за AD и опитайте отново.'
        DomainConnectFailed     = 'Няма връзка с текущия Active Directory домейн.'
        NoDCFound               = 'Не е открит Domain Controller. Изпълнете скрипта на машина в домейна с достъп до AD.'
        DCsDiscovered           = 'Открити Domain Controller сървъри:'
        CheckingDomainInfo      = 'Събиране на информация за гората и домейна...'
        CheckingDomainUsers     = 'Проверка на потребителските акаунти в домейна...'
        CheckingPasswordPolicy  = 'Проверка на политиката за пароли по подразбиране...'
        CheckingTombstoneBackup = 'Проверка на Tombstone Lifetime и резервните копия на дяловете...'
        PartitionBackedUp       = 'Последно резервно копие на дял {0}: {1}'
        PartitionBackupFailed   = 'Неуспешно прочитане на данните за резервно копие на дял {0}: {1}'
        CheckingDelegation      = 'Проверка за неограничена Kerberos делегация...'
        CheckingSysvolGpp       = 'Сканиране на SYSVOL за пароли в Group Policy Preferences (cPassword)...'
        SysvolScanFailed        = 'Неуспешно сканиране на SYSVOL ({0}): {1}'
        CheckingKrbtgt          = 'Проверка на състоянието на акаунта KRBTGT...'
        CheckingPrivGroups      = 'Проверка на привилегированите групи в Active Directory...'
        ReportSaved             = 'HTML отчетът е записан в: {0}'
        EmailSent               = 'Отчетът за сигурност на AD е изпратен успешно по имейл до {0}.'
        EmailSendError          = 'Грешка при изпращане на отчета по имейл: {0}'
        ErrorEmailSendFailed    = 'Неуспешно изпращане на известие за грешка по имейл: {0}'
        EmailSkipped            = 'SendEmail не е зададено на Yes; изпращането по имейл е пропуснато. Отчетът е записан локално.'
        EmailBodySuccess        = 'Прикачен е отчетът от проверката за сигурност на Active Directory.'
        EmailBodyMissing        = 'ГРЕШКА: Отчетът от проверката за сигурност на Active Directory не беше генериран.'
    }
}

$HtmlI18n = @{
    en = @{
        pageTitle               = 'AD Security Check Report'
        subtitle                = 'Active Directory Security Assessment'
        generatedUtc            = 'Generated (UTC)'
        domainInfoTitle         = 'Domain Info'
        forestName              = 'Forest Name'
        domainName              = 'Domain Name'
        forestMode              = 'Forest Functional Level (FFL)'
        domainMode              = 'Domain Functional Level (DFL)'
        schemaMaster            = 'Schema Master'
        domainNamingMaster      = 'Domain Naming Master'
        pdcEmulator             = 'PDC Emulator'
        ridMaster               = 'RID Master'
        infrastructureMaster    = 'Infrastructure Master'
        domainUsersTitle        = 'Domain Users Validation'
        totalUsers              = 'Total Users'
        enabledUsers            = 'Enabled Users'
        disabledUsers           = 'Disabled Users'
        inactiveUsers           = 'Inactive Enabled Users'
        pwdNeverExpires         = 'Users with Password Never Expires'
        sidHistoryUsers         = 'Users with SID History'
        reversibleEncUsers      = 'Users with Reversible Encryption Password'
        pwdNotRequiredUsers     = 'Users with Password Not Required'
        kerberosDesUsers        = 'Users with Kerberos DES Enabled'
        asrepRoastUsers         = 'Users Not Requiring Kerberos Pre-Authentication'
        pwdPolicyTitle          = 'Domain Password Policy'
        tombstoneTitle          = 'Tombstone & Partitions Backup'
        tombstoneLifetime       = 'Tombstone Lifetime (Days)'
        lastBackupOf            = 'Last Backup'
        delegationTitle         = 'Kerberos Delegation (Unconstrained)'
        objectClass             = 'Object Class'
        count                   = 'Count'
        noDelegationFound       = 'No unconstrained delegation objects found'
        gppTitle                = 'SYSVOL GPP Passwords (cPassword)'
        itemsFound              = 'Files Containing cPassword'
        krbtgtTitle             = 'KRBTGT Account Info'
        distinguishedName       = 'Distinguished Name'
        enabled                 = 'Enabled'
        kvno                    = 'msds-keyversionnumber'
        passwordLastSet         = 'Password Last Set'
        created                 = 'Created'
        privGroupsTitle         = 'Privileged AD Group Membership'
        privGroupName           = 'Privileged Group Name'
        membersCount            = 'Members Count'
        executionTitle          = 'Execution Details'
        startTime               = 'Start Time'
        stopTime                = 'Stop Time'
        days                    = 'Days'
        hours                   = 'Hours'
        minutes                 = 'Minutes'
        seconds                 = 'Seconds'
        milliseconds            = 'Milliseconds'
        executedOn              = 'Script Executed On'
        metric                  = 'Check / Property'
        value                   = 'Value'
        naValue                 = 'N/A'
        closeModal              = 'Close'
        copyList                = 'Copy'
        copied                  = 'Copied!'
        backToTop               = 'Top'
        clickToInspect          = 'Click highlighted numbers to inspect affected objects.'
    }
    bg = @{
        pageTitle               = 'Отчет за сигурност на AD'
        subtitle                = 'Оценка на сигурността на Active Directory'
        generatedUtc            = 'Генериран (UTC)'
        domainInfoTitle         = 'Информация за домейна'
        forestName              = 'Име на гората (Forest)'
        domainName              = 'Име на домейна'
        forestMode              = 'Функционално ниво на гората (FFL)'
        domainMode              = 'Функционално ниво на домейна (DFL)'
        schemaMaster            = 'Schema Master'
        domainNamingMaster      = 'Domain Naming Master'
        pdcEmulator             = 'PDC Emulator'
        ridMaster               = 'RID Master'
        infrastructureMaster    = 'Infrastructure Master'
        domainUsersTitle        = 'Проверка на потребителите в домейна'
        totalUsers              = 'Общо потребители'
        enabledUsers            = 'Активни потребители'
        disabledUsers           = 'Деактивирани потребители'
        inactiveUsers           = 'Неактивни активни потребители'
        pwdNeverExpires         = 'Потребители с неизтичаща парола'
        sidHistoryUsers         = 'Потребители със SID History'
        reversibleEncUsers      = 'Потребители с обратимо криптиране на паролата'
        pwdNotRequiredUsers     = 'Потребители без изискване за парола'
        kerberosDesUsers        = 'Потребители с разрешен Kerberos DES'
        asrepRoastUsers         = 'Потребители без Kerberos Pre-Authentication'
        pwdPolicyTitle          = 'Политика за пароли на домейна'
        tombstoneTitle          = 'Tombstone и резервни копия на дяловете'
        tombstoneLifetime       = 'Tombstone Lifetime (дни)'
        lastBackupOf            = 'Последно архивиране'
        delegationTitle         = 'Неограничена Kerberos делегация'
        objectClass             = 'Клас обект'
        count                   = 'Брой'
        noDelegationFound       = 'Не са открити обекти с неограничена делегация'
        gppTitle                = 'SYSVOL GPP пароли (cPassword)'
        itemsFound              = 'Файлове, съдържащи cPassword'
        krbtgtTitle             = 'Информация за акаунта KRBTGT'
        distinguishedName       = 'Distinguished Name'
        enabled                 = 'Активен'
        kvno                    = 'msds-keyversionnumber'
        passwordLastSet         = 'Последна смяна на паролата'
        created                 = 'Създаден'
        privGroupsTitle         = 'Привилегировани AD групи'
        privGroupName           = 'Привилегирована група'
        membersCount            = 'Брой членове'
        executionTitle          = 'Детайли за изпълнението'
        startTime               = 'Начало'
        stopTime                = 'Край'
        days                    = 'Дни'
        hours                   = 'Часове'
        minutes                 = 'Минути'
        seconds                 = 'Секунди'
        milliseconds            = 'Милисекунди'
        executedOn              = 'Изпълнен на хост'
        metric                  = 'Проверка / Свойство'
        value                   = 'Стойност'
        naValue                 = 'Н/Д'
        closeModal              = 'Затвори'
        copyList                = 'Копирай'
        copied                  = 'Копирано!'
        backToTop               = 'Нагоре'
        clickToInspect          = 'Кликнете върху подчертаните числа за преглед на засегнатите обекти.'
    }
}

#-------------------------------------------------------------------------------
# Helper Functions
#-------------------------------------------------------------------------------
function Get-LocalizedText {
    param(
        [Parameter(Mandatory)]
        [string]$Key,
        [object[]]$ArgsList
    )
    $template = $Strings[$Language][$Key]
    if ($ArgsList -and $ArgsList.Count -gt 0) {
        return ($template -f $ArgsList)
    }
    return $template
}

function Write-Log {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$Message,

        [Parameter()]
        [ValidateSet('Information', 'Warning', 'Error')]
        [string]$Severity = 'Information'
    )

    $timestamp = (Get-Date).ToString('yyyy-MM-dd HH:mm:ss')
    $logLine = "{0} [{1}] {2}" -f $timestamp, $Severity, $Message
    if ($script:LogFile) {
        Add-Content -Path $script:LogFile -Value $logLine -Encoding UTF8
    }

    switch ($Severity) {
        'Warning' { Write-Warning $Message }
        'Error'   { Write-Host $logLine -ForegroundColor Red }
        default   { Write-Host $logLine }
    }
}

function Get-IniContent {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string]$FilePath
    )

    $ini = @{}
    $section = 'Default'
    $commentCount = 0

    switch -Regex -File $FilePath {
        '^\s*\[(.+?)\]\s*$' {
            $section = $matches[1].Trim()
            if (-not $ini.ContainsKey($section)) {
                $ini[$section] = @{}
            }
            $commentCount = 0
            continue
        }
        '^\s*([;#].*)$' {
            if (-not $ini.ContainsKey($section)) {
                $ini[$section] = @{}
            }
            $commentCount++
            $ini[$section]["Comment$commentCount"] = $matches[1]
            continue
        }
        '^\s*([^=]+?)\s*=\s*(.*)$' {
            if (-not $ini.ContainsKey($section)) {
                $ini[$section] = @{}
            }
            $name = $matches[1].Trim()
            $value = $matches[2].Trim()
            $ini[$section][$name] = $value
            continue
        }
    }

    return $ini
}

function ConvertTo-HtmlSafe {
    param([AllowNull()][object]$Value)
    if ($null -eq $Value) { return '' }
    return [System.Net.WebUtility]::HtmlEncode([string]$Value)
}

function New-ADSecurityHtmlReport {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [hashtable]$ReportData,

        [Parameter()]
        [ValidateSet('en', 'bg')]
        [string]$DefaultLanguage = 'en'
    )

    $t = $HtmlI18n[$DefaultLanguage]
    $detailsMap = @{}
    $script:detailCounter = 0

    function Add-DetailEntry {
        param(
            [string]$TitleKey,
            [string]$TitleLiteral,
            [string[]]$Items
        )
        $script:detailCounter++
        $id = "d$script:detailCounter"
        $detailsMap[$id] = @{
            titleKey     = $TitleKey
            titleLiteral = $TitleLiteral
            items        = @($Items)
        }
        return $id
    }

    # Build Domain Info rows
    $domainRows = @(
        @{ key = 'forestName';           val = $ReportData.DomainInfo.ForestName }
        @{ key = 'domainName';           val = $ReportData.DomainInfo.DomainName }
        @{ key = 'forestMode';           val = $ReportData.DomainInfo.ForestMode }
        @{ key = 'domainMode';           val = $ReportData.DomainInfo.DomainMode }
        @{ key = 'schemaMaster';         val = $ReportData.DomainInfo.SchemaMaster }
        @{ key = 'domainNamingMaster';   val = $ReportData.DomainInfo.DomainNamingMaster }
        @{ key = 'pdcEmulator';          val = $ReportData.DomainInfo.PDCEmulator }
        @{ key = 'ridMaster';            val = $ReportData.DomainInfo.RIDMaster }
        @{ key = 'infrastructureMaster'; val = $ReportData.DomainInfo.InfrastructureMaster }
    )
    $domainInfoHtml = ($domainRows | ForEach-Object {
        "<tr><td class='label' data-i18n='$($_.key)'>$(ConvertTo-HtmlSafe $t[$_.key])</td><td>$(ConvertTo-HtmlSafe $_.val)</td></tr>"
    }) -join "`n"

    # Build Domain Users Validation rows
    $userRowsHtml = New-Object System.Collections.Generic.List[string]
    foreach ($u in $ReportData.UserChecks) {
        $css = ''
        if ($u.Status -eq 'passed') { $css = 'passed' }
        elseif ($u.Status -eq 'failed') { $css = 'failed' }
        elseif ($u.Status -eq 'warn') { $css = 'warn' }

        if ($u.Items -and @($u.Items).Count -gt 0) {
            $detailId = Add-DetailEntry -TitleKey $u.Key -TitleLiteral '' -Items @($u.Items)
            $cellContent = "<button type='button' class='detail-link' data-detail='$detailId'>$($u.Count)</button>"
        } else {
            $cellContent = "$($u.Count)"
        }
        $userRowsHtml.Add("<tr><td class='label' data-i18n='$($u.Key)'>$(ConvertTo-HtmlSafe $t[$u.Key])</td><td class='num $css'>$cellContent</td></tr>")
    }

    # Build Password Policy rows
    $pwdPolicyHtml = ($ReportData.PasswordPolicy | ForEach-Object {
        $css = if ($_.Status) { $_.Status } else { '' }
        "<tr><td class='label'>$(ConvertTo-HtmlSafe $_.Name)</td><td class='num $css'>$(ConvertTo-HtmlSafe $_.Value)</td></tr>"
    }) -join "`n"

    # Build Tombstone & Backup rows
    $tombstoneRows = New-Object System.Collections.Generic.List[string]
    $tombstoneRows.Add("<tr><td class='label' data-i18n='tombstoneLifetime'>$(ConvertTo-HtmlSafe $t.tombstoneLifetime)</td><td class='num'>$(ConvertTo-HtmlSafe $ReportData.TombstoneLifetime)</td></tr>")
    foreach ($b in $ReportData.PartitionBackups) {
        $tombstoneRows.Add("<tr><td class='label'><span data-i18n='lastBackupOf'>$(ConvertTo-HtmlSafe $t.lastBackupOf)</span>: <code>$(ConvertTo-HtmlSafe $b.Partition)</code></td><td class='num'>$(ConvertTo-HtmlSafe $b.LastBackup)</td></tr>")
    }

    # Build Unconstrained Kerberos Delegation rows
    $delegationRows = New-Object System.Collections.Generic.List[string]
    if ($ReportData.DelegationGroups -and @($ReportData.DelegationGroups).Count -gt 0) {
        foreach ($dg in $ReportData.DelegationGroups) {
            $detailId = Add-DetailEntry -TitleKey 'delegationTitle' -TitleLiteral $dg.ObjectClass -Items @($dg.Items)
            $delegationRows.Add("<tr><td class='label'>$(ConvertTo-HtmlSafe $dg.ObjectClass)</td><td class='num failed'><button type='button' class='detail-link' data-detail='$detailId'>$($dg.Count)</button></td></tr>")
        }
    } else {
        $delegationRows.Add("<tr><td class='label' data-i18n='noDelegationFound'>$(ConvertTo-HtmlSafe $t.noDelegationFound)</td><td class='num passed'>0</td></tr>")
    }

    # Build SYSVOL GPP Passwords row
    $gppStatus = if ($ReportData.GppCount -gt 0) { 'failed' } else { 'passed' }
    if ($ReportData.GppCount -gt 0) {
        $gppDetailId = Add-DetailEntry -TitleKey 'gppTitle' -TitleLiteral '' -Items @($ReportData.GppFiles)
        $gppCell = "<button type='button' class='detail-link' data-detail='$gppDetailId'>$($ReportData.GppCount)</button>"
    } else {
        $gppCell = '0'
    }
    $gppHtml = "<tr><td class='label' data-i18n='itemsFound'>$(ConvertTo-HtmlSafe $t.itemsFound)</td><td class='num $gppStatus'>$gppCell</td></tr>"

    # Build KRBTGT row
    $krbtgt = $ReportData.Krbtgt
    $krbtgtClass = $krbtgt.Status
    $krbtgtHtml = @"
<tr>
    <td class='$krbtgtClass'>$(ConvertTo-HtmlSafe $krbtgt.DistinguishedName)</td>
    <td class='num $krbtgtClass'>$(ConvertTo-HtmlSafe $krbtgt.Enabled)</td>
    <td class='num $krbtgtClass'>$(ConvertTo-HtmlSafe $krbtgt.KeyVersionNumber)</td>
    <td class='num $krbtgtClass'>$(ConvertTo-HtmlSafe $krbtgt.PasswordLastSet)</td>
    <td class='num $krbtgtClass'>$(ConvertTo-HtmlSafe $krbtgt.Created)</td>
</tr>
"@

    # Build Privileged Groups rows
    $privGroupRows = New-Object System.Collections.Generic.List[string]
    foreach ($pg in $ReportData.PrivilegedGroups) {
        if ($pg.NotFound) {
            $privGroupRows.Add("<tr><td class='label'>$(ConvertTo-HtmlSafe $pg.Name)</td><td class='num muted' data-i18n='naValue'>$(ConvertTo-HtmlSafe $t.naValue)</td></tr>")
        } elseif ($pg.Count -gt 0) {
            $pgDetailId = Add-DetailEntry -TitleKey 'privGroupsTitle' -TitleLiteral $pg.Name -Items @($pg.Members)
            $privGroupRows.Add("<tr><td class='label'>$(ConvertTo-HtmlSafe $pg.Name)</td><td class='num'><button type='button' class='detail-link' data-detail='$pgDetailId'>$($pg.Count)</button></td></tr>")
        } else {
            $privGroupRows.Add("<tr><td class='label'>$(ConvertTo-HtmlSafe $pg.Name)</td><td class='num'>0</td></tr>")
        }
    }

    # Build Execution Details row
    $exec = $ReportData.Execution
    $execHtml = @"
<tr>
    <td class='num'>$(ConvertTo-HtmlSafe $exec.StartTime)</td>
    <td class='num'>$(ConvertTo-HtmlSafe $exec.StopTime)</td>
    <td class='num'>$(ConvertTo-HtmlSafe $exec.Days)</td>
    <td class='num'>$(ConvertTo-HtmlSafe $exec.Hours)</td>
    <td class='num'>$(ConvertTo-HtmlSafe $exec.Minutes)</td>
    <td class='num'>$(ConvertTo-HtmlSafe $exec.Seconds)</td>
    <td class='num'>$(ConvertTo-HtmlSafe $exec.Milliseconds)</td>
    <td class='num'>$(ConvertTo-HtmlSafe $exec.HostName)</td>
</tr>
"@

    # Serialize translations and detail arrays safely for embedded JSON script tags
    $i18nJson = ($HtmlI18n | ConvertTo-Json -Depth 4 -Compress).Replace('</', '<\/')
    $detailsJson = ($detailsMap | ConvertTo-Json -Depth 4 -Compress).Replace('</', '<\/')
    $enActive = if ($DefaultLanguage -eq 'en') { 'active' } else { '' }
    $bgActive = if ($DefaultLanguage -eq 'bg') { 'active' } else { '' }

    return @"
<!DOCTYPE html>
<html lang="$DefaultLanguage">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>$(ConvertTo-HtmlSafe $t.pageTitle)</title>
<style>
:root {
    --bg: #0f172a;
    --surface: #1e293b;
    --surface-alt: #263348;
    --border: #334155;
    --text: #e2e8f0;
    --muted: #94a3b8;
    --accent: #38bdf8;
    --pass-bg: #14532d;
    --pass-text: #bbf7d0;
    --fail-bg: #7f1d1d;
    --fail-text: #fecaca;
    --warn-bg: #78350f;
    --warn-text: #fde68a;
}
* { box-sizing: border-box; }
body {
    margin: 0;
    font-family: 'Segoe UI', system-ui, -apple-system, sans-serif;
    background: var(--bg);
    color: var(--text);
    line-height: 1.45;
}
header {
    background: linear-gradient(135deg, #0f172a 0%, #1e293b 100%);
    border-bottom: 1px solid var(--border);
    padding: 20px 28px;
    display: flex;
    flex-wrap: wrap;
    justify-content: space-between;
    align-items: center;
    gap: 16px;
}
.brand h1 {
    margin: 0;
    font-size: 24px;
    font-weight: 700;
    letter-spacing: -0.02em;
    color: #f8fafc;
}
.brand p {
    margin: 4px 0 0;
    color: var(--muted);
    font-size: 13px;
}
.header-controls {
    display: flex;
    align-items: center;
    gap: 16px;
    flex-wrap: wrap;
}
.timestamp {
    font-size: 12px;
    color: var(--muted);
}
.lang-switch {
    display: inline-flex;
    background: var(--bg);
    border: 1px solid var(--border);
    border-radius: 6px;
    overflow: hidden;
}
.lang-switch button {
    border: none;
    background: transparent;
    color: var(--muted);
    padding: 6px 12px;
    font-size: 12px;
    font-weight: 700;
    cursor: pointer;
    transition: background 0.15s, color 0.15s;
}
.lang-switch button.active {
    background: var(--accent);
    color: #0f172a;
}
main {
    max-width: 1440px;
    margin: 0 auto;
    padding: 22px 24px 40px;
}
.hint {
    margin: 0 0 18px;
    font-size: 13px;
    color: var(--muted);
}
.grid {
    display: grid;
    grid-template-columns: repeat(2, minmax(0, 1fr));
    gap: 18px;
    margin-bottom: 18px;
}
.card {
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: 10px;
    overflow: hidden;
    box-shadow: 0 4px 16px rgba(0, 0, 0, 0.25);
}
.card.full {
    grid-column: 1 / -1;
}
.card-header {
    background: var(--surface-alt);
    padding: 11px 16px;
    border-bottom: 1px solid var(--border);
    font-size: 15px;
    font-weight: 600;
    color: #f8fafc;
}
.table-wrap {
    overflow-x: auto;
    max-height: 360px;
    overflow-y: auto;
}
table {
    width: 100%;
    border-collapse: collapse;
    font-size: 13px;
}
th, td {
    padding: 8px 14px;
    border-bottom: 1px solid var(--border);
    text-align: left;
}
th {
    background: #172033;
    color: var(--muted);
    font-weight: 600;
    text-transform: uppercase;
    font-size: 11px;
    letter-spacing: 0.04em;
    position: sticky;
    top: 0;
}
tr:last-child td { border-bottom: none; }
td.label { font-weight: 500; color: #f1f5f9; }
td.num { text-align: center; font-variant-numeric: tabular-nums; }
td.passed { background: var(--pass-bg); color: var(--pass-text); font-weight: 600; }
td.failed { background: var(--fail-bg); color: var(--fail-text); font-weight: 700; }
td.warn { background: var(--warn-bg); color: var(--warn-text); font-weight: 600; }
td.muted { color: var(--muted); }
code {
    font-family: Consolas, 'Cascadia Mono', monospace;
    font-size: 12px;
    color: #cbd5e1;
}
.detail-link {
    background: none;
    border: none;
    color: inherit;
    font: inherit;
    font-weight: 700;
    text-decoration: underline;
    cursor: pointer;
    padding: 2px 6px;
}
.detail-link:hover { opacity: 0.85; }
#backTop {
    position: fixed;
    right: 20px;
    bottom: 20px;
    display: none;
    background: var(--accent);
    color: #0f172a;
    border: none;
    border-radius: 6px;
    padding: 8px 14px;
    font-weight: 700;
    cursor: pointer;
    box-shadow: 0 4px 12px rgba(0,0,0,0.4);
}
.modal-backdrop {
    position: fixed;
    inset: 0;
    background: rgba(2, 6, 23, 0.75);
    display: none;
    align-items: center;
    justify-content: center;
    padding: 20px;
    z-index: 100;
}
.modal-backdrop.open { display: flex; }
.modal {
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: 10px;
    width: 100%;
    max-width: 720px;
    max-height: 80vh;
    display: flex;
    flex-direction: column;
    overflow: hidden;
}
.modal-head {
    display: flex;
    justify-content: space-between;
    align-items: center;
    padding: 12px 16px;
    background: var(--surface-alt);
    border-bottom: 1px solid var(--border);
    font-weight: 600;
}
.modal-body {
    padding: 14px 16px;
    overflow-y: auto;
    font-family: Consolas, 'Cascadia Mono', monospace;
    font-size: 12px;
    white-space: pre-wrap;
    word-break: break-all;
}
.modal-foot {
    display: flex;
    justify-content: flex-end;
    gap: 10px;
    padding: 10px 16px;
    border-top: 1px solid var(--border);
}
.btn {
    border: 1px solid var(--border);
    background: var(--surface-alt);
    color: var(--text);
    padding: 6px 14px;
    border-radius: 6px;
    cursor: pointer;
    font-size: 13px;
    font-weight: 600;
}
.btn.primary {
    background: var(--accent);
    color: #0f172a;
    border-color: var(--accent);
}
@media (max-width: 960px) {
    .grid { grid-template-columns: 1fr; }
}
</style>
</head>
<body>
<header>
    <div class="brand">
        <h1 data-i18n="pageTitle">$(ConvertTo-HtmlSafe $t.pageTitle)</h1>
        <p data-i18n="subtitle">$(ConvertTo-HtmlSafe $t.subtitle)</p>
    </div>
    <div class="header-controls">
        <div class="timestamp"><span data-i18n="generatedUtc">$(ConvertTo-HtmlSafe $t.generatedUtc)</span>: <strong>$(ConvertTo-HtmlSafe $ReportData.GeneratedUtc)</strong></div>
        <div class="lang-switch" role="group" aria-label="Language">
            <button type="button" id="btn-en" class="$enActive" onclick="setLanguage('en')">EN</button>
            <button type="button" id="btn-bg" class="$bgActive" onclick="setLanguage('bg')">BG</button>
        </div>
    </div>
</header>

<main>
    <p class="hint" data-i18n="clickToInspect">$(ConvertTo-HtmlSafe $t.clickToInspect)</p>

    <div class="grid">
        <section class="card">
            <div class="card-header" data-i18n="domainInfoTitle">$(ConvertTo-HtmlSafe $t.domainInfoTitle)</div>
            <div class="table-wrap">
                <table>
                    <thead><tr><th data-i18n="metric">$(ConvertTo-HtmlSafe $t.metric)</th><th data-i18n="value">$(ConvertTo-HtmlSafe $t.value)</th></tr></thead>
                    <tbody>$domainInfoHtml</tbody>
                </table>
            </div>
        </section>

        <section class="card">
            <div class="card-header" data-i18n="domainUsersTitle">$(ConvertTo-HtmlSafe $t.domainUsersTitle)</div>
            <div class="table-wrap">
                <table>
                    <thead><tr><th data-i18n="metric">$(ConvertTo-HtmlSafe $t.metric)</th><th style="text-align:center" data-i18n="count">$(ConvertTo-HtmlSafe $t.count)</th></tr></thead>
                    <tbody>$($userRowsHtml -join "`n")</tbody>
                </table>
            </div>
        </section>

        <section class="card">
            <div class="card-header" data-i18n="pwdPolicyTitle">$(ConvertTo-HtmlSafe $t.pwdPolicyTitle)</div>
            <div class="table-wrap">
                <table>
                    <thead><tr><th data-i18n="metric">$(ConvertTo-HtmlSafe $t.metric)</th><th style="text-align:center" data-i18n="value">$(ConvertTo-HtmlSafe $t.value)</th></tr></thead>
                    <tbody>$pwdPolicyHtml</tbody>
                </table>
            </div>
        </section>

        <section class="card">
            <div class="card-header" data-i18n="tombstoneTitle">$(ConvertTo-HtmlSafe $t.tombstoneTitle)</div>
            <div class="table-wrap">
                <table>
                    <thead><tr><th data-i18n="metric">$(ConvertTo-HtmlSafe $t.metric)</th><th style="text-align:center" data-i18n="value">$(ConvertTo-HtmlSafe $t.value)</th></tr></thead>
                    <tbody>$($tombstoneRows -join "`n")</tbody>
                </table>
            </div>
        </section>

        <section class="card">
            <div class="card-header" data-i18n="delegationTitle">$(ConvertTo-HtmlSafe $t.delegationTitle)</div>
            <div class="table-wrap">
                <table>
                    <thead><tr><th data-i18n="objectClass">$(ConvertTo-HtmlSafe $t.objectClass)</th><th style="text-align:center" data-i18n="count">$(ConvertTo-HtmlSafe $t.count)</th></tr></thead>
                    <tbody>$($delegationRows -join "`n")</tbody>
                </table>
            </div>
        </section>

        <section class="card">
            <div class="card-header" data-i18n="gppTitle">$(ConvertTo-HtmlSafe $t.gppTitle)</div>
            <div class="table-wrap">
                <table>
                    <thead><tr><th data-i18n="metric">$(ConvertTo-HtmlSafe $t.metric)</th><th style="text-align:center" data-i18n="count">$(ConvertTo-HtmlSafe $t.count)</th></tr></thead>
                    <tbody>$gppHtml</tbody>
                </table>
            </div>
        </section>

        <section class="card full">
            <div class="card-header" data-i18n="krbtgtTitle">$(ConvertTo-HtmlSafe $t.krbtgtTitle)</div>
            <div class="table-wrap">
                <table>
                    <thead>
                        <tr>
                            <th data-i18n="distinguishedName">$(ConvertTo-HtmlSafe $t.distinguishedName)</th>
                            <th style="text-align:center" data-i18n="enabled">$(ConvertTo-HtmlSafe $t.enabled)</th>
                            <th style="text-align:center" data-i18n="kvno">$(ConvertTo-HtmlSafe $t.kvno)</th>
                            <th style="text-align:center" data-i18n="passwordLastSet">$(ConvertTo-HtmlSafe $t.passwordLastSet)</th>
                            <th style="text-align:center" data-i18n="created">$(ConvertTo-HtmlSafe $t.created)</th>
                        </tr>
                    </thead>
                    <tbody>$krbtgtHtml</tbody>
                </table>
            </div>
        </section>

        <section class="card full">
            <div class="card-header" data-i18n="privGroupsTitle">$(ConvertTo-HtmlSafe $t.privGroupsTitle)</div>
            <div class="table-wrap">
                <table>
                    <thead><tr><th data-i18n="privGroupName">$(ConvertTo-HtmlSafe $t.privGroupName)</th><th style="text-align:center" data-i18n="membersCount">$(ConvertTo-HtmlSafe $t.membersCount)</th></tr></thead>
                    <tbody>$($privGroupRows -join "`n")</tbody>
                </table>
            </div>
        </section>

        <section class="card full">
            <div class="card-header" data-i18n="executionTitle">$(ConvertTo-HtmlSafe $t.executionTitle)</div>
            <div class="table-wrap">
                <table>
                    <thead>
                        <tr>
                            <th style="text-align:center" data-i18n="startTime">$(ConvertTo-HtmlSafe $t.startTime)</th>
                            <th style="text-align:center" data-i18n="stopTime">$(ConvertTo-HtmlSafe $t.stopTime)</th>
                            <th style="text-align:center" data-i18n="days">$(ConvertTo-HtmlSafe $t.days)</th>
                            <th style="text-align:center" data-i18n="hours">$(ConvertTo-HtmlSafe $t.hours)</th>
                            <th style="text-align:center" data-i18n="minutes">$(ConvertTo-HtmlSafe $t.minutes)</th>
                            <th style="text-align:center" data-i18n="seconds">$(ConvertTo-HtmlSafe $t.seconds)</th>
                            <th style="text-align:center" data-i18n="milliseconds">$(ConvertTo-HtmlSafe $t.milliseconds)</th>
                            <th style="text-align:center" data-i18n="executedOn">$(ConvertTo-HtmlSafe $t.executedOn)</th>
                        </tr>
                    </thead>
                    <tbody>$execHtml</tbody>
                </table>
            </div>
        </section>
    </div>
</main>

<button type="button" id="backTop" data-i18n="backToTop" onclick="window.scrollTo({top:0,behavior:'smooth'})">$(ConvertTo-HtmlSafe $t.backToTop)</button>

<div class="modal-backdrop" id="detailModal" role="dialog" aria-modal="true">
    <div class="modal">
        <div class="modal-head">
            <span id="modalTitle"></span>
            <button type="button" class="btn" id="modalCloseTop">&times;</button>
        </div>
        <div class="modal-body" id="modalBody"></div>
        <div class="modal-foot">
            <button type="button" class="btn" id="modalCopy" data-i18n="copyList">$(ConvertTo-HtmlSafe $t.copyList)</button>
            <button type="button" class="btn primary" id="modalClose" data-i18n="closeModal">$(ConvertTo-HtmlSafe $t.closeModal)</button>
        </div>
    </div>
</div>

<script type="application/json" id="i18n-data">$i18nJson</script>
<script type="application/json" id="details-data">$detailsJson</script>
<script>
(function () {
    const i18n = JSON.parse(document.getElementById('i18n-data').textContent);
    const details = JSON.parse(document.getElementById('details-data').textContent);
    let currentLang = '$DefaultLanguage';
    let currentDetailId = null;

    window.setLanguage = function (lang) {
        if (!i18n[lang]) return;
        currentLang = lang;
        document.documentElement.lang = lang;
        document.title = i18n[lang].pageTitle;
        document.getElementById('btn-en').classList.toggle('active', lang === 'en');
        document.getElementById('btn-bg').classList.toggle('active', lang === 'bg');
        document.querySelectorAll('[data-i18n]').forEach(function (el) {
            const key = el.getAttribute('data-i18n');
            if (i18n[lang][key] !== undefined) {
                el.textContent = i18n[lang][key];
            }
        });
        if (currentDetailId && document.getElementById('detailModal').classList.contains('open')) {
            renderModalTitle(currentDetailId);
        }
    };

    function renderModalTitle(id) {
        const entry = details[id];
        if (!entry) return;
        const base = entry.titleKey && i18n[currentLang][entry.titleKey] ? i18n[currentLang][entry.titleKey] : '';
        const title = entry.titleLiteral ? (base ? base + ' - ' + entry.titleLiteral : entry.titleLiteral) : base;
        document.getElementById('modalTitle').textContent = title + ' (' + entry.items.length + ')';
    }

    function openDetail(id) {
        const entry = details[id];
        if (!entry) return;
        currentDetailId = id;
        renderModalTitle(id);
        document.getElementById('modalBody').textContent = entry.items.join('\n');
        document.getElementById('detailModal').classList.add('open');
    }

    function closeModal() {
        document.getElementById('detailModal').classList.remove('open');
        currentDetailId = null;
    }

    document.addEventListener('click', function (e) {
        const btn = e.target.closest('.detail-link');
        if (btn) {
            openDetail(btn.getAttribute('data-detail'));
        }
    });

    document.getElementById('modalClose').addEventListener('click', closeModal);
    document.getElementById('modalCloseTop').addEventListener('click', closeModal);
    document.getElementById('detailModal').addEventListener('click', function (e) {
        if (e.target.id === 'detailModal') closeModal();
    });
    document.addEventListener('keydown', function (e) {
        if (e.key === 'Escape') closeModal();
    });
    document.getElementById('modalCopy').addEventListener('click', function () {
        const text = document.getElementById('modalBody').textContent;
        if (navigator.clipboard && navigator.clipboard.writeText) {
            navigator.clipboard.writeText(text);
        }
        const btn = document.getElementById('modalCopy');
        btn.textContent = i18n[currentLang].copied;
        setTimeout(function () { btn.textContent = i18n[currentLang].copyList; }, 1200);
    });

    window.addEventListener('scroll', function () {
        document.getElementById('backTop').style.display = window.scrollY > 200 ? 'block' : 'none';
    });
})();
</script>
</body>
</html>
"@
}

#-------------------------------------------------------------------------------
# Main Execution (skipped when dot-sourced for unit/template testing)
#-------------------------------------------------------------------------------
if ($MyInvocation.InvocationName -eq '.') {
    return
}

# Ensure output directory exists
if (-not (Test-Path -Path $OutputDir)) {
    New-Item -Path $OutputDir -ItemType Directory -Force | Out-Null
}

# Start script execution timer
$ScrptStartTime = (Get-Date).ToString('dd-MM-yyyy HH:mm:ss')
$sw = [Diagnostics.Stopwatch]::StartNew()
$runTime = (Get-Date -Format 'dd_MM_yyyy-HH_mm_ss')
$HealthReport = Join-Path $OutputDir ("Reports{0}.htm" -f $runTime)
$script:LogFile = Join-Path $OutputDir ("Log{0}.log" -f $runTime)

Write-Log -Message (Get-LocalizedText -Key 'StartingAssessment')

# Validate and load Config.ini
if (-not (Test-Path -Path $ConfigPath)) {
    Write-Log -Message (Get-LocalizedText -Key 'ConfigNotFound' -ArgsList @($ConfigPath)) -Severity Error
    return
}
$params = Get-IniContent -FilePath $ConfigPath

# Import ActiveDirectory module
try {
    Import-Module ActiveDirectory -ErrorAction Stop
} catch {
    Write-Log -Message (Get-LocalizedText -Key 'ADModuleLoadFailed') -Severity Error
    return
}

# Read configuration values
$SendEmail    = if ($params.SMTPSettings.SendEmail)    { $params.SMTPSettings.SendEmail.Trim() }    else { 'No' }
$emailFrom    = if ($params.SMTPSettings.EmailFrom)    { $params.SMTPSettings.EmailFrom.Trim() }    else { '' }
$emailTo      = if ($params.SMTPSettings.EmailTo)      { $params.SMTPSettings.EmailTo.Trim() }      else { '' }
$smtpServer   = if ($params.SMTPSettings.SmtpServer)   { $params.SMTPSettings.SmtpServer.Trim() }   else { '' }
$emailSubject = if ($params.SMTPSettings.EmailSubject) { $params.SMTPSettings.EmailSubject.Trim() } else { 'ADSecurityCheckReport' }
$smtpPort     = 587
if ($params.SMTPSettings.SmtpPort -and ($params.SMTPSettings.SmtpPort -as [int])) {
    $smtpPort = [int]$params.SMTPSettings.SmtpPort
}

$DCtoConnect     = if ($params.Config.ConnectorDC)     { $params.Config.ConnectorDC.Trim() }        else { '' }
$UserLogonAge    = if ($params.Config.UserLogonAge)    { [int]$params.Config.UserLogonAge }         else { 180 }
$UserPasswordAge = if ($params.Config.UserPasswordAge) { [int]$params.Config.UserPasswordAge }      else { 180 }

#-------------------------------------------------------------------------------
# Domain Discovery & Info
#-------------------------------------------------------------------------------
try {
    $Domain = [System.DirectoryServices.ActiveDirectory.Domain]::GetCurrentDomain()
} catch {
    Write-Log -Message (Get-LocalizedText -Key 'DomainConnectFailed') -Severity Error
    return
}

$DCList = @($Domain.DomainControllers | ForEach-Object { $_.Name })
if ($DCList.Count -eq 0) {
    Write-Log -Message (Get-LocalizedText -Key 'NoDCFound') -Severity Error
    return
}

if ([string]::IsNullOrWhiteSpace($DCtoConnect)) {
    $DCtoConnect = $DCList[0]
}

Write-Log -Message (Get-LocalizedText -Key 'DCsDiscovered')
foreach ($dc in $DCList) {
    Write-Log -Message "  $dc"
}

Write-Log -Message (Get-LocalizedText -Key 'CheckingDomainInfo')
$forestinfo = Get-ADForest -Server $DCtoConnect
$domaininfo = Get-ADDomain -Server $DCtoConnect

$domainInfoData = @{
    ForestName           = $forestinfo.Name.ToUpper()
    DomainName           = $domaininfo.Name.ToUpper()
    ForestMode           = [string]$forestinfo.ForestMode
    DomainMode           = [string]$domaininfo.DomainMode
    SchemaMaster         = [string]$forestinfo.SchemaMaster
    DomainNamingMaster   = [string]$forestinfo.DomainNamingMaster
    PDCEmulator          = [string]$domaininfo.PDCEmulator
    RIDMaster            = [string]$domaininfo.RIDMaster
    InfrastructureMaster = [string]$domaininfo.InfrastructureMaster
}

#-------------------------------------------------------------------------------
# Domain Users Validation
#-------------------------------------------------------------------------------
Write-Log -Message (Get-LocalizedText -Key 'CheckingDomainUsers')
$LastLoggedOnDate  = (Get-Date).AddDays(-$UserLogonAge)
$PasswordStaleDate = (Get-Date).AddDays(-$UserPasswordAge)

$ADLimitedProperties = @(
    'Name', 'Enabled', 'SamAccountName', 'DisplayName', 'LastLogonDate',
    'PasswordLastSet', 'PasswordNeverExpires', 'PasswordNotRequired',
    'PasswordExpired', 'SmartcardLogonRequired', 'AccountExpirationDate',
    'AdminCount', 'Created', 'Modified', 'LastBadPasswordAttempt',
    'badpwdcount', 'mail', 'CanonicalName', 'DistinguishedName',
    'ServicePrincipalName', 'SIDHistory', 'PrimaryGroupID',
    'UserAccountControl', 'DoesNotRequirePreAuth'
)

$DomainUsers = @(Get-ADUser -Filter * -Properties $ADLimitedProperties -Server $DCtoConnect)
$DomainEnabledUsers  = @($DomainUsers | Where-Object { $_.Enabled -eq $true })
$DomainDisabledUsers = @($DomainUsers | Where-Object { $_.Enabled -eq $false })
$DomainEnabledInactiveUsers = @($DomainEnabledUsers | Where-Object {
    ($null -eq $_.LastLogonDate -or $_.LastLogonDate -le $LastLoggedOnDate) -and
    ($null -eq $_.PasswordLastSet -or $_.PasswordLastSet -le $PasswordStaleDate)
})

$DomainUsersWithReversibleEncryption = @($DomainUsers | Where-Object { $_.UserAccountControl -band 0x0080 })
$DomainUserPasswordNotRequired       = @($DomainUsers | Where-Object { $_.PasswordNotRequired -eq $true })
$DomainUserPasswordNeverExpires      = @($DomainUsers | Where-Object { $_.PasswordNeverExpires -eq $true })
$DomainKerberosDESUsers              = @($DomainUsers | Where-Object { $_.UserAccountControl -band 0x200000 })
$DomainUserDoesNotRequirePreAuth     = @($DomainUsers | Where-Object { $_.DoesNotRequirePreAuth -eq $true })
$DomainUsersWithSIDHistory           = @($DomainUsers | Where-Object { $_.SIDHistory -and @($_.SIDHistory).Count -gt 0 })

$userChecks = @(
    @{ Key = 'totalUsers';          Count = $DomainUsers.Count;                         Status = '';                                                                        Items = @() }
    @{ Key = 'enabledUsers';        Count = $DomainEnabledUsers.Count;                  Status = '';                                                                        Items = @() }
    @{ Key = 'disabledUsers';       Count = $DomainDisabledUsers.Count;                 Status = '';                                                                        Items = @() }
    @{ Key = 'inactiveUsers';       Count = $DomainEnabledInactiveUsers.Count;          Status = if ($DomainEnabledInactiveUsers.Count -gt 0) { 'warn' } else { 'passed' }; Items = @($DomainEnabledInactiveUsers | ForEach-Object { $_.SamAccountName }) }
    @{ Key = 'pwdNeverExpires';     Count = $DomainUserPasswordNeverExpires.Count;      Status = if ($DomainUserPasswordNeverExpires.Count -gt 0) { 'warn' } else { 'passed' }; Items = @($DomainUserPasswordNeverExpires | ForEach-Object { $_.SamAccountName }) }
    @{ Key = 'sidHistoryUsers';     Count = $DomainUsersWithSIDHistory.Count;           Status = if ($DomainUsersWithSIDHistory.Count -gt 0) { 'warn' } else { 'passed' };  Items = @($DomainUsersWithSIDHistory | ForEach-Object { $_.SamAccountName }) }
    @{ Key = 'reversibleEncUsers';  Count = $DomainUsersWithReversibleEncryption.Count; Status = if ($DomainUsersWithReversibleEncryption.Count -gt 0) { 'failed' } else { 'passed' }; Items = @($DomainUsersWithReversibleEncryption | ForEach-Object { $_.SamAccountName }) }
    @{ Key = 'pwdNotRequiredUsers'; Count = $DomainUserPasswordNotRequired.Count;       Status = if ($DomainUserPasswordNotRequired.Count -gt 0) { 'failed' } else { 'passed' }; Items = @($DomainUserPasswordNotRequired | ForEach-Object { $_.SamAccountName }) }
    @{ Key = 'kerberosDesUsers';    Count = $DomainKerberosDESUsers.Count;              Status = if ($DomainKerberosDESUsers.Count -gt 0) { 'failed' } else { 'passed' };   Items = @($DomainKerberosDESUsers | ForEach-Object { $_.SamAccountName }) }
    @{ Key = 'asrepRoastUsers';     Count = $DomainUserDoesNotRequirePreAuth.Count;     Status = if ($DomainUserDoesNotRequirePreAuth.Count -gt 0) { 'failed' } else { 'passed' }; Items = @($DomainUserDoesNotRequirePreAuth | ForEach-Object { $_.SamAccountName }) }
)

#-------------------------------------------------------------------------------
# Domain Password Policy
#-------------------------------------------------------------------------------
Write-Log -Message (Get-LocalizedText -Key 'CheckingPasswordPolicy')
$DomainPasswordPolicy = Get-ADDefaultDomainPasswordPolicy -Server $DCtoConnect
$policyProps = @(
    'ComplexityEnabled', 'DistinguishedName', 'LockoutDuration',
    'LockoutObservationWindow', 'LockoutThreshold', 'MaxPasswordAge',
    'MinPasswordAge', 'MinPasswordLength', 'PasswordHistoryCount',
    'ReversibleEncryptionEnabled'
)

$passwordPolicyChecks = foreach ($item in $policyProps) {
    $val = $DomainPasswordPolicy.$item
    $flag = 'passed'
    switch ($item) {
        'DistinguishedName'           { $flag = '' }
        'ComplexityEnabled'           { if ($val -ne $true) { $flag = 'failed' } }
        'LockoutDuration'             { if ($val -is [TimeSpan] -and $val.TotalMinutes -gt 0 -and $val.TotalMinutes -lt 15) { $flag = 'failed' } }
        'LockoutObservationWindow'    { if ($val -is [TimeSpan] -and $val.TotalMinutes -lt 15) { $flag = 'failed' } }
        'LockoutThreshold'            { if ($val -eq 0 -or $val -gt 10) { $flag = 'failed' } }
        'MaxPasswordAge'              { if ($val -is [TimeSpan] -and ($val.TotalDays -gt 60 -or $val.TotalDays -le 0)) { $flag = 'failed' } }
        'MinPasswordAge'              { if ($val -is [TimeSpan] -and $val.TotalDays -lt 1) { $flag = 'failed' } }
        'MinPasswordLength'           { if ([int]$val -lt 14) { $flag = 'failed' } }
        'PasswordHistoryCount'        { if ([int]$val -lt 24) { $flag = 'failed' } }
        'ReversibleEncryptionEnabled' { if ($val -eq $true) { $flag = 'failed' } }
    }
    @{ Name = $item; Value = [string]$val; Status = $flag }
}

#-------------------------------------------------------------------------------
# Tombstone and Backup Information
#-------------------------------------------------------------------------------
Write-Log -Message (Get-LocalizedText -Key 'CheckingTombstoneBackup')
$ADRootDSE = Get-ADRootDSE -Server $DCtoConnect
$ADConfigurationNamingContext = $ADRootDSE.configurationNamingContext
$TombstoneObjectInfo = Get-ADObject -Identity "CN=Directory Service,CN=Windows NT,CN=Services,$ADConfigurationNamingContext" `
    -Partition $ADConfigurationNamingContext -Server $DCtoConnect -Properties tombstoneLifetime

[int]$TombstoneLifetime = 0
if ($TombstoneObjectInfo.tombstoneLifetime) {
    $TombstoneLifetime = [int]$TombstoneObjectInfo.tombstoneLifetime
}
if ($TombstoneLifetime -eq 0) {
    $TombstoneLifetime = 60
}

[string[]]$Partitions = @($ADRootDSE.namingContexts)
$contextType = [System.DirectoryServices.ActiveDirectory.DirectoryContextType]::Domain
$context = New-Object System.DirectoryServices.ActiveDirectory.DirectoryContext($contextType, $domaininfo.DNSRoot)
$domainController = [System.DirectoryServices.ActiveDirectory.DomainController]::FindOne($context)

$partitionBackups = foreach ($partition in $Partitions) {
    try {
        $metadata = $domainController.GetReplicationMetadata($partition)
        $dsaSignature = $metadata.Item('dsaSignature')
        $backupDate = $dsaSignature.LastOriginatingChangeTime
        Write-Log -Message (Get-LocalizedText -Key 'PartitionBackedUp' -ArgsList @($partition, $backupDate.DateTime))
        @{ Partition = $partition; LastBackup = $backupDate.ToString('yyyy-MM-dd') }
    } catch {
        Write-Log -Message (Get-LocalizedText -Key 'PartitionBackupFailed' -ArgsList @($partition, $_.Exception.Message)) -Severity Warning
        @{ Partition = $partition; LastBackup = $HtmlI18n[$Language].naValue }
    }
}

#-------------------------------------------------------------------------------
# Kerberos Delegation (Unconstrained)
#-------------------------------------------------------------------------------
Write-Log -Message (Get-LocalizedText -Key 'CheckingDelegation')
$KerberosDelegationObjects = @(Get-ADObject -Filter {
    (UserAccountControl -band 0x0080000) -and (PrimaryGroupID -ne 516) -and (PrimaryGroupID -ne 521)
} -Server $DCtoConnect -Properties Name, ObjectClass, PrimaryGroupID, UserAccountControl, ServicePrincipalName)

$delegationGroups = @()
if ($KerberosDelegationObjects.Count -gt 0) {
    $grouped = $KerberosDelegationObjects | Group-Object -Property ObjectClass
    $delegationGroups = @($grouped | ForEach-Object {
        @{
            ObjectClass = $_.Name
            Count       = $_.Count
            Items       = @($_.Group | ForEach-Object { $_.Name })
        }
    })
}

#-------------------------------------------------------------------------------
# Scan SYSVOL for Group Policy Preference Passwords (cPassword)
#-------------------------------------------------------------------------------
Write-Log -Message (Get-LocalizedText -Key 'CheckingSysvolGpp')
$domainDnsName = $domaininfo.DNSRoot
$DomainSYSVOLShareScan = "\\$domainDnsName\SYSVOL\$domainDnsName\Policies\"
$gppFiles = New-Object System.Collections.Generic.List[string]

try {
    Get-ChildItem -Path $DomainSYSVOLShareScan -Filter '*.xml' -Recurse -ErrorAction Stop | ForEach-Object {
        if (Select-String -Path $_.FullName -Pattern 'cpassword' -Quiet -ErrorAction SilentlyContinue) {
            $gppFiles.Add($_.FullName)
        }
    }
} catch {
    Write-Log -Message (Get-LocalizedText -Key 'SysvolScanFailed' -ArgsList @($DomainSYSVOLShareScan, $_.Exception.Message)) -Severity Warning
}

#-------------------------------------------------------------------------------
# KRBTGT Account Info
#-------------------------------------------------------------------------------
Write-Log -Message (Get-LocalizedText -Key 'CheckingKrbtgt')
$DomainKRBTGTAccount = Get-ADUser -Identity 'krbtgt' -Server $DCtoConnect -Properties 'msds-keyversionnumber', Created, PasswordLastSet
$krbtgtDays = if ($DomainKRBTGTAccount.PasswordLastSet) {
    (New-TimeSpan -Start $DomainKRBTGTAccount.PasswordLastSet -End (Get-Date)).Days
} else {
    9999
}
$krbtgtStatus = if ($krbtgtDays -gt 180) { 'failed' } else { 'passed' }

$krbtgtData = @{
    DistinguishedName = [string]$DomainKRBTGTAccount.DistinguishedName
    Enabled           = [string]$DomainKRBTGTAccount.Enabled
    KeyVersionNumber  = [string]$DomainKRBTGTAccount.'msds-keyversionnumber'
    PasswordLastSet   = if ($DomainKRBTGTAccount.PasswordLastSet) { $DomainKRBTGTAccount.PasswordLastSet.ToString('yyyy-MM-dd HH:mm:ss') } else { '' }
    Created           = if ($DomainKRBTGTAccount.Created) { $DomainKRBTGTAccount.Created.ToString('yyyy-MM-dd HH:mm:ss') } else { '' }
    Status            = $krbtgtStatus
}

#-------------------------------------------------------------------------------
# Privileged AD Group Report
#-------------------------------------------------------------------------------
Write-Log -Message (Get-LocalizedText -Key 'CheckingPrivGroups')
$ADPrivGroupArray = @(
    'Administrators',
    'Domain Admins',
    'Enterprise Admins',
    'Schema Admins',
    'Account Operators',
    'Server Operators',
    'Group Policy Creator Owners',
    'DNSAdmins',
    'Enterprise Key Admins',
    'Exchange Domain Servers',
    'Exchange Enterprise Servers',
    'Exchange Admins',
    'Organization Management',
    'Exchange Windows Permissions'
)

$privilegedGroupsData = foreach ($groupName in $ADPrivGroupArray) {
    try {
        $members = @(Get-ADGroupMember -Identity $groupName -Recursive -Server $DCtoConnect -ErrorAction Stop |
            Select-Object SamAccountName, DistinguishedName)
        $memberLines = @($members | ForEach-Object { "{0} ({1})" -f $_.SamAccountName, $_.DistinguishedName })
        @{
            Name     = $groupName
            Count    = $members.Count
            Members  = $memberLines
            NotFound = $false
        }
    } catch {
        @{
            Name     = $groupName
            Count    = 0
            Members  = @()
            NotFound = $true
        }
    }
}

#-------------------------------------------------------------------------------
# Execution Timing & HTML Generation
#-------------------------------------------------------------------------------
$sw.Stop()
$ScriptStopTime = (Get-Date).ToString('dd-MM-yyyy HH:mm:ss')

$reportData = @{
    GeneratedUtc      = (Get-Date).ToUniversalTime().ToString('yyyy-MM-dd HH:mm:ss') + ' UTC'
    DomainInfo        = $domainInfoData
    UserChecks        = $userChecks
    PasswordPolicy    = @($passwordPolicyChecks)
    TombstoneLifetime = $TombstoneLifetime
    PartitionBackups  = @($partitionBackups)
    DelegationGroups  = $delegationGroups
    GppCount          = $gppFiles.Count
    GppFiles          = @($gppFiles)
    Krbtgt            = $krbtgtData
    PrivilegedGroups  = @($privilegedGroupsData)
    Execution         = @{
        StartTime    = $ScrptStartTime
        StopTime     = $ScriptStopTime
        Days         = $sw.Elapsed.Days
        Hours        = $sw.Elapsed.Hours
        Minutes      = $sw.Elapsed.Minutes
        Seconds      = $sw.Elapsed.Seconds
        Milliseconds = $sw.Elapsed.Milliseconds
        HostName     = $env:COMPUTERNAME
    }
}

$htmlReport = New-ADSecurityHtmlReport -ReportData $reportData -DefaultLanguage $Language
Set-Content -Path $HealthReport -Value $htmlReport -Encoding UTF8
Write-Log -Message (Get-LocalizedText -Key 'ReportSaved' -ArgsList @($HealthReport))

#-------------------------------------------------------------------------------
# Optional Email Delivery
#-------------------------------------------------------------------------------
if ($SendEmail -eq 'Yes') {
    if (Test-Path -Path $HealthReport) {
        try {
            $mailParams = @{
                Priority    = 'High'
                Attachments = $HealthReport
                To          = $emailTo
                From        = $emailFrom
                SmtpServer  = $smtpServer
                Body        = (Get-LocalizedText -Key 'EmailBodySuccess')
                Subject     = $emailSubject
                UseSsl      = $true
                Port        = $smtpPort
                ErrorAction = 'Stop'
            }
            if ($Credential) {
                $mailParams['Credential'] = $Credential
            }
            Send-MailMessage @mailParams
            Write-Log -Message (Get-LocalizedText -Key 'EmailSent' -ArgsList @($emailTo))
        } catch {
            Write-Log -Message (Get-LocalizedText -Key 'EmailSendError' -ArgsList @($_.Exception.Message)) -Severity Error
        }
    } else {
        try {
            $errMailParams = @{
                Priority    = 'High'
                To          = $emailTo
                From        = $emailFrom
                SmtpServer  = $smtpServer
                Body        = (Get-LocalizedText -Key 'EmailBodyMissing')
                Subject     = $emailSubject
                Port        = $smtpPort
                ErrorAction = 'Stop'
            }
            if ($Credential) {
                $errMailParams['Credential'] = $Credential
            }
            Send-MailMessage @errMailParams
        } catch {
            Write-Log -Message (Get-LocalizedText -Key 'ErrorEmailSendFailed' -ArgsList @($_.Exception.Message)) -Severity Error
        }
    }
} else {
    Write-Log -Message (Get-LocalizedText -Key 'EmailSkipped')
}
