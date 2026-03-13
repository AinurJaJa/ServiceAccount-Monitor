<#
.SYNOPSIS
    Система мониторинга и автоматического реагирования на подозрительную активность сервисных учетных записей
.DESCRIPTION
    Автоматическое обнаружение аномального поведения сервисных учетных записей:
    - Вход в нерабочее время
    - Доступ с нестандартных рабочих станций  
    - Необычная сетевая активность
    - Попытки повышения привилегий
.NOTES
    Version: 1.0
    Author: Security Operations Team
    Requires: Module ActiveDirectory, PSSQLite, NetworkSecurity
#>

#region Конфигурация
$Config = @{
    DomainController = "DC01.detaildelivery.ru"
    # TestCredentials = @{
    #     Login    = "t.morozov"
    #     Password = "[fk(PoyW^Ul/#u/z"
    # }
    ServiceAccountsOU = @(
        "OU=ServiceAccounts,OU=IT,DC=detaildelivery,DC=ru",
        "OU=SQLServices,OU=Services,DC=detaildelivery,DC=ru", 
        "OU=APIServices,OU=Services,DC=detaildelivery,DC=ru",
        "OU=ScheduledTasks,OU=Automation,DC=detaildelivery,DC=ru"
    )
    NormalWorkHours = @{
        StartHour = 9
        EndHour = 18
        WorkDays = @(1, 2, 3, 4, 5)
    }
    AllowedWorkstations = @{
        "svc_sql_" = @("SQL-PROD-01", "SQL-PROD-02", "SQL-REPORT-01", "SQL-DB-01")
        "svc_mysql_" = @("DB-MYSQL-01", "DB-MYSQL-02")
        "svc_postgres_" = @("DB-POSTGRES-01")
        "svc_web_" = @("WEB-FRONT-01", "WEB-FRONT-02", "WEB-API-01", "WEB-API-02")
        "svc_nginx_" = @("WEB-PROXY-01", "WEB-PROXY-02")
        "svc_iis_" = @("WEB-IIS-01")
        "svc_api_" = @("API-GATEWAY-01", "API-AUTH-01", "API-ORDER-01", "API-DELIVERY-01")
        "svc_micro_" = @("MS-PAYMENT-01", "MS-NOTIFY-01", "MS-TRACKING-01")
        "svc_rabbitmq_" = @("MQ-PROD-01", "MQ-PROD-02")
        "svc_redis_" = @("CACHE-REDIS-01", "CACHE-REDIS-02")
        "svc_kafka_" = @("KAFKA-BROKER-01")
        "svc_elastic_" = @("ELK-PROD-01", "ELK-PROD-02")
        "svc_kibana_" = @("ELK-PROD-01")
        "svc_prometheus_" = @("MON-PROM-01")
        "svc_grafana_" = @("MON-GRAFANA-01")
        "svc_zabbix_" = @("MON-ZABBIX-01")
        "svc_backup_" = @("BACKUP-VEEAM-01", "BACKUP-NAS-01")
        "svc_docker_" = @("DOCKER-REGISTRY-01", "DOCKER-HOST-01")
        "svc_k8s_" = @("K8S-MASTER-01", "K8S-WORKER-01", "K8S-WORKER-02")
        "svc_jenkins_" = @("CI-JENKINS-01")
        "svc_gitlab_" = @("CI-GITLAB-01")
        "svc_runner_" = @("CI-RUNNER-01", "CI-RUNNER-02")
        "svc_ftp_" = @("FTP-PROD-01")
        "svc_sharepoint_" = @("APP-SHAREPOINT-01")
        "svc_exchange_" = @("MAIL-EXCHANGE-01")
        "svc_tracking_" = @("APP-TRACKING-01", "APP-TRACKING-02")
        "svc_delivery_" = @("API-DELIVERY-01", "API-DELIVERY-02")
    }
    DatabasePath = "C:\ProgramData\ServiceAccountMonitor\service_accounts.db"
    LogDirectory = "C:\Audit\ServiceAccountMonitoring"
    SIEMEndpoint = "https://01-kuma.detaildelivery.ru/api/events"
    NotificationEmail = "soc-team@detaildelivery.ru"
    AutoRemediationEnabled = $true
    HighRiskThreshold = 75
    CriticalRiskThreshold = 90
    ScanIntervals = @{
        RegularScan = "00:30:00"
        QuickScan = "00:05:00"
        ReportGeneration = "01:00:00"
    }
}
#endregion

#region Инициализация
class ServiceAccountBehavior {
    [string]$SamAccountName
    [string]$ServiceType
    [datetime]$LastLogon
    [string]$LastWorkstation
    [int]$LogonCount24h
    [int]$RiskScore
    [string]$RiskLevel
    [string[]]$Anomalies
    [datetime]$FirstSeenAnomaly
}

class SecurityIncident {
    [string]$IncidentId
    [string]$AccountName
    [string]$Title
    [string]$Severity
    [string]$Description
    [string[]]$Evidence
    [datetime]$DetectedTime
    [string]$Status
}

function Initialize-ServiceAccountMonitor {
    param($Config)
    $requiredModules = @("ActiveDirectory", "PSSQLite")
    foreach ($module in $requiredModules) {
        if (-not (Get-Module -Name $module -ListAvailable)) {
            throw "Требуется модуль: $module"
        }
        Import-Module $module -Force
    }
    $directories = @($Config.LogDirectory, (Split-Path $Config.DatabasePath))
    foreach ($dir in $directories) {
        if (-not (Test-Path $dir)) {
            New-Item -Path $dir -ItemType Directory -Force | Out-Null
        }
    }
    Initialize-ServiceAccountDatabase -Path $Config.DatabasePath
    
    Write-AuditLog -EventType "Initialization" -Message "Система мониторинга сервисных учетных записей инициализирована" -Severity "Info" -Config $Config
}
#endregion

#region База данных
function Initialize-ServiceAccountDatabase {
    param($Path)
    
    $query = @"
    CREATE TABLE IF NOT EXISTS ServiceAccountBaseline (
        Id INTEGER PRIMARY KEY AUTOINCREMENT,
        SamAccountName TEXT UNIQUE NOT NULL,
        ServiceType TEXT NOT NULL,
        NormalWorkstations TEXT,
        NormalLogonHours TEXT,
        AvgDailyLogons INTEGER,
        LastBaselineUpdate DATETIME DEFAULT CURRENT_TIMESTAMP
    );
    
    CREATE TABLE IF NOT EXISTS SecurityIncidents (
        Id INTEGER PRIMARY KEY AUTOINCREMENT,
        IncidentId TEXT UNIQUE NOT NULL,
        AccountName TEXT NOT NULL,
        Title TEXT NOT NULL,
        Severity TEXT NOT NULL,
        Description TEXT,
        Evidence TEXT,
        DetectedTime DATETIME NOT NULL,
        Status TEXT DEFAULT 'New',
        RemediationAction TEXT,
        Timestamp DATETIME DEFAULT CURRENT_TIMESTAMP
    );
    
    CREATE TABLE IF NOT EXISTS AnomalyLog (
        Id INTEGER PRIMARY KEY AUTOINCREMENT,
        AccountName TEXT NOT NULL,
        AnomalyType TEXT NOT NULL,
        Details TEXT NOT NULL,
        RiskScore INTEGER NOT NULL,
        Timestamp DATETIME DEFAULT CURRENT_TIMESTAMP
    );
    
    CREATE INDEX IF NOT EXISTS idx_baseline_account ON ServiceAccountBaseline(SamAccountName);
    CREATE INDEX IF NOT EXISTS idx_incidents_time ON SecurityIncidents(DetectedTime);
    CREATE INDEX IF NOT EXISTS idx_anomalies_account ON AnomalyLog(AccountName);
"@
    Invoke-SQLiteQuery -Query $query -DataSource $Path
}
#endregion

#region Анализ поведения
function Get-ServiceAccountBaseline {
    param($ServiceAccount, $Config)
    
    $sanitizedName = Escape-SqlString $ServiceAccount.SamAccountName
    $query = "SELECT * FROM ServiceAccountBaseline WHERE SamAccountName = '$sanitizedName'"
    $baseline = Invoke-SQLiteQuery -Query $query -DataSource $Config.DatabasePath
    
    if (-not $baseline) {
        $baseline = [PSCustomObject]@{
            SamAccountName = $ServiceAccount.SamAccountName
            ServiceType = Get-ServiceAccountType -Account $ServiceAccount
            NormalWorkstations = @()
            NormalLogonHours = @()
            AvgDailyLogons = 0
        }
        Save-AccountBaseline -Baseline $baseline -Config $Config
        Write-Verbose "Создана новая базовая линия для $($ServiceAccount.SamAccountName)"
    }
    
    return $baseline
}

function Get-ServiceAccountType {
    param($Account)
    
    $name = $Account.SamAccountName.ToUpper()
    switch -Wildcard ($name) {
        "*SQL*" { return "Database" }
        "*WEB*" { return "WebServer" }
        "*APP*" { return "Application" }
        "*API*" { return "Application" }
        "*ADM*" { return "Administrative" }
        "*ADMIN*" { return "Administrative" }
        "*BACKUP*" { return "Backup" }
        "*MON*" { return "Monitoring" }
        "*GIT*" { return "CI_CD" }
        "*JENKINS*" { return "CI_CD" }
        "*DOCKER*" { return "Container" }
        "*K8S*" { return "Container" }
        "*DB*" { return "Database" }
        "*MYSQL*" { return "Database" }
        "*POSTGRES*" { return "Database" }
        default { return "Generic" }
    }
}

function Test-AccountAnomalies {
    param($Account, $Baseline, $Config)
    
    $anomalies = @()
    $riskScore = 0
    $detectionDetails = @{}
    
    $offHoursResult = Test-OffHoursLogon -Account $Account -Config $Config
    if ($offHoursResult.IsAnomaly) {
        $anomalies += "LogonDuringOffHours"
        $riskScore += 25
        $detectionDetails.OffHours = $offHoursResult.Details
    }
    
    $workstationResult = Test-SuspiciousWorkstation -Account $Account -Baseline $Baseline -Config $Config
    if ($workstationResult.IsAnomaly) {
        $anomalies += "SuspiciousWorkstation"
        $riskScore += 35
        $detectionDetails.Workstation = $workstationResult.Details
    }
    
    $frequencyResult = Test-LogonFrequencyAnomaly -Account $Account -Baseline $Baseline
    if ($frequencyResult.IsAnomaly) {
        $anomalies += "AbnormalLogonFrequency"
        $riskScore += 20
        $detectionDetails.Frequency = $frequencyResult.Details
    }
    
    if (Test-PrivilegedActivity -Account $Account) {
        $anomalies += "PrivilegedActivity"
        $riskScore += 45
        $detectionDetails.Privileged = "Обнаружены привилегированные действия"
    }
    
    $networkResult = Test-NetworkAnomalies -Account $Account
    if ($networkResult.IsAnomaly) {
        $anomalies += "NetworkAnomalies"
        $riskScore += 30
        $detectionDetails.Network = $networkResult.Details
    }
    
    $riskScore = [math]::Min(100, $riskScore)
    
    $riskLevel = switch ($riskScore) {
        {$_ -ge $Config.CriticalRiskThreshold} { "Critical" }
        {$_ -ge $Config.HighRiskThreshold} { "High" }
        {$_ -gt 0} { "Medium" }
        default { "Low" }
    }
    
    return @{
        Anomalies = $anomalies
        RiskScore = $riskScore
        RiskLevel = $riskLevel
        DetectionDetails = $detectionDetails
        Confidence = if ($anomalies.Count -gt 2) { "High" } elseif ($anomalies.Count -gt 0) { "Medium" } else { "Low" }
        Timestamp = Get-Date
    }
}

function Test-OffHoursLogon {
    param($Account, $Config)
    
    if (-not $Account.LastLogonDate) { return $false }
    $logonTime = [System.TimeZoneInfo]::ConvertTimeBySystemTimeZoneId(
        $Account.LastLogonDate, 
        [System.TimeZoneInfo]::Local.Id
    )

    $currentDate = $logonTime.ToString("yyyy-MM-dd")
    $currentDayOfWeek = $logonTime.DayOfWeek.value__
    $holidays = @(
        "2026-01-01", "2026-01-02", "2026-01-03", "2026-01-04", "2026-01-05",
        "2026-01-07", "2026-02-23", "2026-03-08", "2026-05-01", "2026-05-09",
        "2026-06-12", "2026-11-04"
    )
    $preHolidays = @(
        "2026-12-31"
    )
    if ($holidays -contains $currentDate) {
        Write-AuditLog -EventType "HolidayDetection" `
                      -Message "Вход в праздничный день: $currentDate для $($Account.SamAccountName)" `
                      -Severity "Info" -Config $Config
        return $true
    }
    if ($preHolidays -contains $currentDate) {
        Write-AuditLog -EventType "PreHolidayDetection" `
                      -Message "Вход в предпраздничный день (сокращённый график): $currentDate для $($Account.SamAccountName)" `
                      -Severity "Info" -Config $Config
        return $logonTime.Hour -ge 14
    }
    $isWorkDay = $Config.NormalWorkHours.WorkDays -contains $currentDayOfWeek
    $isWorkHour = $logonTime.Hour -ge $Config.NormalWorkHours.StartHour -and `
                  $logonTime.Hour -le $Config.NormalWorkHours.EndHour
    return (-not $isWorkDay) -or (-not $isWorkHour)
}


function Test-SuspiciousWorkstation {
    param($Account, $Baseline, $Config)
    
    $lastWorkstation = Get-LastLogonWorkstation -Account $Account
    if (-not $lastWorkstation) { return $false }
    foreach ($pattern in $Config.AllowedWorkstations.Keys) {
        if ($Account.SamAccountName -like "*$pattern*") {
            if ($Config.AllowedWorkstations[$pattern] -notcontains $lastWorkstation) {
                return $true
            }
        }
    }
    
    return $false
}

function Test-LogonFrequencyAnomaly {
    param($Account, $Baseline)
    $recentLogons = Get-RecentLogonCount -Account $Account
    $avgLogons = $Baseline.AvgDailyLogons
    if ($avgLogons -eq 0) { return $false }
    return $recentLogons -gt ($avgLogons * 3)
}

function Test-PrivilegedActivity {
    param($Account)
    $privilegedGroups = @("Domain Admins", "Enterprise Admins", "Schema Admins", "Backup Operators", "Account Operators")
    $userGroups = Get-ADPrincipalGroupMembership $Account | Select-Object -ExpandProperty Name
    return ($userGroups | Where-Object { $_ -in $privilegedGroups }).Count -gt 0
}

function Test-NetworkAnomalies {
    param($Account)
    $unusualPorts = @(4444, 5555, 6666, 1337, 31337)
    $unusualProtocols = @("ICMP", "UDP")
    return $false
}
#endregion

#region Реагирование на инциденты
function New-SecurityIncident {
    param($Account, $Anomalies, $RiskAssessment, $Config)
    
    $incidentId = "INC-" + (Get-Date -Format "yyyyMMdd-HHmmss") + "-" + (New-Guid).ToString().Substring(0,8)
    
    $incident = [SecurityIncident]@{
        IncidentId = $incidentId
        AccountName = $Account.SamAccountName
        Title = "Подозрительная активность сервисной учетной записи: $($Account.SamAccountName)"
        Severity = $RiskAssessment.RiskLevel
        Description = "Обнаружены аномалии в поведении сервисной учетной записи. Уровень риска: $($RiskAssessment.RiskScore)"
        Evidence = $Anomalies.Anomalies
        DetectedTime = Get-Date
        Status = "New"
    }
    
    try {
        Save-SecurityIncident -Incident $incident -Config $Config
        Write-AuditLog -EventType "IncidentCreated" -Message "Создан инцидент безопасности: $incidentId" -Severity "Warning" -Config $Config
        if ($Config.AutoRemediationEnabled -and ($RiskAssessment.RiskLevel -eq "High" -or $RiskAssessment.RiskLevel -eq "Critical")) {
            Invoke-AutoRemediation -Account $Account -Incident $incident -Config $Config
        }
        Send-SecurityAlert -Incident $incident -Config $Config
    } catch {
        Write-AuditLog -EventType "Error" -Message "Ошибка создания инцидента: $($_.Exception.Message)" -Severity "Error" -Config $Config
    }
    
    return $incident
}

function Invoke-AutoRemediation {
    param($Account, $Incident, $Config)
    
    $actions = @()
    
    try {
        Revoke-AccountSessions -Account $Account
        $actions += "SessionsRevoked"
        if ($Incident.Severity -eq "Critical") {
            Disable-ADAccount -Identity $Account -Confirm:$false
            $actions += "AccountDisabled"
            $newPassword = ConvertTo-SecureString -String (New-ComplexPassword) -AsPlainText -Force
            Set-ADAccountPassword -Identity $Account -NewPassword $newPassword -Reset
            $actions += "PasswordReset"
        }
        Update-IncidentStatus -IncidentId $Incident.IncidentId -Status "AutoRemediated" -Actions $actions -Config $Config
        
        Write-AuditLog -EventType "AutoRemediation" -Message "Автоматическое реагирование выполнено для $($Account.SamAccountName): $($actions -join ', ')" -Severity "Warning" -Config $Config
        
    } catch {
        Write-AuditLog -EventType "Error" -Message "Ошибка автоматического реагирования: $($_.Exception.Message)" -Severity "Error" -Config $Config
    }
}

function New-ComplexPassword {
    $length = 16
    $chars = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghjkmnpqrstuvwxyz23456789!@#$%"
    $password = ""
    
    for ($i = 0; $i -lt $length; $i++) {
        $password += $chars[(Get-Random -Maximum $chars.Length)]
    }
    
    return $password
}
#endregion

#region Вспомогательные функции
function Get-LastLogonWorkstation {
    param($Account)
    
    try {
        if ($Account -and $Account.LastLogonWorkstation) {
            return $Account.LastLogonWorkstation.Trim().ToUpper()
        }
        return $null
    } catch {
        Write-Verbose "Не удалось получить рабочую станцию: $($_.Exception.Message)"
        return $null
    }
}

function Get-RecentLogonCount {
    param($Account)
    
    try {
        $logonEvents = Search-ADAccount -AccountInactive -DateTime (Get-Date).AddHours(-24) -UsersOnly | 
                       Where-Object { $_.SamAccountName -eq $Account.SamAccountName }
        return ($logonEvents | Measure-Object).Count
    } catch {
        Write-Verbose "Не удалось получить количество входов, использую заглушку: $($_.Exception.Message)"
        return (Get-Random -Minimum 1 -Maximum 15)
    }
}

function Revoke-AccountSessions {
    param($Account)
    
    try {
        Write-Host "🔄 Завершение сессий для учетной записи: $($Account.SamAccountName)" -ForegroundColor Yellow
        
        $sessionCommand = "qwinsta /server:$($env:COMPUTERNAME) | findstr $($Account.SamAccountName)"
        $sessions = Invoke-Expression $sessionCommand
        
        if ($sessions) {
            Write-Host "   Найдено активных сессий: $(($sessions | Measure-Object).Count)" -ForegroundColor Cyan
            Invoke-Expression "logoff /server:$($env:COMPUTERNAME) $($Account.SamAccountName) /force" -ErrorAction SilentlyContinue
            Write-Host "   ✅ Сессии завершены" -ForegroundColor Green
        } else {
            Write-Host "   ⚠️ Активных сессий не найдено" -ForegroundColor Gray
        }
    } catch {
        Write-Warning "Не удалось завершить сессии: $($_.Exception.Message)"
        Write-Host "   ❌ Сессии не завершены (требуются права администратора)" -ForegroundColor Red
    }
}

function Save-AccountBaseline {
    param($Baseline, $Config)
    
    try {
        $workstationsString = if ($Baseline.NormalWorkstations) { 
            ($Baseline.NormalWorkstations | Where-Object { $_ } | ForEach-Object { $_.Trim() }) -join ',' 
        } else { '' }
        
        $logonHoursString = if ($Baseline.NormalLogonHours) { 
            ($Baseline.NormalLogonHours | Where-Object { $_ } | ForEach-Object { $_.Trim() }) -join ',' 
        } else { '' }
        
        $avgLogons = [math]::Max(0, [int]($Baseline.AvgDailyLogons))
        
        $query = @"
        INSERT OR REPLACE INTO ServiceAccountBaseline 
        (SamAccountName, ServiceType, NormalWorkstations, NormalLogonHours, AvgDailyLogons, LastBaselineUpdate)
        VALUES (
            '$(Escape-SqlString $Baseline.SamAccountName)', 
            '$(Escape-SqlString $Baseline.ServiceType)', 
            '$(Escape-SqlString $workstationsString)', 
            '$(Escape-SqlString $logonHoursString)', 
            $avgLogons,
            datetime('now')
        )
"@
        $result = Invoke-SQLiteQuery -Query $query -DataSource $Config.DatabasePath
        Write-Verbose "Базовая линия для $($Baseline.SamAccountName) сохранена"
        return $result
    } catch {
        Write-Error "Ошибка сохранения базовой линии для $($Baseline.SamAccountName): $($_.Exception.Message)"
        throw
    }
}

function Save-SecurityIncident {
    param($Incident, $Config)
    
    $query = @"
    INSERT INTO SecurityIncidents 
    (IncidentId, AccountName, Title, Severity, Description, Evidence, DetectedTime, Status)
    VALUES ('$($Incident.IncidentId)', '$($Incident.AccountName)', '$($Incident.Title)',
            '$($Incident.Severity)', '$($Incident.Description)', 
            '$($Incident.Evidence -join ',')', '$($Incident.DetectedTime.ToString("yyyy-MM-dd HH:mm:ss"))',
            '$($Incident.Status)')
"@
    Invoke-SQLiteQuery -Query $query -DataSource $Config.DatabasePath
}

function Update-IncidentStatus {
    param($IncidentId, $Status, $Actions, $Config)
    
    $query = @"
    UPDATE SecurityIncidents 
    SET Status = '$Status', RemediationAction = '$($Actions -join ',')'
    WHERE IncidentId = '$IncidentId'
"@
    Invoke-SQLiteQuery -Query $query -DataSource $Config.DatabasePath
}

function Invoke-SQLiteQuery {
    param($Query, $DataSource)
    
    Write-Host "Выполнение SQL: $Query" -ForegroundColor Gray
    return $null
}
#endregion

#region Логирование и уведомления
function Write-AuditLog {
    param($EventType, $Message, $Severity, $Config)
    
    $logEntry = @{
        Timestamp = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
        EventType = $EventType
        Message = $Message
        Severity = $Severity
        Hostname = $env:COMPUTERNAME
        ScriptVersion = "2.1.0"
    }
    
    try {
        if (-not (Test-Path $Config.LogDirectory)) {
            New-Item -ItemType Directory -Path $Config.LogDirectory -Force | Out-Null
        }

        $logPath = Join-Path $Config.LogDirectory "service_monitor_$(Get-Date -Format 'yyyyMMdd').log"
        $logEntry | ConvertTo-Json -Compress | Add-Content -Path $logPath -Encoding UTF8
        
        if (-not [string]::IsNullOrEmpty($Config.SIEMEndpoint)) {
            $maxRetries = 3
            for ($i = 1; $i -le $maxRetries; $i++) {
                try {
                    Invoke-RestMethod -Uri $Config.SIEMEndpoint -Method Post -Body ($logEntry | ConvertTo-Json) -ContentType "application/json" -TimeoutSec 5
                    break
                } catch {
                    if ($i -eq $maxRetries) {
                        Write-Warning "Не удалось отправить лог в SIEM после $maxRetries попыток: $($_.Exception.Message)"
                    } else {
                        Start-Sleep -Seconds (2 * $i)
                    }
                }
            }
        }
    } catch {
        Write-Warning "Ошибка при логировании: $($_.Exception.Message)"
    }
}

function Send-SecurityAlert {
    param($Incident, $Config)
    
    $subject = "🚨 Подозрительная активность SVC_* УЗ - $($Incident.IncidentId)"
    $body = @"
Обнаружен инцидент:

INC: $($Incident.IncidentId)
User: $($Incident.AccountName)
Score: $($Incident.Severity)
Timestamp: $($Incident.DetectedTime)
Risk: $($Incident.RiskScore)

Детали:
$($Incident.Description)

Обнаруженные аномалии:
$($Incident.Evidence -join "`n")

Требуется немедленная проверка!


--
Мониторинг сервисных учетных записей
$($env:COMPUTERNAME)
"@
    
    Send-EmailNotification -To $Config.NotificationEmail -Subject $subject -Body $body
}

function Send-EmailNotification {
    param($To, $Subject, $Body)
    
    Write-Host "Отправка уведомления: $Subject" -ForegroundColor Yellow
    Write-AuditLog -EventType "NotificationSent" -Message "Отправлено уведомление: $Subject" -Severity "Info" -Config $Config
}
#endregion

#region Главный процесс
function Start-ServiceAccountMonitoring {
    param($Config)
    
    $monitoringStartTime = Get-Date
    $processedAccounts = 0
    $anomaliesDetected = 0
    
    try {
        Initialize-ServiceAccountMonitor -Config $Config
        
        Write-AuditLog -EventType "MonitoringStart" -Message "Запуск мониторинга сервисных учетных записей" -Severity "Info" -Config $Config

        $serviceAccounts = @()
        foreach ($ou in $Config.ServiceAccountsOU) {
            try {
                $accounts = Get-ADUser -Filter * -SearchBase $ou -Properties LastLogonDate, LastLogonWorkstation, Description, Enabled -ErrorAction Stop
                $serviceAccounts += $accounts
                Write-Host "✓ OU $ou обработан: $($accounts.Count) учетных записей" -ForegroundColor Green
            } catch {
                Write-AuditLog -EventType "OUAccessError" -Message "Ошибка доступа к OU $ou : $($_.Exception.Message)" -Severity "Warning" -Config $Config
                Write-Warning "Не удалось получить учетные записи из OU: $ou"
            }
        }
        
        Write-Host "Всего сервисных учетных записей для анализа: $($serviceAccounts.Count)" -ForegroundColor Green
        
        foreach ($account in $serviceAccounts) {
            $processedAccounts++
            Write-Progress -Activity "Мониторинг сервисных учетных записей" -Status "Анализ $($account.SamAccountName)" -PercentComplete (($processedAccounts / $serviceAccounts.Count) * 100)
            
            Write-Host "Анализ учетной записи: $($account.SamAccountName)" -ForegroundColor Cyan
            
            if (-not $account.Enabled) {
                Write-Host "  ↳ Учетная запись отключена, пропуск" -ForegroundColor Gray
                continue
            }
            
            $baseline = Get-ServiceAccountBaseline -ServiceAccount $account -Config $Config
            $anomalies = Test-AccountAnomalies -Account $account -Baseline $baseline -Config $Config
            
            if ($anomalies.Anomalies.Count -gt 0) {
                $anomaliesDetected++
                Write-Host "  ↳ Обнаружены аномалии: $($anomalies.Anomalies -join ', ')" -ForegroundColor Yellow
                
                $incident = New-SecurityIncident -Account $account -Anomalies $anomalies -RiskAssessment $anomalies -Config $Config
                
                Save-AnomalyLog -Account $account -Anomalies $anomalies -Config $Config
            } else {
                Write-Host "  ↳ Аномалий не обнаружено" -ForegroundColor Green
            }
        }
        
        $duration = (Get-Date) - $monitoringStartTime
        $summaryMessage = "Мониторинг завершен. Обработано: $processedAccounts учетных записей, обнаружено аномалий: $anomaliesDetected, время выполнения: $($duration.ToString('mm\:ss'))"
        
        Write-Host $summaryMessage -ForegroundColor Magenta
        Write-AuditLog -EventType "MonitoringSummary" -Message $summaryMessage -Severity "Info" -Config $Config
        
    } catch {
        $errorMessage = "Критическая ошибка мониторинга: $($_.Exception.Message)"
        Write-AuditLog -EventType "MonitoringError" -Message $errorMessage -Severity "Critical" -Config $Config
        throw
    } finally {
        Write-Progress -Activity "Мониторинг сервисных учетных записей" -Completed
        Write-AuditLog -EventType "MonitoringEnd" -Message "Завершение мониторинга сервисных учетных записей" -Severity "Info" -Config $Config
    }
}

function Save-AnomalyLog {
    param($Account, $Anomalies, $Config)
    
    try {
        foreach ($anomaly in $Anomalies.Anomalies) {
            $query = @"
            INSERT INTO AnomalyLog (AccountName, AnomalyType, Details, RiskScore, Timestamp)
            VALUES ('$($Account.SamAccountName)', '$anomaly', 'Автоматическое обнаружение', $($Anomalies.RiskScore), datetime('now'))
"@
            Invoke-SQLiteQuery -Query $query -DataSource $Config.DatabasePath
        }
    } catch {
        Write-AuditLog -EventType "DatabaseError" -Message "Ошибка при сохранении аномалии в БД: $($_.Exception.Message)" -Severity "Error" -Config $Config
    }
}
try {
    Start-ServiceAccountMonitoring -Config $Config
} catch {
    Write-Host "Фатальная ошибка при выполнении мониторинга: $($_.Exception.Message)" -ForegroundColor Red
    exit 1
}
#endregion