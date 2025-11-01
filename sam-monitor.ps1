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
    DomainController = "DC01.corp.domain.com"
    ServiceAccountsOU = @("OU=ServiceAccounts,OU=Services,DC=corp,DC=domain,DC=com", "OU=SQLServices,OU=Services,DC=corp,DC=domain,DC=com")
    NormalWorkHours = @{
        StartHour = 8
        EndHour = 18
        WorkDays = @(1, 2, 3, 4, 5) # Пн-Пт
    }
    AllowedWorkstations = @{
        "SRV_SQL_" = @("SQL01", "SQL02", "SQL03")
        "SRV_WEB_" = @("WEB01", "WEB02", "WEB03") 
        "SRV_APP_" = @("APP01", "APP02", "APP03")
    }
    DatabasePath = "C:\ProgramData\ServiceAccountMonitor\service_accounts.db"
    LogDirectory = "C:\Audit\ServiceAccountMonitoring"
    SIEMEndpoint = "https://siem.corp.domain.com/api/events"
    NotificationEmail = "soc-team@domain.com"
    AutoRemediationEnabled = $true
    HighRiskThreshold = 75
    CriticalRiskThreshold = 90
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
    
    # Проверка зависимостей
    $requiredModules = @("ActiveDirectory", "PSSQLite")
    foreach ($module in $requiredModules) {
        if (-not (Get-Module -Name $module -ListAvailable)) {
            throw "Требуется модуль: $module"
        }
        Import-Module $module -Force
    }
    
    # Создание структуры каталогов
    $directories = @($Config.LogDirectory, (Split-Path $Config.DatabasePath))
    foreach ($dir in $directories) {
        if (-not (Test-Path $dir)) {
            New-Item -Path $dir -ItemType Directory -Force | Out-Null
        }
    }
    
    # Инициализация базы данных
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
    
    # Получение исторических данных для построения поведенческого профиля
    $query = "SELECT * FROM ServiceAccountBaseline WHERE SamAccountName = '$($ServiceAccount.SamAccountName)'"
    $baseline = Invoke-SQLiteQuery -Query $query -DataSource $Config.DatabasePath
    
    if (-not $baseline) {
        # Создание начального базового профиля
        $baseline = @{
            SamAccountName = $ServiceAccount.SamAccountName
            ServiceType = Get-ServiceAccountType -Account $ServiceAccount
            NormalWorkstations = @()
            NormalLogonHours = @()
            AvgDailyLogons = 0
        }
        Save-AccountBaseline -Baseline $baseline -Config $Config
    }
    
    return $baseline
}

function Get-ServiceAccountType {
    param($Account)
    
    $name = $Account.SamAccountName
    if ($name -like "*SQL*") { return "Database" }
    if ($name -like "*WEB*") { return "WebServer" }
    if ($name -like "*APP*") { return "Application" }
    if ($name -like "*ADM*") { return "Administrative" }
    if ($name -like "*BACKUP*") { return "Backup" }
    
    return "Generic"
}

function Test-AccountAnomalies {
    param($Account, $Baseline, $Config)
    
    $anomalies = @()
    $riskScore = 0
    
    # Проверка времени входа
    if (Test-OffHoursLogon -Account $Account -Config $Config) {
        $anomalies += "LogonDuringOffHours"
        $riskScore += 25
    }
    
    # Проверка рабочей станции
    if (Test-SuspiciousWorkstation -Account $Account -Baseline $Baseline -Config $Config) {
        $anomalies += "SuspiciousWorkstation"
        $riskScore += 35
    }
    
    # Проверка частоты входов
    if (Test-LogonFrequencyAnomaly -Account $Account -Baseline $Baseline) {
        $anomalies += "AbnormalLogonFrequency"
        $riskScore += 20
    }
    
    # Проверка привилегированных действий
    if (Test-PrivilegedActivity -Account $Account) {
        $anomalies += "PrivilegedActivity"
        $riskScore += 45
    }
    
    # Проверка сетевой активности
    if (Test-NetworkAnomalies -Account $Account) {
        $anomalies += "NetworkAnomalies"
        $riskScore += 30
    }
    
    return @{
        Anomalies = $anomalies
        RiskScore = $riskScore
        RiskLevel = if ($riskScore -ge $Config.CriticalRiskThreshold) { "Critical" } elseif ($riskScore -ge $Config.HighRiskThreshold) { "High" } elseif ($riskScore -gt 0) { "Medium" } else { "Low" }
    }
}

function Test-OffHoursLogon {
    param($Account, $Config)
    
    if (-not $Account.LastLogonDate) { return $false }
    
    $logonTime = $Account.LastLogonDate
    $isWorkDay = $Config.NormalWorkHours.WorkDays -contains $logonTime.DayOfWeek.value__
    $isWorkHour = $logonTime.Hour -ge $Config.NormalWorkHours.StartHour -and $logonTime.Hour -le $Config.NormalWorkHours.EndHour
    
    return (-not $isWorkDay) -or (-not $isWorkHour)
}

function Test-SuspiciousWorkstation {
    param($Account, $Baseline, $Config)
    
    $lastWorkstation = Get-LastLogonWorkstation -Account $Account
    if (-not $lastWorkstation) { return $false }
    
    # Проверка по белым спискам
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
    
    # Если количество входов превышает среднее в 3 раза
    return $recentLogons -gt ($avgLogons * 3)
}

function Test-PrivilegedActivity {
    param($Account)
    
    # Проверка членства в привилегированных группах
    $privilegedGroups = @("Domain Admins", "Enterprise Admins", "Schema Admins", "Backup Operators", "Account Operators")
    $userGroups = Get-ADPrincipalGroupMembership $Account | Select-Object -ExpandProperty Name
    
    return ($userGroups | Where-Object { $_ -in $privilegedGroups }).Count -gt 0
}

function Test-NetworkAnomalies {
    param($Account)
    
    # Симуляция проверки сетевой активности
    # В реальной реализации здесь будет интеграция с сетевыми логами или EDR
    $unusualPorts = @(4444, 5555, 6666, 1337, 31337)
    $unusualProtocols = @("ICMP", "UDP")
    
    # Заглушка для демонстрации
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
        
        # Автоматическое реагирование для высокого и критического риска
        if ($Config.AutoRemediationEnabled -and ($RiskAssessment.RiskLevel -eq "High" -or $RiskAssessment.RiskLevel -eq "Critical")) {
            Invoke-AutoRemediation -Account $Account -Incident $incident -Config $Config
        }
        
        # Уведомление команды безопасности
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
        # Принудительный разрыв сессий
        Revoke-AccountSessions -Account $Account
        $actions += "SessionsRevoked"
        
        # Временная блокировка учетной записи для критических инцидентов
        if ($Incident.Severity -eq "Critical") {
            Disable-ADAccount -Identity $Account -Confirm:$false
            $actions += "AccountDisabled"
            
            # Сброс пароля
            $newPassword = ConvertTo-SecureString -String (New-ComplexPassword) -AsPlainText -Force
            Set-ADAccountPassword -Identity $Account -NewPassword $newPassword -Reset
            $actions += "PasswordReset"
        }
        
        # Обновление статуса инцидента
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
        # В реальной реализации здесь будет парсинг журналов событий или данных EDR
        return $Account.LastLogonWorkstation
    } catch {
        return $null
    }
}

function Get-RecentLogonCount {
    param($Account)
    
    # Заглушка для получения количества входов за последние 24 часа
    # В реальной реализации - запрос к журналам событий домена
    return Get-Random -Minimum 0 -Maximum 10
}

function Revoke-AccountSessions {
    param($Account)
    
    Write-Host "Сессии учетной записи $($Account.SamAccountName) будут разорваны" -ForegroundColor Red
    # Реализация разрыва сессий через WinRM или RDP management
}

function Save-AccountBaseline {
    param($Baseline, $Config)
    
    $query = @"
    INSERT OR REPLACE INTO ServiceAccountBaseline 
    (SamAccountName, ServiceType, NormalWorkstations, NormalLogonHours, AvgDailyLogons)
    VALUES ('$($Baseline.SamAccountName)', '$($Baseline.ServiceType)', 
            '$($Baseline.NormalWorkstations -join ',')', '$($Baseline.NormalLogonHours -join ',')',
            $($Baseline.AvgDailyLogons))
"@
    Invoke-SQLiteQuery -Query $query -DataSource $Config.DatabasePath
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
    # В реальной реализации здесь будет работа с базой SQLite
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
    }
    
    # Локальное логирование
    $logPath = Join-Path $Config.LogDirectory "service_monitor_$(Get-Date -Format 'yyyyMMdd').log"
    Add-Content -Path $logPath -Value ($logEntry | ConvertTo-Json -Compress)
    
    # Отправка в SIEM систему
    if (-not [string]::IsNullOrEmpty($Config.SIEMEndpoint)) {
        try {
            Invoke-RestMethod -Uri $Config.SIEMEndpoint -Method Post -Body ($logEntry | ConvertTo-Json) -ContentType "application/json" -TimeoutSec 5
        } catch {
            Write-Warning "Не удалось отправить лог в SIEM: $($_.Exception.Message)"
        }
    }
}

function Send-SecurityAlert {
    param($Incident, $Config)
    
    $subject = "🚨 СИБ: Подозрительная активность сервисной учетной записи - $($Incident.IncidentId)"
    $body = @"
Обнаружен инцидент безопасности:

Инцидент: $($Incident.IncidentId)
Учетная запись: $($Incident.AccountName)
Уровень серьезности: $($Incident.Severity)
Время обнаружения: $($Incident.DetectedTime)

Детали:
$($Incident.Description)

Обнаруженные аномалии:
$($Incident.Evidence -join "`n")

Требуется немедленная проверка!
"@
    
    Send-EmailNotification -To $Config.NotificationEmail -Subject $subject -Body $body
}

function Send-EmailNotification {
    param($To, $Subject, $Body)
    
    Write-Host "Отправка уведомления: $Subject" -ForegroundColor Yellow
    # Реализация отправки email через SMTP или API
}
#endregion

#region Главный процесс
function Start-ServiceAccountMonitoring {
    param($Config)
    
    Initialize-ServiceAccountMonitor -Config $Config
    
    try {
        Write-AuditLog -EventType "MonitoringStart" -Message "Запуск мониторинга сервисных учетных записей" -Severity "Info" -Config $Config
        
        # Получение всех сервисных учетных записей
        $serviceAccounts = @()
        foreach ($ou in $Config.ServiceAccountsOU) {
            $accounts = Get-ADUser -Filter * -SearchBase $ou -Properties LastLogonDate, LastLogonWorkstation, Description
            $serviceAccounts += $accounts
        }
        
        Write-Host "Найдено сервисных учетных записей: $($serviceAccounts.Count)" -ForegroundColor Green
        
        foreach ($account in $serviceAccounts) {
            Write-Host "Анализ учетной записи: $($account.SamAccountName)" -ForegroundColor Cyan
            
            # Получение базового профиля
            $baseline = Get-ServiceAccountBaseline -ServiceAccount $account -Config $Config
            
            # Проверка аномалий
            $anomalies = Test-AccountAnomalies -Account $account -Baseline $baseline -Config $Config
            
            if ($anomalies.Anomalies.Count -gt 0) {
                Write-Host "Обнаружены аномалии: $($anomalies.Anomalies -join ', ')" -ForegroundColor Yellow
                
                # Создание инцидента безопасности
                $incident = New-SecurityIncident -Account $account -Anomalies $anomalies -RiskAssessment $anomalies -Config $Config
                
                # Логирование аномалии
                Save-AnomalyLog -Account $account -Anomalies $anomalies -Config $Config
            }
        }
        
    } catch {
        Write-AuditLog -EventType "Error" -Message "Критическая ошибка мониторинга: $($_.Exception.Message)" -Severity "Critical" -Config $Config
    } finally {
        Write-AuditLog -EventType "MonitoringEnd" -Message "Завершение мониторинга сервисных учетных записей" -Severity "Info" -Config $Config
    }
}

function Save-AnomalyLog {
    param($Account, $Anomalies, $Config)
    
    foreach ($anomaly in $Anomalies.Anomalies) {
        $query = @"
        INSERT INTO AnomalyLog (AccountName, AnomalyType, Details, RiskScore)
        VALUES ('$($Account.SamAccountName)', '$anomaly', 'Автоматическое обнаружение', $($Anomalies.RiskScore))
"@
        Invoke-SQLiteQuery -Query $query -DataSource $Config.DatabasePath
    }
}

# Запуск мониторинга
Start-ServiceAccountMonitoring -Config $Config
#endregion