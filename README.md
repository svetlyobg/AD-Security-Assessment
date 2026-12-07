# AD-Security-Assessment

![License](https://img.shields.io/github/license/svetlyobg/AD-Security-Assessment)
![GitHub repo size](https://img.shields.io/github/repo-size/svetlyobg/AD-Security-Assessment)
![GitHub top language](https://img.shields.io/github/languages/top/svetlyobg/AD-Security-Assessment)
![GitHub language count](https://img.shields.io/github/languages/count/svetlyobg/AD-Security-Assessment)
![GitHub pull requests](https://img.shields.io/github/issues-pr/svetlyobg/AD-Security-Assessment)
![GitHub issues](https://img.shields.io/github/issues/svetlyobg/AD-Security-Assessment)
![Twitter Follow](https://img.shields.io/twitter/follow/svkosev?style=social)
[![LinkedIn](https://img.shields.io/badge/LinkedIn-0A66C2)](https://www.linkedin.com/in/svetlozar-kosev-m-sc-it-278058144/)

[Български](#български) · [English](#english)

![AD Security Check Report](docs/screenshot.png)

---

## Български

PowerShell скрипт за бърза оценка на сигурността на Active Directory среда. Генерира самостоятелен HTML отчет с цветова индикация (passed/warn/failed), интерактивен превключвател **EN / BG**, детайлни списъци със засегнатите обекти и лог файл.

> Форкнат и обновен от [gkm-automation/AD-Security-Assessment](https://github.com/gkm-automation/AD-Security-Assessment).

### Възможности

- **Информация за домейна:** име на гората и домейна, функционални нива (FFL / DFL) и всички пет FSMO роли (`SchemaMaster`, `DomainNamingMaster`, `PDCEmulator`, `RIDMaster`, `InfrastructureMaster`).
- **Проверка на потребителски акаунти:** общо, активни, деактивирани и неактивни потребители, акаунти с неизтичаща парола, `SIDHistory`, обратимо криптиране на паролата (`UAC 0x0080`), без изискване за парола, с разрешен Kerberos DES (`UAC 0x200000`) и без изискване за Kerberos Pre-Authentication (AS-REP Roasting).
- **Политика за пароли по подразбиране:** проверка на сложност, дължина (≥ 14), история (≥ 24), максимална/минимална възраст, заключване на акаунта и обратимо криптиране.
- **Tombstone и резервни копия:** стойност на `tombstoneLifetime` и последна дата на архивиране (`dsaSignature`) за всеки Active Directory дял.
- **Неограничена Kerberos делегация:** откриване на обекти (извън Domain Controllers) с флаг `TRUSTED_FOR_DELEGATION` (`UAC 0x0080000`).
- **SYSVOL GPP сканиране:** рекурсивно търсене на XML файлове в `SYSVOL\Policies`, съдържащи `cPassword`.
- **Акаунт KRBTGT:** статус, `msds-keyversionnumber`, дата на създаване и проверка дали паролата е по-стара от 180 дни.
- **Привилегировани AD групи:** рекурсивно изброяване на членовете на 14 критични групи (`Administrators`, `Domain Admins`, `Enterprise Admins`, `Schema Admins`, `Account Operators`, `Server Operators`, `Group Policy Creator Owners`, `DNSAdmins`, `Enterprise Key Admins` и Exchange групи).
- **Двуезичен интерфейс:** английски по подразбиране, български с `-Language bg`, плюс бутони **EN / BG** в самия HTML отчет.
- **Изпращане по имейл (по избор):** прикачване и изпращане на отчета през SMTP със SSL/TLS.

### Структура на хранилището

```text
AD-Security-Assessment/
├── .gitignore
├── AD_SecurityCheck.ps1
├── CLAUDE.md
├── Config.ini
├── docs/
│   └── screenshot.png
├── LICENSE
└── README.md
```

### Изисквания

- Windows PowerShell 5.1 или PowerShell 7+
- Инсталиран RSAT модул `ActiveDirectory`
- Машина, присъединена към Active Directory домейна, с права за четене в AD и достъп до `SYSVOL`

### Употреба

1. Редактирайте `Config.ini` и задайте вашия Domain Controller (`ConnectorDC`), праговете за неактивност и (по избор) SMTP настройките.
2. Изпълнете скрипта:

```powershell
# Английски по подразбиране — генерира Reports<timestamp>.htm и Log<timestamp>.log
.\AD_SecurityCheck.ps1

# Български интерфейс за конзолата, лога и отчета
.\AD_SecurityCheck.ps1 -Language bg

# Персонализиран конфигурационен файл и изходна папка
.\AD_SecurityCheck.ps1 -ConfigPath .\Config.ini -OutputDir C:\ADReports -Language bg

# Изпращане на отчета по имейл с SMTP удостоверяване (при SendEmail=Yes в Config.ini)
.\AD_SecurityCheck.ps1 -Credential (Get-Credential)
```

### Параметри на скрипта

| Параметър | Тип | По подразбиране | Описание |
| --- | --- | --- | --- |
| `-ConfigPath` | `string` | `.\Config.ini` | Път до INI конфигурационния файл |
| `-OutputDir` | `string` | Папката на скрипта | Папка, в която се записват `Reports*.htm` и `Log*.log` |
| `-Language` | `en` \| `bg` | `en` | Език на конзолата, лог файла и началния изглед на HTML отчета |
| `-Credential` | `pscredential` | *(няма)* | Незадължителни SMTP данни за вход при `SendEmail=Yes` |

### Настройки в `Config.ini`

| Секция | Ключ | Примерна стойност | Описание |
| --- | --- | --- | --- |
| `[Config]` | `ConnectorDC` | `DC01.contoso.local` | Domain Controller за заявките (ако е празно, ползва първия открит DC) |
| `[Config]` | `UserLogonAge` | `180` | Праг в дни без влизане за маркиране на неактивен потребител |
| `[Config]` | `UserPasswordAge` | `180` | Праг в дни от последната смяна на паролата за неактивен потребител |
| `[SMTPSettings]` | `SendEmail` | `No` | `Yes` за изпращане на отчета по имейл, `No` за запис само локално |
| `[SMTPSettings]` | `EmailFrom` | `ad-report@example.com` | Имейл адрес на подателя |
| `[SMTPSettings]` | `EmailTo` | `security-team@example.com` | Имейл адрес на получателя |
| `[SMTPSettings]` | `EmailSubject` | `ADSecurityCheckReport` | Тема на имейла |
| `[SMTPSettings]` | `SmtpServer` | `smtp.example.com` | SMTP сървър |
| `[SMTPSettings]` | `SmtpPort` | `587` | SMTP порт (използва SSL/TLS) |

### Предупреждения за сигурност и поверителност

- Генерираните файлове (`Reports*.htm` и `Log*.log`) съдържат **чувствителна информация** за вашата инфраструктура: имена на домейни и контролери, потребителски имена, Distinguished Names, членове на привилегировани групи и пътища в SYSVOL.
- Съхранявайте отчетите сигурно и **не ги качвайте в публични хранилища**. Файлът `.gitignore` изключва `*.htm`, `*.html` и `*.log` по подразбиране.
- Не записвайте реални пароли или вътрешни корпоративни адреси в `Config.ini`, ако качвате промените в Git.

### Лиценз

Този проект се разпространява под [MIT лиценз](LICENSE).

---

## English

A PowerShell script for performing a quick security assessment of an Active Directory environment. It generates a self-contained HTML report with color-coded status indicators (passed/warn/failed), an interactive **EN / BG** language switcher, clickable detail modals for affected objects, and a timestamped log file.

> Forked and updated from [gkm-automation/AD-Security-Assessment](https://github.com/gkm-automation/AD-Security-Assessment).

### Features

- **Domain & Forest Info:** forest and domain names, functional levels (FFL / DFL), and all five FSMO role holders (`SchemaMaster`, `DomainNamingMaster`, `PDCEmulator`, `RIDMaster`, `InfrastructureMaster`).
- **Domain Users Validation:** total, enabled, disabled, and inactive enabled accounts; accounts with password never expires, `SIDHistory`, reversible password encryption (`UAC 0x0080`), password not required, Kerberos DES enabled (`UAC 0x200000`), and Kerberos Pre-Authentication disabled (AS-REP Roasting).
- **Default Domain Password Policy:** checks complexity, minimum length (≥ 14), history count (≥ 24), max/min password age, account lockout settings, and reversible encryption.
- **Tombstone & Partitions Backup:** reads `tombstoneLifetime` and the last backup timestamp (`dsaSignature`) for every Active Directory naming context partition.
- **Unconstrained Kerberos Delegation:** identifies non-Domain Controller objects with `TRUSTED_FOR_DELEGATION` (`UAC 0x0080000`).
- **SYSVOL GPP Password Scan:** recursively scans `SYSVOL\Policies` XML files for legacy `cPassword` entries.
- **KRBTGT Account Status:** checks account state, `msds-keyversionnumber`, creation date, and flags if the password is older than 180 days.
- **Privileged AD Groups:** recursively enumerates members of 14 high-privilege groups (`Administrators`, `Domain Admins`, `Enterprise Admins`, `Schema Admins`, `Account Operators`, `Server Operators`, `Group Policy Creator Owners`, `DNSAdmins`, `Enterprise Key Admins`, and Exchange groups).
- **Bilingual Output:** English by default, Bulgarian via `-Language bg`, plus live **EN / BG** toggle buttons inside the HTML report.
- **Optional Email Delivery:** attaches and sends the generated report over SMTP with SSL/TLS.

### Repository Structure

```text
AD-Security-Assessment/
├── .gitignore
├── AD_SecurityCheck.ps1
├── CLAUDE.md
├── Config.ini
├── docs/
│   └── screenshot.png
├── LICENSE
└── README.md
```

### Requirements

- Windows PowerShell 5.1 or PowerShell 7+
- RSAT `ActiveDirectory` PowerShell module installed
- Domain-joined Windows machine with read access to Active Directory and `SYSVOL`

### Usage

1. Edit `Config.ini` to set your target Domain Controller (`ConnectorDC`), inactivity thresholds, and optional SMTP settings.
2. Run the script:

```powershell
# English (default) — generates Reports<timestamp>.htm and Log<timestamp>.log
.\AD_SecurityCheck.ps1

# Bulgarian console, log, and default HTML report language
.\AD_SecurityCheck.ps1 -Language bg

# Custom configuration file and output directory
.\AD_SecurityCheck.ps1 -ConfigPath .\Config.ini -OutputDir C:\ADReports -Language en

# Email the report with SMTP authentication (when SendEmail=Yes in Config.ini)
.\AD_SecurityCheck.ps1 -Credential (Get-Credential)
```

### Script Parameters

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `-ConfigPath` | `string` | `.\Config.ini` | Path to the INI configuration file |
| `-OutputDir` | `string` | Script directory | Directory where `Reports*.htm` and `Log*.log` are written |
| `-Language` | `en` \| `bg` | `en` | Language for console output, log file, and initial HTML report view |
| `-Credential` | `pscredential` | *(none)* | Optional SMTP credentials used when `SendEmail=Yes` |

### `Config.ini` Settings

| Section | Key | Example Value | Description |
| --- | --- | --- | --- |
| `[Config]` | `ConnectorDC` | `DC01.contoso.local` | Domain Controller to query (defaults to first discovered DC if empty) |
| `[Config]` | `UserLogonAge` | `180` | Days since last logon to classify an enabled account as inactive |
| `[Config]` | `UserPasswordAge` | `180` | Days since last password change to classify an enabled account as inactive |
| `[SMTPSettings]` | `SendEmail` | `No` | `Yes` to email the report, `No` to save locally only |
| `[SMTPSettings]` | `EmailFrom` | `ad-report@example.com` | Sender email address |
| `[SMTPSettings]` | `EmailTo` | `security-team@example.com` | Recipient email address |
| `[SMTPSettings]` | `EmailSubject` | `ADSecurityCheckReport` | Email subject line |
| `[SMTPSettings]` | `SmtpServer` | `smtp.example.com` | SMTP server hostname |
| `[SMTPSettings]` | `SmtpPort` | `587` | SMTP port (uses SSL/TLS) |

### Security & Privacy Warnings

- Generated reports (`Reports*.htm`) and logs (`Log*.log`) contain **sensitive Active Directory data**: domain/forest topology, DC hostnames, usernames, Distinguished Names, privileged group memberships, and SYSVOL paths.
- Handle generated files as confidential and **never commit them to public repositories**. `.gitignore` excludes `*.htm`, `*.html`, and `*.log` by default.
- Keep placeholder values in `Config.ini` when committing changes; do not store real credentials or internal email addresses in Git.

### License

This project is licensed under the [MIT License](LICENSE).
