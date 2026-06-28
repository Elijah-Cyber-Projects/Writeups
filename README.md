# Azure Phishing Detection Lab
### Operation Blue Contoso
<p align="center">
  <img src="https://img.shields.io/badge/Microsoft%20Azure-0078D4?style=flat&logo=microsoftazure&logoColor=white"/>
  <img src="https://img.shields.io/badge/Microsoft%20Sentinel-0078D4?style=flat&logo=microsoft&logoColor=white"/>
  <img src="https://img.shields.io/badge/GoPhish-Phishing%20Simulation-red?style=flat"/>
  <img src="https://img.shields.io/badge/Status-Complete-brightgreen?style=flat"/>
</p>

---

## Overview
An end-to-end phishing simulation and detection lab built entirely in Microsoft Azure. This project simulates a credential-based phishing attack against a fictional corporate environment (Contoso) and demonstrates automated threat detection and incident response using Microsoft Sentinel, KQL analytics rules, and a Logic Apps SOAR playbook.
The lab mirrors a real-world IT/Security Operations scenario: a Finance department employee receives a phishing email, submits credentials to a fake Microsoft 365 login page, and the attacker attempts to use those credentials — all of which is detected and responded to automatically without human intervention.

---

## Attack Chain

```
[Attacker - GoPhish on Azure VM]
        │
        ▼
[Fake M365 Landing Page - Port 80]
        │
        ▼
[Victim - Entra ID Finance User]
  └── Credentials captured by GoPhish
        │
        ▼
[Attacker uses credentials → Entra ID sign-in attempt]
  └── Multiple failed attempts + successful login
        │
        ▼
[Sign-in Logs → Log Analytics Workspace]
        │
        ▼
[Microsoft Sentinel - KQL Analytics Rule]
  └── Phishing-SuccessAfterFail-Detection
        │
        ▼
[Logic App Playbook - playbook-disable-user]
  ├── Disable Entra ID account
  └── Comment on Sentinel incident
```

---

## Azure Services Used
| Service | Role |
|---|---|
| Azure Virtual Machine (B2ats) | GoPhish attack engine + phishing landing page host |
| Microsoft Entra ID | Identity, users, groups, RBAC |
| Microsoft Sentinel | SIEM — KQL detection rules, incident management |
| Log Analytics Workspace | Log ingestion and KQL querying |
| Microsoft Defender for Cloud | Security posture and cloud workload protection |
| Azure Logic Apps | SOAR — automated incident response playbook |
| Azure VNet / NSG | Network isolation and traffic control |

---

## Key Skills Demonstrated
- Microsoft Sentinel KQL detection engineering
- Entra ID identity security & RBAC
- Logic Apps SOAR automation
- Phishing simulation & analysis
- Azure networking (VNet, NSG)
- PowerShell identity provisioning

---

## Lab Setup

### Prerequisites
- Azure subscription (Pay-As-You-Go)
- Mac or Windows machine with terminal access
- Basic familiarity with Azure Portal

### Resource Group
All resources deployed to `rg-contoso-lab` in East US.

### Identity Provisioning
15 users were bulk-provisioned via PowerShell using the Microsoft Graph API across 3 department security groups:

| Department | Group | RBAC Role | Users |
|---|---|---|---|
| IT | `contoso-it` | Contributor | 5 |
| HR | `contoso-hr` | Reader | 5 |
| Finance | `contoso-finance` | Reader | 5 |

RBAC was scoped at the resource group level, not subscription level - Following least-privilege principles.

<p align="center">
  <img src="https://github.com/user-attachments/assets/7a19256c-dfa9-4aca-9d9c-c05b27ddc817" width="45%"/>
  <img src="https://github.com/user-attachments/assets/7d4931db-b140-4156-8fb3-d3e04138cfe6" width="45%"/>
</p>

<details>
<summary>📸 Powershell Scripts </summary>
<br>
Microsoft Graph API
  
```powershell
Connect-MgGraph -Scopes "User.ReadWrite.All", "Group.ReadWrite.All", "Directory.ReadWrite.All"
Import-Module Microsoft.Graph.Users
Import-Module Microsoft.Graph.Groups
```
15 users bulk provisioned

```powershell
# ---Contoso User Provisioning---
# Adjust $domain to match your .onmicrosoft.com domain

$domain = "yourdomain.onmicrosoft.com"
$tempPassword = "<YourTempPassword>"

$users = @(
    # IT Department
    @{ Name="James Carter";   UPN="jcarter";   Dept="IT";      Title="Systems Administrator" },
    @{ Name="Priya Nair";     UPN="pnair";     Dept="IT";      Title="Network Engineer" },
    @{ Name="Derek Osman";    UPN="dosman";    Dept="IT";      Title="Help Desk Technician" },
    @{ Name="Lena Brooks";    UPN="lbrooks";   Dept="IT";      Title="Cloud Engineer" },
    @{ Name="Marcus Webb";    UPN="mwebb";     Dept="IT";      Title="Security Analyst" },

    # HR Department
    @{ Name="Sandra Voss";    UPN="svoss";     Dept="HR";      Title="HR Manager" },
    @{ Name="Tomas Reyes";    UPN="treyes";    Dept="HR";      Title="HR Generalist" },
    @{ Name="Aisha Kamara";   UPN="akamara";   Dept="HR";      Title="Recruiter" },
    @{ Name="Brianna Cole";   UPN="bcole";     Dept="HR";      Title="People Operations" },
    @{ Name="Neil Patton";    UPN="npatton";   Dept="HR";      Title="HR Coordinator" },

    # Finance Department
    @{ Name="Victor Huang";   UPN="vhuang";    Dept="Finance"; Title="Finance Manager" },
    @{ Name="Rachel Kim";     UPN="rkim";      Dept="Finance"; Title="Senior Accountant" },
    @{ Name="Omar Castillo";  UPN="ocastillo"; Dept="Finance"; Title="Financial Analyst" },
    @{ Name="Tanya Morse";    UPN="tmorse";    Dept="Finance"; Title="Payroll Specialist" },
    @{ Name="Greg Lawson";    UPN="glawson";   Dept="Finance"; Title="Accounts Payable" }
)

# Group Object IDs — paste these in after creating groups in Entra ID
$groupMap = @{
    "IT"      = "PASTE-IT-GROUP-OBJECT-ID"
    "HR"      = "PASTE-HR-GROUP-OBJECT-ID"
    "Finance" = "PASTE-FINANCE-GROUP-OBJECT-ID"
}

$passwordProfile = @{
    Password                      = $tempPassword
    ForceChangePasswordNextSignIn = $false
}

foreach ($u in $users) {
    $upn = "$($u.UPN)@$domain"

    $newUser = New-MgUser `
        -DisplayName $u.Name `
        -UserPrincipalName $upn `
        -MailNickname $u.UPN `
        -Department $u.Dept `
        -JobTitle $u.Title `
        -AccountEnabled `
        -PasswordProfile $passwordProfile

    Write-Host "✅ Created: $($u.Name) [$upn]"

    # Add to department group
    $groupId = $groupMap[$u.Dept]
    New-MgGroupMember -GroupId $groupId -DirectoryObjectId $newUser.Id
    Write-Host "   ↳ Added to contoso-$($u.Dept.ToLower()) group"
}

Write-Host "`n✅ All 15 Contoso users provisioned successfully."
```
</details>

---

### GoPhish VM
GoPhish v0.12.1 deployed on an Azure Ubuntu 22.04 VM (B2ats). Admin panel configured to listen on all interfaces (`0.0.0.0:3333`). NSG rules restricted admin access to a single trusted IP while port 80 was opened for phishing landing page delivery.

| NSG Rule | Port | Source | Purpose |
|---|---|---|---|
| Allow-SSH | 22 | Any | Remote management |
| Allow-GoPhish-Admin | 3333 | My IP only | Admin dashboard access |
| Allow-HTTP-Phish | 80 | Any | Phishing landing page |

<p align="center">
  <img src="https://github.com/user-attachments/assets/cacf1f29-ba6d-4585-8635-90ec53d10eba" width="30%"/>
  <img src="https://github.com/user-attachments/assets/7bd4733d-780b-4a01-8b18-7a7e6b24be49" width="30%"/>
  <img src="https://github.com/user-attachments/assets/b6de3107-3899-42b0-8c69-ec42de6c9938" width="30%"/>
</p>

---

## Phishing Campaign

### Landing Page
Custom fake Microsoft 365 login page hosted directly on the GoPhish VM on port 80. Built from scratch using a clean HTML form — GoPhish captures submitted credentials natively and redirects victims to `microsoft.com` post-submission.

### Campaign Configuration

| Field | Value |
|---|---|
| Target group | Contoso Finance (5 users) |
| Email template | Fake Microsoft account verification |
| Landing page | Custom M365 login page |
| Credential capture | Email, password, timestamp, user agent |
| Post-submission redirect | microsoft.com |

### Results
5 out of 5 Finance department users submitted credentials — 100% capture rate.

<img width="720" height="370" alt="GoPhish Dashboard D1" src="https://github.com/user-attachments/assets/58217cdd-04f6-4c85-8602-a6a3bf1d4a4d" />

<details>
<summary>📸 Campaign Screenshots</summary>
<br>
  
<img src="https://github.com/user-attachments/assets/41a08bba-fe2b-49fe-9c49-0bd004ad7222" width="80%"/>

<img src="https://github.com/user-attachments/assets/b0166be4-5a9a-40ce-bc52-a07021dcc602" width="80%"/>

#### Note: Capture Submitted Data & Capture Passwords should be _ON_

<img src="https://github.com/user-attachments/assets/ec3fb107-4d7d-4ca8-bbdc-25104e5ff105" width="80%"/>

#### After running our phishing campaign, we can view a timeline of our target - with our Captured Password Credentials: _Cat54-wagon92-town04_
</details>

---

## Detection Rules
### Rule #1 - Password Spray Detection
Detects 3+ failed sign-in attempts from the same IP within a 5-minute window — consistent with password spray or credential stuffing behavior.

<details>
<summary>📸 KQL Rule 1 </summary>
<br>
  
```kql
SigninLogs
| where TimeGenerated > ago(1h)
| where ResultType != 0
| summarize FailedAttempts = count(), 
            TargetUsers = make_set(UserPrincipalName) 
            by IPAddress, bin(TimeGenerated, 5m)
| where FailedAttempts >= 3
| project TimeGenerated, IPAddress, FailedAttempts, TargetUsers
```
</details>

### Rule #2 - Successful login after multiple failed login attempts
Detects a successful Entra ID login following multiple failed attempts on the same account — the primary indicator that an attacker is using phished credentials.

<details>
<summary>📸 KQL Rule 2 </summary>
<br>
  
```kql
let FailedLogins = SigninLogs
| where TimeGenerated > ago(1h)
| where ResultType != 0
| summarize FirstFail = min(TimeGenerated), FailCount = count() by UserPrincipalName, IPAddress;
let SuccessLogins = SigninLogs
| where TimeGenerated > ago(1h)
| where ResultType == 0
| project SuccessTime = TimeGenerated, UserPrincipalName, SuccessIP = IPAddress;
FailedLogins
| join kind=inner SuccessLogins on UserPrincipalName
| where SuccessTime > FirstFail
| summarize arg_min(SuccessTime, *) by UserPrincipalName
| project UserPrincipalName, AttackerIP = IPAddress, FailCount, FirstFail, SuccessTime
```
</details>

---

## Incident Response Playbook

### Logic App: `playbook-disable-user`

Triggered automatically when a Sentinel Analytics rule creates a High severity incident. The playbook executes the following response chain:

1. **Trigger** — Microsoft Sentinel incident created
2. **Disable account** — Updates the affected Entra ID user, setting Account Enabled to false
3. **Document response** — Adds a comment to the Sentinel incident confirming automated remediation

This eliminates the gap between detection and response. In testing, Sentinel triggered the incident within ~2 minutes of the successful sign-in; the Logic App disabled the account within 30 seconds of incident creation — no manual triage required.

<details>
<summary>📸 Playbook Screenshots</summary>
<br>
<p align="center">
  <img src="https://github.com/user-attachments/assets/cfe42051-4cfd-49ea-ad46-92873c274822" width="45%"/>
  
  <img src="https://github.com/user-attachments/assets/1f01261f-7873-4e8d-bae7-a548894ab6b2" width="45%"/>
  
  <img src="https://github.com/user-attachments/assets/410ccf6f-a757-4330-9540-99af2fe94380" width="45%"/>
</p>
</details>

---

## MITRE ATT&CK Mapping

| Phase | Attack | Tactic | Technique | ID |
|---|---|---|---|---|
| Initial Access | Phishing email with malicious link | Initial Access | Phishing: Spearphishing Link | T1566.002 |
| Credential Access | GoPhish fake M365 login page captures credentials | Credential Access | Input Capture: Web Portal Capture | T1056.003 |
| Defense Evasion / Persistence | Attacker signs in using phished credentials | Defense Evasion | Valid Accounts: Cloud Accounts | T1078.004 |
| Discovery | Multiple failed sign-in attempts before success | Credential Access | Brute Force: Password Spraying | T1110.003 |

---

## Architecture Diagram

<img width="598" height="634" src="https://github.com/user-attachments/assets/a33972da-2d16-4de1-a49b-1fca9d4ecaa7" />

---

## Lessons Learned

- Started with a multi-service architecture using App Service, Azure Functions, and Blob Storage for credential capture. Consolidating everything onto the GoPhish VM was simpler and more effective — taught me to start lean and only add complexity when there's a clear reason.

- Building the detection rules after running the attack gave me a much better understanding of what sign-in log telemetry actually looks like — writing KQL against real data is completely different from following a tutorial.

- Would add Conditional Access and MFA in the next iteration. This lab proved that no matter how strong a password is, it's useless once it's phished — layered defenses are what actually stop the attack chain.
