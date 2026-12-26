# Windows PowerShell 5.1. No user profiles or external modules are required.
param(
    [Parameter(Mandatory=$true)][string]$Mode,
    [string]$KeyPath,
    [ValidateSet('PSina','PSinaDB')][string]$Name
)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$WarningPreference = 'SilentlyContinue'
$root = 'C:\Program Files\PSina'
$operator = [Security.Principal.WindowsIdentity]::GetCurrent()
$admins = @('S-1-5-18','S-1-5-32-544')
$trustedInstaller = 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464'
$writeMask = 0xD0156 # Create, write, delete, change ACL, change owner.
$failure = 'windows_platform_failed'

function Get-PsinaSid([string]$ServiceName) {
    $acct = [Security.Principal.NTAccount]::new("NT SERVICE\$ServiceName")
    return $acct.Translate([Security.Principal.SecurityIdentifier]).Value
}

function Assert-PsinaPath([string]$Path) {
    $attrs = [IO.File]::GetAttributes($Path)
    if ($attrs -band [IO.FileAttributes]::ReparsePoint) { throw 'reparse' }
}

function Set-PsinaAccess([string]$Path,[string]$Sid,[string]$Rights) {
    Assert-PsinaPath $Path
    $acl = [Security.AccessControl.DirectorySecurity]::new()
    $acl.SetAccessRuleProtection($true,$false)
    $principals = $admins
    if ($Sid) { $principals += $Sid }
    foreach ($principal in $principals) {
        $permission = if ($principal -eq $Sid) { $Rights } else { 'FullControl' }
        $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
            [Security.Principal.SecurityIdentifier]::new($principal),
            [Security.AccessControl.FileSystemRights]$permission,
            [Security.AccessControl.InheritanceFlags]'ContainerInherit,ObjectInherit',
            [Security.AccessControl.PropagationFlags]::None,
            [Security.AccessControl.AccessControlType]::Allow))
    }
    [IO.Directory]::SetAccessControl($Path,$acl)
}

function Assert-PsinaAccess([string]$Path,[string]$Reader,[switch]$CanWrite,[switch]$Parent,[switch]$Source) {
    Assert-PsinaPath $Path
    $acl = if ([IO.Directory]::Exists($Path)) {
        [IO.Directory]::GetAccessControl($Path)
    } else {
        [IO.File]::GetAccessControl($Path)
    }
    $allowed = $admins
    if ($Source) { $allowed += $operator.User.Value }
    if ($Parent) { $allowed += $trustedInstaller }
    $owner = $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value
    if ($owner -notin ($allowed + @($operator.User.Value,$Reader))) { throw 'owner' }
    $rules = $acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])
    $hasAccess = $false
    $administrative = $false
    foreach ($rule in $rules) {
        if ($rule.AccessControlType -ne 'Allow') { continue }
        $sid = $rule.IdentityReference.Value
        $rights = [long]$rule.FileSystemRights
        if ($sid -in $allowed) { $administrative = $true; continue }
        if ($rule.PropagationFlags -band [Security.AccessControl.PropagationFlags]::InheritOnly) {
            if ($Parent) { continue }
            throw 'unexpected inheritance'
        }
        if ($Reader -and $sid -eq $Reader) {
            if (!$CanWrite -and ($rights -band $writeMask)) { throw 'write' }
            if ($rights -band 1) { $hasAccess = $true }
        } elseif (!$Parent -or ($rights -band $writeMask)) { throw 'unexpected access' }
    }
    if (!$administrative -or ($Reader -and !$hasAccess)) { throw 'missing access' }
}

function Assert-PsinaTree([string]$Path,[string]$Reader) {
    Assert-PsinaAccess $Path $Reader
    foreach ($entry in Get-ChildItem -LiteralPath $Path -Force) {
        if ($entry.PSIsContainer) { Assert-PsinaTree $entry.FullName $Reader }
        else { Assert-PsinaAccess $entry.FullName $Reader }
    }
}

function Assert-PsinaProcess([uint32]$ProcessId,[string]$Sid,[string]$Executable) {
    $p = Get-CimInstance -ClassName Win32_Process -Filter "ProcessId=$ProcessId"
    if (!$p -or $p.ExecutablePath -ne $Executable) { throw 'process' }
    $account = Invoke-CimMethod -InputObject $p -MethodName GetOwnerSid
    if ($account.ReturnValue -ne 0 -or $account.Sid -ne $Sid) { throw 'service token' }
}

function Get-PsinaServices {
    $result = @{}
    $services = Get-CimInstance -ClassName Win32_Service -Filter "Name='PSina' OR Name='PSinaDB'"
    foreach ($svc in $services) {
        $key = Get-ItemProperty -LiteralPath ("HKLM:\SYSTEM\CurrentControlSet\Services\" + $svc.Name)
        # SCM names are case insensitive. Do not lose a collision when the
        # management interface returns the registered spelling as a JSON key.
        $canonical = if ($svc.Name -ieq 'PSina') { 'PSina' } else { 'PSinaDB' }
        if ($key.Type -ne 16) { throw 'not an own process service' }
        $result[$canonical] = @{
            image = $svc.PathName
            account = $svc.StartName
            mode = $svc.StartMode
            state = $svc.State.ToLowerInvariant()
            pid = $svc.ProcessId
            dependency = ($key.DependOnService -join ',')
            minimal = (($key.RequiredPrivileges -join ',') -eq 'SeChangeNotifyPrivilege')
        }
    }
    return $result
}

try {
    $failure = 'administrator_required'
    $principal = [Security.Principal.WindowsPrincipal]::new($operator)
    if (!$principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'admin' }
    $failure = 'installation_permissions'
    Assert-PsinaAccess 'C:\Program Files' -Parent
    if ($Mode -eq 'protect') {
        Set-PsinaAccess $root
    } elseif ([IO.Directory]::Exists($root)) {
        Assert-PsinaAccess $root
    }
    if ($KeyPath) {
        $failure = 'secret_permissions'
        Assert-PsinaAccess $KeyPath -Source
    }
    $failure = 'windows_platform_failed'
    $reply = @{ok=$true}
    switch ($Mode) {
        'inspect' { $reply = Get-PsinaServices }
        'protect' { Assert-PsinaAccess $root }
        'init-acl' {
            $failure = 'init_permissions'
            $db = Get-PsinaSid 'PSinaDB'
            Set-PsinaAccess "$root\payload\postgres" $db 'ReadAndExecute'
            Set-PsinaAccess "$root\payload\bin" $db 'ReadAndExecute'
            Set-PsinaAccess "$root\db" $db 'Modify'
        }
        'initialized' {
            $failure = 'initdb_failed'
            $svc = Get-Service -Name 'PSinaDB'
            $svc.WaitForStatus('Stopped',[TimeSpan]::FromSeconds(120))
            $svc.Dispose()
            $ended = Get-CimInstance -ClassName Win32_Service -Filter "Name='PSinaDB'"
            if (!$ended -or $ended.ExitCode -ne 0) { throw 'initdb' }
        }
        'database-acl' {
            $failure = 'database_permissions'
            $db = Get-PsinaSid 'PSinaDB'
            Set-PsinaAccess "$root\payload\postgres" $db 'ReadAndExecute'
            Set-PsinaAccess "$root\db\data" $db 'Modify'
            Set-PsinaAccess "$root\db"
            if (!(Get-Service -Name 'PSina' -ErrorAction SilentlyContinue)) {
                Set-PsinaAccess "$root\payload\bin"
            }
        }
        'application-acl' {
            $failure = 'application_permissions'
            $app = Get-PsinaSid 'PSina'
            Set-PsinaAccess "$root\payload\bin" $app 'ReadAndExecute'
            Set-PsinaAccess "$root\app" $app 'ReadAndExecute'
            Assert-PsinaTree "$root\app" $app
        }
        { $_ -in @('started','stopped') } {
            $failure = 'service_timeout'
            $target = if ($Mode -eq 'started') { 'Running' } else { 'Stopped' }
            $svc = Get-Service -Name $Name
            $svc.WaitForStatus($target,[TimeSpan]::FromSeconds(105))
            $svc.Dispose()
        }
        'removed' {
            $failure = 'service_removal_pending'
            $limit = [DateTime]::UtcNow.AddSeconds(15)
            while ((Get-PsinaServices).Count -ne 0) {
                if ([DateTime]::UtcNow -gt $limit) { throw 'pending' }
                Start-Sleep -Milliseconds 250
            }
        }
        'proof' {
            $failure = 'service_identity_invalid'
            $reply = Get-PsinaServices
            $app = Get-PsinaSid 'PSina'
            $db = Get-PsinaSid 'PSinaDB'
            if ($app -eq $db -or $app -notlike 'S-1-5-80-*' -or $db -notlike 'S-1-5-80-*') { throw 'sid' }
            Assert-PsinaProcess $reply.PSina.pid $app "$root\payload\bin\psina-server.exe"
            Assert-PsinaProcess $reply.PSinaDB.pid $db "$root\payload\postgres\bin\pg_ctl.exe"
            $postmaster = Get-Content -LiteralPath "$root\db\data\postmaster.pid" -TotalCount 1
            Assert-PsinaProcess $postmaster $db "$root\payload\postgres\bin\postgres.exe"
            $failure = 'service_acl_invalid'
            Assert-PsinaTree "$root\app" $app
            Assert-PsinaTree "$root\admin"
            Assert-PsinaAccess "$root\db\initpw"
            Assert-PsinaAccess "$root\db\data" $db -CanWrite
            Assert-PsinaAccess "$root\db\data\postgresql.conf" $db -CanWrite
            Assert-PsinaAccess "$root\payload\bin\psina-server.exe" $app
            Assert-PsinaAccess "$root\payload\postgres\bin\postgres.exe" $db
        }
        default { throw 'invalid action' }
    }
    [Console]::Out.WriteLine((ConvertTo-Json -InputObject $reply -Depth 4 -Compress))
} catch {
    if ($failure -in @('installation_permissions','service_acl_invalid','application_permissions','secret_permissions')) {
        $reason = switch ($_.Exception.Message) {
            'owner' { 'owner' }
            'reparse' { 'reparse' }
            'unexpected access' { 'access' }
            'unexpected inheritance' { 'inheritance' }
            'missing access' { 'missing' }
            'write' { 'write' }
            default { 'query' }
        }
        if ($failure -ne 'secret_permissions') { $failure += "_$reason" }
    }
    # Only emit a static error class and source line. Never include a path or command text.
    if ($failure -notin @('administrator_required','secret_permissions')) {
        $line = $_.InvocationInfo.ScriptLineNumber
        $kind = $_.Exception.GetType().Name.ToLowerInvariant()
        $failure += "_${line}_$kind"
    }
    [Console]::Error.WriteLine($failure)
    exit 1
}
