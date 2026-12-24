# PC Inspector - local, read-only Windows diagnostics
# Compatible with Windows PowerShell 5.1 and PowerShell 7 on Windows.
# No changes are made to system settings, processes, files, or accounts.

Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing
[System.Windows.Forms.Application]::EnableVisualStyles()

$script:AppTitle = "PC Inspector"
$script:SignatureCache = @{}
$script:StartupSignatureCache = @{}
$script:LastRefresh = $null

function Test-IsAdministrator {
    try {
        $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
        $principal = [Security.Principal.WindowsPrincipal]::new($identity)
        return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    } catch { return $false }
}

function Get-ProcessContext {
    param([string]$Name, [int]$ProcessId, [string]$Path)
    if ($ProcessId -eq 0 -or $ProcessId -eq 4 -or $Name -eq "System") { return "Núcleo do Windows" }
    $core = @("smss.exe","csrss.exe","wininit.exe","winlogon.exe","services.exe","lsass.exe","lsm.exe","fontdrvhost.exe","registry")
    if ($core -contains $Name.ToLowerInvariant()) { return "Componente central do Windows" }
    if ($Name -ieq "svchost.exe") { return "Host de serviços do Windows" }
    if ($Path -match '^[A-Za-z]:\\Windows\\') { return "Executável localizado na pasta do Windows" }
    if ($Path) { return "Caminho disponível; origem precisa ser avaliada" }
    return "Origem não confirmada (caminho indisponível)"
}

function Get-SafeValue {
    param([scriptblock]$Action, $Default = "Indisponível")
    try { & $Action } catch { $Default }
}

function Get-ProcessInventory {
    $items = @(Get-CimInstance Win32_Process -ErrorAction Stop | ForEach-Object {
        $p = $_
        $path = [string]$p.ExecutablePath

        # Win32_Process may omit ExecutablePath for protected processes or
        # when access is restricted. Try the Process API as a secondary source.
        if (-not $path) {
            try {
                $processObject = Get-Process -Id $p.ProcessId -ErrorAction Stop
                $path = [string]$processObject.MainModule.FileName
            } catch {
                # Keep the path unavailable when Windows denies access.
            }
        }

        $signature = "Não consultada (caminho indisponível)"
        if ($path) {
            if (-not $script:SignatureCache.ContainsKey($path)) {
                try {
                    $sig = Get-AuthenticodeSignature -LiteralPath $path -ErrorAction Stop
                    $script:SignatureCache[$path] = if ($sig.Status -eq "Valid") {
                        "Assinatura válida"
                    } elseif ($sig.Status -eq "NotSigned") {
                        "Não assinado"
                    } else {
                        "Assinatura: $($sig.Status)"
                    }
                } catch { $script:SignatureCache[$path] = "Não verificado" }
            }
            $signature = $script:SignatureCache[$path]
        }
        [pscustomobject]@{
            Processo = $p.Name
            PID = $p.ProcessId
            "Uso de memória (MB)" = if ($p.WorkingSetSize) { [math]::Round($p.WorkingSetSize / 1MB, 1) } else { 0 }
            Contexto = Get-ProcessContext -Name $p.Name -ProcessId $p.ProcessId -Path $path
            Assinatura = $signature
            Caminho = if ($path) { $path } else { "Caminho não acessível" }
        }
    })
    return $items | Sort-Object Processo
}

function Get-NetworkAddressScope {
    param([string]$Address)
    if ([string]::IsNullOrWhiteSpace($Address)) { return "Não identificado" }
    if ($Address -in @("0.0.0.0", "::")) { return "Todas as interfaces" }
    try { $ip = [System.Net.IPAddress]::Parse($Address) } catch { return "Não identificado" }
    if ([System.Net.IPAddress]::IsLoopback($ip)) { return "Loopback" }
    if ($ip.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetwork) {
        $b = $ip.GetAddressBytes()
        if ($b[0] -eq 10 -or ($b[0] -eq 172 -and $b[1] -ge 16 -and $b[1] -le 31) -or ($b[0] -eq 192 -and $b[1] -eq 168)) { return "Privado (rede local)" }
        if ($b[0] -eq 169 -and $b[1] -eq 254) { return "Link-local" }
        if ($b[0] -ge 224 -or $b[0] -eq 0) { return "Especial/reservado" }
        if ($b[0] -eq 100 -and $b[1] -ge 64 -and $b[1] -le 127) { return "Compartilhado (CGNAT)" }
        return "Externo"
    }
    if ($ip.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetworkV6) {
        $b = $ip.GetAddressBytes()
        if ($b[0] -eq 0xFE -and ($b[1] -band 0xC0) -eq 0x80) { return "Link-local" }
        if (($b[0] -band 0xFE) -eq 0xFC) { return "Privado (rede local)" }
        if ($ip.IsIPv6Multicast) { return "Especial/reservado" }
        return "Externo"
    }
    return "Não identificado"
}

function Format-NetworkEndpoint {
    param([string]$Address, [int]$Port)
    if ($Address -match ':') { return ("[{0}]:{1}" -f $Address,$Port) }
    return ("{0}:{1}" -f $Address,$Port)
}

function Get-HttpSysListenerMap {
    $map = @{}
    try {
        $lines = @(& netsh.exe http show servicestate 2>$null)
        for ($i = 0; $i -lt $lines.Count; $i++) {
            if ($lines[$i] -match '(?i)https?://[^:/]+:(\d+)/') {
                $port = [int]$Matches[1]
                $end = [Math]::Min($lines.Count - 1, $i + 30)
                $service = ""
                $imagePath = ""
                for ($j = $i; $j -le $end; $j++) {
                    if (-not $imagePath -and $lines[$j] -match '(?i)(?:imagem|image):\s*(.+)

function Get-UserInventory {
    $rows = [System.Collections.Generic.List[object]]::new()
    try {
        Get-LocalUser -ErrorAction Stop | ForEach-Object {
            $rows.Add([pscustomobject]@{ Conta=$_.Name; Ativa=$_.Enabled; "Último acesso"=$_.LastLogon; Descrição=$_.Description; Grupo="—" })
        }
        try {
            # Resolve the built-in Administrators group by SID, independent of Windows display language.
            $adminGroup = Get-LocalGroup -SID "S-1-5-32-544" -ErrorAction Stop
            Get-LocalGroupMember -Group $adminGroup.Name -ErrorAction Stop | ForEach-Object {
                $name = $_.Name
                $account = ($name -split '\\')[-1]
                $match = $rows | Where-Object { $_.Conta -eq $account }
                if ($match) { $match.Grupo = "Administrador" }
                else { $rows.Add([pscustomobject]@{Conta=$name;Ativa="—";"Último acesso"="—";Descrição="Membro do grupo";Grupo="Administrador"}) }
            }
        } catch {
            # Group membership may be unavailable on localized or restricted systems.
        }
    } catch {
        $rows.Add([pscustomobject]@{Conta="Não foi possível consultar contas locais";Ativa="—";"Último acesso"="—";Descrição=$_.Exception.Message;Grupo="—"})
    }
    return $rows
}

function Resolve-StartupExecutable {
    param([string]$Command)

    if ([string]::IsNullOrWhiteSpace($Command)) { return "" }
    $expanded = [Environment]::ExpandEnvironmentVariables($Command.Trim())
    $candidate = ""

    # Resolve bare shortcut names in common Start Menu folders without launching them.
    if ($expanded -match '^(?:"([^"]+\.lnk)"|(\S+\.lnk))') {
        $shortcut = if ($Matches[1]) { $Matches[1] } else { $Matches[2] }
        $shortcutPaths = @()
        if ([System.IO.Path]::IsPathRooted($shortcut)) {
            $shortcutPaths += $shortcut
        } else {
            $shortcutName = [System.IO.Path]::GetFileName($shortcut)
            $shortcutPaths += @(
                (Join-Path $env:APPDATA "Microsoft\Windows\Start Menu\Programs\Startup\$shortcutName"),
                (Join-Path $env:ProgramData "Microsoft\Windows\Start Menu\Programs\Startup\$shortcutName"),
                (Join-Path $env:APPDATA "Microsoft\Windows\Start Menu\Programs\$shortcutName"),
                (Join-Path $env:ProgramData "Microsoft\Windows\Start Menu\Programs\$shortcutName")
            )
        }
        $shortcutPath = $shortcutPaths | Where-Object { Test-Path -LiteralPath $_ -PathType Leaf } | Select-Object -First 1
        if ($shortcutPath) {
            $shell = $null
            try {
                $shell = New-Object -ComObject WScript.Shell
                $link = $shell.CreateShortcut($shortcutPath)
                $candidate = [string]$link.TargetPath
                if ($link.Arguments) { $candidate = ($candidate + " " + [string]$link.Arguments).Trim() }
            } catch { }
            finally {
                if ($shell) { [void][System.Runtime.InteropServices.Marshal]::ReleaseComObject($shell) }
            }
        }
    }

    if (-not $candidate) {
        if ($expanded -match '^\s*"([^"]+)"') {
            $candidate = $Matches[1]
        } elseif ($expanded -match '^\s*(.+?\.exe)(?:\s|$)') {
            $candidate = $Matches[1].Trim('"')
        } elseif ($expanded -match '^\s*(.+?\.com)(?:\s|$)') {
            $candidate = $Matches[1].Trim('"')
        } else {
            $candidate = ($expanded -split '\s+', 2)[0].Trim('"')
        }
    }

    $candidate = [Environment]::ExpandEnvironmentVariables($candidate.Trim())
    if (-not $candidate) { return "" }

    try {
        if (Test-Path -LiteralPath $candidate -PathType Leaf) {
            return (Get-Item -LiteralPath $candidate -ErrorAction Stop).FullName
        }
    } catch { }

    # Resolve bare executable names against the local command search path only.
    if (-not [System.IO.Path]::IsPathRooted($candidate)) {
        try {
            $resolved = Get-Command -Name $candidate -CommandType Application -ErrorAction Stop | Select-Object -First 1
            if ($resolved -and $resolved.Source) { return [string]$resolved.Source }
        } catch { }
    }
    return $candidate
}

function Get-StartupFileAssessment {
    param([string]$Executable, [string]$EntryName, [string]$TaskPath = "")

    $exists = $false
    $manufacturer = "Não identificado"
    $signature = "Não verificada"
    $context = "Origem não confirmada"
    $displayPath = if ($Executable) { $Executable } else { "Executável não identificado" }

    if ($TaskPath -like "\Microsoft\Windows\*") {
        $context = "Tarefa do Windows"
    } elseif ($EntryName -match '(?i)ollama' -or $Executable -match '(?i)\\Ollama\\') {
        $context = "Aplicativo conhecido: Ollama"
    } elseif ($Executable -match '^[A-Za-z]:\\Windows\\') {
        $context = "Executável na pasta do Windows"
    } elseif ($Executable -match '^[A-Za-z]:\\Program Files(?: \(x86\))?\\') {
        $context = "Aplicativo instalado"
    }

    if ($Executable -and (Test-Path -LiteralPath $Executable -PathType Leaf)) {
        $exists = $true
        try {
            $file = Get-Item -LiteralPath $Executable -ErrorAction Stop
            if ($file.VersionInfo.CompanyName) { $manufacturer = [string]$file.VersionInfo.CompanyName }
        } catch { }

        if (-not $script:StartupSignatureCache.ContainsKey($Executable)) {
            # Reuse the process inventory result when this file was already checked.
            if ($script:SignatureCache.ContainsKey($Executable)) {
                $script:StartupSignatureCache[$Executable] = [pscustomobject]@{Status=[string]$script:SignatureCache[$Executable];Publisher=""}
            } else {
                try {
                    $sig = Get-AuthenticodeSignature -LiteralPath $Executable -ErrorAction Stop
                    $publisher = ""
                    if ($sig.SignerCertificate) {
                        $publisher = $sig.SignerCertificate.GetNameInfo([System.Security.Cryptography.X509Certificates.X509NameType]::SimpleName, $false)
                    }
                    $script:StartupSignatureCache[$Executable] = [pscustomobject]@{
                        Status = if ($sig.Status -eq "Valid") { "Assinatura válida" } elseif ($sig.Status -eq "NotSigned") { "Não assinado" } else { "Assinatura: $($sig.Status)" }
                        Publisher = $publisher
                    }
                } catch {
                    $script:StartupSignatureCache[$Executable] = [pscustomobject]@{Status="Não verificada";Publisher=""}
                }
            }
        }
        $cached = $script:StartupSignatureCache[$Executable]
        $signature = [string]$cached.Status
        if ($cached.Publisher) { $manufacturer = [string]$cached.Publisher }
        $knownPublisher = $manufacturer -match '(?i)Brave Software|Epic Games|Valve|Electronic Arts|Blizzard|GOG|Proton|Google|Microsoft|Gen Digital|AVG|Logitech|Epson|NVIDIA|Ollama'
        if ($context -eq "Origem não confirmada" -and $signature -eq "Assinatura válida" -and $knownPublisher) {
            $context = "Aplicativo conhecido (assinatura válida)"
        }
    } elseif ($Executable) {
        $signature = "Arquivo não localizado"
        if ($context -eq "Origem não confirmada") { $context = "Caminho não resolvido" }
    } else {
        $signature = "Executável não identificado"
    }

    if (-not $exists -and $context -eq "Aplicativo conhecido: Ollama") {
        $context = "Aplicativo conhecido: Ollama (caminho não resolvido)"
    }

    return [pscustomobject]@{
        Executável = $displayPath
        Fabricante = $manufacturer
        Assinatura = $signature
        Contexto = $context
    }
}

function Format-StartupTaskTrigger {
    param($Triggers)
    $descriptions = @()
    foreach ($trigger in @($Triggers)) {
        if ($null -eq $trigger) { continue }
        $type = if ($trigger.CimClass -and $trigger.CimClass.CimClassName) { [string]$trigger.CimClass.CimClassName } else { "" }
        if ([string]::IsNullOrWhiteSpace($type)) { continue }
        switch -Regex ($type) {
            "BootTrigger" { $descriptions += "Inicialização do sistema"; break }
            "LogonTrigger" { $descriptions += "Logon do usuário"; break }
            "DailyTrigger" { $descriptions += "Diariamente"; break }
            "WeeklyTrigger" { $descriptions += "Semanalmente"; break }
            "MonthlyTrigger" { $descriptions += "Mensalmente"; break }
            "IdleTrigger" { $descriptions += "Quando o sistema fica ocioso"; break }
            "EventTrigger" { $descriptions += "Evento do sistema"; break }
            "TimeTrigger" { $descriptions += "Agendada por horário"; break }
            default { $descriptions += "Gatilho: $($type -replace 'MSFT_Task','' -replace 'Trigger','')" }
        }
    }
    $descriptions = @($descriptions | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
    if ($descriptions.Count -eq 0) { return "Não identificado" }
    return (($descriptions | Select-Object -Unique) -join "; ")
}

function Get-StartupInventory {
    $rows = [System.Collections.Generic.List[object]]::new()
    try {
        Get-CimInstance Win32_StartupCommand -ErrorAction Stop | ForEach-Object {
            $entry = $_
            $command = [string]$entry.Command
            $executable = Resolve-StartupExecutable -Command $command
            $assessment = Get-StartupFileAssessment -Executable $executable -EntryName ([string]$entry.Name)
            $rows.Add([pscustomobject]@{
                Tipo = "Programa de inicialização"
                Nome = [string]$entry.Name
                Usuário = [string]$entry.User
                Estado = "Registrado para iniciar"
                Gatilho = "Logon/inicialização"
                Fabricante = $assessment.Fabricante
                Assinatura = $assessment.Assinatura
                Executável = $assessment.Executável
                Contexto = $assessment.Contexto
                Detalhes = $command
            })
        }
    } catch {
        $rows.Add([pscustomobject]@{Tipo="Programa de inicialização";Nome="Consulta indisponível";Usuário="";Estado="";Gatilho="";Fabricante="";Assinatura="";Executável="";Contexto="";Detalhes=$_.Exception.Message})
    }

    try {
        Get-ScheduledTask -ErrorAction Stop | ForEach-Object {
            $task = $_
            $state = [string]$task.State
            $stateLabel = switch ($state) {
                "Ready" { "Habilitada/pronta" }
                "Disabled" { "Desativada" }
                "Running" { "Em execução no momento da coleta" }
                "Queued" { "Na fila" }
                default { $state }
            }
            $actions = @($task.Actions)
            $actionDetails = @()
            $executables = @()
            $assessments = @()
            foreach ($action in $actions) {
                $execute = [string]$action.Execute
                $arguments = [string]$action.Arguments
                if ($execute) {
                    $resolved = Resolve-StartupExecutable -Command $execute
                    $executables += $resolved
                    $assessments += (Get-StartupFileAssessment -Executable $resolved -EntryName $task.TaskName -TaskPath $task.TaskPath)
                }
                $actionDetails += (($execute + " " + $arguments).Trim())
            }

            $firstAssessment = $assessments | Select-Object -First 1
            if ($firstAssessment) {
                $manufacturer = $firstAssessment.Fabricante
                $signature = $firstAssessment.Assinatura
                $context = $firstAssessment.Contexto
                if ($assessments.Count -gt 1) {
                    $signature = (($assessments | ForEach-Object { $_.Assinatura } | Select-Object -Unique) -join "; ")
                    $manufacturer = (($assessments | ForEach-Object { $_.Fabricante } | Select-Object -Unique) -join "; ")
                }
            } else {
                $manufacturer = if ($task.TaskPath -like "\Microsoft\Windows\*") { "Microsoft/Windows" } else { "Não identificado" }
                $signature = "Ação interna ou sem executável"
                $context = if ($task.TaskPath -like "\Microsoft\Windows\*") { "Tarefa do Windows" } else { "Ação não executável ou não identificada" }
            }

            $principal = [string]$task.Principal.UserId
            $rows.Add([pscustomobject]@{
                Tipo = "Tarefa agendada"
                Nome = [string]$task.TaskName
                Usuário = $principal
                Estado = $stateLabel
                Gatilho = Format-StartupTaskTrigger -Triggers $task.Triggers
                Fabricante = $manufacturer
                Assinatura = $signature
                Executável = if ($executables.Count) { ($executables | Select-Object -Unique) -join " | " } else { "—" }
                Contexto = $context
                Detalhes = ($actionDetails -join " | ")
            })
        }
    } catch {
        $rows.Add([pscustomobject]@{Tipo="Tarefa agendada";Nome="Consulta indisponível";Usuário="";Estado="";Gatilho="";Fabricante="";Assinatura="";Executável="";Contexto="";Detalhes=$_.Exception.Message})
    }
    return $rows
}

function Get-ServiceInventory {
    $rows = [System.Collections.Generic.List[object]]::new()
    try {
        $services = @(Get-CimInstance Win32_Service -ErrorAction Stop)
        foreach ($service in $services) {
            $serviceKey = "HKLM:\SYSTEM\CurrentControlSet\Services\$($service.Name)"
            $registryImagePath = ""
            $serviceDll = ""
            try {
                $registryData = Get-ItemProperty -LiteralPath $serviceKey -ErrorAction Stop
                $registryImagePath = [string]$registryData.ImagePath
                $serviceDll = [string](Get-ItemProperty -LiteralPath "$serviceKey\Parameters" -Name ServiceDll -ErrorAction SilentlyContinue).ServiceDll
            } catch { }

            $rawPath = [string]$service.PathName
            if ([string]::IsNullOrWhiteSpace($rawPath)) { $rawPath = $registryImagePath }
            $rawPath = [Environment]::ExpandEnvironmentVariables($rawPath).Trim()
            $serviceDll = [Environment]::ExpandEnvironmentVariables($serviceDll).Trim()
            $rawPath = $rawPath -replace '(?i)^\\SystemRoot', $env:SystemRoot
            $executable = ""
            if ($rawPath -match '^"([^"]+)"') {
                $executable = $Matches[1]
            } elseif ($rawPath -match '^(.+?\.exe)(?:\s|$)') {
                $executable = $Matches[1].Trim('"')
            } elseif ($rawPath -match '^(.+?\.sys)(?:\s|$)') {
                $executable = $Matches[1].Trim('"')
            }

            $manufacturer = "Não identificado"
            $signature = "Executável não identificado"
            $context = "Consulta limitada: caminho do binário não disponível"
            $displayExecutable = if ($executable) { $executable } elseif ($serviceDll) { "DLL do serviço: $serviceDll" } else { "Executável não identificado" }

            if ($executable -and (Test-Path -LiteralPath $executable -PathType Leaf)) {
                try {
                    $file = Get-Item -LiteralPath $executable -ErrorAction Stop
                    if ($file.VersionInfo.CompanyName) { $manufacturer = [string]$file.VersionInfo.CompanyName }
                } catch { }
                if ($script:SignatureCache.ContainsKey($executable)) {
                    $signature = [string]$script:SignatureCache[$executable]
                } else {
                    try {
                        $sig = Get-AuthenticodeSignature -LiteralPath $executable -ErrorAction Stop
                        $signature = if ($sig.Status -eq "Valid") { "Assinatura válida" } elseif ($sig.Status -eq "NotSigned") { "Não assinado" } else { "Assinatura: $($sig.Status)" }
                        $script:SignatureCache[$executable] = $signature
                        if ($manufacturer -eq "Não identificado" -and $sig.SignerCertificate) {
                            $subject = [string]$sig.SignerCertificate.Subject
                            if ($subject -match '(?:^|,)\s*CN=([^,]+)') { $manufacturer = $Matches[1].Trim() }
                        }
                    } catch { $signature = "Não verificada" }
                }

                if ($manufacturer -match '(?i)Microsoft|Windows') {
                    $context = "Componente do Windows"
                } elseif ($manufacturer -match '(?i)AVG|Gen Digital|NVIDIA|Logitech|Epson|Google|Adobe|Valve|Brave|Epic|Electronic Arts|Blizzard|Ollama|Proton|OpenAI') {
                    $context = "Aplicativo conhecido"
                } elseif ($executable -match '^[A-Za-z]:\\Windows\\') {
                    $context = "Executável na pasta do Windows"
                } elseif ($signature -eq "Assinatura válida") {
                    $context = "Executável assinado; fabricante não reconhecido"
                }
            } elseif ($executable) {
                $signature = "Arquivo não localizado"
                $context = "Caminho obtido, mas arquivo não localizado"
            }

            if ($executable -match '(?i)\\svchost\.exe$') {
                $context = "Host compartilhado de serviços do Windows"
            }

            if (-not $executable -and $service.Name -match '^(?i:LSM|McmSvc|NetSetupSvc|PlutonQcService)$') {
                $context = "Serviço conhecido do Windows; binário não exposto pela consulta"
                if ($signature -eq "Executável não identificado") { $signature = "Não avaliada: binário não identificado" }
            } elseif (-not $executable -and $serviceDll -and (Test-Path -LiteralPath $serviceDll -PathType Leaf)) {
                $context = "Serviço hospedado; DLL localizada"
                if ($signature -eq "Executável não identificado") { $signature = "DLL localizada; assinatura não avaliada" }
            }

            $startMode = switch ([string]$service.StartMode) {
                "Auto" { "Automático" }
                "Manual" { "Manual" }
                "Disabled" { "Desativado" }
                "Boot" { "Inicialização (driver)" }
                "System" { "Sistema (driver)" }
                default { [string]$service.StartMode }
            }
            if ($service.StartMode -eq "Auto") {
                try {
                    $delayed = (Get-ItemProperty -LiteralPath $serviceKey -Name DelayedAutoStart -ErrorAction SilentlyContinue).DelayedAutoStart
                    if ($delayed -eq 1) { $startMode = "Automático (atraso)" }
                } catch { }
            }
            $serviceType = if ([string]$service.ServiceType -match '(?i)kernel|file system') { "Driver/sistema" } else { "Serviço" }
            $serviceState = switch ([string]$service.State) {
                "Running" { "Em execução" }
                "Stopped" { "Parado" }
                "Start Pending" { "Iniciando" }
                "Stop Pending" { "Parando" }
                "Paused" { "Pausado" }
                "Pause Pending" { "Pausando" }
                "Continue Pending" { "Retomando" }
                default { [string]$service.State }
            }
            $details = $rawPath
            if ($serviceDll) { $details = ($details + " | DLL do serviço: " + $serviceDll).Trim(" |") }

            $rows.Add([pscustomobject]@{
                Serviço = [string]$service.Name
                Nome = [string]$service.DisplayName
                Tipo = $serviceType
                Estado = $serviceState
                Inicialização = $startMode
                Usuário = [string]$service.StartName
                PID = [string]$service.ProcessId
                Fabricante = $manufacturer
                Assinatura = $signature
                Executável = $displayExecutable
                Contexto = $context
                Detalhes = $details
            })
        }
    } catch {
        $rows.Add([pscustomobject]@{Serviço="Consulta indisponível";Nome="";Tipo="";Estado="";Inicialização="";Usuário="";PID="";Fabricante="";Assinatura="";Executável="";Contexto="";Detalhes=$_.Exception.Message})
    }
    return $rows
}
function Get-ProtectionSnapshot {
    $result = [ordered]@{
        "Microsoft Defender" = "Não foi possível consultar"
        "Proteção em tempo real" = "Não disponível"
        "Assinaturas do Defender" = "Não disponível"
        "Firewall (Domínio)" = "Não disponível"
        "Firewall (Privado)" = "Não disponível"
        "Firewall (Público)" = "Não disponível"
        "Detecções recentes" = "Não disponível"
    }
    try {
        $d = Get-MpComputerStatus -ErrorAction Stop
        $result["Microsoft Defender"] = if ($d.AMServiceEnabled) { "Serviço ativo" } else { "Serviço inativo" }
        $result["Proteção em tempo real"] = if ($d.RealTimeProtectionEnabled) { "Ativada" } else { "Desativada" }
        $result["Assinaturas do Defender"] = $d.AntivirusSignatureLastUpdated
    } catch { }
    try {
        Get-NetFirewallProfile -ErrorAction Stop | ForEach-Object {
            $result["Firewall ($($_.Name))"] = if ($_.Enabled) { "Ativado" } else { "Desativado" }
        }
    } catch { }
    try {
        $threats = @(Get-MpThreatDetection -ErrorAction Stop)
        $result["Detecções recentes"] = if ($threats.Count) { "$($threats.Count) registro(s) encontrado(s)" } else { "Nenhuma detecção registrada" }
    } catch { }
    return [pscustomobject]$result
}

function New-Grid {
    param([System.Windows.Forms.TabPage]$Page)
    $grid = [System.Windows.Forms.DataGridView]::new()
    $grid.Dock = "Fill"
    $grid.ReadOnly = $true
    $grid.AllowUserToAddRows = $false
    $grid.AllowUserToDeleteRows = $false
    $grid.AllowUserToResizeRows = $false
    $grid.MultiSelect = $false
    $grid.SelectionMode = "FullRowSelect"
    $grid.AutoSizeColumnsMode = "DisplayedCells"
    $grid.BackgroundColor = [System.Drawing.Color]::White
    $grid.BorderStyle = "None"
    $grid.RowHeadersVisible = $false
    $grid.EnableHeadersVisualStyles = $false
    $grid.ColumnHeadersDefaultCellStyle.BackColor = [System.Drawing.Color]::FromArgb(238,242,247)
    $grid.ColumnHeadersDefaultCellStyle.ForeColor = [System.Drawing.Color]::FromArgb(45,55,72)
    $grid.ColumnHeadersDefaultCellStyle.Font = [System.Drawing.Font]::new("Segoe UI",9,[System.Drawing.FontStyle]::Bold)
    $grid.DefaultCellStyle.Font = [System.Drawing.Font]::new("Segoe UI",9)
    $grid.DefaultCellStyle.SelectionBackColor = [System.Drawing.Color]::FromArgb(220,235,250)
    $grid.DefaultCellStyle.SelectionForeColor = [System.Drawing.Color]::FromArgb(25,35,50)
    $Page.Controls.Add($grid)
    return $grid
}

function Set-GridData {
    param($Grid, $Data)

    # DataGridView binds more reliably to a DataTable than to PowerShell's
    # automatically generated arrays of PSCustomObject instances.
    $table = [System.Data.DataTable]::new()
    $items = @($Data)

    if ($items.Count -gt 0 -and $null -ne $items[0]) {
        $properties = @($items[0].PSObject.Properties | Where-Object {
            $_.MemberType -in @("NoteProperty", "Property", "AliasProperty")
        })

        foreach ($property in $properties) {
            [void]$table.Columns.Add([string]$property.Name, [string])
        }

        foreach ($item in $items) {
            $row = $table.NewRow()
            foreach ($property in $properties) {
                $value = $item.PSObject.Properties[$property.Name].Value
                if ($null -eq $value) {
                    $row[$property.Name] = ""
                } elseif ($value -is [datetime]) {
                    $row[$property.Name] = $value.ToString("dd/MM/yyyy HH:mm:ss")
                } else {
                    $row[$property.Name] = [string]$value
                }
            }
            [void]$table.Rows.Add($row)
        }
    }

    $Grid.AutoGenerateColumns = $true
    $Grid.DataSource = $null
    $Grid.DataSource = $table

    foreach ($column in $Grid.Columns) {
        if ($column.Name -match "Caminho|Executável|Comando|Endereço remoto|Serviço|Contexto|Descrição") {
            # Fill distributes available space without imposing a minimum
            # that may exceed the current grid/client width.
            $column.AutoSizeMode = "Fill"
        }
    }
}

$form = [System.Windows.Forms.Form]::new()
$form.Text = "$script:AppTitle — diagnóstico local do Windows"
$form.Size = [System.Drawing.Size]::new(1180,760)
$form.MinimumSize = [System.Drawing.Size]::new(900,600)
$form.StartPosition = "CenterScreen"
$form.BackColor = [System.Drawing.Color]::FromArgb(246,248,251)
$form.Font = [System.Drawing.Font]::new("Segoe UI",9)

$header = [System.Windows.Forms.Panel]::new()
$header.Dock = "Top"
$header.Height = 82
$header.BackColor = [System.Drawing.Color]::FromArgb(29,45,67)
$heading = [System.Windows.Forms.Label]::new()
$heading.Text = "PC Inspector"
$heading.ForeColor = [System.Drawing.Color]::White
$heading.Font = [System.Drawing.Font]::new("Segoe UI",19,[System.Drawing.FontStyle]::Bold)
$heading.Location = [System.Drawing.Point]::new(22,10)
$heading.AutoSize = $true
$header.Controls.Add($heading)

$subheading = [System.Windows.Forms.Label]::new()
$subheading.Text = "Visão local de processos, rede e proteção — modo somente leitura"
$subheading.ForeColor = [System.Drawing.Color]::FromArgb(205,215,228)
$subheading.Location = [System.Drawing.Point]::new(25,49)
$subheading.AutoSize = $true
$header.Controls.Add($subheading)

$headerActions = [System.Windows.Forms.FlowLayoutPanel]::new()
$headerActions.Dock = "Right"
$headerActions.Width = 410
$headerActions.Height = 82
$headerActions.FlowDirection = "RightToLeft"
$headerActions.WrapContents = $false
$headerActions.Padding = [System.Windows.Forms.Padding]::new(10,22,12,0)
$headerActions.BackColor = [System.Drawing.Color]::Transparent

$refreshAll = [System.Windows.Forms.Button]::new()
$refreshAll.Text = "Atualizar tudo"
$refreshAll.Size = [System.Drawing.Size]::new(118,34)
$refreshAll.Margin = [System.Windows.Forms.Padding]::new(5,0,0,0)
$refreshAll.BackColor = [System.Drawing.Color]::FromArgb(65,130,190)
$refreshAll.ForeColor = [System.Drawing.Color]::White
$refreshAll.FlatStyle = "Flat"
$refreshAll.FlatAppearance.BorderSize = 0
[void]$headerActions.Controls.Add($refreshAll)

$copyTab = [System.Windows.Forms.Button]::new()
$adminButton = [System.Windows.Forms.Button]::new()
$adminButton.Text = "Executar como admin"
$adminButton.Size = [System.Drawing.Size]::new(138,34)
$adminButton.Margin = [System.Windows.Forms.Padding]::new(0,0,5,0)
$adminButton.BackColor = [System.Drawing.Color]::FromArgb(105,90,135)
$adminButton.ForeColor = [System.Drawing.Color]::White
$adminButton.FlatStyle = "Flat"
$adminButton.FlatAppearance.BorderSize = 0
[void]$headerActions.Controls.Add($adminButton)

$copyTab.Text = "Copiar aba"
$copyTab.Size = [System.Drawing.Size]::new(118,34)
$copyTab.Margin = [System.Windows.Forms.Padding]::new(0,0,5,0)
$copyTab.BackColor = [System.Drawing.Color]::FromArgb(80,105,135)
$copyTab.ForeColor = [System.Drawing.Color]::White
$copyTab.FlatStyle = "Flat"
$copyTab.FlatAppearance.BorderSize = 0
[void]$headerActions.Controls.Add($copyTab)
[void]$header.Controls.Add($headerActions)
$headerActions.BringToFront()

$tabs = [System.Windows.Forms.TabControl]::new()
$tabs.Dock = "Fill"
$tabs.Font = [System.Drawing.Font]::new("Segoe UI",9)
$form.Controls.Add($tabs)
$tabs.SendToBack()
$form.Controls.Add($header)

$tabOverview = [System.Windows.Forms.TabPage]::new("Visão geral")
$tabNetwork = [System.Windows.Forms.TabPage]::new("Rede")
$tabProcesses = [System.Windows.Forms.TabPage]::new("Processos")
$tabUsers = [System.Windows.Forms.TabPage]::new("Usuários")
$tabStartup = [System.Windows.Forms.TabPage]::new("Inicialização")
$tabProtection = [System.Windows.Forms.TabPage]::new("Proteção")
$tabServices = [System.Windows.Forms.TabPage]::new("Serviços")
@($tabOverview,$tabNetwork,$tabProcesses,$tabUsers,$tabStartup,$tabProtection,$tabServices) | ForEach-Object { $_.BackColor = [System.Drawing.Color]::White; $tabs.TabPages.Add($_) }

$overviewPanel = [System.Windows.Forms.Panel]::new()
$overviewPanel.Dock = "Fill"
$overviewPanel.Padding = [System.Windows.Forms.Padding]::new(18)
$tabOverview.Controls.Add($overviewPanel)

$machineLabel = [System.Windows.Forms.Label]::new()
$machineLabel.Text = "Preparando diagnóstico..."
$machineLabel.Font = [System.Drawing.Font]::new("Segoe UI",13,[System.Drawing.FontStyle]::Bold)
$machineLabel.Location = [System.Drawing.Point]::new(20,18)
$machineLabel.AutoSize = $true
$overviewPanel.Controls.Add($machineLabel)

$summaryLabel = [System.Windows.Forms.Label]::new()
$summaryLabel.Text = "Clique em Atualizar tudo para coletar as informações."
$summaryLabel.Location = [System.Drawing.Point]::new(22,52)
$summaryLabel.Size = [System.Drawing.Size]::new(1050,48)
$overviewPanel.Controls.Add($summaryLabel)

$alertTitle = [System.Windows.Forms.Label]::new()
$alertTitle.Text = "Pontos que merecem atenção"
$alertTitle.Font = [System.Drawing.Font]::new("Segoe UI",11,[System.Drawing.FontStyle]::Bold)
$alertTitle.Location = [System.Drawing.Point]::new(22,115)
$alertTitle.AutoSize = $true
$overviewPanel.Controls.Add($alertTitle)

$alerts = [System.Windows.Forms.TextBox]::new()
$alerts.Location = [System.Drawing.Point]::new(22,148)
$alerts.Size = [System.Drawing.Size]::new(1080,390)
$alerts.Anchor = "Top,Bottom,Left,Right"
$alerts.Font = [System.Drawing.Font]::new("Segoe UI",10)
$alerts.Multiline = $true
$alerts.ReadOnly = $true
$alerts.WordWrap = $true
$alerts.ScrollBars = "Vertical"
$alerts.BorderStyle = "FixedSingle"
$overviewPanel.Controls.Add($alerts)

$gridNetwork = New-Grid $tabNetwork
$gridProcesses = New-Grid $tabProcesses
$gridUsers = New-Grid $tabUsers
$gridStartup = New-Grid $tabStartup
$gridProtection = New-Grid $tabProtection
$gridServices = New-Grid $tabServices

$status = [System.Windows.Forms.StatusStrip]::new()
$statusLabel = [System.Windows.Forms.ToolStripStatusLabel]::new()
$statusLabel.Text = "Pronto. As consultas podem ser limitadas sem privilégios de administrador."
[void]$status.Items.Add($statusLabel)
$form.Controls.Add($status)

function Update-Overview {
    $computer = $env:COMPUTERNAME
    $os = Get-CimInstance Win32_OperatingSystem -ErrorAction SilentlyContinue
    $machineLabel.Text = "$computer  •  $env:USERNAME"
    if ($os) {
        $summaryLabel.Text = "$($os.Caption) | Versão $($os.Version) | Verificação: $(Get-Date -Format 'dd/MM/yyyy HH:mm:ss')"
    }

    $alerts.Clear()
    $findings = [System.Collections.Generic.List[string]]::new()
    $checksAvailable = 0
    $checksOk = 0
    $attentionCount = 0
    $investigateCount = 0

    # Defender: a disabled real-time protection is worth checking, but may be
    # expected when another antivirus product is managing protection.
    try {
        $defender = Get-MpComputerStatus -ErrorAction Stop
        $checksAvailable++
        if ($defender.AMServiceEnabled -and $defender.RealTimeProtectionEnabled) {
            $checksOk++
            $findings.Add("NORMAL | Microsoft Defender: serviço ativo e proteção em tempo real ativada.")
        } else {
            $details = [System.Collections.Generic.List[string]]::new()
            if (-not $defender.AMServiceEnabled) { $details.Add("serviço do Defender inativo") }
            if (-not $defender.RealTimeProtectionEnabled) { $details.Add("proteção em tempo real desativada") }

            # Security Center registration is a useful clue that another antivirus
            # product is installed, but does not by itself prove that it is active.
            $otherAntivirus = @()
            try {
                $otherAntivirus = @(Get-CimInstance -Namespace "root/SecurityCenter2" -ClassName AntiVirusProduct -ErrorAction Stop |
                    Where-Object { $_.displayName -and $_.displayName -notmatch "Microsoft Defender|Windows Defender" } |
                    Select-Object -ExpandProperty displayName -Unique)
            } catch { }

            if ($otherAntivirus.Count -gt 0) {
                $checksOk++
                $findings.Add("INFORMAÇÃO | Microsoft Defender: $($details -join '; '). Outro antivírus registrado no Centro de Segurança do Windows: $($otherAntivirus -join ', '). Confira se a proteção desse produto está ativa.")
            } else {
                $investigateCount++
                $findings.Add("INVESTIGAR | Microsoft Defender: $($details -join '; '). Não foi possível confirmar outro antivírus registrado. Abra Segurança do Windows e confira quem está gerenciando a proteção. Isso não prova infecção.")
            }
        }
    } catch {
        $findings.Add("INFORMAÇÃO | Não foi possível consultar o Defender nesta sessão. Pode ser limitação de permissão, edição do Windows ou disponibilidade do recurso.")
    }

    # Firewall: report each disabled profile separately; profiles not currently
    # in use may legitimately have a different state.
    try {
        $profiles = @(Get-NetFirewallProfile -ErrorAction Stop)
        if ($profiles.Count -gt 0) {
            $checksAvailable++
            $disabledProfiles = @($profiles | Where-Object { -not $_.Enabled })
            if ($disabledProfiles.Count -eq 0) {
                $checksOk++
                $findings.Add("NORMAL | Firewall do Windows: todos os perfis consultados estão ativados.")
            } else {
                foreach ($profile in $disabledProfiles) {
                    $investigateCount++
                    $findings.Add("INVESTIGAR | Firewall ($($profile.Name)): aparece desativado. Confira se esse perfil corresponde à rede em uso e se há outro firewall instalado.")
                }
            }
        } else {
            $findings.Add("INFORMAÇÃO | O Windows não retornou perfis de Firewall.")
        }
    } catch {
        $findings.Add("INFORMAÇÃO | Não foi possível consultar o Firewall. A coleta pode depender de permissões ou componentes disponíveis no Windows.")
    }

    # Process indicators are deliberately advisory. Unsigned applications and
    # files in user-writable folders are common and must never be called malware.
    $processTable = $gridProcesses.DataSource
    if ($null -ne $processTable -and $processTable -is [System.Data.DataTable]) {
        $unsigned = @($processTable.Rows | Where-Object { $_["Assinatura"] -eq "Não assinado" -and $_["Caminho"] -ne "Caminho não acessível" })
        $unusualPath = @($processTable.Rows | Where-Object { $_["Caminho"] -match '\\(Temp|Downloads)\\' })
        $unknownPath = @($processTable.Rows | Where-Object { $_["Caminho"] -eq "Caminho não acessível" })
        $checksAvailable++
        if ($unsigned.Count -eq 0 -and $unusualPath.Count -eq 0 -and $unknownPath.Count -eq 0) {
            $checksOk++
            $findings.Add("NORMAL | Processos: nenhum dos indicadores simples (sem assinatura ou caminho em Temp/Downloads) foi encontrado.")
        } else {
            if ($unsigned.Count -gt 0) {
                $attentionCount++
                $findings.Add("ATENÇÃO | $($unsigned.Count) processo(s) sem assinatura digital. Isso é comum em programas legítimos; se não reconhecer algum, confira o caminho e a origem antes de tomar qualquer ação.")
            }
            if ($unusualPath.Count -gt 0) {
                $attentionCount++
                $findings.Add("ATENÇÃO | $($unusualPath.Count) processo(s) estão em Temp ou Downloads. A localização merece conferência, mas não indica malware por si só.")
            }
        }
        if ($unknownPath.Count -gt 0) {
            $findings.Add("INFORMAÇÃO | O caminho de $($unknownPath.Count) processo(s) não pôde ser consultado. Isso pode ocorrer com processos protegidos ou por limitações de permissão; eles não foram tratados como suspeitos nem como arquivos sem assinatura.")
        }
    } else {
        $findings.Add("INFORMAÇÃO | A análise simples de processos não ficou disponível. Atualize a coleta para incluir esse resultado.")
    }

    if ($investigateCount -eq 0 -and $attentionCount -eq 0 -and $checksAvailable -gt 0 -and $checksOk -eq $checksAvailable) {
        $summaryLabel.Text = "As verificações básicas disponíveis não apontaram indicadores que precisem de atenção. Isso não é garantia de ausência de ameaças."
    } elseif ($investigateCount -gt 0 -or $attentionCount -gt 0) {
        $summaryLabel.Text = "$investigateCount item(ns) para investigar e $attentionCount item(ns) de atenção. Leia as explicações abaixo; nenhum desses indicadores confirma malware."
    } else {
        $summaryLabel.Text = "Coleta concluída, mas algumas verificações não estavam disponíveis. Consulte os itens informativos abaixo."
    }

    foreach ($finding in $findings) { $alerts.AppendText("$finding`r`n`r`n") }
    $alerts.AppendText("ESCOPO | Esta versão faz uma triagem básica. Não avalia profundamente cada conexão, tarefa agendada ou processo e não substitui um antivírus.")
}
function Copy-CurrentTab {
    param([bool]$MaskNetworkAddresses = $false)
    try {
        $tab = $tabs.SelectedTab
        $builder = [System.Text.StringBuilder]::new()
        [void]$builder.AppendLine("PC Inspector — $($tab.Text)")
        [void]$builder.AppendLine("Copiado em: $(Get-Date -Format 'dd/MM/yyyy HH:mm:ss')")
        [void]$builder.AppendLine()

        if ($tab -eq $tabOverview) {
            [void]$builder.AppendLine($machineLabel.Text)
            [void]$builder.AppendLine($summaryLabel.Text)
            [void]$builder.AppendLine()
            [void]$builder.AppendLine("Pontos que merecem atenção:")
            [void]$builder.AppendLine($alerts.Text)
        } else {
            $grid = switch ($tab) {
                { $_ -eq $tabNetwork } { $gridNetwork; break }
                { $_ -eq $tabProcesses } { $gridProcesses; break }
                { $_ -eq $tabUsers } { $gridUsers; break }
                { $_ -eq $tabStartup } { $gridStartup; break }
                { $_ -eq $tabProtection } { $gridProtection; break }
                { $_ -eq $tabServices } { $gridServices; break }
            }

            if ($null -eq $grid -or $grid.Columns.Count -eq 0) {
                [void]$builder.AppendLine("Nenhum dado disponível nesta aba. Clique em Atualizar tudo.")
            } else {
                $headers = @($grid.Columns | ForEach-Object { $_.HeaderText })
                [void]$builder.AppendLine(($headers -join "`t"))
                foreach ($row in $grid.Rows) {
                    if (-not $row.IsNewRow) {
                        $values = @($row.Cells | ForEach-Object {
                            $value = ([string]$_.Value) -replace '[\r\n\t]', ' '
                            $header = [string]$grid.Columns[$_.ColumnIndex].HeaderText
                            if ($MaskNetworkAddresses -and $tab -eq $tabNetwork -and $header -match '^Endereço (local|remoto)$') {
                                $value = Mask-NetworkEndpoint -Endpoint $value
                            }
                            $value
                        })
                        [void]$builder.AppendLine(($values -join "`t"))
                    }
                }
            }
        }

        if ($MaskNetworkAddresses -and $tab -eq $tabNetwork) {
            [void]$builder.Insert(0, ("PRIVACIDADE | Endereços IP mascarados para compartilhamento; portas e demais dados foram preservados." + [Environment]::NewLine))
        }
        [System.Windows.Forms.Clipboard]::SetText($builder.ToString())
        $copyMode = if ($MaskNetworkAddresses -and $tab -eq $tabNetwork) { " com censura de IPs" } else { " sem censura adicional" }
        $statusLabel.Text = "Aba '$($tab.Text)' copiada$copyMode. Você já pode colar no chat."
    } catch {
        $statusLabel.Text = "Não foi possível copiar a aba: $($_.Exception.Message)"
        [System.Windows.Forms.MessageBox]::Show($_.Exception.Message,"Erro ao copiar","OK","Warning") | Out-Null
    }
}

function Refresh-All {
    $form.UseWaitCursor = $true
    $statusLabel.Text = "Coletando informações..."
    [System.Windows.Forms.Application]::DoEvents()
    try {
        Set-GridData $gridNetwork (Get-NetworkInventory)
        Set-GridData $gridProcesses (Get-ProcessInventory)
        Set-GridData $gridUsers (Get-UserInventory)
        Set-GridData $gridStartup (Get-StartupInventory)
        Set-GridData $gridServices (Get-ServiceInventory)
        $protection = Get-ProtectionSnapshot
        Set-GridData $gridProtection @($protection.PSObject.Properties | ForEach-Object { [pscustomobject]@{Verificação=$_.Name;Resultado=[string]$_.Value} })
        Update-Overview
        $script:LastRefresh = Get-Date
        $statusLabel.Text = "Atualizado em $($script:LastRefresh.ToString('dd/MM/yyyy HH:mm:ss')). Algumas consultas podem exigir administrador."
    } catch {
        $statusLabel.Text = "A coleta encontrou um erro: $($_.Exception.Message)"
        [System.Windows.Forms.MessageBox]::Show($_.Exception.Message,"Erro na coleta","OK","Warning") | Out-Null
    } finally {
        $form.UseWaitCursor = $false
    }
}

$copyTab.Add_Click({
    if ($tabs.SelectedTab -eq $tabNetwork) {
        $copyMenu = [System.Windows.Forms.ContextMenuStrip]::new()
        $maskedItem = $copyMenu.Items.Add("Copiar com censura (recomendado)")
        $plainItem = $copyMenu.Items.Add("Copiar sem censura")
        $maskedItem.Add_Click({ Copy-CurrentTab -MaskNetworkAddresses $true })
        $plainItem.Add_Click({ Copy-CurrentTab -MaskNetworkAddresses $false })
        $copyMenu.Show($copyTab, [System.Drawing.Point]::new(0, $copyTab.Height))
    } else {
        Copy-CurrentTab
    }
})
$adminButton.Add_Click({
    if (Test-IsAdministrator) {
        $statusLabel.Text = "O PC Inspector já está sendo executado como administrador."
        return
    }
    try {
        $hostExe = (Get-Process -Id $PID -ErrorAction Stop).Path
        $scriptPath = $PSCommandPath
        if (-not $hostExe -or -not $scriptPath) { throw "Não foi possível localizar o PowerShell ou o arquivo do programa." }
        $arguments = '-NoProfile -ExecutionPolicy Bypass -STA -File "' + $scriptPath + '"'
        Start-Process -FilePath $hostExe -ArgumentList $arguments -Verb RunAs -ErrorAction Stop
        $statusLabel.Text = "Solicitação de nova janela com privilégios de administrador enviada."
    } catch {
        $statusLabel.Text = "A elevação não foi iniciada: $($_.Exception.Message)"
    }
})
$refreshAll.Add_Click({ Refresh-All })
$form.Add_Shown({ Refresh-All })
[void]$form.ShowDialog()
) { $imagePath = $Matches[1].Trim() }
                    if (-not $service -and $lines[$j] -match '(?i)servi.{0,2}os:\s*(.+)

function Get-UserInventory {
    $rows = [System.Collections.Generic.List[object]]::new()
    try {
        Get-LocalUser -ErrorAction Stop | ForEach-Object {
            $rows.Add([pscustomobject]@{ Conta=$_.Name; Ativa=$_.Enabled; "Último acesso"=$_.LastLogon; Descrição=$_.Description; Grupo="—" })
        }
        try {
            # Resolve the built-in Administrators group by SID, independent of Windows display language.
            $adminGroup = Get-LocalGroup -SID "S-1-5-32-544" -ErrorAction Stop
            Get-LocalGroupMember -Group $adminGroup.Name -ErrorAction Stop | ForEach-Object {
                $name = $_.Name
                $account = ($name -split '\\')[-1]
                $match = $rows | Where-Object { $_.Conta -eq $account }
                if ($match) { $match.Grupo = "Administrador" }
                else { $rows.Add([pscustomobject]@{Conta=$name;Ativa="—";"Último acesso"="—";Descrição="Membro do grupo";Grupo="Administrador"}) }
            }
        } catch {
            # Group membership may be unavailable on localized or restricted systems.
        }
    } catch {
        $rows.Add([pscustomobject]@{Conta="Não foi possível consultar contas locais";Ativa="—";"Último acesso"="—";Descrição=$_.Exception.Message;Grupo="—"})
    }
    return $rows
}

function Resolve-StartupExecutable {
    param([string]$Command)

    if ([string]::IsNullOrWhiteSpace($Command)) { return "" }
    $expanded = [Environment]::ExpandEnvironmentVariables($Command.Trim())
    $candidate = ""

    # Resolve bare shortcut names in common Start Menu folders without launching them.
    if ($expanded -match '^(?:"([^"]+\.lnk)"|(\S+\.lnk))') {
        $shortcut = if ($Matches[1]) { $Matches[1] } else { $Matches[2] }
        $shortcutPaths = @()
        if ([System.IO.Path]::IsPathRooted($shortcut)) {
            $shortcutPaths += $shortcut
        } else {
            $shortcutName = [System.IO.Path]::GetFileName($shortcut)
            $shortcutPaths += @(
                (Join-Path $env:APPDATA "Microsoft\Windows\Start Menu\Programs\Startup\$shortcutName"),
                (Join-Path $env:ProgramData "Microsoft\Windows\Start Menu\Programs\Startup\$shortcutName"),
                (Join-Path $env:APPDATA "Microsoft\Windows\Start Menu\Programs\$shortcutName"),
                (Join-Path $env:ProgramData "Microsoft\Windows\Start Menu\Programs\$shortcutName")
            )
        }
        $shortcutPath = $shortcutPaths | Where-Object { Test-Path -LiteralPath $_ -PathType Leaf } | Select-Object -First 1
        if ($shortcutPath) {
            $shell = $null
            try {
                $shell = New-Object -ComObject WScript.Shell
                $link = $shell.CreateShortcut($shortcutPath)
                $candidate = [string]$link.TargetPath
                if ($link.Arguments) { $candidate = ($candidate + " " + [string]$link.Arguments).Trim() }
            } catch { }
            finally {
                if ($shell) { [void][System.Runtime.InteropServices.Marshal]::ReleaseComObject($shell) }
            }
        }
    }

    if (-not $candidate) {
        if ($expanded -match '^\s*"([^"]+)"') {
            $candidate = $Matches[1]
        } elseif ($expanded -match '^\s*(.+?\.exe)(?:\s|$)') {
            $candidate = $Matches[1].Trim('"')
        } elseif ($expanded -match '^\s*(.+?\.com)(?:\s|$)') {
            $candidate = $Matches[1].Trim('"')
        } else {
            $candidate = ($expanded -split '\s+', 2)[0].Trim('"')
        }
    }

    $candidate = [Environment]::ExpandEnvironmentVariables($candidate.Trim())
    if (-not $candidate) { return "" }

    try {
        if (Test-Path -LiteralPath $candidate -PathType Leaf) {
            return (Get-Item -LiteralPath $candidate -ErrorAction Stop).FullName
        }
    } catch { }

    # Resolve bare executable names against the local command search path only.
    if (-not [System.IO.Path]::IsPathRooted($candidate)) {
        try {
            $resolved = Get-Command -Name $candidate -CommandType Application -ErrorAction Stop | Select-Object -First 1
            if ($resolved -and $resolved.Source) { return [string]$resolved.Source }
        } catch { }
    }
    return $candidate
}

function Get-StartupFileAssessment {
    param([string]$Executable, [string]$EntryName, [string]$TaskPath = "")

    $exists = $false
    $manufacturer = "Não identificado"
    $signature = "Não verificada"
    $context = "Origem não confirmada"
    $displayPath = if ($Executable) { $Executable } else { "Executável não identificado" }

    if ($TaskPath -like "\Microsoft\Windows\*") {
        $context = "Tarefa do Windows"
    } elseif ($EntryName -match '(?i)ollama' -or $Executable -match '(?i)\\Ollama\\') {
        $context = "Aplicativo conhecido: Ollama"
    } elseif ($Executable -match '^[A-Za-z]:\\Windows\\') {
        $context = "Executável na pasta do Windows"
    } elseif ($Executable -match '^[A-Za-z]:\\Program Files(?: \(x86\))?\\') {
        $context = "Aplicativo instalado"
    }

    if ($Executable -and (Test-Path -LiteralPath $Executable -PathType Leaf)) {
        $exists = $true
        try {
            $file = Get-Item -LiteralPath $Executable -ErrorAction Stop
            if ($file.VersionInfo.CompanyName) { $manufacturer = [string]$file.VersionInfo.CompanyName }
        } catch { }

        if (-not $script:StartupSignatureCache.ContainsKey($Executable)) {
            # Reuse the process inventory result when this file was already checked.
            if ($script:SignatureCache.ContainsKey($Executable)) {
                $script:StartupSignatureCache[$Executable] = [pscustomobject]@{Status=[string]$script:SignatureCache[$Executable];Publisher=""}
            } else {
                try {
                    $sig = Get-AuthenticodeSignature -LiteralPath $Executable -ErrorAction Stop
                    $publisher = ""
                    if ($sig.SignerCertificate) {
                        $publisher = $sig.SignerCertificate.GetNameInfo([System.Security.Cryptography.X509Certificates.X509NameType]::SimpleName, $false)
                    }
                    $script:StartupSignatureCache[$Executable] = [pscustomobject]@{
                        Status = if ($sig.Status -eq "Valid") { "Assinatura válida" } elseif ($sig.Status -eq "NotSigned") { "Não assinado" } else { "Assinatura: $($sig.Status)" }
                        Publisher = $publisher
                    }
                } catch {
                    $script:StartupSignatureCache[$Executable] = [pscustomobject]@{Status="Não verificada";Publisher=""}
                }
            }
        }
        $cached = $script:StartupSignatureCache[$Executable]
        $signature = [string]$cached.Status
        if ($cached.Publisher) { $manufacturer = [string]$cached.Publisher }
        $knownPublisher = $manufacturer -match '(?i)Brave Software|Epic Games|Valve|Electronic Arts|Blizzard|GOG|Proton|Google|Microsoft|Gen Digital|AVG|Logitech|Epson|NVIDIA|Ollama'
        if ($context -eq "Origem não confirmada" -and $signature -eq "Assinatura válida" -and $knownPublisher) {
            $context = "Aplicativo conhecido (assinatura válida)"
        }
    } elseif ($Executable) {
        $signature = "Arquivo não localizado"
        if ($context -eq "Origem não confirmada") { $context = "Caminho não resolvido" }
    } else {
        $signature = "Executável não identificado"
    }

    if (-not $exists -and $context -eq "Aplicativo conhecido: Ollama") {
        $context = "Aplicativo conhecido: Ollama (caminho não resolvido)"
    }

    return [pscustomobject]@{
        Executável = $displayPath
        Fabricante = $manufacturer
        Assinatura = $signature
        Contexto = $context
    }
}

function Format-StartupTaskTrigger {
    param($Triggers)
    $descriptions = @()
    foreach ($trigger in @($Triggers)) {
        if ($null -eq $trigger) { continue }
        $type = if ($trigger.CimClass -and $trigger.CimClass.CimClassName) { [string]$trigger.CimClass.CimClassName } else { "" }
        if ([string]::IsNullOrWhiteSpace($type)) { continue }
        switch -Regex ($type) {
            "BootTrigger" { $descriptions += "Inicialização do sistema"; break }
            "LogonTrigger" { $descriptions += "Logon do usuário"; break }
            "DailyTrigger" { $descriptions += "Diariamente"; break }
            "WeeklyTrigger" { $descriptions += "Semanalmente"; break }
            "MonthlyTrigger" { $descriptions += "Mensalmente"; break }
            "IdleTrigger" { $descriptions += "Quando o sistema fica ocioso"; break }
            "EventTrigger" { $descriptions += "Evento do sistema"; break }
            "TimeTrigger" { $descriptions += "Agendada por horário"; break }
            default { $descriptions += "Gatilho: $($type -replace 'MSFT_Task','' -replace 'Trigger','')" }
        }
    }
    $descriptions = @($descriptions | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
    if ($descriptions.Count -eq 0) { return "Não identificado" }
    return (($descriptions | Select-Object -Unique) -join "; ")
}

function Get-StartupInventory {
    $rows = [System.Collections.Generic.List[object]]::new()
    try {
        Get-CimInstance Win32_StartupCommand -ErrorAction Stop | ForEach-Object {
            $entry = $_
            $command = [string]$entry.Command
            $executable = Resolve-StartupExecutable -Command $command
            $assessment = Get-StartupFileAssessment -Executable $executable -EntryName ([string]$entry.Name)
            $rows.Add([pscustomobject]@{
                Tipo = "Programa de inicialização"
                Nome = [string]$entry.Name
                Usuário = [string]$entry.User
                Estado = "Registrado para iniciar"
                Gatilho = "Logon/inicialização"
                Fabricante = $assessment.Fabricante
                Assinatura = $assessment.Assinatura
                Executável = $assessment.Executável
                Contexto = $assessment.Contexto
                Detalhes = $command
            })
        }
    } catch {
        $rows.Add([pscustomobject]@{Tipo="Programa de inicialização";Nome="Consulta indisponível";Usuário="";Estado="";Gatilho="";Fabricante="";Assinatura="";Executável="";Contexto="";Detalhes=$_.Exception.Message})
    }

    try {
        Get-ScheduledTask -ErrorAction Stop | ForEach-Object {
            $task = $_
            $state = [string]$task.State
            $stateLabel = switch ($state) {
                "Ready" { "Habilitada/pronta" }
                "Disabled" { "Desativada" }
                "Running" { "Em execução no momento da coleta" }
                "Queued" { "Na fila" }
                default { $state }
            }
            $actions = @($task.Actions)
            $actionDetails = @()
            $executables = @()
            $assessments = @()
            foreach ($action in $actions) {
                $execute = [string]$action.Execute
                $arguments = [string]$action.Arguments
                if ($execute) {
                    $resolved = Resolve-StartupExecutable -Command $execute
                    $executables += $resolved
                    $assessments += (Get-StartupFileAssessment -Executable $resolved -EntryName $task.TaskName -TaskPath $task.TaskPath)
                }
                $actionDetails += (($execute + " " + $arguments).Trim())
            }

            $firstAssessment = $assessments | Select-Object -First 1
            if ($firstAssessment) {
                $manufacturer = $firstAssessment.Fabricante
                $signature = $firstAssessment.Assinatura
                $context = $firstAssessment.Contexto
                if ($assessments.Count -gt 1) {
                    $signature = (($assessments | ForEach-Object { $_.Assinatura } | Select-Object -Unique) -join "; ")
                    $manufacturer = (($assessments | ForEach-Object { $_.Fabricante } | Select-Object -Unique) -join "; ")
                }
            } else {
                $manufacturer = if ($task.TaskPath -like "\Microsoft\Windows\*") { "Microsoft/Windows" } else { "Não identificado" }
                $signature = "Ação interna ou sem executável"
                $context = if ($task.TaskPath -like "\Microsoft\Windows\*") { "Tarefa do Windows" } else { "Ação não executável ou não identificada" }
            }

            $principal = [string]$task.Principal.UserId
            $rows.Add([pscustomobject]@{
                Tipo = "Tarefa agendada"
                Nome = [string]$task.TaskName
                Usuário = $principal
                Estado = $stateLabel
                Gatilho = Format-StartupTaskTrigger -Triggers $task.Triggers
                Fabricante = $manufacturer
                Assinatura = $signature
                Executável = if ($executables.Count) { ($executables | Select-Object -Unique) -join " | " } else { "—" }
                Contexto = $context
                Detalhes = ($actionDetails -join " | ")
            })
        }
    } catch {
        $rows.Add([pscustomobject]@{Tipo="Tarefa agendada";Nome="Consulta indisponível";Usuário="";Estado="";Gatilho="";Fabricante="";Assinatura="";Executável="";Contexto="";Detalhes=$_.Exception.Message})
    }
    return $rows
}

function Get-ServiceInventory {
    $rows = [System.Collections.Generic.List[object]]::new()
    try {
        $services = @(Get-CimInstance Win32_Service -ErrorAction Stop)
        foreach ($service in $services) {
            $serviceKey = "HKLM:\SYSTEM\CurrentControlSet\Services\$($service.Name)"
            $registryImagePath = ""
            $serviceDll = ""
            try {
                $registryData = Get-ItemProperty -LiteralPath $serviceKey -ErrorAction Stop
                $registryImagePath = [string]$registryData.ImagePath
                $serviceDll = [string](Get-ItemProperty -LiteralPath "$serviceKey\Parameters" -Name ServiceDll -ErrorAction SilentlyContinue).ServiceDll
            } catch { }

            $rawPath = [string]$service.PathName
            if ([string]::IsNullOrWhiteSpace($rawPath)) { $rawPath = $registryImagePath }
            $rawPath = [Environment]::ExpandEnvironmentVariables($rawPath).Trim()
            $serviceDll = [Environment]::ExpandEnvironmentVariables($serviceDll).Trim()
            $rawPath = $rawPath -replace '(?i)^\\SystemRoot', $env:SystemRoot
            $executable = ""
            if ($rawPath -match '^"([^"]+)"') {
                $executable = $Matches[1]
            } elseif ($rawPath -match '^(.+?\.exe)(?:\s|$)') {
                $executable = $Matches[1].Trim('"')
            } elseif ($rawPath -match '^(.+?\.sys)(?:\s|$)') {
                $executable = $Matches[1].Trim('"')
            }

            $manufacturer = "Não identificado"
            $signature = "Executável não identificado"
            $context = "Consulta limitada: caminho do binário não disponível"
            $displayExecutable = if ($executable) { $executable } elseif ($serviceDll) { "DLL do serviço: $serviceDll" } else { "Executável não identificado" }

            if ($executable -and (Test-Path -LiteralPath $executable -PathType Leaf)) {
                try {
                    $file = Get-Item -LiteralPath $executable -ErrorAction Stop
                    if ($file.VersionInfo.CompanyName) { $manufacturer = [string]$file.VersionInfo.CompanyName }
                } catch { }
                if ($script:SignatureCache.ContainsKey($executable)) {
                    $signature = [string]$script:SignatureCache[$executable]
                } else {
                    try {
                        $sig = Get-AuthenticodeSignature -LiteralPath $executable -ErrorAction Stop
                        $signature = if ($sig.Status -eq "Valid") { "Assinatura válida" } elseif ($sig.Status -eq "NotSigned") { "Não assinado" } else { "Assinatura: $($sig.Status)" }
                        $script:SignatureCache[$executable] = $signature
                        if ($manufacturer -eq "Não identificado" -and $sig.SignerCertificate) {
                            $subject = [string]$sig.SignerCertificate.Subject
                            if ($subject -match '(?:^|,)\s*CN=([^,]+)') { $manufacturer = $Matches[1].Trim() }
                        }
                    } catch { $signature = "Não verificada" }
                }

                if ($manufacturer -match '(?i)Microsoft|Windows') {
                    $context = "Componente do Windows"
                } elseif ($manufacturer -match '(?i)AVG|Gen Digital|NVIDIA|Logitech|Epson|Google|Adobe|Valve|Brave|Epic|Electronic Arts|Blizzard|Ollama|Proton|OpenAI') {
                    $context = "Aplicativo conhecido"
                } elseif ($executable -match '^[A-Za-z]:\\Windows\\') {
                    $context = "Executável na pasta do Windows"
                } elseif ($signature -eq "Assinatura válida") {
                    $context = "Executável assinado; fabricante não reconhecido"
                }
            } elseif ($executable) {
                $signature = "Arquivo não localizado"
                $context = "Caminho obtido, mas arquivo não localizado"
            }

            if ($executable -match '(?i)\\svchost\.exe$') {
                $context = "Host compartilhado de serviços do Windows"
            }

            if (-not $executable -and $service.Name -match '^(?i:LSM|McmSvc|NetSetupSvc|PlutonQcService)$') {
                $context = "Serviço conhecido do Windows; binário não exposto pela consulta"
                if ($signature -eq "Executável não identificado") { $signature = "Não avaliada: binário não identificado" }
            } elseif (-not $executable -and $serviceDll -and (Test-Path -LiteralPath $serviceDll -PathType Leaf)) {
                $context = "Serviço hospedado; DLL localizada"
                if ($signature -eq "Executável não identificado") { $signature = "DLL localizada; assinatura não avaliada" }
            }

            $startMode = switch ([string]$service.StartMode) {
                "Auto" { "Automático" }
                "Manual" { "Manual" }
                "Disabled" { "Desativado" }
                "Boot" { "Inicialização (driver)" }
                "System" { "Sistema (driver)" }
                default { [string]$service.StartMode }
            }
            if ($service.StartMode -eq "Auto") {
                try {
                    $delayed = (Get-ItemProperty -LiteralPath $serviceKey -Name DelayedAutoStart -ErrorAction SilentlyContinue).DelayedAutoStart
                    if ($delayed -eq 1) { $startMode = "Automático (atraso)" }
                } catch { }
            }
            $serviceType = if ([string]$service.ServiceType -match '(?i)kernel|file system') { "Driver/sistema" } else { "Serviço" }
            $serviceState = switch ([string]$service.State) {
                "Running" { "Em execução" }
                "Stopped" { "Parado" }
                "Start Pending" { "Iniciando" }
                "Stop Pending" { "Parando" }
                "Paused" { "Pausado" }
                "Pause Pending" { "Pausando" }
                "Continue Pending" { "Retomando" }
                default { [string]$service.State }
            }
            $details = $rawPath
            if ($serviceDll) { $details = ($details + " | DLL do serviço: " + $serviceDll).Trim(" |") }

            $rows.Add([pscustomobject]@{
                Serviço = [string]$service.Name
                Nome = [string]$service.DisplayName
                Tipo = $serviceType
                Estado = $serviceState
                Inicialização = $startMode
                Usuário = [string]$service.StartName
                PID = [string]$service.ProcessId
                Fabricante = $manufacturer
                Assinatura = $signature
                Executável = $displayExecutable
                Contexto = $context
                Detalhes = $details
            })
        }
    } catch {
        $rows.Add([pscustomobject]@{Serviço="Consulta indisponível";Nome="";Tipo="";Estado="";Inicialização="";Usuário="";PID="";Fabricante="";Assinatura="";Executável="";Contexto="";Detalhes=$_.Exception.Message})
    }
    return $rows
}
function Get-ProtectionSnapshot {
    $result = [ordered]@{
        "Microsoft Defender" = "Não foi possível consultar"
        "Proteção em tempo real" = "Não disponível"
        "Assinaturas do Defender" = "Não disponível"
        "Firewall (Domínio)" = "Não disponível"
        "Firewall (Privado)" = "Não disponível"
        "Firewall (Público)" = "Não disponível"
        "Detecções recentes" = "Não disponível"
    }
    try {
        $d = Get-MpComputerStatus -ErrorAction Stop
        $result["Microsoft Defender"] = if ($d.AMServiceEnabled) { "Serviço ativo" } else { "Serviço inativo" }
        $result["Proteção em tempo real"] = if ($d.RealTimeProtectionEnabled) { "Ativada" } else { "Desativada" }
        $result["Assinaturas do Defender"] = $d.AntivirusSignatureLastUpdated
    } catch { }
    try {
        Get-NetFirewallProfile -ErrorAction Stop | ForEach-Object {
            $result["Firewall ($($_.Name))"] = if ($_.Enabled) { "Ativado" } else { "Desativado" }
        }
    } catch { }
    try {
        $threats = @(Get-MpThreatDetection -ErrorAction Stop)
        $result["Detecções recentes"] = if ($threats.Count) { "$($threats.Count) registro(s) encontrado(s)" } else { "Nenhuma detecção registrada" }
    } catch { }
    return [pscustomobject]$result
}

function New-Grid {
    param([System.Windows.Forms.TabPage]$Page)
    $grid = [System.Windows.Forms.DataGridView]::new()
    $grid.Dock = "Fill"
    $grid.ReadOnly = $true
    $grid.AllowUserToAddRows = $false
    $grid.AllowUserToDeleteRows = $false
    $grid.AllowUserToResizeRows = $false
    $grid.MultiSelect = $false
    $grid.SelectionMode = "FullRowSelect"
    $grid.AutoSizeColumnsMode = "DisplayedCells"
    $grid.BackgroundColor = [System.Drawing.Color]::White
    $grid.BorderStyle = "None"
    $grid.RowHeadersVisible = $false
    $grid.EnableHeadersVisualStyles = $false
    $grid.ColumnHeadersDefaultCellStyle.BackColor = [System.Drawing.Color]::FromArgb(238,242,247)
    $grid.ColumnHeadersDefaultCellStyle.ForeColor = [System.Drawing.Color]::FromArgb(45,55,72)
    $grid.ColumnHeadersDefaultCellStyle.Font = [System.Drawing.Font]::new("Segoe UI",9,[System.Drawing.FontStyle]::Bold)
    $grid.DefaultCellStyle.Font = [System.Drawing.Font]::new("Segoe UI",9)
    $grid.DefaultCellStyle.SelectionBackColor = [System.Drawing.Color]::FromArgb(220,235,250)
    $grid.DefaultCellStyle.SelectionForeColor = [System.Drawing.Color]::FromArgb(25,35,50)
    $Page.Controls.Add($grid)
    return $grid
}

function Set-GridData {
    param($Grid, $Data)

    # DataGridView binds more reliably to a DataTable than to PowerShell's
    # automatically generated arrays of PSCustomObject instances.
    $table = [System.Data.DataTable]::new()
    $items = @($Data)

    if ($items.Count -gt 0 -and $null -ne $items[0]) {
        $properties = @($items[0].PSObject.Properties | Where-Object {
            $_.MemberType -in @("NoteProperty", "Property", "AliasProperty")
        })

        foreach ($property in $properties) {
            [void]$table.Columns.Add([string]$property.Name, [string])
        }

        foreach ($item in $items) {
            $row = $table.NewRow()
            foreach ($property in $properties) {
                $value = $item.PSObject.Properties[$property.Name].Value
                if ($null -eq $value) {
                    $row[$property.Name] = ""
                } elseif ($value -is [datetime]) {
                    $row[$property.Name] = $value.ToString("dd/MM/yyyy HH:mm:ss")
                } else {
                    $row[$property.Name] = [string]$value
                }
            }
            [void]$table.Rows.Add($row)
        }
    }

    $Grid.AutoGenerateColumns = $true
    $Grid.DataSource = $null
    $Grid.DataSource = $table

    foreach ($column in $Grid.Columns) {
        if ($column.Name -match "Caminho|Comando|Endereço remoto|Descrição") {
            # Fill distributes available space without imposing a minimum
            # that may exceed the current grid/client width.
            $column.AutoSizeMode = "Fill"
        }
    }
}

$form = [System.Windows.Forms.Form]::new()
$form.Text = "$script:AppTitle — diagnóstico local do Windows"
$form.Size = [System.Drawing.Size]::new(1180,760)
$form.MinimumSize = [System.Drawing.Size]::new(900,600)
$form.StartPosition = "CenterScreen"
$form.BackColor = [System.Drawing.Color]::FromArgb(246,248,251)
$form.Font = [System.Drawing.Font]::new("Segoe UI",9)

$header = [System.Windows.Forms.Panel]::new()
$header.Dock = "Top"
$header.Height = 82
$header.BackColor = [System.Drawing.Color]::FromArgb(29,45,67)
$heading = [System.Windows.Forms.Label]::new()
$heading.Text = "PC Inspector"
$heading.ForeColor = [System.Drawing.Color]::White
$heading.Font = [System.Drawing.Font]::new("Segoe UI",19,[System.Drawing.FontStyle]::Bold)
$heading.Location = [System.Drawing.Point]::new(22,10)
$heading.AutoSize = $true
$header.Controls.Add($heading)

$subheading = [System.Windows.Forms.Label]::new()
$subheading.Text = "Visão local de processos, rede e proteção — modo somente leitura"
$subheading.ForeColor = [System.Drawing.Color]::FromArgb(205,215,228)
$subheading.Location = [System.Drawing.Point]::new(25,49)
$subheading.AutoSize = $true
$header.Controls.Add($subheading)

$headerActions = [System.Windows.Forms.FlowLayoutPanel]::new()
$headerActions.Dock = "Right"
$headerActions.Width = 410
$headerActions.Height = 82
$headerActions.FlowDirection = "RightToLeft"
$headerActions.WrapContents = $false
$headerActions.Padding = [System.Windows.Forms.Padding]::new(10,22,12,0)
$headerActions.BackColor = [System.Drawing.Color]::Transparent

$refreshAll = [System.Windows.Forms.Button]::new()
$refreshAll.Text = "Atualizar tudo"
$refreshAll.Size = [System.Drawing.Size]::new(118,34)
$refreshAll.Margin = [System.Windows.Forms.Padding]::new(5,0,0,0)
$refreshAll.BackColor = [System.Drawing.Color]::FromArgb(65,130,190)
$refreshAll.ForeColor = [System.Drawing.Color]::White
$refreshAll.FlatStyle = "Flat"
$refreshAll.FlatAppearance.BorderSize = 0
[void]$headerActions.Controls.Add($refreshAll)

$copyTab = [System.Windows.Forms.Button]::new()
$adminButton = [System.Windows.Forms.Button]::new()
$adminButton.Text = "Executar como admin"
$adminButton.Size = [System.Drawing.Size]::new(138,34)
$adminButton.Margin = [System.Windows.Forms.Padding]::new(0,0,5,0)
$adminButton.BackColor = [System.Drawing.Color]::FromArgb(105,90,135)
$adminButton.ForeColor = [System.Drawing.Color]::White
$adminButton.FlatStyle = "Flat"
$adminButton.FlatAppearance.BorderSize = 0
[void]$headerActions.Controls.Add($adminButton)

$copyTab.Text = "Copiar aba"
$copyTab.Size = [System.Drawing.Size]::new(118,34)
$copyTab.Margin = [System.Windows.Forms.Padding]::new(0,0,5,0)
$copyTab.BackColor = [System.Drawing.Color]::FromArgb(80,105,135)
$copyTab.ForeColor = [System.Drawing.Color]::White
$copyTab.FlatStyle = "Flat"
$copyTab.FlatAppearance.BorderSize = 0
[void]$headerActions.Controls.Add($copyTab)
[void]$header.Controls.Add($headerActions)
$headerActions.BringToFront()

$tabs = [System.Windows.Forms.TabControl]::new()
$tabs.Dock = "Fill"
$tabs.Font = [System.Drawing.Font]::new("Segoe UI",9)
$form.Controls.Add($tabs)
$tabs.SendToBack()
$form.Controls.Add($header)

$tabOverview = [System.Windows.Forms.TabPage]::new("Visão geral")
$tabNetwork = [System.Windows.Forms.TabPage]::new("Rede")
$tabProcesses = [System.Windows.Forms.TabPage]::new("Processos")
$tabUsers = [System.Windows.Forms.TabPage]::new("Usuários")
$tabStartup = [System.Windows.Forms.TabPage]::new("Inicialização")
$tabProtection = [System.Windows.Forms.TabPage]::new("Proteção")
$tabServices = [System.Windows.Forms.TabPage]::new("Serviços")
@($tabOverview,$tabNetwork,$tabProcesses,$tabUsers,$tabStartup,$tabProtection,$tabServices) | ForEach-Object { $_.BackColor = [System.Drawing.Color]::White; $tabs.TabPages.Add($_) }

$overviewPanel = [System.Windows.Forms.Panel]::new()
$overviewPanel.Dock = "Fill"
$overviewPanel.Padding = [System.Windows.Forms.Padding]::new(18)
$tabOverview.Controls.Add($overviewPanel)

$machineLabel = [System.Windows.Forms.Label]::new()
$machineLabel.Text = "Preparando diagnóstico..."
$machineLabel.Font = [System.Drawing.Font]::new("Segoe UI",13,[System.Drawing.FontStyle]::Bold)
$machineLabel.Location = [System.Drawing.Point]::new(20,18)
$machineLabel.AutoSize = $true
$overviewPanel.Controls.Add($machineLabel)

$summaryLabel = [System.Windows.Forms.Label]::new()
$summaryLabel.Text = "Clique em Atualizar tudo para coletar as informações."
$summaryLabel.Location = [System.Drawing.Point]::new(22,52)
$summaryLabel.Size = [System.Drawing.Size]::new(1050,48)
$overviewPanel.Controls.Add($summaryLabel)

$alertTitle = [System.Windows.Forms.Label]::new()
$alertTitle.Text = "Pontos que merecem atenção"
$alertTitle.Font = [System.Drawing.Font]::new("Segoe UI",11,[System.Drawing.FontStyle]::Bold)
$alertTitle.Location = [System.Drawing.Point]::new(22,115)
$alertTitle.AutoSize = $true
$overviewPanel.Controls.Add($alertTitle)

$alerts = [System.Windows.Forms.TextBox]::new()
$alerts.Location = [System.Drawing.Point]::new(22,148)
$alerts.Size = [System.Drawing.Size]::new(1080,390)
$alerts.Anchor = "Top,Bottom,Left,Right"
$alerts.Font = [System.Drawing.Font]::new("Segoe UI",10)
$alerts.Multiline = $true
$alerts.ReadOnly = $true
$alerts.WordWrap = $true
$alerts.ScrollBars = "Vertical"
$alerts.BorderStyle = "FixedSingle"
$overviewPanel.Controls.Add($alerts)

$gridNetwork = New-Grid $tabNetwork
$gridProcesses = New-Grid $tabProcesses
$gridUsers = New-Grid $tabUsers
$gridStartup = New-Grid $tabStartup
$gridProtection = New-Grid $tabProtection
$gridServices = New-Grid $tabServices

$status = [System.Windows.Forms.StatusStrip]::new()
$statusLabel = [System.Windows.Forms.ToolStripStatusLabel]::new()
$statusLabel.Text = "Pronto. As consultas podem ser limitadas sem privilégios de administrador."
[void]$status.Items.Add($statusLabel)
$form.Controls.Add($status)

function Update-Overview {
    $computer = $env:COMPUTERNAME
    $os = Get-CimInstance Win32_OperatingSystem -ErrorAction SilentlyContinue
    $machineLabel.Text = "$computer  •  $env:USERNAME"
    if ($os) {
        $summaryLabel.Text = "$($os.Caption) | Versão $($os.Version) | Verificação: $(Get-Date -Format 'dd/MM/yyyy HH:mm:ss')"
    }

    $alerts.Clear()
    $findings = [System.Collections.Generic.List[string]]::new()
    $checksAvailable = 0
    $checksOk = 0
    $attentionCount = 0
    $investigateCount = 0

    # Defender: a disabled real-time protection is worth checking, but may be
    # expected when another antivirus product is managing protection.
    try {
        $defender = Get-MpComputerStatus -ErrorAction Stop
        $checksAvailable++
        if ($defender.AMServiceEnabled -and $defender.RealTimeProtectionEnabled) {
            $checksOk++
            $findings.Add("NORMAL | Microsoft Defender: serviço ativo e proteção em tempo real ativada.")
        } else {
            $details = [System.Collections.Generic.List[string]]::new()
            if (-not $defender.AMServiceEnabled) { $details.Add("serviço do Defender inativo") }
            if (-not $defender.RealTimeProtectionEnabled) { $details.Add("proteção em tempo real desativada") }

            # Security Center registration is a useful clue that another antivirus
            # product is installed, but does not by itself prove that it is active.
            $otherAntivirus = @()
            try {
                $otherAntivirus = @(Get-CimInstance -Namespace "root/SecurityCenter2" -ClassName AntiVirusProduct -ErrorAction Stop |
                    Where-Object { $_.displayName -and $_.displayName -notmatch "Microsoft Defender|Windows Defender" } |
                    Select-Object -ExpandProperty displayName -Unique)
            } catch { }

            if ($otherAntivirus.Count -gt 0) {
                $checksOk++
                $findings.Add("INFORMAÇÃO | Microsoft Defender: $($details -join '; '). Outro antivírus registrado no Centro de Segurança do Windows: $($otherAntivirus -join ', '). Confira se a proteção desse produto está ativa.")
            } else {
                $investigateCount++
                $findings.Add("INVESTIGAR | Microsoft Defender: $($details -join '; '). Não foi possível confirmar outro antivírus registrado. Abra Segurança do Windows e confira quem está gerenciando a proteção. Isso não prova infecção.")
            }
        }
    } catch {
        $findings.Add("INFORMAÇÃO | Não foi possível consultar o Defender nesta sessão. Pode ser limitação de permissão, edição do Windows ou disponibilidade do recurso.")
    }

    # Firewall: report each disabled profile separately; profiles not currently
    # in use may legitimately have a different state.
    try {
        $profiles = @(Get-NetFirewallProfile -ErrorAction Stop)
        if ($profiles.Count -gt 0) {
            $checksAvailable++
            $disabledProfiles = @($profiles | Where-Object { -not $_.Enabled })
            if ($disabledProfiles.Count -eq 0) {
                $checksOk++
                $findings.Add("NORMAL | Firewall do Windows: todos os perfis consultados estão ativados.")
            } else {
                foreach ($profile in $disabledProfiles) {
                    $investigateCount++
                    $findings.Add("INVESTIGAR | Firewall ($($profile.Name)): aparece desativado. Confira se esse perfil corresponde à rede em uso e se há outro firewall instalado.")
                }
            }
        } else {
            $findings.Add("INFORMAÇÃO | O Windows não retornou perfis de Firewall.")
        }
    } catch {
        $findings.Add("INFORMAÇÃO | Não foi possível consultar o Firewall. A coleta pode depender de permissões ou componentes disponíveis no Windows.")
    }

    # Process indicators are deliberately advisory. Unsigned applications and
    # files in user-writable folders are common and must never be called malware.
    $processTable = $gridProcesses.DataSource
    if ($null -ne $processTable -and $processTable -is [System.Data.DataTable]) {
        $unsigned = @($processTable.Rows | Where-Object { $_["Assinatura"] -eq "Não assinado" -and $_["Caminho"] -ne "Caminho não acessível" })
        $unusualPath = @($processTable.Rows | Where-Object { $_["Caminho"] -match '\\(Temp|Downloads)\\' })
        $unknownPath = @($processTable.Rows | Where-Object { $_["Caminho"] -eq "Caminho não acessível" })
        $checksAvailable++
        if ($unsigned.Count -eq 0 -and $unusualPath.Count -eq 0 -and $unknownPath.Count -eq 0) {
            $checksOk++
            $findings.Add("NORMAL | Processos: nenhum dos indicadores simples (sem assinatura ou caminho em Temp/Downloads) foi encontrado.")
        } else {
            if ($unsigned.Count -gt 0) {
                $attentionCount++
                $findings.Add("ATENÇÃO | $($unsigned.Count) processo(s) sem assinatura digital. Isso é comum em programas legítimos; se não reconhecer algum, confira o caminho e a origem antes de tomar qualquer ação.")
            }
            if ($unusualPath.Count -gt 0) {
                $attentionCount++
                $findings.Add("ATENÇÃO | $($unusualPath.Count) processo(s) estão em Temp ou Downloads. A localização merece conferência, mas não indica malware por si só.")
            }
        }
        if ($unknownPath.Count -gt 0) {
            $findings.Add("INFORMAÇÃO | O caminho de $($unknownPath.Count) processo(s) não pôde ser consultado. Isso pode ocorrer com processos protegidos ou por limitações de permissão; eles não foram tratados como suspeitos nem como arquivos sem assinatura.")
        }
    } else {
        $findings.Add("INFORMAÇÃO | A análise simples de processos não ficou disponível. Atualize a coleta para incluir esse resultado.")
    }

    if ($investigateCount -eq 0 -and $attentionCount -eq 0 -and $checksAvailable -gt 0 -and $checksOk -eq $checksAvailable) {
        $summaryLabel.Text = "As verificações básicas disponíveis não apontaram indicadores que precisem de atenção. Isso não é garantia de ausência de ameaças."
    } elseif ($investigateCount -gt 0 -or $attentionCount -gt 0) {
        $summaryLabel.Text = "$investigateCount item(ns) para investigar e $attentionCount item(ns) de atenção. Leia as explicações abaixo; nenhum desses indicadores confirma malware."
    } else {
        $summaryLabel.Text = "Coleta concluída, mas algumas verificações não estavam disponíveis. Consulte os itens informativos abaixo."
    }

    foreach ($finding in $findings) { $alerts.AppendText("$finding`r`n`r`n") }
    $alerts.AppendText("ESCOPO | Esta versão faz uma triagem básica. Não avalia profundamente cada conexão, tarefa agendada ou processo e não substitui um antivírus.")
}
function Copy-CurrentTab {
    try {
        $tab = $tabs.SelectedTab
        $builder = [System.Text.StringBuilder]::new()
        [void]$builder.AppendLine("PC Inspector — $($tab.Text)")
        [void]$builder.AppendLine("Copiado em: $(Get-Date -Format 'dd/MM/yyyy HH:mm:ss')")
        [void]$builder.AppendLine()

        if ($tab -eq $tabOverview) {
            [void]$builder.AppendLine($machineLabel.Text)
            [void]$builder.AppendLine($summaryLabel.Text)
            [void]$builder.AppendLine()
            [void]$builder.AppendLine("Pontos que merecem atenção:")
            [void]$builder.AppendLine($alerts.Text)
        } else {
            $grid = switch ($tab) {
                { $_ -eq $tabNetwork } { $gridNetwork; break }
                { $_ -eq $tabProcesses } { $gridProcesses; break }
                { $_ -eq $tabUsers } { $gridUsers; break }
                { $_ -eq $tabStartup } { $gridStartup; break }
                { $_ -eq $tabProtection } { $gridProtection; break }
                { $_ -eq $tabServices } { $gridServices; break }
            }

            if ($null -eq $grid -or $grid.Columns.Count -eq 0) {
                [void]$builder.AppendLine("Nenhum dado disponível nesta aba. Clique em Atualizar tudo.")
            } else {
                $headers = @($grid.Columns | ForEach-Object { $_.HeaderText })
                [void]$builder.AppendLine(($headers -join "`t"))
                foreach ($row in $grid.Rows) {
                    if (-not $row.IsNewRow) {
                        $values = @($row.Cells | ForEach-Object {
                            ([string]$_.Value) -replace "[`r`n`t]", " "
                        })
                        [void]$builder.AppendLine(($values -join "`t"))
                    }
                }
            }
        }

        [System.Windows.Forms.Clipboard]::SetText($builder.ToString())
        $statusLabel.Text = "Conteúdo da aba '$($tab.Text)' copiado. Você já pode colar no chat."
    } catch {
        $statusLabel.Text = "Não foi possível copiar a aba: $($_.Exception.Message)"
        [System.Windows.Forms.MessageBox]::Show($_.Exception.Message,"Erro ao copiar","OK","Warning") | Out-Null
    }
}

function Refresh-All {
    $form.UseWaitCursor = $true
    $statusLabel.Text = "Coletando informações..."
    [System.Windows.Forms.Application]::DoEvents()
    try {
        Set-GridData $gridNetwork (Get-NetworkInventory)
        Set-GridData $gridProcesses (Get-ProcessInventory)
        Set-GridData $gridUsers (Get-UserInventory)
        Set-GridData $gridStartup (Get-StartupInventory)
        Set-GridData $gridServices (Get-ServiceInventory)
        $protection = Get-ProtectionSnapshot
        Set-GridData $gridProtection @($protection.PSObject.Properties | ForEach-Object { [pscustomobject]@{Verificação=$_.Name;Resultado=[string]$_.Value} })
        Update-Overview
        $script:LastRefresh = Get-Date
        $statusLabel.Text = "Atualizado em $($script:LastRefresh.ToString('dd/MM/yyyy HH:mm:ss')). Algumas consultas podem exigir administrador."
    } catch {
        $statusLabel.Text = "A coleta encontrou um erro: $($_.Exception.Message)"
        [System.Windows.Forms.MessageBox]::Show($_.Exception.Message,"Erro na coleta","OK","Warning") | Out-Null
    } finally {
        $form.UseWaitCursor = $false
    }
}

$copyTab.Add_Click({ Copy-CurrentTab })
$adminButton.Add_Click({
    if (Test-IsAdministrator) {
        $statusLabel.Text = "O PC Inspector já está sendo executado como administrador."
        return
    }
    try {
        $hostExe = (Get-Process -Id $PID -ErrorAction Stop).Path
        $scriptPath = $PSCommandPath
        if (-not $hostExe -or -not $scriptPath) { throw "Não foi possível localizar o PowerShell ou o arquivo do programa." }
        $arguments = '-NoProfile -ExecutionPolicy Bypass -STA -File "' + $scriptPath + '"'
        Start-Process -FilePath $hostExe -ArgumentList $arguments -Verb RunAs -ErrorAction Stop
        $statusLabel.Text = "Solicitação de nova janela com privilégios de administrador enviada."
    } catch {
        $statusLabel.Text = "A elevação não foi iniciada: $($_.Exception.Message)"
    }
})
$refreshAll.Add_Click({ Refresh-All })
$form.Add_Shown({ Refresh-All })
[void]$form.ShowDialog()
) { $service = $Matches[1].Trim() }
                    if ($imagePath -and $service) { break }
                }
                $details = "HTTP.sys"
                if ($service) { $details += " — $service" }
                if ($imagePath) { $details += " — $imagePath" }
                if (-not $map.ContainsKey($port)) { $map[$port] = [pscustomobject]@{ Service=$service; Path=$imagePath; Details=$details } }
            }
        }
    } catch { }
    return $map
}

function Get-NetworkInventory {
    $processInfo = @{}
    try {
        Get-CimInstance Win32_Process -ErrorAction Stop | ForEach-Object {
            $processInfo[[int]$_.ProcessId] = [pscustomobject]@{ Name=[string]$_.Name; Path=[string]$_.ExecutablePath }
        }
    } catch {
        Get-Process -ErrorAction SilentlyContinue | ForEach-Object {
            $processInfo[[int]$_.Id] = [pscustomobject]@{ Name=[string]$_.ProcessName; Path="" }
        }
    }

    $serviceInfo = @{}
    try {
        Get-CimInstance Win32_Service -ErrorAction Stop | Where-Object { $_.ProcessId -gt 0 } | ForEach-Object {
            $pidValue = [int]$_.ProcessId
            if (-not $serviceInfo.ContainsKey($pidValue)) { $serviceInfo[$pidValue] = [System.Collections.Generic.List[string]]::new() }
            $serviceInfo[$pidValue].Add([string]$_.Name)
        }
    } catch { }

    $httpSys = Get-HttpSysListenerMap
    $rows = [System.Collections.Generic.List[object]]::new()

    try {
        Get-NetTCPConnection -ErrorAction Stop | ForEach-Object {
            $connection = $_
            $pidValue = [int]$connection.OwningProcess
            $process = $processInfo[$pidValue]
            $processName = if ($process -and $process.Name) { $process.Name } elseif ($pidValue -eq 4) { "System" } else { "Desconhecido" }
            $path = if ($process) { [string]$process.Path } else { "" }
            $serviceNames = if ($serviceInfo.ContainsKey($pidValue)) { @($serviceInfo[$pidValue].ToArray()) -join ", " } else { "" }
            $context = if ($pidValue -eq 4 -and $httpSys.ContainsKey([int]$connection.LocalPort)) {
                $http = $httpSys[[int]$connection.LocalPort]
                if ($http.Path) { $path = $http.Path }
                if ($http.Service) { $serviceNames = $http.Service }
                $http.Details
            } elseif ($pidValue -eq 4) { "Núcleo do Windows (PID 4)" }
            elseif ($serviceNames) { "Serviço(s) do Windows/aplicativo: $serviceNames" }
            elseif ($path -match '^[A-Za-z]:\\Windows\\') { "Executável localizado na pasta do Windows" }
            elseif ($path) { "Processo com caminho identificado" }
            else { "Caminho não disponível nesta coleta" }

            $signature = "Não consultada (caminho indisponível)"
            if ($path -and (Test-Path -LiteralPath $path -PathType Leaf)) {
                if (-not $script:SignatureCache.ContainsKey($path)) {
                    try {
                        $sig = Get-AuthenticodeSignature -LiteralPath $path -ErrorAction Stop
                        $script:SignatureCache[$path] = if ($sig.Status -eq "Valid") { "Assinatura válida" } elseif ($sig.Status -eq "NotSigned") { "Não assinado" } else { "Assinatura: $($sig.Status)" }
                    } catch { $script:SignatureCache[$path] = "Não verificado" }
                }
                $signature = [string]$script:SignatureCache[$path]
            } elseif ($path) { $signature = "Arquivo não localizado" }

            $state = switch ([string]$connection.State) {
                "Bound" { "Reservada localmente" }
                "Listen" { "Escutando (aguardando conexões)" }
                "Established" { "Conectada" }
                "CloseWait" { "Aguardando fechamento local" }
                "TimeWait" { "Aguardando encerramento TCP" }
                "SynSent" { "Tentando conectar" }
                "SynReceived" { "Conexão recebida (handshake)" }
                "FinWait1" { "Encerrando conexão (1/2)" }
                "FinWait2" { "Encerrando conexão (2/2)" }
                "Closing" { "Fechamento simultâneo" }
                "LastAck" { "Aguardando confirmação final" }
                default { [string]$connection.State }
            }
            $remote = Format-NetworkEndpoint -Address ([string]$connection.RemoteAddress) -Port ([int]$connection.RemotePort)
            $local = Format-NetworkEndpoint -Address ([string]$connection.LocalAddress) -Port ([int]$connection.LocalPort)
            $scope = Get-NetworkAddressScope -Address ([string]$connection.RemoteAddress)
            if ($connection.State -eq "Listen" -or $connection.State -eq "Bound") { $scope = Get-NetworkAddressScope -Address ([string]$connection.LocalAddress) }

            $rows.Add([pscustomobject]@{
                Protocolo = "TCP"
                Estado = $state
                "Endereço local" = $local
                "Endereço remoto" = $remote
                "Tipo de endereço" = $scope
                Processo = $processName
                PID = $pidValue
                Serviço = $serviceNames
                Assinatura = $signature
                Contexto = $context
                Executável = if ($path) { $path } else { "Caminho não disponível" }
            })
        }
    } catch {
        $rows.Add([pscustomobject]@{Protocolo="TCP";Estado="Consulta indisponível";"Endereço local"="";"Endereço remoto"="";"Tipo de endereço"="";Processo="";PID="";Serviço="";Assinatura="";Contexto=$_.Exception.Message;Executável=""})
    }

    try {
        Get-NetUDPEndpoint -ErrorAction Stop | ForEach-Object {
            $endpoint = $_
            $pidValue = [int]$endpoint.OwningProcess
            $process = $processInfo[$pidValue]
            $processName = if ($process -and $process.Name) { $process.Name } elseif ($pidValue -eq 4) { "System" } else { "Desconhecido" }
            $path = if ($process) { [string]$process.Path } else { "" }
            $serviceNames = if ($serviceInfo.ContainsKey($pidValue)) { @($serviceInfo[$pidValue].ToArray()) -join ", " } else { "" }
            $context = if ($pidValue -eq 4) { "Núcleo do Windows (PID 4)" } elseif ($serviceNames) { "Serviço(s): $serviceNames" } elseif ($path) { "Processo com caminho identificado" } else { "Caminho não disponível nesta coleta" }
            $signature = "Não consultada (caminho indisponível)"
            if ($path -and (Test-Path -LiteralPath $path -PathType Leaf)) {
                if (-not $script:SignatureCache.ContainsKey($path)) {
                    try {
                        $sig = Get-AuthenticodeSignature -LiteralPath $path -ErrorAction Stop
                        $script:SignatureCache[$path] = if ($sig.Status -eq "Valid") { "Assinatura válida" } elseif ($sig.Status -eq "NotSigned") { "Não assinado" } else { "Assinatura: $($sig.Status)" }
                    } catch { $script:SignatureCache[$path] = "Não verificado" }
                }
                $signature = [string]$script:SignatureCache[$path]
            } elseif ($path) { $signature = "Arquivo não localizado" }
            $rows.Add([pscustomobject]@{
                Protocolo = "UDP"
                Estado = "Endpoint UDP (sem estado de conexão)"
                "Endereço local" = (Format-NetworkEndpoint -Address ([string]$endpoint.LocalAddress) -Port ([int]$endpoint.LocalPort))
                "Endereço remoto" = "—"
                "Tipo de endereço" = Get-NetworkAddressScope -Address ([string]$endpoint.LocalAddress)
                Processo = $processName
                PID = $pidValue
                Serviço = $serviceNames
                Assinatura = $signature
                Contexto = $context
                Executável = if ($path) { $path } else { "Caminho não disponível" }
            })
        }
    } catch {
        $rows.Add([pscustomobject]@{Protocolo="UDP";Estado="Consulta indisponível";"Endereço local"="";"Endereço remoto"="";"Tipo de endereço"="";Processo="";PID="";Serviço="";Assinatura="";Contexto=$_.Exception.Message;Executável=""})
    }

    return $rows | Sort-Object Protocolo, Estado, Processo
}

function Mask-NetworkEndpoint {
    param([string]$Endpoint)
    if ([string]::IsNullOrWhiteSpace($Endpoint) -or $Endpoint -eq "—") { return $Endpoint }
    if ($Endpoint -match '^(\d{1,3}(?:\.\d{1,3}){3})(:\d+)

function Get-UserInventory {
    $rows = [System.Collections.Generic.List[object]]::new()
    try {
        Get-LocalUser -ErrorAction Stop | ForEach-Object {
            $rows.Add([pscustomobject]@{ Conta=$_.Name; Ativa=$_.Enabled; "Último acesso"=$_.LastLogon; Descrição=$_.Description; Grupo="—" })
        }
        try {
            # Resolve the built-in Administrators group by SID, independent of Windows display language.
            $adminGroup = Get-LocalGroup -SID "S-1-5-32-544" -ErrorAction Stop
            Get-LocalGroupMember -Group $adminGroup.Name -ErrorAction Stop | ForEach-Object {
                $name = $_.Name
                $account = ($name -split '\\')[-1]
                $match = $rows | Where-Object { $_.Conta -eq $account }
                if ($match) { $match.Grupo = "Administrador" }
                else { $rows.Add([pscustomobject]@{Conta=$name;Ativa="—";"Último acesso"="—";Descrição="Membro do grupo";Grupo="Administrador"}) }
            }
        } catch {
            # Group membership may be unavailable on localized or restricted systems.
        }
    } catch {
        $rows.Add([pscustomobject]@{Conta="Não foi possível consultar contas locais";Ativa="—";"Último acesso"="—";Descrição=$_.Exception.Message;Grupo="—"})
    }
    return $rows
}

function Resolve-StartupExecutable {
    param([string]$Command)

    if ([string]::IsNullOrWhiteSpace($Command)) { return "" }
    $expanded = [Environment]::ExpandEnvironmentVariables($Command.Trim())
    $candidate = ""

    # Resolve bare shortcut names in common Start Menu folders without launching them.
    if ($expanded -match '^(?:"([^"]+\.lnk)"|(\S+\.lnk))') {
        $shortcut = if ($Matches[1]) { $Matches[1] } else { $Matches[2] }
        $shortcutPaths = @()
        if ([System.IO.Path]::IsPathRooted($shortcut)) {
            $shortcutPaths += $shortcut
        } else {
            $shortcutName = [System.IO.Path]::GetFileName($shortcut)
            $shortcutPaths += @(
                (Join-Path $env:APPDATA "Microsoft\Windows\Start Menu\Programs\Startup\$shortcutName"),
                (Join-Path $env:ProgramData "Microsoft\Windows\Start Menu\Programs\Startup\$shortcutName"),
                (Join-Path $env:APPDATA "Microsoft\Windows\Start Menu\Programs\$shortcutName"),
                (Join-Path $env:ProgramData "Microsoft\Windows\Start Menu\Programs\$shortcutName")
            )
        }
        $shortcutPath = $shortcutPaths | Where-Object { Test-Path -LiteralPath $_ -PathType Leaf } | Select-Object -First 1
        if ($shortcutPath) {
            $shell = $null
            try {
                $shell = New-Object -ComObject WScript.Shell
                $link = $shell.CreateShortcut($shortcutPath)
                $candidate = [string]$link.TargetPath
                if ($link.Arguments) { $candidate = ($candidate + " " + [string]$link.Arguments).Trim() }
            } catch { }
            finally {
                if ($shell) { [void][System.Runtime.InteropServices.Marshal]::ReleaseComObject($shell) }
            }
        }
    }

    if (-not $candidate) {
        if ($expanded -match '^\s*"([^"]+)"') {
            $candidate = $Matches[1]
        } elseif ($expanded -match '^\s*(.+?\.exe)(?:\s|$)') {
            $candidate = $Matches[1].Trim('"')
        } elseif ($expanded -match '^\s*(.+?\.com)(?:\s|$)') {
            $candidate = $Matches[1].Trim('"')
        } else {
            $candidate = ($expanded -split '\s+', 2)[0].Trim('"')
        }
    }

    $candidate = [Environment]::ExpandEnvironmentVariables($candidate.Trim())
    if (-not $candidate) { return "" }

    try {
        if (Test-Path -LiteralPath $candidate -PathType Leaf) {
            return (Get-Item -LiteralPath $candidate -ErrorAction Stop).FullName
        }
    } catch { }

    # Resolve bare executable names against the local command search path only.
    if (-not [System.IO.Path]::IsPathRooted($candidate)) {
        try {
            $resolved = Get-Command -Name $candidate -CommandType Application -ErrorAction Stop | Select-Object -First 1
            if ($resolved -and $resolved.Source) { return [string]$resolved.Source }
        } catch { }
    }
    return $candidate
}

function Get-StartupFileAssessment {
    param([string]$Executable, [string]$EntryName, [string]$TaskPath = "")

    $exists = $false
    $manufacturer = "Não identificado"
    $signature = "Não verificada"
    $context = "Origem não confirmada"
    $displayPath = if ($Executable) { $Executable } else { "Executável não identificado" }

    if ($TaskPath -like "\Microsoft\Windows\*") {
        $context = "Tarefa do Windows"
    } elseif ($EntryName -match '(?i)ollama' -or $Executable -match '(?i)\\Ollama\\') {
        $context = "Aplicativo conhecido: Ollama"
    } elseif ($Executable -match '^[A-Za-z]:\\Windows\\') {
        $context = "Executável na pasta do Windows"
    } elseif ($Executable -match '^[A-Za-z]:\\Program Files(?: \(x86\))?\\') {
        $context = "Aplicativo instalado"
    }

    if ($Executable -and (Test-Path -LiteralPath $Executable -PathType Leaf)) {
        $exists = $true
        try {
            $file = Get-Item -LiteralPath $Executable -ErrorAction Stop
            if ($file.VersionInfo.CompanyName) { $manufacturer = [string]$file.VersionInfo.CompanyName }
        } catch { }

        if (-not $script:StartupSignatureCache.ContainsKey($Executable)) {
            # Reuse the process inventory result when this file was already checked.
            if ($script:SignatureCache.ContainsKey($Executable)) {
                $script:StartupSignatureCache[$Executable] = [pscustomobject]@{Status=[string]$script:SignatureCache[$Executable];Publisher=""}
            } else {
                try {
                    $sig = Get-AuthenticodeSignature -LiteralPath $Executable -ErrorAction Stop
                    $publisher = ""
                    if ($sig.SignerCertificate) {
                        $publisher = $sig.SignerCertificate.GetNameInfo([System.Security.Cryptography.X509Certificates.X509NameType]::SimpleName, $false)
                    }
                    $script:StartupSignatureCache[$Executable] = [pscustomobject]@{
                        Status = if ($sig.Status -eq "Valid") { "Assinatura válida" } elseif ($sig.Status -eq "NotSigned") { "Não assinado" } else { "Assinatura: $($sig.Status)" }
                        Publisher = $publisher
                    }
                } catch {
                    $script:StartupSignatureCache[$Executable] = [pscustomobject]@{Status="Não verificada";Publisher=""}
                }
            }
        }
        $cached = $script:StartupSignatureCache[$Executable]
        $signature = [string]$cached.Status
        if ($cached.Publisher) { $manufacturer = [string]$cached.Publisher }
        $knownPublisher = $manufacturer -match '(?i)Brave Software|Epic Games|Valve|Electronic Arts|Blizzard|GOG|Proton|Google|Microsoft|Gen Digital|AVG|Logitech|Epson|NVIDIA|Ollama'
        if ($context -eq "Origem não confirmada" -and $signature -eq "Assinatura válida" -and $knownPublisher) {
            $context = "Aplicativo conhecido (assinatura válida)"
        }
    } elseif ($Executable) {
        $signature = "Arquivo não localizado"
        if ($context -eq "Origem não confirmada") { $context = "Caminho não resolvido" }
    } else {
        $signature = "Executável não identificado"
    }

    if (-not $exists -and $context -eq "Aplicativo conhecido: Ollama") {
        $context = "Aplicativo conhecido: Ollama (caminho não resolvido)"
    }

    return [pscustomobject]@{
        Executável = $displayPath
        Fabricante = $manufacturer
        Assinatura = $signature
        Contexto = $context
    }
}

function Format-StartupTaskTrigger {
    param($Triggers)
    $descriptions = @()
    foreach ($trigger in @($Triggers)) {
        if ($null -eq $trigger) { continue }
        $type = if ($trigger.CimClass -and $trigger.CimClass.CimClassName) { [string]$trigger.CimClass.CimClassName } else { "" }
        if ([string]::IsNullOrWhiteSpace($type)) { continue }
        switch -Regex ($type) {
            "BootTrigger" { $descriptions += "Inicialização do sistema"; break }
            "LogonTrigger" { $descriptions += "Logon do usuário"; break }
            "DailyTrigger" { $descriptions += "Diariamente"; break }
            "WeeklyTrigger" { $descriptions += "Semanalmente"; break }
            "MonthlyTrigger" { $descriptions += "Mensalmente"; break }
            "IdleTrigger" { $descriptions += "Quando o sistema fica ocioso"; break }
            "EventTrigger" { $descriptions += "Evento do sistema"; break }
            "TimeTrigger" { $descriptions += "Agendada por horário"; break }
            default { $descriptions += "Gatilho: $($type -replace 'MSFT_Task','' -replace 'Trigger','')" }
        }
    }
    $descriptions = @($descriptions | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
    if ($descriptions.Count -eq 0) { return "Não identificado" }
    return (($descriptions | Select-Object -Unique) -join "; ")
}

function Get-StartupInventory {
    $rows = [System.Collections.Generic.List[object]]::new()
    try {
        Get-CimInstance Win32_StartupCommand -ErrorAction Stop | ForEach-Object {
            $entry = $_
            $command = [string]$entry.Command
            $executable = Resolve-StartupExecutable -Command $command
            $assessment = Get-StartupFileAssessment -Executable $executable -EntryName ([string]$entry.Name)
            $rows.Add([pscustomobject]@{
                Tipo = "Programa de inicialização"
                Nome = [string]$entry.Name
                Usuário = [string]$entry.User
                Estado = "Registrado para iniciar"
                Gatilho = "Logon/inicialização"
                Fabricante = $assessment.Fabricante
                Assinatura = $assessment.Assinatura
                Executável = $assessment.Executável
                Contexto = $assessment.Contexto
                Detalhes = $command
            })
        }
    } catch {
        $rows.Add([pscustomobject]@{Tipo="Programa de inicialização";Nome="Consulta indisponível";Usuário="";Estado="";Gatilho="";Fabricante="";Assinatura="";Executável="";Contexto="";Detalhes=$_.Exception.Message})
    }

    try {
        Get-ScheduledTask -ErrorAction Stop | ForEach-Object {
            $task = $_
            $state = [string]$task.State
            $stateLabel = switch ($state) {
                "Ready" { "Habilitada/pronta" }
                "Disabled" { "Desativada" }
                "Running" { "Em execução no momento da coleta" }
                "Queued" { "Na fila" }
                default { $state }
            }
            $actions = @($task.Actions)
            $actionDetails = @()
            $executables = @()
            $assessments = @()
            foreach ($action in $actions) {
                $execute = [string]$action.Execute
                $arguments = [string]$action.Arguments
                if ($execute) {
                    $resolved = Resolve-StartupExecutable -Command $execute
                    $executables += $resolved
                    $assessments += (Get-StartupFileAssessment -Executable $resolved -EntryName $task.TaskName -TaskPath $task.TaskPath)
                }
                $actionDetails += (($execute + " " + $arguments).Trim())
            }

            $firstAssessment = $assessments | Select-Object -First 1
            if ($firstAssessment) {
                $manufacturer = $firstAssessment.Fabricante
                $signature = $firstAssessment.Assinatura
                $context = $firstAssessment.Contexto
                if ($assessments.Count -gt 1) {
                    $signature = (($assessments | ForEach-Object { $_.Assinatura } | Select-Object -Unique) -join "; ")
                    $manufacturer = (($assessments | ForEach-Object { $_.Fabricante } | Select-Object -Unique) -join "; ")
                }
            } else {
                $manufacturer = if ($task.TaskPath -like "\Microsoft\Windows\*") { "Microsoft/Windows" } else { "Não identificado" }
                $signature = "Ação interna ou sem executável"
                $context = if ($task.TaskPath -like "\Microsoft\Windows\*") { "Tarefa do Windows" } else { "Ação não executável ou não identificada" }
            }

            $principal = [string]$task.Principal.UserId
            $rows.Add([pscustomobject]@{
                Tipo = "Tarefa agendada"
                Nome = [string]$task.TaskName
                Usuário = $principal
                Estado = $stateLabel
                Gatilho = Format-StartupTaskTrigger -Triggers $task.Triggers
                Fabricante = $manufacturer
                Assinatura = $signature
                Executável = if ($executables.Count) { ($executables | Select-Object -Unique) -join " | " } else { "—" }
                Contexto = $context
                Detalhes = ($actionDetails -join " | ")
            })
        }
    } catch {
        $rows.Add([pscustomobject]@{Tipo="Tarefa agendada";Nome="Consulta indisponível";Usuário="";Estado="";Gatilho="";Fabricante="";Assinatura="";Executável="";Contexto="";Detalhes=$_.Exception.Message})
    }
    return $rows
}

function Get-ServiceInventory {
    $rows = [System.Collections.Generic.List[object]]::new()
    try {
        $services = @(Get-CimInstance Win32_Service -ErrorAction Stop)
        foreach ($service in $services) {
            $serviceKey = "HKLM:\SYSTEM\CurrentControlSet\Services\$($service.Name)"
            $registryImagePath = ""
            $serviceDll = ""
            try {
                $registryData = Get-ItemProperty -LiteralPath $serviceKey -ErrorAction Stop
                $registryImagePath = [string]$registryData.ImagePath
                $serviceDll = [string](Get-ItemProperty -LiteralPath "$serviceKey\Parameters" -Name ServiceDll -ErrorAction SilentlyContinue).ServiceDll
            } catch { }

            $rawPath = [string]$service.PathName
            if ([string]::IsNullOrWhiteSpace($rawPath)) { $rawPath = $registryImagePath }
            $rawPath = [Environment]::ExpandEnvironmentVariables($rawPath).Trim()
            $serviceDll = [Environment]::ExpandEnvironmentVariables($serviceDll).Trim()
            $rawPath = $rawPath -replace '(?i)^\\SystemRoot', $env:SystemRoot
            $executable = ""
            if ($rawPath -match '^"([^"]+)"') {
                $executable = $Matches[1]
            } elseif ($rawPath -match '^(.+?\.exe)(?:\s|$)') {
                $executable = $Matches[1].Trim('"')
            } elseif ($rawPath -match '^(.+?\.sys)(?:\s|$)') {
                $executable = $Matches[1].Trim('"')
            }

            $manufacturer = "Não identificado"
            $signature = "Executável não identificado"
            $context = "Consulta limitada: caminho do binário não disponível"
            $displayExecutable = if ($executable) { $executable } elseif ($serviceDll) { "DLL do serviço: $serviceDll" } else { "Executável não identificado" }

            if ($executable -and (Test-Path -LiteralPath $executable -PathType Leaf)) {
                try {
                    $file = Get-Item -LiteralPath $executable -ErrorAction Stop
                    if ($file.VersionInfo.CompanyName) { $manufacturer = [string]$file.VersionInfo.CompanyName }
                } catch { }
                if ($script:SignatureCache.ContainsKey($executable)) {
                    $signature = [string]$script:SignatureCache[$executable]
                } else {
                    try {
                        $sig = Get-AuthenticodeSignature -LiteralPath $executable -ErrorAction Stop
                        $signature = if ($sig.Status -eq "Valid") { "Assinatura válida" } elseif ($sig.Status -eq "NotSigned") { "Não assinado" } else { "Assinatura: $($sig.Status)" }
                        $script:SignatureCache[$executable] = $signature
                        if ($manufacturer -eq "Não identificado" -and $sig.SignerCertificate) {
                            $subject = [string]$sig.SignerCertificate.Subject
                            if ($subject -match '(?:^|,)\s*CN=([^,]+)') { $manufacturer = $Matches[1].Trim() }
                        }
                    } catch { $signature = "Não verificada" }
                }

                if ($manufacturer -match '(?i)Microsoft|Windows') {
                    $context = "Componente do Windows"
                } elseif ($manufacturer -match '(?i)AVG|Gen Digital|NVIDIA|Logitech|Epson|Google|Adobe|Valve|Brave|Epic|Electronic Arts|Blizzard|Ollama|Proton|OpenAI') {
                    $context = "Aplicativo conhecido"
                } elseif ($executable -match '^[A-Za-z]:\\Windows\\') {
                    $context = "Executável na pasta do Windows"
                } elseif ($signature -eq "Assinatura válida") {
                    $context = "Executável assinado; fabricante não reconhecido"
                }
            } elseif ($executable) {
                $signature = "Arquivo não localizado"
                $context = "Caminho obtido, mas arquivo não localizado"
            }

            if ($executable -match '(?i)\\svchost\.exe$') {
                $context = "Host compartilhado de serviços do Windows"
            }

            if (-not $executable -and $service.Name -match '^(?i:LSM|McmSvc|NetSetupSvc|PlutonQcService)$') {
                $context = "Serviço conhecido do Windows; binário não exposto pela consulta"
                if ($signature -eq "Executável não identificado") { $signature = "Não avaliada: binário não identificado" }
            } elseif (-not $executable -and $serviceDll -and (Test-Path -LiteralPath $serviceDll -PathType Leaf)) {
                $context = "Serviço hospedado; DLL localizada"
                if ($signature -eq "Executável não identificado") { $signature = "DLL localizada; assinatura não avaliada" }
            }

            $startMode = switch ([string]$service.StartMode) {
                "Auto" { "Automático" }
                "Manual" { "Manual" }
                "Disabled" { "Desativado" }
                "Boot" { "Inicialização (driver)" }
                "System" { "Sistema (driver)" }
                default { [string]$service.StartMode }
            }
            if ($service.StartMode -eq "Auto") {
                try {
                    $delayed = (Get-ItemProperty -LiteralPath $serviceKey -Name DelayedAutoStart -ErrorAction SilentlyContinue).DelayedAutoStart
                    if ($delayed -eq 1) { $startMode = "Automático (atraso)" }
                } catch { }
            }
            $serviceType = if ([string]$service.ServiceType -match '(?i)kernel|file system') { "Driver/sistema" } else { "Serviço" }
            $serviceState = switch ([string]$service.State) {
                "Running" { "Em execução" }
                "Stopped" { "Parado" }
                "Start Pending" { "Iniciando" }
                "Stop Pending" { "Parando" }
                "Paused" { "Pausado" }
                "Pause Pending" { "Pausando" }
                "Continue Pending" { "Retomando" }
                default { [string]$service.State }
            }
            $details = $rawPath
            if ($serviceDll) { $details = ($details + " | DLL do serviço: " + $serviceDll).Trim(" |") }

            $rows.Add([pscustomobject]@{
                Serviço = [string]$service.Name
                Nome = [string]$service.DisplayName
                Tipo = $serviceType
                Estado = $serviceState
                Inicialização = $startMode
                Usuário = [string]$service.StartName
                PID = [string]$service.ProcessId
                Fabricante = $manufacturer
                Assinatura = $signature
                Executável = $displayExecutable
                Contexto = $context
                Detalhes = $details
            })
        }
    } catch {
        $rows.Add([pscustomobject]@{Serviço="Consulta indisponível";Nome="";Tipo="";Estado="";Inicialização="";Usuário="";PID="";Fabricante="";Assinatura="";Executável="";Contexto="";Detalhes=$_.Exception.Message})
    }
    return $rows
}
function Get-ProtectionSnapshot {
    $result = [ordered]@{
        "Microsoft Defender" = "Não foi possível consultar"
        "Proteção em tempo real" = "Não disponível"
        "Assinaturas do Defender" = "Não disponível"
        "Firewall (Domínio)" = "Não disponível"
        "Firewall (Privado)" = "Não disponível"
        "Firewall (Público)" = "Não disponível"
        "Detecções recentes" = "Não disponível"
    }
    try {
        $d = Get-MpComputerStatus -ErrorAction Stop
        $result["Microsoft Defender"] = if ($d.AMServiceEnabled) { "Serviço ativo" } else { "Serviço inativo" }
        $result["Proteção em tempo real"] = if ($d.RealTimeProtectionEnabled) { "Ativada" } else { "Desativada" }
        $result["Assinaturas do Defender"] = $d.AntivirusSignatureLastUpdated
    } catch { }
    try {
        Get-NetFirewallProfile -ErrorAction Stop | ForEach-Object {
            $result["Firewall ($($_.Name))"] = if ($_.Enabled) { "Ativado" } else { "Desativado" }
        }
    } catch { }
    try {
        $threats = @(Get-MpThreatDetection -ErrorAction Stop)
        $result["Detecções recentes"] = if ($threats.Count) { "$($threats.Count) registro(s) encontrado(s)" } else { "Nenhuma detecção registrada" }
    } catch { }
    return [pscustomobject]$result
}

function New-Grid {
    param([System.Windows.Forms.TabPage]$Page)
    $grid = [System.Windows.Forms.DataGridView]::new()
    $grid.Dock = "Fill"
    $grid.ReadOnly = $true
    $grid.AllowUserToAddRows = $false
    $grid.AllowUserToDeleteRows = $false
    $grid.AllowUserToResizeRows = $false
    $grid.MultiSelect = $false
    $grid.SelectionMode = "FullRowSelect"
    $grid.AutoSizeColumnsMode = "DisplayedCells"
    $grid.BackgroundColor = [System.Drawing.Color]::White
    $grid.BorderStyle = "None"
    $grid.RowHeadersVisible = $false
    $grid.EnableHeadersVisualStyles = $false
    $grid.ColumnHeadersDefaultCellStyle.BackColor = [System.Drawing.Color]::FromArgb(238,242,247)
    $grid.ColumnHeadersDefaultCellStyle.ForeColor = [System.Drawing.Color]::FromArgb(45,55,72)
    $grid.ColumnHeadersDefaultCellStyle.Font = [System.Drawing.Font]::new("Segoe UI",9,[System.Drawing.FontStyle]::Bold)
    $grid.DefaultCellStyle.Font = [System.Drawing.Font]::new("Segoe UI",9)
    $grid.DefaultCellStyle.SelectionBackColor = [System.Drawing.Color]::FromArgb(220,235,250)
    $grid.DefaultCellStyle.SelectionForeColor = [System.Drawing.Color]::FromArgb(25,35,50)
    $Page.Controls.Add($grid)
    return $grid
}

function Set-GridData {
    param($Grid, $Data)

    # DataGridView binds more reliably to a DataTable than to PowerShell's
    # automatically generated arrays of PSCustomObject instances.
    $table = [System.Data.DataTable]::new()
    $items = @($Data)

    if ($items.Count -gt 0 -and $null -ne $items[0]) {
        $properties = @($items[0].PSObject.Properties | Where-Object {
            $_.MemberType -in @("NoteProperty", "Property", "AliasProperty")
        })

        foreach ($property in $properties) {
            [void]$table.Columns.Add([string]$property.Name, [string])
        }

        foreach ($item in $items) {
            $row = $table.NewRow()
            foreach ($property in $properties) {
                $value = $item.PSObject.Properties[$property.Name].Value
                if ($null -eq $value) {
                    $row[$property.Name] = ""
                } elseif ($value -is [datetime]) {
                    $row[$property.Name] = $value.ToString("dd/MM/yyyy HH:mm:ss")
                } else {
                    $row[$property.Name] = [string]$value
                }
            }
            [void]$table.Rows.Add($row)
        }
    }

    $Grid.AutoGenerateColumns = $true
    $Grid.DataSource = $null
    $Grid.DataSource = $table

    foreach ($column in $Grid.Columns) {
        if ($column.Name -match "Caminho|Comando|Endereço remoto|Descrição") {
            # Fill distributes available space without imposing a minimum
            # that may exceed the current grid/client width.
            $column.AutoSizeMode = "Fill"
        }
    }
}

$form = [System.Windows.Forms.Form]::new()
$form.Text = "$script:AppTitle — diagnóstico local do Windows"
$form.Size = [System.Drawing.Size]::new(1180,760)
$form.MinimumSize = [System.Drawing.Size]::new(900,600)
$form.StartPosition = "CenterScreen"
$form.BackColor = [System.Drawing.Color]::FromArgb(246,248,251)
$form.Font = [System.Drawing.Font]::new("Segoe UI",9)

$header = [System.Windows.Forms.Panel]::new()
$header.Dock = "Top"
$header.Height = 82
$header.BackColor = [System.Drawing.Color]::FromArgb(29,45,67)
$heading = [System.Windows.Forms.Label]::new()
$heading.Text = "PC Inspector"
$heading.ForeColor = [System.Drawing.Color]::White
$heading.Font = [System.Drawing.Font]::new("Segoe UI",19,[System.Drawing.FontStyle]::Bold)
$heading.Location = [System.Drawing.Point]::new(22,10)
$heading.AutoSize = $true
$header.Controls.Add($heading)

$subheading = [System.Windows.Forms.Label]::new()
$subheading.Text = "Visão local de processos, rede e proteção — modo somente leitura"
$subheading.ForeColor = [System.Drawing.Color]::FromArgb(205,215,228)
$subheading.Location = [System.Drawing.Point]::new(25,49)
$subheading.AutoSize = $true
$header.Controls.Add($subheading)

$headerActions = [System.Windows.Forms.FlowLayoutPanel]::new()
$headerActions.Dock = "Right"
$headerActions.Width = 410
$headerActions.Height = 82
$headerActions.FlowDirection = "RightToLeft"
$headerActions.WrapContents = $false
$headerActions.Padding = [System.Windows.Forms.Padding]::new(10,22,12,0)
$headerActions.BackColor = [System.Drawing.Color]::Transparent

$refreshAll = [System.Windows.Forms.Button]::new()
$refreshAll.Text = "Atualizar tudo"
$refreshAll.Size = [System.Drawing.Size]::new(118,34)
$refreshAll.Margin = [System.Windows.Forms.Padding]::new(5,0,0,0)
$refreshAll.BackColor = [System.Drawing.Color]::FromArgb(65,130,190)
$refreshAll.ForeColor = [System.Drawing.Color]::White
$refreshAll.FlatStyle = "Flat"
$refreshAll.FlatAppearance.BorderSize = 0
[void]$headerActions.Controls.Add($refreshAll)

$copyTab = [System.Windows.Forms.Button]::new()
$adminButton = [System.Windows.Forms.Button]::new()
$adminButton.Text = "Executar como admin"
$adminButton.Size = [System.Drawing.Size]::new(138,34)
$adminButton.Margin = [System.Windows.Forms.Padding]::new(0,0,5,0)
$adminButton.BackColor = [System.Drawing.Color]::FromArgb(105,90,135)
$adminButton.ForeColor = [System.Drawing.Color]::White
$adminButton.FlatStyle = "Flat"
$adminButton.FlatAppearance.BorderSize = 0
[void]$headerActions.Controls.Add($adminButton)

$copyTab.Text = "Copiar aba"
$copyTab.Size = [System.Drawing.Size]::new(118,34)
$copyTab.Margin = [System.Windows.Forms.Padding]::new(0,0,5,0)
$copyTab.BackColor = [System.Drawing.Color]::FromArgb(80,105,135)
$copyTab.ForeColor = [System.Drawing.Color]::White
$copyTab.FlatStyle = "Flat"
$copyTab.FlatAppearance.BorderSize = 0
[void]$headerActions.Controls.Add($copyTab)
[void]$header.Controls.Add($headerActions)
$headerActions.BringToFront()

$tabs = [System.Windows.Forms.TabControl]::new()
$tabs.Dock = "Fill"
$tabs.Font = [System.Drawing.Font]::new("Segoe UI",9)
$form.Controls.Add($tabs)
$tabs.SendToBack()
$form.Controls.Add($header)

$tabOverview = [System.Windows.Forms.TabPage]::new("Visão geral")
$tabNetwork = [System.Windows.Forms.TabPage]::new("Rede")
$tabProcesses = [System.Windows.Forms.TabPage]::new("Processos")
$tabUsers = [System.Windows.Forms.TabPage]::new("Usuários")
$tabStartup = [System.Windows.Forms.TabPage]::new("Inicialização")
$tabProtection = [System.Windows.Forms.TabPage]::new("Proteção")
$tabServices = [System.Windows.Forms.TabPage]::new("Serviços")
@($tabOverview,$tabNetwork,$tabProcesses,$tabUsers,$tabStartup,$tabProtection,$tabServices) | ForEach-Object { $_.BackColor = [System.Drawing.Color]::White; $tabs.TabPages.Add($_) }

$overviewPanel = [System.Windows.Forms.Panel]::new()
$overviewPanel.Dock = "Fill"
$overviewPanel.Padding = [System.Windows.Forms.Padding]::new(18)
$tabOverview.Controls.Add($overviewPanel)

$machineLabel = [System.Windows.Forms.Label]::new()
$machineLabel.Text = "Preparando diagnóstico..."
$machineLabel.Font = [System.Drawing.Font]::new("Segoe UI",13,[System.Drawing.FontStyle]::Bold)
$machineLabel.Location = [System.Drawing.Point]::new(20,18)
$machineLabel.AutoSize = $true
$overviewPanel.Controls.Add($machineLabel)

$summaryLabel = [System.Windows.Forms.Label]::new()
$summaryLabel.Text = "Clique em Atualizar tudo para coletar as informações."
$summaryLabel.Location = [System.Drawing.Point]::new(22,52)
$summaryLabel.Size = [System.Drawing.Size]::new(1050,48)
$overviewPanel.Controls.Add($summaryLabel)

$alertTitle = [System.Windows.Forms.Label]::new()
$alertTitle.Text = "Pontos que merecem atenção"
$alertTitle.Font = [System.Drawing.Font]::new("Segoe UI",11,[System.Drawing.FontStyle]::Bold)
$alertTitle.Location = [System.Drawing.Point]::new(22,115)
$alertTitle.AutoSize = $true
$overviewPanel.Controls.Add($alertTitle)

$alerts = [System.Windows.Forms.TextBox]::new()
$alerts.Location = [System.Drawing.Point]::new(22,148)
$alerts.Size = [System.Drawing.Size]::new(1080,390)
$alerts.Anchor = "Top,Bottom,Left,Right"
$alerts.Font = [System.Drawing.Font]::new("Segoe UI",10)
$alerts.Multiline = $true
$alerts.ReadOnly = $true
$alerts.WordWrap = $true
$alerts.ScrollBars = "Vertical"
$alerts.BorderStyle = "FixedSingle"
$overviewPanel.Controls.Add($alerts)

$gridNetwork = New-Grid $tabNetwork
$gridProcesses = New-Grid $tabProcesses
$gridUsers = New-Grid $tabUsers
$gridStartup = New-Grid $tabStartup
$gridProtection = New-Grid $tabProtection
$gridServices = New-Grid $tabServices

$status = [System.Windows.Forms.StatusStrip]::new()
$statusLabel = [System.Windows.Forms.ToolStripStatusLabel]::new()
$statusLabel.Text = "Pronto. As consultas podem ser limitadas sem privilégios de administrador."
[void]$status.Items.Add($statusLabel)
$form.Controls.Add($status)

function Update-Overview {
    $computer = $env:COMPUTERNAME
    $os = Get-CimInstance Win32_OperatingSystem -ErrorAction SilentlyContinue
    $machineLabel.Text = "$computer  •  $env:USERNAME"
    if ($os) {
        $summaryLabel.Text = "$($os.Caption) | Versão $($os.Version) | Verificação: $(Get-Date -Format 'dd/MM/yyyy HH:mm:ss')"
    }

    $alerts.Clear()
    $findings = [System.Collections.Generic.List[string]]::new()
    $checksAvailable = 0
    $checksOk = 0
    $attentionCount = 0
    $investigateCount = 0

    # Defender: a disabled real-time protection is worth checking, but may be
    # expected when another antivirus product is managing protection.
    try {
        $defender = Get-MpComputerStatus -ErrorAction Stop
        $checksAvailable++
        if ($defender.AMServiceEnabled -and $defender.RealTimeProtectionEnabled) {
            $checksOk++
            $findings.Add("NORMAL | Microsoft Defender: serviço ativo e proteção em tempo real ativada.")
        } else {
            $details = [System.Collections.Generic.List[string]]::new()
            if (-not $defender.AMServiceEnabled) { $details.Add("serviço do Defender inativo") }
            if (-not $defender.RealTimeProtectionEnabled) { $details.Add("proteção em tempo real desativada") }

            # Security Center registration is a useful clue that another antivirus
            # product is installed, but does not by itself prove that it is active.
            $otherAntivirus = @()
            try {
                $otherAntivirus = @(Get-CimInstance -Namespace "root/SecurityCenter2" -ClassName AntiVirusProduct -ErrorAction Stop |
                    Where-Object { $_.displayName -and $_.displayName -notmatch "Microsoft Defender|Windows Defender" } |
                    Select-Object -ExpandProperty displayName -Unique)
            } catch { }

            if ($otherAntivirus.Count -gt 0) {
                $checksOk++
                $findings.Add("INFORMAÇÃO | Microsoft Defender: $($details -join '; '). Outro antivírus registrado no Centro de Segurança do Windows: $($otherAntivirus -join ', '). Confira se a proteção desse produto está ativa.")
            } else {
                $investigateCount++
                $findings.Add("INVESTIGAR | Microsoft Defender: $($details -join '; '). Não foi possível confirmar outro antivírus registrado. Abra Segurança do Windows e confira quem está gerenciando a proteção. Isso não prova infecção.")
            }
        }
    } catch {
        $findings.Add("INFORMAÇÃO | Não foi possível consultar o Defender nesta sessão. Pode ser limitação de permissão, edição do Windows ou disponibilidade do recurso.")
    }

    # Firewall: report each disabled profile separately; profiles not currently
    # in use may legitimately have a different state.
    try {
        $profiles = @(Get-NetFirewallProfile -ErrorAction Stop)
        if ($profiles.Count -gt 0) {
            $checksAvailable++
            $disabledProfiles = @($profiles | Where-Object { -not $_.Enabled })
            if ($disabledProfiles.Count -eq 0) {
                $checksOk++
                $findings.Add("NORMAL | Firewall do Windows: todos os perfis consultados estão ativados.")
            } else {
                foreach ($profile in $disabledProfiles) {
                    $investigateCount++
                    $findings.Add("INVESTIGAR | Firewall ($($profile.Name)): aparece desativado. Confira se esse perfil corresponde à rede em uso e se há outro firewall instalado.")
                }
            }
        } else {
            $findings.Add("INFORMAÇÃO | O Windows não retornou perfis de Firewall.")
        }
    } catch {
        $findings.Add("INFORMAÇÃO | Não foi possível consultar o Firewall. A coleta pode depender de permissões ou componentes disponíveis no Windows.")
    }

    # Process indicators are deliberately advisory. Unsigned applications and
    # files in user-writable folders are common and must never be called malware.
    $processTable = $gridProcesses.DataSource
    if ($null -ne $processTable -and $processTable -is [System.Data.DataTable]) {
        $unsigned = @($processTable.Rows | Where-Object { $_["Assinatura"] -eq "Não assinado" -and $_["Caminho"] -ne "Caminho não acessível" })
        $unusualPath = @($processTable.Rows | Where-Object { $_["Caminho"] -match '\\(Temp|Downloads)\\' })
        $unknownPath = @($processTable.Rows | Where-Object { $_["Caminho"] -eq "Caminho não acessível" })
        $checksAvailable++
        if ($unsigned.Count -eq 0 -and $unusualPath.Count -eq 0 -and $unknownPath.Count -eq 0) {
            $checksOk++
            $findings.Add("NORMAL | Processos: nenhum dos indicadores simples (sem assinatura ou caminho em Temp/Downloads) foi encontrado.")
        } else {
            if ($unsigned.Count -gt 0) {
                $attentionCount++
                $findings.Add("ATENÇÃO | $($unsigned.Count) processo(s) sem assinatura digital. Isso é comum em programas legítimos; se não reconhecer algum, confira o caminho e a origem antes de tomar qualquer ação.")
            }
            if ($unusualPath.Count -gt 0) {
                $attentionCount++
                $findings.Add("ATENÇÃO | $($unusualPath.Count) processo(s) estão em Temp ou Downloads. A localização merece conferência, mas não indica malware por si só.")
            }
        }
        if ($unknownPath.Count -gt 0) {
            $findings.Add("INFORMAÇÃO | O caminho de $($unknownPath.Count) processo(s) não pôde ser consultado. Isso pode ocorrer com processos protegidos ou por limitações de permissão; eles não foram tratados como suspeitos nem como arquivos sem assinatura.")
        }
    } else {
        $findings.Add("INFORMAÇÃO | A análise simples de processos não ficou disponível. Atualize a coleta para incluir esse resultado.")
    }

    if ($investigateCount -eq 0 -and $attentionCount -eq 0 -and $checksAvailable -gt 0 -and $checksOk -eq $checksAvailable) {
        $summaryLabel.Text = "As verificações básicas disponíveis não apontaram indicadores que precisem de atenção. Isso não é garantia de ausência de ameaças."
    } elseif ($investigateCount -gt 0 -or $attentionCount -gt 0) {
        $summaryLabel.Text = "$investigateCount item(ns) para investigar e $attentionCount item(ns) de atenção. Leia as explicações abaixo; nenhum desses indicadores confirma malware."
    } else {
        $summaryLabel.Text = "Coleta concluída, mas algumas verificações não estavam disponíveis. Consulte os itens informativos abaixo."
    }

    foreach ($finding in $findings) { $alerts.AppendText("$finding`r`n`r`n") }
    $alerts.AppendText("ESCOPO | Esta versão faz uma triagem básica. Não avalia profundamente cada conexão, tarefa agendada ou processo e não substitui um antivírus.")
}
function Copy-CurrentTab {
    try {
        $tab = $tabs.SelectedTab
        $builder = [System.Text.StringBuilder]::new()
        [void]$builder.AppendLine("PC Inspector — $($tab.Text)")
        [void]$builder.AppendLine("Copiado em: $(Get-Date -Format 'dd/MM/yyyy HH:mm:ss')")
        [void]$builder.AppendLine()

        if ($tab -eq $tabOverview) {
            [void]$builder.AppendLine($machineLabel.Text)
            [void]$builder.AppendLine($summaryLabel.Text)
            [void]$builder.AppendLine()
            [void]$builder.AppendLine("Pontos que merecem atenção:")
            [void]$builder.AppendLine($alerts.Text)
        } else {
            $grid = switch ($tab) {
                { $_ -eq $tabNetwork } { $gridNetwork; break }
                { $_ -eq $tabProcesses } { $gridProcesses; break }
                { $_ -eq $tabUsers } { $gridUsers; break }
                { $_ -eq $tabStartup } { $gridStartup; break }
                { $_ -eq $tabProtection } { $gridProtection; break }
                { $_ -eq $tabServices } { $gridServices; break }
            }

            if ($null -eq $grid -or $grid.Columns.Count -eq 0) {
                [void]$builder.AppendLine("Nenhum dado disponível nesta aba. Clique em Atualizar tudo.")
            } else {
                $headers = @($grid.Columns | ForEach-Object { $_.HeaderText })
                [void]$builder.AppendLine(($headers -join "`t"))
                foreach ($row in $grid.Rows) {
                    if (-not $row.IsNewRow) {
                        $values = @($row.Cells | ForEach-Object {
                            ([string]$_.Value) -replace "[`r`n`t]", " "
                        })
                        [void]$builder.AppendLine(($values -join "`t"))
                    }
                }
            }
        }

        [System.Windows.Forms.Clipboard]::SetText($builder.ToString())
        $statusLabel.Text = "Conteúdo da aba '$($tab.Text)' copiado. Você já pode colar no chat."
    } catch {
        $statusLabel.Text = "Não foi possível copiar a aba: $($_.Exception.Message)"
        [System.Windows.Forms.MessageBox]::Show($_.Exception.Message,"Erro ao copiar","OK","Warning") | Out-Null
    }
}

function Refresh-All {
    $form.UseWaitCursor = $true
    $statusLabel.Text = "Coletando informações..."
    [System.Windows.Forms.Application]::DoEvents()
    try {
        Set-GridData $gridNetwork (Get-NetworkInventory)
        Set-GridData $gridProcesses (Get-ProcessInventory)
        Set-GridData $gridUsers (Get-UserInventory)
        Set-GridData $gridStartup (Get-StartupInventory)
        Set-GridData $gridServices (Get-ServiceInventory)
        $protection = Get-ProtectionSnapshot
        Set-GridData $gridProtection @($protection.PSObject.Properties | ForEach-Object { [pscustomobject]@{Verificação=$_.Name;Resultado=[string]$_.Value} })
        Update-Overview
        $script:LastRefresh = Get-Date
        $statusLabel.Text = "Atualizado em $($script:LastRefresh.ToString('dd/MM/yyyy HH:mm:ss')). Algumas consultas podem exigir administrador."
    } catch {
        $statusLabel.Text = "A coleta encontrou um erro: $($_.Exception.Message)"
        [System.Windows.Forms.MessageBox]::Show($_.Exception.Message,"Erro na coleta","OK","Warning") | Out-Null
    } finally {
        $form.UseWaitCursor = $false
    }
}

$copyTab.Add_Click({ Copy-CurrentTab })
$adminButton.Add_Click({
    if (Test-IsAdministrator) {
        $statusLabel.Text = "O PC Inspector já está sendo executado como administrador."
        return
    }
    try {
        $hostExe = (Get-Process -Id $PID -ErrorAction Stop).Path
        $scriptPath = $PSCommandPath
        if (-not $hostExe -or -not $scriptPath) { throw "Não foi possível localizar o PowerShell ou o arquivo do programa." }
        $arguments = '-NoProfile -ExecutionPolicy Bypass -STA -File "' + $scriptPath + '"'
        Start-Process -FilePath $hostExe -ArgumentList $arguments -Verb RunAs -ErrorAction Stop
        $statusLabel.Text = "Solicitação de nova janela com privilégios de administrador enviada."
    } catch {
        $statusLabel.Text = "A elevação não foi iniciada: $($_.Exception.Message)"
    }
})
$refreshAll.Add_Click({ Refresh-All })
$form.Add_Shown({ Refresh-All })
[void]$form.ShowDialog()
) {
        $address = $Matches[1]
        $port = $Matches[2]
        $parts = $address.Split('.')
        if ($address -eq "0.0.0.0" -or $parts[0] -eq "127") { return $Endpoint }
        if ($parts[0] -eq "10" -or ($parts[0] -eq "172" -and [int]$parts[1] -ge 16 -and [int]$parts[1] -le 31) -or ($parts[0] -eq "192" -and $parts[1] -eq "168")) {
            return ("{0}.{1}.{2}.*{3}" -f $parts[0],$parts[1],$parts[2],$port)
        }
        return ("{0}.{1}.*.*{2}" -f $parts[0],$parts[1],$port)
    }
    if ($Endpoint -match '^\[(.+)\]:(\d+)

function Get-UserInventory {
    $rows = [System.Collections.Generic.List[object]]::new()
    try {
        Get-LocalUser -ErrorAction Stop | ForEach-Object {
            $rows.Add([pscustomobject]@{ Conta=$_.Name; Ativa=$_.Enabled; "Último acesso"=$_.LastLogon; Descrição=$_.Description; Grupo="—" })
        }
        try {
            # Resolve the built-in Administrators group by SID, independent of Windows display language.
            $adminGroup = Get-LocalGroup -SID "S-1-5-32-544" -ErrorAction Stop
            Get-LocalGroupMember -Group $adminGroup.Name -ErrorAction Stop | ForEach-Object {
                $name = $_.Name
                $account = ($name -split '\\')[-1]
                $match = $rows | Where-Object { $_.Conta -eq $account }
                if ($match) { $match.Grupo = "Administrador" }
                else { $rows.Add([pscustomobject]@{Conta=$name;Ativa="—";"Último acesso"="—";Descrição="Membro do grupo";Grupo="Administrador"}) }
            }
        } catch {
            # Group membership may be unavailable on localized or restricted systems.
        }
    } catch {
        $rows.Add([pscustomobject]@{Conta="Não foi possível consultar contas locais";Ativa="—";"Último acesso"="—";Descrição=$_.Exception.Message;Grupo="—"})
    }
    return $rows
}

function Resolve-StartupExecutable {
    param([string]$Command)

    if ([string]::IsNullOrWhiteSpace($Command)) { return "" }
    $expanded = [Environment]::ExpandEnvironmentVariables($Command.Trim())
    $candidate = ""

    # Resolve bare shortcut names in common Start Menu folders without launching them.
    if ($expanded -match '^(?:"([^"]+\.lnk)"|(\S+\.lnk))') {
        $shortcut = if ($Matches[1]) { $Matches[1] } else { $Matches[2] }
        $shortcutPaths = @()
        if ([System.IO.Path]::IsPathRooted($shortcut)) {
            $shortcutPaths += $shortcut
        } else {
            $shortcutName = [System.IO.Path]::GetFileName($shortcut)
            $shortcutPaths += @(
                (Join-Path $env:APPDATA "Microsoft\Windows\Start Menu\Programs\Startup\$shortcutName"),
                (Join-Path $env:ProgramData "Microsoft\Windows\Start Menu\Programs\Startup\$shortcutName"),
                (Join-Path $env:APPDATA "Microsoft\Windows\Start Menu\Programs\$shortcutName"),
                (Join-Path $env:ProgramData "Microsoft\Windows\Start Menu\Programs\$shortcutName")
            )
        }
        $shortcutPath = $shortcutPaths | Where-Object { Test-Path -LiteralPath $_ -PathType Leaf } | Select-Object -First 1
        if ($shortcutPath) {
            $shell = $null
            try {
                $shell = New-Object -ComObject WScript.Shell
                $link = $shell.CreateShortcut($shortcutPath)
                $candidate = [string]$link.TargetPath
                if ($link.Arguments) { $candidate = ($candidate + " " + [string]$link.Arguments).Trim() }
            } catch { }
            finally {
                if ($shell) { [void][System.Runtime.InteropServices.Marshal]::ReleaseComObject($shell) }
            }
        }
    }

    if (-not $candidate) {
        if ($expanded -match '^\s*"([^"]+)"') {
            $candidate = $Matches[1]
        } elseif ($expanded -match '^\s*(.+?\.exe)(?:\s|$)') {
            $candidate = $Matches[1].Trim('"')
        } elseif ($expanded -match '^\s*(.+?\.com)(?:\s|$)') {
            $candidate = $Matches[1].Trim('"')
        } else {
            $candidate = ($expanded -split '\s+', 2)[0].Trim('"')
        }
    }

    $candidate = [Environment]::ExpandEnvironmentVariables($candidate.Trim())
    if (-not $candidate) { return "" }

    try {
        if (Test-Path -LiteralPath $candidate -PathType Leaf) {
            return (Get-Item -LiteralPath $candidate -ErrorAction Stop).FullName
        }
    } catch { }

    # Resolve bare executable names against the local command search path only.
    if (-not [System.IO.Path]::IsPathRooted($candidate)) {
        try {
            $resolved = Get-Command -Name $candidate -CommandType Application -ErrorAction Stop | Select-Object -First 1
            if ($resolved -and $resolved.Source) { return [string]$resolved.Source }
        } catch { }
    }
    return $candidate
}

function Get-StartupFileAssessment {
    param([string]$Executable, [string]$EntryName, [string]$TaskPath = "")

    $exists = $false
    $manufacturer = "Não identificado"
    $signature = "Não verificada"
    $context = "Origem não confirmada"
    $displayPath = if ($Executable) { $Executable } else { "Executável não identificado" }

    if ($TaskPath -like "\Microsoft\Windows\*") {
        $context = "Tarefa do Windows"
    } elseif ($EntryName -match '(?i)ollama' -or $Executable -match '(?i)\\Ollama\\') {
        $context = "Aplicativo conhecido: Ollama"
    } elseif ($Executable -match '^[A-Za-z]:\\Windows\\') {
        $context = "Executável na pasta do Windows"
    } elseif ($Executable -match '^[A-Za-z]:\\Program Files(?: \(x86\))?\\') {
        $context = "Aplicativo instalado"
    }

    if ($Executable -and (Test-Path -LiteralPath $Executable -PathType Leaf)) {
        $exists = $true
        try {
            $file = Get-Item -LiteralPath $Executable -ErrorAction Stop
            if ($file.VersionInfo.CompanyName) { $manufacturer = [string]$file.VersionInfo.CompanyName }
        } catch { }

        if (-not $script:StartupSignatureCache.ContainsKey($Executable)) {
            # Reuse the process inventory result when this file was already checked.
            if ($script:SignatureCache.ContainsKey($Executable)) {
                $script:StartupSignatureCache[$Executable] = [pscustomobject]@{Status=[string]$script:SignatureCache[$Executable];Publisher=""}
            } else {
                try {
                    $sig = Get-AuthenticodeSignature -LiteralPath $Executable -ErrorAction Stop
                    $publisher = ""
                    if ($sig.SignerCertificate) {
                        $publisher = $sig.SignerCertificate.GetNameInfo([System.Security.Cryptography.X509Certificates.X509NameType]::SimpleName, $false)
                    }
                    $script:StartupSignatureCache[$Executable] = [pscustomobject]@{
                        Status = if ($sig.Status -eq "Valid") { "Assinatura válida" } elseif ($sig.Status -eq "NotSigned") { "Não assinado" } else { "Assinatura: $($sig.Status)" }
                        Publisher = $publisher
                    }
                } catch {
                    $script:StartupSignatureCache[$Executable] = [pscustomobject]@{Status="Não verificada";Publisher=""}
                }
            }
        }
        $cached = $script:StartupSignatureCache[$Executable]
        $signature = [string]$cached.Status
        if ($cached.Publisher) { $manufacturer = [string]$cached.Publisher }
        $knownPublisher = $manufacturer -match '(?i)Brave Software|Epic Games|Valve|Electronic Arts|Blizzard|GOG|Proton|Google|Microsoft|Gen Digital|AVG|Logitech|Epson|NVIDIA|Ollama'
        if ($context -eq "Origem não confirmada" -and $signature -eq "Assinatura válida" -and $knownPublisher) {
            $context = "Aplicativo conhecido (assinatura válida)"
        }
    } elseif ($Executable) {
        $signature = "Arquivo não localizado"
        if ($context -eq "Origem não confirmada") { $context = "Caminho não resolvido" }
    } else {
        $signature = "Executável não identificado"
    }

    if (-not $exists -and $context -eq "Aplicativo conhecido: Ollama") {
        $context = "Aplicativo conhecido: Ollama (caminho não resolvido)"
    }

    return [pscustomobject]@{
        Executável = $displayPath
        Fabricante = $manufacturer
        Assinatura = $signature
        Contexto = $context
    }
}

function Format-StartupTaskTrigger {
    param($Triggers)
    $descriptions = @()
    foreach ($trigger in @($Triggers)) {
        if ($null -eq $trigger) { continue }
        $type = if ($trigger.CimClass -and $trigger.CimClass.CimClassName) { [string]$trigger.CimClass.CimClassName } else { "" }
        if ([string]::IsNullOrWhiteSpace($type)) { continue }
        switch -Regex ($type) {
            "BootTrigger" { $descriptions += "Inicialização do sistema"; break }
            "LogonTrigger" { $descriptions += "Logon do usuário"; break }
            "DailyTrigger" { $descriptions += "Diariamente"; break }
            "WeeklyTrigger" { $descriptions += "Semanalmente"; break }
            "MonthlyTrigger" { $descriptions += "Mensalmente"; break }
            "IdleTrigger" { $descriptions += "Quando o sistema fica ocioso"; break }
            "EventTrigger" { $descriptions += "Evento do sistema"; break }
            "TimeTrigger" { $descriptions += "Agendada por horário"; break }
            default { $descriptions += "Gatilho: $($type -replace 'MSFT_Task','' -replace 'Trigger','')" }
        }
    }
    $descriptions = @($descriptions | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
    if ($descriptions.Count -eq 0) { return "Não identificado" }
    return (($descriptions | Select-Object -Unique) -join "; ")
}

function Get-StartupInventory {
    $rows = [System.Collections.Generic.List[object]]::new()
    try {
        Get-CimInstance Win32_StartupCommand -ErrorAction Stop | ForEach-Object {
            $entry = $_
            $command = [string]$entry.Command
            $executable = Resolve-StartupExecutable -Command $command
            $assessment = Get-StartupFileAssessment -Executable $executable -EntryName ([string]$entry.Name)
            $rows.Add([pscustomobject]@{
                Tipo = "Programa de inicialização"
                Nome = [string]$entry.Name
                Usuário = [string]$entry.User
                Estado = "Registrado para iniciar"
                Gatilho = "Logon/inicialização"
                Fabricante = $assessment.Fabricante
                Assinatura = $assessment.Assinatura
                Executável = $assessment.Executável
                Contexto = $assessment.Contexto
                Detalhes = $command
            })
        }
    } catch {
        $rows.Add([pscustomobject]@{Tipo="Programa de inicialização";Nome="Consulta indisponível";Usuário="";Estado="";Gatilho="";Fabricante="";Assinatura="";Executável="";Contexto="";Detalhes=$_.Exception.Message})
    }

    try {
        Get-ScheduledTask -ErrorAction Stop | ForEach-Object {
            $task = $_
            $state = [string]$task.State
            $stateLabel = switch ($state) {
                "Ready" { "Habilitada/pronta" }
                "Disabled" { "Desativada" }
                "Running" { "Em execução no momento da coleta" }
                "Queued" { "Na fila" }
                default { $state }
            }
            $actions = @($task.Actions)
            $actionDetails = @()
            $executables = @()
            $assessments = @()
            foreach ($action in $actions) {
                $execute = [string]$action.Execute
                $arguments = [string]$action.Arguments
                if ($execute) {
                    $resolved = Resolve-StartupExecutable -Command $execute
                    $executables += $resolved
                    $assessments += (Get-StartupFileAssessment -Executable $resolved -EntryName $task.TaskName -TaskPath $task.TaskPath)
                }
                $actionDetails += (($execute + " " + $arguments).Trim())
            }

            $firstAssessment = $assessments | Select-Object -First 1
            if ($firstAssessment) {
                $manufacturer = $firstAssessment.Fabricante
                $signature = $firstAssessment.Assinatura
                $context = $firstAssessment.Contexto
                if ($assessments.Count -gt 1) {
                    $signature = (($assessments | ForEach-Object { $_.Assinatura } | Select-Object -Unique) -join "; ")
                    $manufacturer = (($assessments | ForEach-Object { $_.Fabricante } | Select-Object -Unique) -join "; ")
                }
            } else {
                $manufacturer = if ($task.TaskPath -like "\Microsoft\Windows\*") { "Microsoft/Windows" } else { "Não identificado" }
                $signature = "Ação interna ou sem executável"
                $context = if ($task.TaskPath -like "\Microsoft\Windows\*") { "Tarefa do Windows" } else { "Ação não executável ou não identificada" }
            }

            $principal = [string]$task.Principal.UserId
            $rows.Add([pscustomobject]@{
                Tipo = "Tarefa agendada"
                Nome = [string]$task.TaskName
                Usuário = $principal
                Estado = $stateLabel
                Gatilho = Format-StartupTaskTrigger -Triggers $task.Triggers
                Fabricante = $manufacturer
                Assinatura = $signature
                Executável = if ($executables.Count) { ($executables | Select-Object -Unique) -join " | " } else { "—" }
                Contexto = $context
                Detalhes = ($actionDetails -join " | ")
            })
        }
    } catch {
        $rows.Add([pscustomobject]@{Tipo="Tarefa agendada";Nome="Consulta indisponível";Usuário="";Estado="";Gatilho="";Fabricante="";Assinatura="";Executável="";Contexto="";Detalhes=$_.Exception.Message})
    }
    return $rows
}

function Get-ServiceInventory {
    $rows = [System.Collections.Generic.List[object]]::new()
    try {
        $services = @(Get-CimInstance Win32_Service -ErrorAction Stop)
        foreach ($service in $services) {
            $serviceKey = "HKLM:\SYSTEM\CurrentControlSet\Services\$($service.Name)"
            $registryImagePath = ""
            $serviceDll = ""
            try {
                $registryData = Get-ItemProperty -LiteralPath $serviceKey -ErrorAction Stop
                $registryImagePath = [string]$registryData.ImagePath
                $serviceDll = [string](Get-ItemProperty -LiteralPath "$serviceKey\Parameters" -Name ServiceDll -ErrorAction SilentlyContinue).ServiceDll
            } catch { }

            $rawPath = [string]$service.PathName
            if ([string]::IsNullOrWhiteSpace($rawPath)) { $rawPath = $registryImagePath }
            $rawPath = [Environment]::ExpandEnvironmentVariables($rawPath).Trim()
            $serviceDll = [Environment]::ExpandEnvironmentVariables($serviceDll).Trim()
            $rawPath = $rawPath -replace '(?i)^\\SystemRoot', $env:SystemRoot
            $executable = ""
            if ($rawPath -match '^"([^"]+)"') {
                $executable = $Matches[1]
            } elseif ($rawPath -match '^(.+?\.exe)(?:\s|$)') {
                $executable = $Matches[1].Trim('"')
            } elseif ($rawPath -match '^(.+?\.sys)(?:\s|$)') {
                $executable = $Matches[1].Trim('"')
            }

            $manufacturer = "Não identificado"
            $signature = "Executável não identificado"
            $context = "Consulta limitada: caminho do binário não disponível"
            $displayExecutable = if ($executable) { $executable } elseif ($serviceDll) { "DLL do serviço: $serviceDll" } else { "Executável não identificado" }

            if ($executable -and (Test-Path -LiteralPath $executable -PathType Leaf)) {
                try {
                    $file = Get-Item -LiteralPath $executable -ErrorAction Stop
                    if ($file.VersionInfo.CompanyName) { $manufacturer = [string]$file.VersionInfo.CompanyName }
                } catch { }
                if ($script:SignatureCache.ContainsKey($executable)) {
                    $signature = [string]$script:SignatureCache[$executable]
                } else {
                    try {
                        $sig = Get-AuthenticodeSignature -LiteralPath $executable -ErrorAction Stop
                        $signature = if ($sig.Status -eq "Valid") { "Assinatura válida" } elseif ($sig.Status -eq "NotSigned") { "Não assinado" } else { "Assinatura: $($sig.Status)" }
                        $script:SignatureCache[$executable] = $signature
                        if ($manufacturer -eq "Não identificado" -and $sig.SignerCertificate) {
                            $subject = [string]$sig.SignerCertificate.Subject
                            if ($subject -match '(?:^|,)\s*CN=([^,]+)') { $manufacturer = $Matches[1].Trim() }
                        }
                    } catch { $signature = "Não verificada" }
                }

                if ($manufacturer -match '(?i)Microsoft|Windows') {
                    $context = "Componente do Windows"
                } elseif ($manufacturer -match '(?i)AVG|Gen Digital|NVIDIA|Logitech|Epson|Google|Adobe|Valve|Brave|Epic|Electronic Arts|Blizzard|Ollama|Proton|OpenAI') {
                    $context = "Aplicativo conhecido"
                } elseif ($executable -match '^[A-Za-z]:\\Windows\\') {
                    $context = "Executável na pasta do Windows"
                } elseif ($signature -eq "Assinatura válida") {
                    $context = "Executável assinado; fabricante não reconhecido"
                }
            } elseif ($executable) {
                $signature = "Arquivo não localizado"
                $context = "Caminho obtido, mas arquivo não localizado"
            }

            if ($executable -match '(?i)\\svchost\.exe$') {
                $context = "Host compartilhado de serviços do Windows"
            }

            if (-not $executable -and $service.Name -match '^(?i:LSM|McmSvc|NetSetupSvc|PlutonQcService)$') {
                $context = "Serviço conhecido do Windows; binário não exposto pela consulta"
                if ($signature -eq "Executável não identificado") { $signature = "Não avaliada: binário não identificado" }
            } elseif (-not $executable -and $serviceDll -and (Test-Path -LiteralPath $serviceDll -PathType Leaf)) {
                $context = "Serviço hospedado; DLL localizada"
                if ($signature -eq "Executável não identificado") { $signature = "DLL localizada; assinatura não avaliada" }
            }

            $startMode = switch ([string]$service.StartMode) {
                "Auto" { "Automático" }
                "Manual" { "Manual" }
                "Disabled" { "Desativado" }
                "Boot" { "Inicialização (driver)" }
                "System" { "Sistema (driver)" }
                default { [string]$service.StartMode }
            }
            if ($service.StartMode -eq "Auto") {
                try {
                    $delayed = (Get-ItemProperty -LiteralPath $serviceKey -Name DelayedAutoStart -ErrorAction SilentlyContinue).DelayedAutoStart
                    if ($delayed -eq 1) { $startMode = "Automático (atraso)" }
                } catch { }
            }
            $serviceType = if ([string]$service.ServiceType -match '(?i)kernel|file system') { "Driver/sistema" } else { "Serviço" }
            $serviceState = switch ([string]$service.State) {
                "Running" { "Em execução" }
                "Stopped" { "Parado" }
                "Start Pending" { "Iniciando" }
                "Stop Pending" { "Parando" }
                "Paused" { "Pausado" }
                "Pause Pending" { "Pausando" }
                "Continue Pending" { "Retomando" }
                default { [string]$service.State }
            }
            $details = $rawPath
            if ($serviceDll) { $details = ($details + " | DLL do serviço: " + $serviceDll).Trim(" |") }

            $rows.Add([pscustomobject]@{
                Serviço = [string]$service.Name
                Nome = [string]$service.DisplayName
                Tipo = $serviceType
                Estado = $serviceState
                Inicialização = $startMode
                Usuário = [string]$service.StartName
                PID = [string]$service.ProcessId
                Fabricante = $manufacturer
                Assinatura = $signature
                Executável = $displayExecutable
                Contexto = $context
                Detalhes = $details
            })
        }
    } catch {
        $rows.Add([pscustomobject]@{Serviço="Consulta indisponível";Nome="";Tipo="";Estado="";Inicialização="";Usuário="";PID="";Fabricante="";Assinatura="";Executável="";Contexto="";Detalhes=$_.Exception.Message})
    }
    return $rows
}
function Get-ProtectionSnapshot {
    $result = [ordered]@{
        "Microsoft Defender" = "Não foi possível consultar"
        "Proteção em tempo real" = "Não disponível"
        "Assinaturas do Defender" = "Não disponível"
        "Firewall (Domínio)" = "Não disponível"
        "Firewall (Privado)" = "Não disponível"
        "Firewall (Público)" = "Não disponível"
        "Detecções recentes" = "Não disponível"
    }
    try {
        $d = Get-MpComputerStatus -ErrorAction Stop
        $result["Microsoft Defender"] = if ($d.AMServiceEnabled) { "Serviço ativo" } else { "Serviço inativo" }
        $result["Proteção em tempo real"] = if ($d.RealTimeProtectionEnabled) { "Ativada" } else { "Desativada" }
        $result["Assinaturas do Defender"] = $d.AntivirusSignatureLastUpdated
    } catch { }
    try {
        Get-NetFirewallProfile -ErrorAction Stop | ForEach-Object {
            $result["Firewall ($($_.Name))"] = if ($_.Enabled) { "Ativado" } else { "Desativado" }
        }
    } catch { }
    try {
        $threats = @(Get-MpThreatDetection -ErrorAction Stop)
        $result["Detecções recentes"] = if ($threats.Count) { "$($threats.Count) registro(s) encontrado(s)" } else { "Nenhuma detecção registrada" }
    } catch { }
    return [pscustomobject]$result
}

function New-Grid {
    param([System.Windows.Forms.TabPage]$Page)
    $grid = [System.Windows.Forms.DataGridView]::new()
    $grid.Dock = "Fill"
    $grid.ReadOnly = $true
    $grid.AllowUserToAddRows = $false
    $grid.AllowUserToDeleteRows = $false
    $grid.AllowUserToResizeRows = $false
    $grid.MultiSelect = $false
    $grid.SelectionMode = "FullRowSelect"
    $grid.AutoSizeColumnsMode = "DisplayedCells"
    $grid.BackgroundColor = [System.Drawing.Color]::White
    $grid.BorderStyle = "None"
    $grid.RowHeadersVisible = $false
    $grid.EnableHeadersVisualStyles = $false
    $grid.ColumnHeadersDefaultCellStyle.BackColor = [System.Drawing.Color]::FromArgb(238,242,247)
    $grid.ColumnHeadersDefaultCellStyle.ForeColor = [System.Drawing.Color]::FromArgb(45,55,72)
    $grid.ColumnHeadersDefaultCellStyle.Font = [System.Drawing.Font]::new("Segoe UI",9,[System.Drawing.FontStyle]::Bold)
    $grid.DefaultCellStyle.Font = [System.Drawing.Font]::new("Segoe UI",9)
    $grid.DefaultCellStyle.SelectionBackColor = [System.Drawing.Color]::FromArgb(220,235,250)
    $grid.DefaultCellStyle.SelectionForeColor = [System.Drawing.Color]::FromArgb(25,35,50)
    $Page.Controls.Add($grid)
    return $grid
}

function Set-GridData {
    param($Grid, $Data)

    # DataGridView binds more reliably to a DataTable than to PowerShell's
    # automatically generated arrays of PSCustomObject instances.
    $table = [System.Data.DataTable]::new()
    $items = @($Data)

    if ($items.Count -gt 0 -and $null -ne $items[0]) {
        $properties = @($items[0].PSObject.Properties | Where-Object {
            $_.MemberType -in @("NoteProperty", "Property", "AliasProperty")
        })

        foreach ($property in $properties) {
            [void]$table.Columns.Add([string]$property.Name, [string])
        }

        foreach ($item in $items) {
            $row = $table.NewRow()
            foreach ($property in $properties) {
                $value = $item.PSObject.Properties[$property.Name].Value
                if ($null -eq $value) {
                    $row[$property.Name] = ""
                } elseif ($value -is [datetime]) {
                    $row[$property.Name] = $value.ToString("dd/MM/yyyy HH:mm:ss")
                } else {
                    $row[$property.Name] = [string]$value
                }
            }
            [void]$table.Rows.Add($row)
        }
    }

    $Grid.AutoGenerateColumns = $true
    $Grid.DataSource = $null
    $Grid.DataSource = $table

    foreach ($column in $Grid.Columns) {
        if ($column.Name -match "Caminho|Comando|Endereço remoto|Descrição") {
            # Fill distributes available space without imposing a minimum
            # that may exceed the current grid/client width.
            $column.AutoSizeMode = "Fill"
        }
    }
}

$form = [System.Windows.Forms.Form]::new()
$form.Text = "$script:AppTitle — diagnóstico local do Windows"
$form.Size = [System.Drawing.Size]::new(1180,760)
$form.MinimumSize = [System.Drawing.Size]::new(900,600)
$form.StartPosition = "CenterScreen"
$form.BackColor = [System.Drawing.Color]::FromArgb(246,248,251)
$form.Font = [System.Drawing.Font]::new("Segoe UI",9)

$header = [System.Windows.Forms.Panel]::new()
$header.Dock = "Top"
$header.Height = 82
$header.BackColor = [System.Drawing.Color]::FromArgb(29,45,67)
$heading = [System.Windows.Forms.Label]::new()
$heading.Text = "PC Inspector"
$heading.ForeColor = [System.Drawing.Color]::White
$heading.Font = [System.Drawing.Font]::new("Segoe UI",19,[System.Drawing.FontStyle]::Bold)
$heading.Location = [System.Drawing.Point]::new(22,10)
$heading.AutoSize = $true
$header.Controls.Add($heading)

$subheading = [System.Windows.Forms.Label]::new()
$subheading.Text = "Visão local de processos, rede e proteção — modo somente leitura"
$subheading.ForeColor = [System.Drawing.Color]::FromArgb(205,215,228)
$subheading.Location = [System.Drawing.Point]::new(25,49)
$subheading.AutoSize = $true
$header.Controls.Add($subheading)

$headerActions = [System.Windows.Forms.FlowLayoutPanel]::new()
$headerActions.Dock = "Right"
$headerActions.Width = 410
$headerActions.Height = 82
$headerActions.FlowDirection = "RightToLeft"
$headerActions.WrapContents = $false
$headerActions.Padding = [System.Windows.Forms.Padding]::new(10,22,12,0)
$headerActions.BackColor = [System.Drawing.Color]::Transparent

$refreshAll = [System.Windows.Forms.Button]::new()
$refreshAll.Text = "Atualizar tudo"
$refreshAll.Size = [System.Drawing.Size]::new(118,34)
$refreshAll.Margin = [System.Windows.Forms.Padding]::new(5,0,0,0)
$refreshAll.BackColor = [System.Drawing.Color]::FromArgb(65,130,190)
$refreshAll.ForeColor = [System.Drawing.Color]::White
$refreshAll.FlatStyle = "Flat"
$refreshAll.FlatAppearance.BorderSize = 0
[void]$headerActions.Controls.Add($refreshAll)

$copyTab = [System.Windows.Forms.Button]::new()
$adminButton = [System.Windows.Forms.Button]::new()
$adminButton.Text = "Executar como admin"
$adminButton.Size = [System.Drawing.Size]::new(138,34)
$adminButton.Margin = [System.Windows.Forms.Padding]::new(0,0,5,0)
$adminButton.BackColor = [System.Drawing.Color]::FromArgb(105,90,135)
$adminButton.ForeColor = [System.Drawing.Color]::White
$adminButton.FlatStyle = "Flat"
$adminButton.FlatAppearance.BorderSize = 0
[void]$headerActions.Controls.Add($adminButton)

$copyTab.Text = "Copiar aba"
$copyTab.Size = [System.Drawing.Size]::new(118,34)
$copyTab.Margin = [System.Windows.Forms.Padding]::new(0,0,5,0)
$copyTab.BackColor = [System.Drawing.Color]::FromArgb(80,105,135)
$copyTab.ForeColor = [System.Drawing.Color]::White
$copyTab.FlatStyle = "Flat"
$copyTab.FlatAppearance.BorderSize = 0
[void]$headerActions.Controls.Add($copyTab)
[void]$header.Controls.Add($headerActions)
$headerActions.BringToFront()

$tabs = [System.Windows.Forms.TabControl]::new()
$tabs.Dock = "Fill"
$tabs.Font = [System.Drawing.Font]::new("Segoe UI",9)
$form.Controls.Add($tabs)
$tabs.SendToBack()
$form.Controls.Add($header)

$tabOverview = [System.Windows.Forms.TabPage]::new("Visão geral")
$tabNetwork = [System.Windows.Forms.TabPage]::new("Rede")
$tabProcesses = [System.Windows.Forms.TabPage]::new("Processos")
$tabUsers = [System.Windows.Forms.TabPage]::new("Usuários")
$tabStartup = [System.Windows.Forms.TabPage]::new("Inicialização")
$tabProtection = [System.Windows.Forms.TabPage]::new("Proteção")
$tabServices = [System.Windows.Forms.TabPage]::new("Serviços")
@($tabOverview,$tabNetwork,$tabProcesses,$tabUsers,$tabStartup,$tabProtection,$tabServices) | ForEach-Object { $_.BackColor = [System.Drawing.Color]::White; $tabs.TabPages.Add($_) }

$overviewPanel = [System.Windows.Forms.Panel]::new()
$overviewPanel.Dock = "Fill"
$overviewPanel.Padding = [System.Windows.Forms.Padding]::new(18)
$tabOverview.Controls.Add($overviewPanel)

$machineLabel = [System.Windows.Forms.Label]::new()
$machineLabel.Text = "Preparando diagnóstico..."
$machineLabel.Font = [System.Drawing.Font]::new("Segoe UI",13,[System.Drawing.FontStyle]::Bold)
$machineLabel.Location = [System.Drawing.Point]::new(20,18)
$machineLabel.AutoSize = $true
$overviewPanel.Controls.Add($machineLabel)

$summaryLabel = [System.Windows.Forms.Label]::new()
$summaryLabel.Text = "Clique em Atualizar tudo para coletar as informações."
$summaryLabel.Location = [System.Drawing.Point]::new(22,52)
$summaryLabel.Size = [System.Drawing.Size]::new(1050,48)
$overviewPanel.Controls.Add($summaryLabel)

$alertTitle = [System.Windows.Forms.Label]::new()
$alertTitle.Text = "Pontos que merecem atenção"
$alertTitle.Font = [System.Drawing.Font]::new("Segoe UI",11,[System.Drawing.FontStyle]::Bold)
$alertTitle.Location = [System.Drawing.Point]::new(22,115)
$alertTitle.AutoSize = $true
$overviewPanel.Controls.Add($alertTitle)

$alerts = [System.Windows.Forms.TextBox]::new()
$alerts.Location = [System.Drawing.Point]::new(22,148)
$alerts.Size = [System.Drawing.Size]::new(1080,390)
$alerts.Anchor = "Top,Bottom,Left,Right"
$alerts.Font = [System.Drawing.Font]::new("Segoe UI",10)
$alerts.Multiline = $true
$alerts.ReadOnly = $true
$alerts.WordWrap = $true
$alerts.ScrollBars = "Vertical"
$alerts.BorderStyle = "FixedSingle"
$overviewPanel.Controls.Add($alerts)

$gridNetwork = New-Grid $tabNetwork
$gridProcesses = New-Grid $tabProcesses
$gridUsers = New-Grid $tabUsers
$gridStartup = New-Grid $tabStartup
$gridProtection = New-Grid $tabProtection
$gridServices = New-Grid $tabServices

$status = [System.Windows.Forms.StatusStrip]::new()
$statusLabel = [System.Windows.Forms.ToolStripStatusLabel]::new()
$statusLabel.Text = "Pronto. As consultas podem ser limitadas sem privilégios de administrador."
[void]$status.Items.Add($statusLabel)
$form.Controls.Add($status)

function Update-Overview {
    $computer = $env:COMPUTERNAME
    $os = Get-CimInstance Win32_OperatingSystem -ErrorAction SilentlyContinue
    $machineLabel.Text = "$computer  •  $env:USERNAME"
    if ($os) {
        $summaryLabel.Text = "$($os.Caption) | Versão $($os.Version) | Verificação: $(Get-Date -Format 'dd/MM/yyyy HH:mm:ss')"
    }

    $alerts.Clear()
    $findings = [System.Collections.Generic.List[string]]::new()
    $checksAvailable = 0
    $checksOk = 0
    $attentionCount = 0
    $investigateCount = 0

    # Defender: a disabled real-time protection is worth checking, but may be
    # expected when another antivirus product is managing protection.
    try {
        $defender = Get-MpComputerStatus -ErrorAction Stop
        $checksAvailable++
        if ($defender.AMServiceEnabled -and $defender.RealTimeProtectionEnabled) {
            $checksOk++
            $findings.Add("NORMAL | Microsoft Defender: serviço ativo e proteção em tempo real ativada.")
        } else {
            $details = [System.Collections.Generic.List[string]]::new()
            if (-not $defender.AMServiceEnabled) { $details.Add("serviço do Defender inativo") }
            if (-not $defender.RealTimeProtectionEnabled) { $details.Add("proteção em tempo real desativada") }

            # Security Center registration is a useful clue that another antivirus
            # product is installed, but does not by itself prove that it is active.
            $otherAntivirus = @()
            try {
                $otherAntivirus = @(Get-CimInstance -Namespace "root/SecurityCenter2" -ClassName AntiVirusProduct -ErrorAction Stop |
                    Where-Object { $_.displayName -and $_.displayName -notmatch "Microsoft Defender|Windows Defender" } |
                    Select-Object -ExpandProperty displayName -Unique)
            } catch { }

            if ($otherAntivirus.Count -gt 0) {
                $checksOk++
                $findings.Add("INFORMAÇÃO | Microsoft Defender: $($details -join '; '). Outro antivírus registrado no Centro de Segurança do Windows: $($otherAntivirus -join ', '). Confira se a proteção desse produto está ativa.")
            } else {
                $investigateCount++
                $findings.Add("INVESTIGAR | Microsoft Defender: $($details -join '; '). Não foi possível confirmar outro antivírus registrado. Abra Segurança do Windows e confira quem está gerenciando a proteção. Isso não prova infecção.")
            }
        }
    } catch {
        $findings.Add("INFORMAÇÃO | Não foi possível consultar o Defender nesta sessão. Pode ser limitação de permissão, edição do Windows ou disponibilidade do recurso.")
    }

    # Firewall: report each disabled profile separately; profiles not currently
    # in use may legitimately have a different state.
    try {
        $profiles = @(Get-NetFirewallProfile -ErrorAction Stop)
        if ($profiles.Count -gt 0) {
            $checksAvailable++
            $disabledProfiles = @($profiles | Where-Object { -not $_.Enabled })
            if ($disabledProfiles.Count -eq 0) {
                $checksOk++
                $findings.Add("NORMAL | Firewall do Windows: todos os perfis consultados estão ativados.")
            } else {
                foreach ($profile in $disabledProfiles) {
                    $investigateCount++
                    $findings.Add("INVESTIGAR | Firewall ($($profile.Name)): aparece desativado. Confira se esse perfil corresponde à rede em uso e se há outro firewall instalado.")
                }
            }
        } else {
            $findings.Add("INFORMAÇÃO | O Windows não retornou perfis de Firewall.")
        }
    } catch {
        $findings.Add("INFORMAÇÃO | Não foi possível consultar o Firewall. A coleta pode depender de permissões ou componentes disponíveis no Windows.")
    }

    # Process indicators are deliberately advisory. Unsigned applications and
    # files in user-writable folders are common and must never be called malware.
    $processTable = $gridProcesses.DataSource
    if ($null -ne $processTable -and $processTable -is [System.Data.DataTable]) {
        $unsigned = @($processTable.Rows | Where-Object { $_["Assinatura"] -eq "Não assinado" -and $_["Caminho"] -ne "Caminho não acessível" })
        $unusualPath = @($processTable.Rows | Where-Object { $_["Caminho"] -match '\\(Temp|Downloads)\\' })
        $unknownPath = @($processTable.Rows | Where-Object { $_["Caminho"] -eq "Caminho não acessível" })
        $checksAvailable++
        if ($unsigned.Count -eq 0 -and $unusualPath.Count -eq 0 -and $unknownPath.Count -eq 0) {
            $checksOk++
            $findings.Add("NORMAL | Processos: nenhum dos indicadores simples (sem assinatura ou caminho em Temp/Downloads) foi encontrado.")
        } else {
            if ($unsigned.Count -gt 0) {
                $attentionCount++
                $findings.Add("ATENÇÃO | $($unsigned.Count) processo(s) sem assinatura digital. Isso é comum em programas legítimos; se não reconhecer algum, confira o caminho e a origem antes de tomar qualquer ação.")
            }
            if ($unusualPath.Count -gt 0) {
                $attentionCount++
                $findings.Add("ATENÇÃO | $($unusualPath.Count) processo(s) estão em Temp ou Downloads. A localização merece conferência, mas não indica malware por si só.")
            }
        }
        if ($unknownPath.Count -gt 0) {
            $findings.Add("INFORMAÇÃO | O caminho de $($unknownPath.Count) processo(s) não pôde ser consultado. Isso pode ocorrer com processos protegidos ou por limitações de permissão; eles não foram tratados como suspeitos nem como arquivos sem assinatura.")
        }
    } else {
        $findings.Add("INFORMAÇÃO | A análise simples de processos não ficou disponível. Atualize a coleta para incluir esse resultado.")
    }

    if ($investigateCount -eq 0 -and $attentionCount -eq 0 -and $checksAvailable -gt 0 -and $checksOk -eq $checksAvailable) {
        $summaryLabel.Text = "As verificações básicas disponíveis não apontaram indicadores que precisem de atenção. Isso não é garantia de ausência de ameaças."
    } elseif ($investigateCount -gt 0 -or $attentionCount -gt 0) {
        $summaryLabel.Text = "$investigateCount item(ns) para investigar e $attentionCount item(ns) de atenção. Leia as explicações abaixo; nenhum desses indicadores confirma malware."
    } else {
        $summaryLabel.Text = "Coleta concluída, mas algumas verificações não estavam disponíveis. Consulte os itens informativos abaixo."
    }

    foreach ($finding in $findings) { $alerts.AppendText("$finding`r`n`r`n") }
    $alerts.AppendText("ESCOPO | Esta versão faz uma triagem básica. Não avalia profundamente cada conexão, tarefa agendada ou processo e não substitui um antivírus.")
}
function Copy-CurrentTab {
    try {
        $tab = $tabs.SelectedTab
        $builder = [System.Text.StringBuilder]::new()
        [void]$builder.AppendLine("PC Inspector — $($tab.Text)")
        [void]$builder.AppendLine("Copiado em: $(Get-Date -Format 'dd/MM/yyyy HH:mm:ss')")
        [void]$builder.AppendLine()

        if ($tab -eq $tabOverview) {
            [void]$builder.AppendLine($machineLabel.Text)
            [void]$builder.AppendLine($summaryLabel.Text)
            [void]$builder.AppendLine()
            [void]$builder.AppendLine("Pontos que merecem atenção:")
            [void]$builder.AppendLine($alerts.Text)
        } else {
            $grid = switch ($tab) {
                { $_ -eq $tabNetwork } { $gridNetwork; break }
                { $_ -eq $tabProcesses } { $gridProcesses; break }
                { $_ -eq $tabUsers } { $gridUsers; break }
                { $_ -eq $tabStartup } { $gridStartup; break }
                { $_ -eq $tabProtection } { $gridProtection; break }
                { $_ -eq $tabServices } { $gridServices; break }
            }

            if ($null -eq $grid -or $grid.Columns.Count -eq 0) {
                [void]$builder.AppendLine("Nenhum dado disponível nesta aba. Clique em Atualizar tudo.")
            } else {
                $headers = @($grid.Columns | ForEach-Object { $_.HeaderText })
                [void]$builder.AppendLine(($headers -join "`t"))
                foreach ($row in $grid.Rows) {
                    if (-not $row.IsNewRow) {
                        $values = @($row.Cells | ForEach-Object {
                            ([string]$_.Value) -replace "[`r`n`t]", " "
                        })
                        [void]$builder.AppendLine(($values -join "`t"))
                    }
                }
            }
        }

        [System.Windows.Forms.Clipboard]::SetText($builder.ToString())
        $statusLabel.Text = "Conteúdo da aba '$($tab.Text)' copiado. Você já pode colar no chat."
    } catch {
        $statusLabel.Text = "Não foi possível copiar a aba: $($_.Exception.Message)"
        [System.Windows.Forms.MessageBox]::Show($_.Exception.Message,"Erro ao copiar","OK","Warning") | Out-Null
    }
}

function Refresh-All {
    $form.UseWaitCursor = $true
    $statusLabel.Text = "Coletando informações..."
    [System.Windows.Forms.Application]::DoEvents()
    try {
        Set-GridData $gridNetwork (Get-NetworkInventory)
        Set-GridData $gridProcesses (Get-ProcessInventory)
        Set-GridData $gridUsers (Get-UserInventory)
        Set-GridData $gridStartup (Get-StartupInventory)
        Set-GridData $gridServices (Get-ServiceInventory)
        $protection = Get-ProtectionSnapshot
        Set-GridData $gridProtection @($protection.PSObject.Properties | ForEach-Object { [pscustomobject]@{Verificação=$_.Name;Resultado=[string]$_.Value} })
        Update-Overview
        $script:LastRefresh = Get-Date
        $statusLabel.Text = "Atualizado em $($script:LastRefresh.ToString('dd/MM/yyyy HH:mm:ss')). Algumas consultas podem exigir administrador."
    } catch {
        $statusLabel.Text = "A coleta encontrou um erro: $($_.Exception.Message)"
        [System.Windows.Forms.MessageBox]::Show($_.Exception.Message,"Erro na coleta","OK","Warning") | Out-Null
    } finally {
        $form.UseWaitCursor = $false
    }
}

$copyTab.Add_Click({ Copy-CurrentTab })
$adminButton.Add_Click({
    if (Test-IsAdministrator) {
        $statusLabel.Text = "O PC Inspector já está sendo executado como administrador."
        return
    }
    try {
        $hostExe = (Get-Process -Id $PID -ErrorAction Stop).Path
        $scriptPath = $PSCommandPath
        if (-not $hostExe -or -not $scriptPath) { throw "Não foi possível localizar o PowerShell ou o arquivo do programa." }
        $arguments = '-NoProfile -ExecutionPolicy Bypass -STA -File "' + $scriptPath + '"'
        Start-Process -FilePath $hostExe -ArgumentList $arguments -Verb RunAs -ErrorAction Stop
        $statusLabel.Text = "Solicitação de nova janela com privilégios de administrador enviada."
    } catch {
        $statusLabel.Text = "A elevação não foi iniciada: $($_.Exception.Message)"
    }
})
$refreshAll.Add_Click({ Refresh-All })
$form.Add_Shown({ Refresh-All })
[void]$form.ShowDialog()
) {
        $address = $Matches[1]
        $port = $Matches[2]
        if ($address -eq "::" -or $address -eq "::1") { return $Endpoint }
        try {
            $ip = [System.Net.IPAddress]::Parse($address)
            if ($ip.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetworkV6) {
                $bytes = $ip.GetAddressBytes()
                $prefix = @()
                for ($i = 0; $i -lt 8; $i += 2) { $prefix += ("{0:x2}{1:x2}" -f $bytes[$i],$bytes[$i+1]) }
                return ("[{0}:****:****:****:****]:{1}" -f ($prefix -join ':'),$port)
            }
        } catch { }
    }
    return $Endpoint
}

function Get-UserInventory {
    $rows = [System.Collections.Generic.List[object]]::new()
    try {
        Get-LocalUser -ErrorAction Stop | ForEach-Object {
            $rows.Add([pscustomobject]@{ Conta=$_.Name; Ativa=$_.Enabled; "Último acesso"=$_.LastLogon; Descrição=$_.Description; Grupo="—" })
        }
        try {
            # Resolve the built-in Administrators group by SID, independent of Windows display language.
            $adminGroup = Get-LocalGroup -SID "S-1-5-32-544" -ErrorAction Stop
            Get-LocalGroupMember -Group $adminGroup.Name -ErrorAction Stop | ForEach-Object {
                $name = $_.Name
                $account = ($name -split '\\')[-1]
                $match = $rows | Where-Object { $_.Conta -eq $account }
                if ($match) { $match.Grupo = "Administrador" }
                else { $rows.Add([pscustomobject]@{Conta=$name;Ativa="—";"Último acesso"="—";Descrição="Membro do grupo";Grupo="Administrador"}) }
            }
        } catch {
            # Group membership may be unavailable on localized or restricted systems.
        }
    } catch {
        $rows.Add([pscustomobject]@{Conta="Não foi possível consultar contas locais";Ativa="—";"Último acesso"="—";Descrição=$_.Exception.Message;Grupo="—"})
    }
    return $rows
}

function Resolve-StartupExecutable {
    param([string]$Command)

    if ([string]::IsNullOrWhiteSpace($Command)) { return "" }
    $expanded = [Environment]::ExpandEnvironmentVariables($Command.Trim())
    $candidate = ""

    # Resolve bare shortcut names in common Start Menu folders without launching them.
    if ($expanded -match '^(?:"([^"]+\.lnk)"|(\S+\.lnk))') {
        $shortcut = if ($Matches[1]) { $Matches[1] } else { $Matches[2] }
        $shortcutPaths = @()
        if ([System.IO.Path]::IsPathRooted($shortcut)) {
            $shortcutPaths += $shortcut
        } else {
            $shortcutName = [System.IO.Path]::GetFileName($shortcut)
            $shortcutPaths += @(
                (Join-Path $env:APPDATA "Microsoft\Windows\Start Menu\Programs\Startup\$shortcutName"),
                (Join-Path $env:ProgramData "Microsoft\Windows\Start Menu\Programs\Startup\$shortcutName"),
                (Join-Path $env:APPDATA "Microsoft\Windows\Start Menu\Programs\$shortcutName"),
                (Join-Path $env:ProgramData "Microsoft\Windows\Start Menu\Programs\$shortcutName")
            )
        }
        $shortcutPath = $shortcutPaths | Where-Object { Test-Path -LiteralPath $_ -PathType Leaf } | Select-Object -First 1
        if ($shortcutPath) {
            $shell = $null
            try {
                $shell = New-Object -ComObject WScript.Shell
                $link = $shell.CreateShortcut($shortcutPath)
                $candidate = [string]$link.TargetPath
                if ($link.Arguments) { $candidate = ($candidate + " " + [string]$link.Arguments).Trim() }
            } catch { }
            finally {
                if ($shell) { [void][System.Runtime.InteropServices.Marshal]::ReleaseComObject($shell) }
            }
        }
    }

    if (-not $candidate) {
        if ($expanded -match '^\s*"([^"]+)"') {
            $candidate = $Matches[1]
        } elseif ($expanded -match '^\s*(.+?\.exe)(?:\s|$)') {
            $candidate = $Matches[1].Trim('"')
        } elseif ($expanded -match '^\s*(.+?\.com)(?:\s|$)') {
            $candidate = $Matches[1].Trim('"')
        } else {
            $candidate = ($expanded -split '\s+', 2)[0].Trim('"')
        }
    }

    $candidate = [Environment]::ExpandEnvironmentVariables($candidate.Trim())
    if (-not $candidate) { return "" }

    try {
        if (Test-Path -LiteralPath $candidate -PathType Leaf) {
            return (Get-Item -LiteralPath $candidate -ErrorAction Stop).FullName
        }
    } catch { }

    # Resolve bare executable names against the local command search path only.
    if (-not [System.IO.Path]::IsPathRooted($candidate)) {
        try {
            $resolved = Get-Command -Name $candidate -CommandType Application -ErrorAction Stop | Select-Object -First 1
            if ($resolved -and $resolved.Source) { return [string]$resolved.Source }
        } catch { }
    }
    return $candidate
}

function Get-StartupFileAssessment {
    param([string]$Executable, [string]$EntryName, [string]$TaskPath = "")

    $exists = $false
    $manufacturer = "Não identificado"
    $signature = "Não verificada"
    $context = "Origem não confirmada"
    $displayPath = if ($Executable) { $Executable } else { "Executável não identificado" }

    if ($TaskPath -like "\Microsoft\Windows\*") {
        $context = "Tarefa do Windows"
    } elseif ($EntryName -match '(?i)ollama' -or $Executable -match '(?i)\\Ollama\\') {
        $context = "Aplicativo conhecido: Ollama"
    } elseif ($Executable -match '^[A-Za-z]:\\Windows\\') {
        $context = "Executável na pasta do Windows"
    } elseif ($Executable -match '^[A-Za-z]:\\Program Files(?: \(x86\))?\\') {
        $context = "Aplicativo instalado"
    }

    if ($Executable -and (Test-Path -LiteralPath $Executable -PathType Leaf)) {
        $exists = $true
        try {
            $file = Get-Item -LiteralPath $Executable -ErrorAction Stop
            if ($file.VersionInfo.CompanyName) { $manufacturer = [string]$file.VersionInfo.CompanyName }
        } catch { }

        if (-not $script:StartupSignatureCache.ContainsKey($Executable)) {
            # Reuse the process inventory result when this file was already checked.
            if ($script:SignatureCache.ContainsKey($Executable)) {
                $script:StartupSignatureCache[$Executable] = [pscustomobject]@{Status=[string]$script:SignatureCache[$Executable];Publisher=""}
            } else {
                try {
                    $sig = Get-AuthenticodeSignature -LiteralPath $Executable -ErrorAction Stop
                    $publisher = ""
                    if ($sig.SignerCertificate) {
                        $publisher = $sig.SignerCertificate.GetNameInfo([System.Security.Cryptography.X509Certificates.X509NameType]::SimpleName, $false)
                    }
                    $script:StartupSignatureCache[$Executable] = [pscustomobject]@{
                        Status = if ($sig.Status -eq "Valid") { "Assinatura válida" } elseif ($sig.Status -eq "NotSigned") { "Não assinado" } else { "Assinatura: $($sig.Status)" }
                        Publisher = $publisher
                    }
                } catch {
                    $script:StartupSignatureCache[$Executable] = [pscustomobject]@{Status="Não verificada";Publisher=""}
                }
            }
        }
        $cached = $script:StartupSignatureCache[$Executable]
        $signature = [string]$cached.Status
        if ($cached.Publisher) { $manufacturer = [string]$cached.Publisher }
        $knownPublisher = $manufacturer -match '(?i)Brave Software|Epic Games|Valve|Electronic Arts|Blizzard|GOG|Proton|Google|Microsoft|Gen Digital|AVG|Logitech|Epson|NVIDIA|Ollama'
        if ($context -eq "Origem não confirmada" -and $signature -eq "Assinatura válida" -and $knownPublisher) {
            $context = "Aplicativo conhecido (assinatura válida)"
        }
    } elseif ($Executable) {
        $signature = "Arquivo não localizado"
        if ($context -eq "Origem não confirmada") { $context = "Caminho não resolvido" }
    } else {
        $signature = "Executável não identificado"
    }

    if (-not $exists -and $context -eq "Aplicativo conhecido: Ollama") {
        $context = "Aplicativo conhecido: Ollama (caminho não resolvido)"
    }

    return [pscustomobject]@{
        Executável = $displayPath
        Fabricante = $manufacturer
        Assinatura = $signature
        Contexto = $context
    }
}

function Format-StartupTaskTrigger {
    param($Triggers)
    $descriptions = @()
    foreach ($trigger in @($Triggers)) {
        if ($null -eq $trigger) { continue }
        $type = if ($trigger.CimClass -and $trigger.CimClass.CimClassName) { [string]$trigger.CimClass.CimClassName } else { "" }
        if ([string]::IsNullOrWhiteSpace($type)) { continue }
        switch -Regex ($type) {
            "BootTrigger" { $descriptions += "Inicialização do sistema"; break }
            "LogonTrigger" { $descriptions += "Logon do usuário"; break }
            "DailyTrigger" { $descriptions += "Diariamente"; break }
            "WeeklyTrigger" { $descriptions += "Semanalmente"; break }
            "MonthlyTrigger" { $descriptions += "Mensalmente"; break }
            "IdleTrigger" { $descriptions += "Quando o sistema fica ocioso"; break }
            "EventTrigger" { $descriptions += "Evento do sistema"; break }
            "TimeTrigger" { $descriptions += "Agendada por horário"; break }
            default { $descriptions += "Gatilho: $($type -replace 'MSFT_Task','' -replace 'Trigger','')" }
        }
    }
    $descriptions = @($descriptions | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
    if ($descriptions.Count -eq 0) { return "Não identificado" }
    return (($descriptions | Select-Object -Unique) -join "; ")
}

function Get-StartupInventory {
    $rows = [System.Collections.Generic.List[object]]::new()
    try {
        Get-CimInstance Win32_StartupCommand -ErrorAction Stop | ForEach-Object {
            $entry = $_
            $command = [string]$entry.Command
            $executable = Resolve-StartupExecutable -Command $command
            $assessment = Get-StartupFileAssessment -Executable $executable -EntryName ([string]$entry.Name)
            $rows.Add([pscustomobject]@{
                Tipo = "Programa de inicialização"
                Nome = [string]$entry.Name
                Usuário = [string]$entry.User
                Estado = "Registrado para iniciar"
                Gatilho = "Logon/inicialização"
                Fabricante = $assessment.Fabricante
                Assinatura = $assessment.Assinatura
                Executável = $assessment.Executável
                Contexto = $assessment.Contexto
                Detalhes = $command
            })
        }
    } catch {
        $rows.Add([pscustomobject]@{Tipo="Programa de inicialização";Nome="Consulta indisponível";Usuário="";Estado="";Gatilho="";Fabricante="";Assinatura="";Executável="";Contexto="";Detalhes=$_.Exception.Message})
    }

    try {
        Get-ScheduledTask -ErrorAction Stop | ForEach-Object {
            $task = $_
            $state = [string]$task.State
            $stateLabel = switch ($state) {
                "Ready" { "Habilitada/pronta" }
                "Disabled" { "Desativada" }
                "Running" { "Em execução no momento da coleta" }
                "Queued" { "Na fila" }
                default { $state }
            }
            $actions = @($task.Actions)
            $actionDetails = @()
            $executables = @()
            $assessments = @()
            foreach ($action in $actions) {
                $execute = [string]$action.Execute
                $arguments = [string]$action.Arguments
                if ($execute) {
                    $resolved = Resolve-StartupExecutable -Command $execute
                    $executables += $resolved
                    $assessments += (Get-StartupFileAssessment -Executable $resolved -EntryName $task.TaskName -TaskPath $task.TaskPath)
                }
                $actionDetails += (($execute + " " + $arguments).Trim())
            }

            $firstAssessment = $assessments | Select-Object -First 1
            if ($firstAssessment) {
                $manufacturer = $firstAssessment.Fabricante
                $signature = $firstAssessment.Assinatura
                $context = $firstAssessment.Contexto
                if ($assessments.Count -gt 1) {
                    $signature = (($assessments | ForEach-Object { $_.Assinatura } | Select-Object -Unique) -join "; ")
                    $manufacturer = (($assessments | ForEach-Object { $_.Fabricante } | Select-Object -Unique) -join "; ")
                }
            } else {
                $manufacturer = if ($task.TaskPath -like "\Microsoft\Windows\*") { "Microsoft/Windows" } else { "Não identificado" }
                $signature = "Ação interna ou sem executável"
                $context = if ($task.TaskPath -like "\Microsoft\Windows\*") { "Tarefa do Windows" } else { "Ação não executável ou não identificada" }
            }

            $principal = [string]$task.Principal.UserId
            $rows.Add([pscustomobject]@{
                Tipo = "Tarefa agendada"
                Nome = [string]$task.TaskName
                Usuário = $principal
                Estado = $stateLabel
                Gatilho = Format-StartupTaskTrigger -Triggers $task.Triggers
                Fabricante = $manufacturer
                Assinatura = $signature
                Executável = if ($executables.Count) { ($executables | Select-Object -Unique) -join " | " } else { "—" }
                Contexto = $context
                Detalhes = ($actionDetails -join " | ")
            })
        }
    } catch {
        $rows.Add([pscustomobject]@{Tipo="Tarefa agendada";Nome="Consulta indisponível";Usuário="";Estado="";Gatilho="";Fabricante="";Assinatura="";Executável="";Contexto="";Detalhes=$_.Exception.Message})
    }
    return $rows
}

function Get-ServiceInventory {
    $rows = [System.Collections.Generic.List[object]]::new()
    try {
        $services = @(Get-CimInstance Win32_Service -ErrorAction Stop)
        foreach ($service in $services) {
            $serviceKey = "HKLM:\SYSTEM\CurrentControlSet\Services\$($service.Name)"
            $registryImagePath = ""
            $serviceDll = ""
            try {
                $registryData = Get-ItemProperty -LiteralPath $serviceKey -ErrorAction Stop
                $registryImagePath = [string]$registryData.ImagePath
                $serviceDll = [string](Get-ItemProperty -LiteralPath "$serviceKey\Parameters" -Name ServiceDll -ErrorAction SilentlyContinue).ServiceDll
            } catch { }

            $rawPath = [string]$service.PathName
            if ([string]::IsNullOrWhiteSpace($rawPath)) { $rawPath = $registryImagePath }
            $rawPath = [Environment]::ExpandEnvironmentVariables($rawPath).Trim()
            $serviceDll = [Environment]::ExpandEnvironmentVariables($serviceDll).Trim()
            $rawPath = $rawPath -replace '(?i)^\\SystemRoot', $env:SystemRoot
            $executable = ""
            if ($rawPath -match '^"([^"]+)"') {
                $executable = $Matches[1]
            } elseif ($rawPath -match '^(.+?\.exe)(?:\s|$)') {
                $executable = $Matches[1].Trim('"')
            } elseif ($rawPath -match '^(.+?\.sys)(?:\s|$)') {
                $executable = $Matches[1].Trim('"')
            }

            $manufacturer = "Não identificado"
            $signature = "Executável não identificado"
            $context = "Consulta limitada: caminho do binário não disponível"
            $displayExecutable = if ($executable) { $executable } elseif ($serviceDll) { "DLL do serviço: $serviceDll" } else { "Executável não identificado" }

            if ($executable -and (Test-Path -LiteralPath $executable -PathType Leaf)) {
                try {
                    $file = Get-Item -LiteralPath $executable -ErrorAction Stop
                    if ($file.VersionInfo.CompanyName) { $manufacturer = [string]$file.VersionInfo.CompanyName }
                } catch { }
                if ($script:SignatureCache.ContainsKey($executable)) {
                    $signature = [string]$script:SignatureCache[$executable]
                } else {
                    try {
                        $sig = Get-AuthenticodeSignature -LiteralPath $executable -ErrorAction Stop
                        $signature = if ($sig.Status -eq "Valid") { "Assinatura válida" } elseif ($sig.Status -eq "NotSigned") { "Não assinado" } else { "Assinatura: $($sig.Status)" }
                        $script:SignatureCache[$executable] = $signature
                        if ($manufacturer -eq "Não identificado" -and $sig.SignerCertificate) {
                            $subject = [string]$sig.SignerCertificate.Subject
                            if ($subject -match '(?:^|,)\s*CN=([^,]+)') { $manufacturer = $Matches[1].Trim() }
                        }
                    } catch { $signature = "Não verificada" }
                }

                if ($manufacturer -match '(?i)Microsoft|Windows') {
                    $context = "Componente do Windows"
                } elseif ($manufacturer -match '(?i)AVG|Gen Digital|NVIDIA|Logitech|Epson|Google|Adobe|Valve|Brave|Epic|Electronic Arts|Blizzard|Ollama|Proton|OpenAI') {
                    $context = "Aplicativo conhecido"
                } elseif ($executable -match '^[A-Za-z]:\\Windows\\') {
                    $context = "Executável na pasta do Windows"
                } elseif ($signature -eq "Assinatura válida") {
                    $context = "Executável assinado; fabricante não reconhecido"
                }
            } elseif ($executable) {
                $signature = "Arquivo não localizado"
                $context = "Caminho obtido, mas arquivo não localizado"
            }

            if ($executable -match '(?i)\\svchost\.exe$') {
                $context = "Host compartilhado de serviços do Windows"
            }

            if (-not $executable -and $service.Name -match '^(?i:LSM|McmSvc|NetSetupSvc|PlutonQcService)$') {
                $context = "Serviço conhecido do Windows; binário não exposto pela consulta"
                if ($signature -eq "Executável não identificado") { $signature = "Não avaliada: binário não identificado" }
            } elseif (-not $executable -and $serviceDll -and (Test-Path -LiteralPath $serviceDll -PathType Leaf)) {
                $context = "Serviço hospedado; DLL localizada"
                if ($signature -eq "Executável não identificado") { $signature = "DLL localizada; assinatura não avaliada" }
            }

            $startMode = switch ([string]$service.StartMode) {
                "Auto" { "Automático" }
                "Manual" { "Manual" }
                "Disabled" { "Desativado" }
                "Boot" { "Inicialização (driver)" }
                "System" { "Sistema (driver)" }
                default { [string]$service.StartMode }
            }
            if ($service.StartMode -eq "Auto") {
                try {
                    $delayed = (Get-ItemProperty -LiteralPath $serviceKey -Name DelayedAutoStart -ErrorAction SilentlyContinue).DelayedAutoStart
                    if ($delayed -eq 1) { $startMode = "Automático (atraso)" }
                } catch { }
            }
            $serviceType = if ([string]$service.ServiceType -match '(?i)kernel|file system') { "Driver/sistema" } else { "Serviço" }
            $serviceState = switch ([string]$service.State) {
                "Running" { "Em execução" }
                "Stopped" { "Parado" }
                "Start Pending" { "Iniciando" }
                "Stop Pending" { "Parando" }
                "Paused" { "Pausado" }
                "Pause Pending" { "Pausando" }
                "Continue Pending" { "Retomando" }
                default { [string]$service.State }
            }
            $details = $rawPath
            if ($serviceDll) { $details = ($details + " | DLL do serviço: " + $serviceDll).Trim(" |") }

            $rows.Add([pscustomobject]@{
                Serviço = [string]$service.Name
                Nome = [string]$service.DisplayName
                Tipo = $serviceType
                Estado = $serviceState
                Inicialização = $startMode
                Usuário = [string]$service.StartName
                PID = [string]$service.ProcessId
                Fabricante = $manufacturer
                Assinatura = $signature
                Executável = $displayExecutable
                Contexto = $context
                Detalhes = $details
            })
        }
    } catch {
        $rows.Add([pscustomobject]@{Serviço="Consulta indisponível";Nome="";Tipo="";Estado="";Inicialização="";Usuário="";PID="";Fabricante="";Assinatura="";Executável="";Contexto="";Detalhes=$_.Exception.Message})
    }
    return $rows
}
function Get-ProtectionSnapshot {
    $result = [ordered]@{
        "Microsoft Defender" = "Não foi possível consultar"
        "Proteção em tempo real" = "Não disponível"
        "Assinaturas do Defender" = "Não disponível"
        "Firewall (Domínio)" = "Não disponível"
        "Firewall (Privado)" = "Não disponível"
        "Firewall (Público)" = "Não disponível"
        "Detecções recentes" = "Não disponível"
    }
    try {
        $d = Get-MpComputerStatus -ErrorAction Stop
        $result["Microsoft Defender"] = if ($d.AMServiceEnabled) { "Serviço ativo" } else { "Serviço inativo" }
        $result["Proteção em tempo real"] = if ($d.RealTimeProtectionEnabled) { "Ativada" } else { "Desativada" }
        $result["Assinaturas do Defender"] = $d.AntivirusSignatureLastUpdated
    } catch { }
    try {
        Get-NetFirewallProfile -ErrorAction Stop | ForEach-Object {
            $result["Firewall ($($_.Name))"] = if ($_.Enabled) { "Ativado" } else { "Desativado" }
        }
    } catch { }
    try {
        $threats = @(Get-MpThreatDetection -ErrorAction Stop)
        $result["Detecções recentes"] = if ($threats.Count) { "$($threats.Count) registro(s) encontrado(s)" } else { "Nenhuma detecção registrada" }
    } catch { }
    return [pscustomobject]$result
}

function New-Grid {
    param([System.Windows.Forms.TabPage]$Page)
    $grid = [System.Windows.Forms.DataGridView]::new()
    $grid.Dock = "Fill"
    $grid.ReadOnly = $true
    $grid.AllowUserToAddRows = $false
    $grid.AllowUserToDeleteRows = $false
    $grid.AllowUserToResizeRows = $false
    $grid.MultiSelect = $false
    $grid.SelectionMode = "FullRowSelect"
    $grid.AutoSizeColumnsMode = "DisplayedCells"
    $grid.BackgroundColor = [System.Drawing.Color]::White
    $grid.BorderStyle = "None"
    $grid.RowHeadersVisible = $false
    $grid.EnableHeadersVisualStyles = $false
    $grid.ColumnHeadersDefaultCellStyle.BackColor = [System.Drawing.Color]::FromArgb(238,242,247)
    $grid.ColumnHeadersDefaultCellStyle.ForeColor = [System.Drawing.Color]::FromArgb(45,55,72)
    $grid.ColumnHeadersDefaultCellStyle.Font = [System.Drawing.Font]::new("Segoe UI",9,[System.Drawing.FontStyle]::Bold)
    $grid.DefaultCellStyle.Font = [System.Drawing.Font]::new("Segoe UI",9)
    $grid.DefaultCellStyle.SelectionBackColor = [System.Drawing.Color]::FromArgb(220,235,250)
    $grid.DefaultCellStyle.SelectionForeColor = [System.Drawing.Color]::FromArgb(25,35,50)
    $Page.Controls.Add($grid)
    return $grid
}

function Set-GridData {
    param($Grid, $Data)

    # DataGridView binds more reliably to a DataTable than to PowerShell's
    # automatically generated arrays of PSCustomObject instances.
    $table = [System.Data.DataTable]::new()
    $items = @($Data)

    if ($items.Count -gt 0 -and $null -ne $items[0]) {
        $properties = @($items[0].PSObject.Properties | Where-Object {
            $_.MemberType -in @("NoteProperty", "Property", "AliasProperty")
        })

        foreach ($property in $properties) {
            [void]$table.Columns.Add([string]$property.Name, [string])
        }

        foreach ($item in $items) {
            $row = $table.NewRow()
            foreach ($property in $properties) {
                $value = $item.PSObject.Properties[$property.Name].Value
                if ($null -eq $value) {
                    $row[$property.Name] = ""
                } elseif ($value -is [datetime]) {
                    $row[$property.Name] = $value.ToString("dd/MM/yyyy HH:mm:ss")
                } else {
                    $row[$property.Name] = [string]$value
                }
            }
            [void]$table.Rows.Add($row)
        }
    }

    $Grid.AutoGenerateColumns = $true
    $Grid.DataSource = $null
    $Grid.DataSource = $table

    foreach ($column in $Grid.Columns) {
        if ($column.Name -match "Caminho|Comando|Endereço remoto|Descrição") {
            # Fill distributes available space without imposing a minimum
            # that may exceed the current grid/client width.
            $column.AutoSizeMode = "Fill"
        }
    }
}

$form = [System.Windows.Forms.Form]::new()
$form.Text = "$script:AppTitle — diagnóstico local do Windows"
$form.Size = [System.Drawing.Size]::new(1180,760)
$form.MinimumSize = [System.Drawing.Size]::new(900,600)
$form.StartPosition = "CenterScreen"
$form.BackColor = [System.Drawing.Color]::FromArgb(246,248,251)
$form.Font = [System.Drawing.Font]::new("Segoe UI",9)

$header = [System.Windows.Forms.Panel]::new()
$header.Dock = "Top"
$header.Height = 82
$header.BackColor = [System.Drawing.Color]::FromArgb(29,45,67)
$heading = [System.Windows.Forms.Label]::new()
$heading.Text = "PC Inspector"
$heading.ForeColor = [System.Drawing.Color]::White
$heading.Font = [System.Drawing.Font]::new("Segoe UI",19,[System.Drawing.FontStyle]::Bold)
$heading.Location = [System.Drawing.Point]::new(22,10)
$heading.AutoSize = $true
$header.Controls.Add($heading)

$subheading = [System.Windows.Forms.Label]::new()
$subheading.Text = "Visão local de processos, rede e proteção — modo somente leitura"
$subheading.ForeColor = [System.Drawing.Color]::FromArgb(205,215,228)
$subheading.Location = [System.Drawing.Point]::new(25,49)
$subheading.AutoSize = $true
$header.Controls.Add($subheading)

$headerActions = [System.Windows.Forms.FlowLayoutPanel]::new()
$headerActions.Dock = "Right"
$headerActions.Width = 410
$headerActions.Height = 82
$headerActions.FlowDirection = "RightToLeft"
$headerActions.WrapContents = $false
$headerActions.Padding = [System.Windows.Forms.Padding]::new(10,22,12,0)
$headerActions.BackColor = [System.Drawing.Color]::Transparent

$refreshAll = [System.Windows.Forms.Button]::new()
$refreshAll.Text = "Atualizar tudo"
$refreshAll.Size = [System.Drawing.Size]::new(118,34)
$refreshAll.Margin = [System.Windows.Forms.Padding]::new(5,0,0,0)
$refreshAll.BackColor = [System.Drawing.Color]::FromArgb(65,130,190)
$refreshAll.ForeColor = [System.Drawing.Color]::White
$refreshAll.FlatStyle = "Flat"
$refreshAll.FlatAppearance.BorderSize = 0
[void]$headerActions.Controls.Add($refreshAll)

$copyTab = [System.Windows.Forms.Button]::new()
$adminButton = [System.Windows.Forms.Button]::new()
$adminButton.Text = "Executar como admin"
$adminButton.Size = [System.Drawing.Size]::new(138,34)
$adminButton.Margin = [System.Windows.Forms.Padding]::new(0,0,5,0)
$adminButton.BackColor = [System.Drawing.Color]::FromArgb(105,90,135)
$adminButton.ForeColor = [System.Drawing.Color]::White
$adminButton.FlatStyle = "Flat"
$adminButton.FlatAppearance.BorderSize = 0
[void]$headerActions.Controls.Add($adminButton)

$copyTab.Text = "Copiar aba"
$copyTab.Size = [System.Drawing.Size]::new(118,34)
$copyTab.Margin = [System.Windows.Forms.Padding]::new(0,0,5,0)
$copyTab.BackColor = [System.Drawing.Color]::FromArgb(80,105,135)
$copyTab.ForeColor = [System.Drawing.Color]::White
$copyTab.FlatStyle = "Flat"
$copyTab.FlatAppearance.BorderSize = 0
[void]$headerActions.Controls.Add($copyTab)
[void]$header.Controls.Add($headerActions)
$headerActions.BringToFront()

$tabs = [System.Windows.Forms.TabControl]::new()
$tabs.Dock = "Fill"
$tabs.Font = [System.Drawing.Font]::new("Segoe UI",9)
$form.Controls.Add($tabs)
$tabs.SendToBack()
$form.Controls.Add($header)

$tabOverview = [System.Windows.Forms.TabPage]::new("Visão geral")
$tabNetwork = [System.Windows.Forms.TabPage]::new("Rede")
$tabProcesses = [System.Windows.Forms.TabPage]::new("Processos")
$tabUsers = [System.Windows.Forms.TabPage]::new("Usuários")
$tabStartup = [System.Windows.Forms.TabPage]::new("Inicialização")
$tabProtection = [System.Windows.Forms.TabPage]::new("Proteção")
$tabServices = [System.Windows.Forms.TabPage]::new("Serviços")
@($tabOverview,$tabNetwork,$tabProcesses,$tabUsers,$tabStartup,$tabProtection,$tabServices) | ForEach-Object { $_.BackColor = [System.Drawing.Color]::White; $tabs.TabPages.Add($_) }

$overviewPanel = [System.Windows.Forms.Panel]::new()
$overviewPanel.Dock = "Fill"
$overviewPanel.Padding = [System.Windows.Forms.Padding]::new(18)
$tabOverview.Controls.Add($overviewPanel)

$machineLabel = [System.Windows.Forms.Label]::new()
$machineLabel.Text = "Preparando diagnóstico..."
$machineLabel.Font = [System.Drawing.Font]::new("Segoe UI",13,[System.Drawing.FontStyle]::Bold)
$machineLabel.Location = [System.Drawing.Point]::new(20,18)
$machineLabel.AutoSize = $true
$overviewPanel.Controls.Add($machineLabel)

$summaryLabel = [System.Windows.Forms.Label]::new()
$summaryLabel.Text = "Clique em Atualizar tudo para coletar as informações."
$summaryLabel.Location = [System.Drawing.Point]::new(22,52)
$summaryLabel.Size = [System.Drawing.Size]::new(1050,48)
$overviewPanel.Controls.Add($summaryLabel)

$alertTitle = [System.Windows.Forms.Label]::new()
$alertTitle.Text = "Pontos que merecem atenção"
$alertTitle.Font = [System.Drawing.Font]::new("Segoe UI",11,[System.Drawing.FontStyle]::Bold)
$alertTitle.Location = [System.Drawing.Point]::new(22,115)
$alertTitle.AutoSize = $true
$overviewPanel.Controls.Add($alertTitle)

$alerts = [System.Windows.Forms.TextBox]::new()
$alerts.Location = [System.Drawing.Point]::new(22,148)
$alerts.Size = [System.Drawing.Size]::new(1080,390)
$alerts.Anchor = "Top,Bottom,Left,Right"
$alerts.Font = [System.Drawing.Font]::new("Segoe UI",10)
$alerts.Multiline = $true
$alerts.ReadOnly = $true
$alerts.WordWrap = $true
$alerts.ScrollBars = "Vertical"
$alerts.BorderStyle = "FixedSingle"
$overviewPanel.Controls.Add($alerts)

$gridNetwork = New-Grid $tabNetwork
$gridProcesses = New-Grid $tabProcesses
$gridUsers = New-Grid $tabUsers
$gridStartup = New-Grid $tabStartup
$gridProtection = New-Grid $tabProtection
$gridServices = New-Grid $tabServices

$status = [System.Windows.Forms.StatusStrip]::new()
$statusLabel = [System.Windows.Forms.ToolStripStatusLabel]::new()
$statusLabel.Text = "Pronto. As consultas podem ser limitadas sem privilégios de administrador."
[void]$status.Items.Add($statusLabel)
$form.Controls.Add($status)

function Update-Overview {
    $computer = $env:COMPUTERNAME
    $os = Get-CimInstance Win32_OperatingSystem -ErrorAction SilentlyContinue
    $machineLabel.Text = "$computer  •  $env:USERNAME"
    if ($os) {
        $summaryLabel.Text = "$($os.Caption) | Versão $($os.Version) | Verificação: $(Get-Date -Format 'dd/MM/yyyy HH:mm:ss')"
    }

    $alerts.Clear()
    $findings = [System.Collections.Generic.List[string]]::new()
    $checksAvailable = 0
    $checksOk = 0
    $attentionCount = 0
    $investigateCount = 0

    # Defender: a disabled real-time protection is worth checking, but may be
    # expected when another antivirus product is managing protection.
    try {
        $defender = Get-MpComputerStatus -ErrorAction Stop
        $checksAvailable++
        if ($defender.AMServiceEnabled -and $defender.RealTimeProtectionEnabled) {
            $checksOk++
            $findings.Add("NORMAL | Microsoft Defender: serviço ativo e proteção em tempo real ativada.")
        } else {
            $details = [System.Collections.Generic.List[string]]::new()
            if (-not $defender.AMServiceEnabled) { $details.Add("serviço do Defender inativo") }
            if (-not $defender.RealTimeProtectionEnabled) { $details.Add("proteção em tempo real desativada") }

            # Security Center registration is a useful clue that another antivirus
            # product is installed, but does not by itself prove that it is active.
            $otherAntivirus = @()
            try {
                $otherAntivirus = @(Get-CimInstance -Namespace "root/SecurityCenter2" -ClassName AntiVirusProduct -ErrorAction Stop |
                    Where-Object { $_.displayName -and $_.displayName -notmatch "Microsoft Defender|Windows Defender" } |
                    Select-Object -ExpandProperty displayName -Unique)
            } catch { }

            if ($otherAntivirus.Count -gt 0) {
                $checksOk++
                $findings.Add("INFORMAÇÃO | Microsoft Defender: $($details -join '; '). Outro antivírus registrado no Centro de Segurança do Windows: $($otherAntivirus -join ', '). Confira se a proteção desse produto está ativa.")
            } else {
                $investigateCount++
                $findings.Add("INVESTIGAR | Microsoft Defender: $($details -join '; '). Não foi possível confirmar outro antivírus registrado. Abra Segurança do Windows e confira quem está gerenciando a proteção. Isso não prova infecção.")
            }
        }
    } catch {
        $findings.Add("INFORMAÇÃO | Não foi possível consultar o Defender nesta sessão. Pode ser limitação de permissão, edição do Windows ou disponibilidade do recurso.")
    }

    # Firewall: report each disabled profile separately; profiles not currently
    # in use may legitimately have a different state.
    try {
        $profiles = @(Get-NetFirewallProfile -ErrorAction Stop)
        if ($profiles.Count -gt 0) {
            $checksAvailable++
            $disabledProfiles = @($profiles | Where-Object { -not $_.Enabled })
            if ($disabledProfiles.Count -eq 0) {
                $checksOk++
                $findings.Add("NORMAL | Firewall do Windows: todos os perfis consultados estão ativados.")
            } else {
                foreach ($profile in $disabledProfiles) {
                    $investigateCount++
                    $findings.Add("INVESTIGAR | Firewall ($($profile.Name)): aparece desativado. Confira se esse perfil corresponde à rede em uso e se há outro firewall instalado.")
                }
            }
        } else {
            $findings.Add("INFORMAÇÃO | O Windows não retornou perfis de Firewall.")
        }
    } catch {
        $findings.Add("INFORMAÇÃO | Não foi possível consultar o Firewall. A coleta pode depender de permissões ou componentes disponíveis no Windows.")
    }

    # Process indicators are deliberately advisory. Unsigned applications and
    # files in user-writable folders are common and must never be called malware.
    $processTable = $gridProcesses.DataSource
    if ($null -ne $processTable -and $processTable -is [System.Data.DataTable]) {
        $unsigned = @($processTable.Rows | Where-Object { $_["Assinatura"] -eq "Não assinado" -and $_["Caminho"] -ne "Caminho não acessível" })
        $unusualPath = @($processTable.Rows | Where-Object { $_["Caminho"] -match '\\(Temp|Downloads)\\' })
        $unknownPath = @($processTable.Rows | Where-Object { $_["Caminho"] -eq "Caminho não acessível" })
        $checksAvailable++
        if ($unsigned.Count -eq 0 -and $unusualPath.Count -eq 0 -and $unknownPath.Count -eq 0) {
            $checksOk++
            $findings.Add("NORMAL | Processos: nenhum dos indicadores simples (sem assinatura ou caminho em Temp/Downloads) foi encontrado.")
        } else {
            if ($unsigned.Count -gt 0) {
                $attentionCount++
                $findings.Add("ATENÇÃO | $($unsigned.Count) processo(s) sem assinatura digital. Isso é comum em programas legítimos; se não reconhecer algum, confira o caminho e a origem antes de tomar qualquer ação.")
            }
            if ($unusualPath.Count -gt 0) {
                $attentionCount++
                $findings.Add("ATENÇÃO | $($unusualPath.Count) processo(s) estão em Temp ou Downloads. A localização merece conferência, mas não indica malware por si só.")
            }
        }
        if ($unknownPath.Count -gt 0) {
            $findings.Add("INFORMAÇÃO | O caminho de $($unknownPath.Count) processo(s) não pôde ser consultado. Isso pode ocorrer com processos protegidos ou por limitações de permissão; eles não foram tratados como suspeitos nem como arquivos sem assinatura.")
        }
    } else {
        $findings.Add("INFORMAÇÃO | A análise simples de processos não ficou disponível. Atualize a coleta para incluir esse resultado.")
    }

    if ($investigateCount -eq 0 -and $attentionCount -eq 0 -and $checksAvailable -gt 0 -and $checksOk -eq $checksAvailable) {
        $summaryLabel.Text = "As verificações básicas disponíveis não apontaram indicadores que precisem de atenção. Isso não é garantia de ausência de ameaças."
    } elseif ($investigateCount -gt 0 -or $attentionCount -gt 0) {
        $summaryLabel.Text = "$investigateCount item(ns) para investigar e $attentionCount item(ns) de atenção. Leia as explicações abaixo; nenhum desses indicadores confirma malware."
    } else {
        $summaryLabel.Text = "Coleta concluída, mas algumas verificações não estavam disponíveis. Consulte os itens informativos abaixo."
    }

    foreach ($finding in $findings) { $alerts.AppendText("$finding`r`n`r`n") }
    $alerts.AppendText("ESCOPO | Esta versão faz uma triagem básica. Não avalia profundamente cada conexão, tarefa agendada ou processo e não substitui um antivírus.")
}
function Copy-CurrentTab {
    try {
        $tab = $tabs.SelectedTab
        $builder = [System.Text.StringBuilder]::new()
        [void]$builder.AppendLine("PC Inspector — $($tab.Text)")
        [void]$builder.AppendLine("Copiado em: $(Get-Date -Format 'dd/MM/yyyy HH:mm:ss')")
        [void]$builder.AppendLine()

        if ($tab -eq $tabOverview) {
            [void]$builder.AppendLine($machineLabel.Text)
            [void]$builder.AppendLine($summaryLabel.Text)
            [void]$builder.AppendLine()
            [void]$builder.AppendLine("Pontos que merecem atenção:")
            [void]$builder.AppendLine($alerts.Text)
        } else {
            $grid = switch ($tab) {
                { $_ -eq $tabNetwork } { $gridNetwork; break }
                { $_ -eq $tabProcesses } { $gridProcesses; break }
                { $_ -eq $tabUsers } { $gridUsers; break }
                { $_ -eq $tabStartup } { $gridStartup; break }
                { $_ -eq $tabProtection } { $gridProtection; break }
                { $_ -eq $tabServices } { $gridServices; break }
            }

            if ($null -eq $grid -or $grid.Columns.Count -eq 0) {
                [void]$builder.AppendLine("Nenhum dado disponível nesta aba. Clique em Atualizar tudo.")
            } else {
                $headers = @($grid.Columns | ForEach-Object { $_.HeaderText })
                [void]$builder.AppendLine(($headers -join "`t"))
                foreach ($row in $grid.Rows) {
                    if (-not $row.IsNewRow) {
                        $values = @($row.Cells | ForEach-Object {
                            ([string]$_.Value) -replace "[`r`n`t]", " "
                        })
                        [void]$builder.AppendLine(($values -join "`t"))
                    }
                }
            }
        }

        [System.Windows.Forms.Clipboard]::SetText($builder.ToString())
        $statusLabel.Text = "Conteúdo da aba '$($tab.Text)' copiado. Você já pode colar no chat."
    } catch {
        $statusLabel.Text = "Não foi possível copiar a aba: $($_.Exception.Message)"
        [System.Windows.Forms.MessageBox]::Show($_.Exception.Message,"Erro ao copiar","OK","Warning") | Out-Null
    }
}

function Refresh-All {
    $form.UseWaitCursor = $true
    $statusLabel.Text = "Coletando informações..."
    [System.Windows.Forms.Application]::DoEvents()
    try {
        Set-GridData $gridNetwork (Get-NetworkInventory)
        Set-GridData $gridProcesses (Get-ProcessInventory)
        Set-GridData $gridUsers (Get-UserInventory)
        Set-GridData $gridStartup (Get-StartupInventory)
        Set-GridData $gridServices (Get-ServiceInventory)
        $protection = Get-ProtectionSnapshot
        Set-GridData $gridProtection @($protection.PSObject.Properties | ForEach-Object { [pscustomobject]@{Verificação=$_.Name;Resultado=[string]$_.Value} })
        Update-Overview
        $script:LastRefresh = Get-Date
        $statusLabel.Text = "Atualizado em $($script:LastRefresh.ToString('dd/MM/yyyy HH:mm:ss')). Algumas consultas podem exigir administrador."
    } catch {
        $statusLabel.Text = "A coleta encontrou um erro: $($_.Exception.Message)"
        [System.Windows.Forms.MessageBox]::Show($_.Exception.Message,"Erro na coleta","OK","Warning") | Out-Null
    } finally {
        $form.UseWaitCursor = $false
    }
}

$copyTab.Add_Click({ Copy-CurrentTab })
$adminButton.Add_Click({
    if (Test-IsAdministrator) {
        $statusLabel.Text = "O PC Inspector já está sendo executado como administrador."
        return
    }
    try {
        $hostExe = (Get-Process -Id $PID -ErrorAction Stop).Path
        $scriptPath = $PSCommandPath
        if (-not $hostExe -or -not $scriptPath) { throw "Não foi possível localizar o PowerShell ou o arquivo do programa." }
        $arguments = '-NoProfile -ExecutionPolicy Bypass -STA -File "' + $scriptPath + '"'
        Start-Process -FilePath $hostExe -ArgumentList $arguments -Verb RunAs -ErrorAction Stop
        $statusLabel.Text = "Solicitação de nova janela com privilégios de administrador enviada."
    } catch {
        $statusLabel.Text = "A elevação não foi iniciada: $($_.Exception.Message)"
    }
})
$refreshAll.Add_Click({ Refresh-All })
$form.Add_Shown({ Refresh-All })
[void]$form.ShowDialog()
