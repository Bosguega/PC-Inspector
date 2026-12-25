# PC Inspector - local, read-only Windows diagnostics
# Compatible with Windows PowerShell 5.1 and PowerShell 7 on Windows.
# No changes are made to system settings, processes, files, or accounts.

Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing
[System.Windows.Forms.Application]::EnableVisualStyles()

$script:AppTitle = "PC Inspector"
$script:SignatureCache = @{}
$script:PublisherCache = @{}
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

function Get-ExecutablePublisher {
    param([string]$Path)
    if ([string]::IsNullOrWhiteSpace($Path)) { return "" }
    if ($script:PublisherCache.ContainsKey($Path)) { return [string]$script:PublisherCache[$Path] }

    $publisher = ""
    try {
        $signature = Get-AuthenticodeSignature -LiteralPath $Path -ErrorAction Stop
        if ($signature.Status -eq "Valid" -and $signature.SignerCertificate) {
            $publisher = [string]$signature.SignerCertificate.GetNameInfo(
                [System.Security.Cryptography.X509Certificates.X509NameType]::SimpleName,
                $false
            )
        }
    } catch { }
    $script:PublisherCache[$Path] = $publisher
    return $publisher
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
        $context = Get-ProcessContext -Name $p.Name -ProcessId $p.ProcessId -Path $path
        if ($path -and $signature -eq "Assinatura válida" -and $context -eq "Caminho disponível; origem precisa ser avaliada") {
            $publisher = Get-ExecutablePublisher -Path $path
            if ($publisher) {
                if ($publisher -match '(?i)Microsoft|Google|Adobe|Brave|Valve|Epic Games|Electronic Arts|Blizzard|GOG|Proton|Gen Digital|AVG|Logitech|Epson|NVIDIA|OpenAI|Facebook Technologies|SafeNet|Ollama') {
                    $context = "Aplicativo conhecido: $publisher"
                } else {
                    $context = "Fornecedor identificado: $publisher"
                }
            }
        }

        [pscustomobject]@{
            Processo = $p.Name
            PID = $p.ProcessId
            "Uso de memória (MB)" = if ($p.WorkingSetSize) { [math]::Round($p.WorkingSetSize / 1MB, 1) } else { 0 }
            Contexto = $context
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
        return "Externo"
    }
    if ($ip.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetworkV6) {
        $b = $ip.GetAddressBytes()
        if ($b[0] -eq 0xFE -and ($b[1] -band 0xC0) -eq 0x80) { return "Link-local" }
        if (($b[0] -band 0xFE) -eq 0xFC) { return "Privado (rede local)" }
        return "Externo"
    }
    return "Não identificado"
}

function Test-SafeFilePath {
    param([AllowNull()][string]$Path)

    if ([string]::IsNullOrWhiteSpace($Path)) { return $false }
    $candidate = $Path.Trim()
    if ($candidate.Contains("<") -or $candidate.Contains(">")) { return $false }

    try {
        if (-not [System.IO.Path]::IsPathRooted($candidate)) { return $false }
        foreach ($character in [System.IO.Path]::GetInvalidPathChars()) {
            if ($candidate.Contains([string]$character)) { return $false }
        }
        return [bool](Test-Path -LiteralPath $candidate -PathType Leaf -ErrorAction Stop)
    } catch {
        return $false
    }
}

function Get-HttpSysListenerMap {
    $map = @{}
    try {
        # requestq mantém URLs, serviços e processos agrupados por fila.
        # O prefixo ASCII evita falhas quando o netsh devolve acentos em outra página de código.
        $lines = @(& netsh.exe http show servicestate view=requestq verbose=yes 2>$null)
        $queueStarts = @()
        for ($i = 0; $i -lt $lines.Count; $i++) {
            if ([string]$lines[$i] -match '(?i)^\s*(?:Request queue name|Nome da fila de solicita)') {
                $indent = ([string]$lines[$i]).Length - ([string]$lines[$i]).TrimStart().Length
                $queueStarts += [pscustomobject]@{ Index = $i; Indent = $indent }
            }
        }

        for ($q = 0; $q -lt $queueStarts.Count; $q++) {
            $startIndex = $queueStarts[$q].Index
            $endIndex = $lines.Count
            for ($n = $q + 1; $n -lt $queueStarts.Count; $n++) {
                if ($queueStarts[$n].Indent -le $queueStarts[$q].Indent) {
                    $endIndex = $queueStarts[$n].Index
                    break
                }
            }
            if ($endIndex -le $startIndex) { continue }
            $block = @($lines[$startIndex..($endIndex - 1)] | ForEach-Object { [string]$_ })
            $ports = @()
            $serviceNames = @()
            $imagePaths = @()
            foreach ($line in $block) {
                # HTTP.sys aceita hosts curinga '+' e '*' além de nomes/IPs.
                if ($line -match '(?i)https?://(?:\+|\*|[^:/\s]+):(\d+)/') {
                    $port = [int]$Matches[1]
                    if ($port -gt 0 -and $port -le 65535 -and $port -notin $ports) { $ports += $port }
                }
                if ($line -match '(?i)(?:Services|Servi.{0,4}os)\s*:\s*(.+)$') {
                    foreach ($name in ($Matches[1].Trim() -split '[,;]')) {
                        $name = $name.Trim()
                        if ($name -and $name -notin $serviceNames) { $serviceNames += $name }
                    }
                }
                if ($line -match '(?i)(?:^|,\s*)(?:Image|Imagem)\s*:\s*(.+)$') {
                    $candidate = $Matches[1].Trim()
                    if ((Test-SafeFilePath $candidate) -and $candidate -notin $imagePaths) { $imagePaths += $candidate }
                }
            }
            if ($ports.Count -eq 0) { continue }
            $service = $serviceNames -join ", "
            $imagePath = if ($imagePaths.Count -eq 1) { $imagePaths[0] } else { "" }
            $details = "HTTP.sys" + $(if ($service) { " — $service" })
            foreach ($port in $ports) {
                if (-not $map.ContainsKey($port)) {
                    $map[$port] = [pscustomobject]@{ Service = $service; Path = $imagePath; Details = $details }
                } else {
                    $existing = $map[$port]
                    $knownServices = @($existing.Service -split ',\s*' | Where-Object { $_ })
                    foreach ($name in $serviceNames) {
                        if ($name -notin $knownServices) { $knownServices += $name }
                    }
                    $existing.Service = $knownServices -join ", "
                    if ($imagePath -and $existing.Path -and $existing.Path -ne $imagePath) {
                        $existing.Path = ""
                    } elseif ($imagePath -and -not $existing.Path) {
                        $existing.Path = $imagePath
                    }
                    $existing.Details = "HTTP.sys" + $(if ($existing.Service) { " — $($existing.Service)" })
                }
            }
        }
    } catch { }
    return $map
}

function Get-NetworkInventory {
    $processInfo = @{}
    try {
        Get-CimInstance Win32_Process -ErrorAction Stop | ForEach-Object {
            $processInfo[[int]$_.ProcessId] = [pscustomobject]@{Name=[string]$_.Name;Path=[string]$_.ExecutablePath}
        }
    } catch {
        Get-Process -ErrorAction SilentlyContinue | ForEach-Object {
            $processInfo[[int]$_.Id] = [pscustomobject]@{Name=[string]$_.ProcessName;Path=""}
        }
    }

    $serviceInfo = @{}
    try {
        Get-CimInstance Win32_Service -ErrorAction Stop | Where-Object {$_.ProcessId -gt 0} | ForEach-Object {
            $id = [int]$_.ProcessId
            if (-not $serviceInfo.ContainsKey($id)) {$serviceInfo[$id] = [System.Collections.Generic.List[string]]::new()}
            $serviceInfo[$id].Add([string]$_.Name)
        }
    } catch { }
    $httpSys = Get-HttpSysListenerMap
    $rows = [System.Collections.Generic.List[object]]::new()

    try {
        Get-NetTCPConnection -ErrorAction Stop | ForEach-Object {
            $c = $_
            $id = [int]$c.OwningProcess
            $p = $processInfo[$id]
            $name = if ($p -and $p.Name) {$p.Name} elseif ($id -eq 4) {"System"} else {"Desconhecido"}
            $path = if ($p) {[string]$p.Path} else {""}
            $services = if ($serviceInfo.ContainsKey($id)) {@($serviceInfo[$id].ToArray()) -join ", "} else {""}
            $context = if ($id -eq 4 -and $httpSys.ContainsKey([int]$c.LocalPort)) {
                $h = $httpSys[[int]$c.LocalPort]
                if ($h.Path -and (Test-SafeFilePath $h.Path)) {$path = $h.Path}
                if ($h.Service) {$services = $h.Service}
                $h.Details
            } elseif ($id -eq 4) {"Núcleo do Windows (PID 4)"}
            elseif ($services) {"Serviço(s): $services"}
            elseif ($path) {"Processo com caminho identificado"}
            else {"Caminho não disponível nesta coleta"}

            $signature = "Não consultada (caminho indisponível)"
            if ($path -and (Test-SafeFilePath $path)) {
                if (-not $script:SignatureCache.ContainsKey($path)) {
                    try {
                        $sig = Get-AuthenticodeSignature -LiteralPath $path -ErrorAction Stop
                        $script:SignatureCache[$path] = if ($sig.Status -eq "Valid") {"Assinatura válida"} elseif ($sig.Status -eq "NotSigned") {"Não assinado"} else {"Assinatura: $($sig.Status)"}
                    } catch {$script:SignatureCache[$path] = "Não verificado"}
                }
                $signature = [string]$script:SignatureCache[$path]
            } elseif ($path) {$signature = "Arquivo não localizado"}

            $state = switch ([string]$c.State) {
                "Bound" {"Reservada localmente"}
                "Listen" {"Escutando (aguardando conexões)"}
                "Established" {"Conectada"}
                "CloseWait" {"Aguardando fechamento local"}
                "TimeWait" {"Aguardando encerramento TCP"}
                "SynSent" {"Tentando conectar"}
                "SynReceived" {"Conexão recebida (handshake)"}
                "FinWait1" {"Encerrando conexão (1/2)"}
                "FinWait2" {"Encerrando conexão (2/2)"}
                "Closing" {"Fechamento simultâneo"}
                "LastAck" {"Aguardando confirmação final"}
                default {[string]$c.State}
            }
            $local = if ([string]$c.LocalAddress -match ':') {"[{0}]:{1}" -f $c.LocalAddress,$c.LocalPort} else {"{0}:{1}" -f $c.LocalAddress,$c.LocalPort}
            $remote = if ([string]$c.RemoteAddress -match ':') {"[{0}]:{1}" -f $c.RemoteAddress,$c.RemotePort} else {"{0}:{1}" -f $c.RemoteAddress,$c.RemotePort}
            $scope = Get-NetworkAddressScope ([string]$c.RemoteAddress)
            if ($c.State -eq "Listen" -or $c.State -eq "Bound") {$scope = Get-NetworkAddressScope ([string]$c.LocalAddress)}
            $rows.Add([pscustomobject]@{
                Protocolo="TCP";Estado=$state;"Endereço local"=$local;"Endereço remoto"=$remote
                "Tipo de endereço"=$scope;Processo=$name;PID=$id;Serviço=$services;Assinatura=$signature
                Contexto=$context;Executável=$(if ($path) {$path} else {"Caminho não disponível"})
            })
        }
    } catch {
        $rows.Add([pscustomobject]@{Protocolo="TCP";Estado="Consulta indisponível";"Endereço local"="";"Endereço remoto"="";"Tipo de endereço"="";Processo="";PID="";Serviço="";Assinatura="";Contexto=$_.Exception.Message;Executável=""})
    }

    try {
        Get-NetUDPEndpoint -ErrorAction Stop | ForEach-Object {
            $e = $_
            $id = [int]$e.OwningProcess
            $p = $processInfo[$id]
            $name = if ($p -and $p.Name) {$p.Name} elseif ($id -eq 4) {"System"} else {"Desconhecido"}
            $path = if ($p) {[string]$p.Path} else {""}
            $services = if ($serviceInfo.ContainsKey($id)) {@($serviceInfo[$id].ToArray()) -join ", "} else {""}
            $signature = "Não consultada (caminho indisponível)"
            if ($path -and (Test-SafeFilePath $path)) {
                if (-not $script:SignatureCache.ContainsKey($path)) {
                    try {$sig=Get-AuthenticodeSignature -LiteralPath $path -ErrorAction Stop;$script:SignatureCache[$path]=if($sig.Status -eq "Valid"){"Assinatura válida"}elseif($sig.Status -eq "NotSigned"){"Não assinado"}else{"Assinatura: $($sig.Status)"}} catch {$script:SignatureCache[$path]="Não verificado"}
                }
                $signature = [string]$script:SignatureCache[$path]
            }
            $local = if ([string]$e.LocalAddress -match ':') {"[{0}]:{1}" -f $e.LocalAddress,$e.LocalPort} else {"{0}:{1}" -f $e.LocalAddress,$e.LocalPort}
            $context = if ($id -eq 4) {"Núcleo do Windows (PID 4)"} elseif ($services) {"Serviço(s): $services"} elseif ($path) {"Processo com caminho identificado"} else {"Caminho não disponível nesta coleta"}
            $rows.Add([pscustomobject]@{
                Protocolo="UDP";Estado="Endpoint UDP (sem estado de conexão)"
                "Endereço local"=$local;"Endereço remoto"="—"
                "Tipo de endereço"=(Get-NetworkAddressScope ([string]$e.LocalAddress))
                Processo=$name;PID=$id;Serviço=$services;Assinatura=$signature;Contexto=$context
                Executável=$(if ($path) {$path} else {"Caminho não disponível"})
            })
        }
    } catch {
        $rows.Add([pscustomobject]@{Protocolo="UDP";Estado="Consulta indisponível";"Endereço local"="";"Endereço remoto"="";"Tipo de endereço"="";Processo="";PID="";Serviço="";Assinatura="";Contexto=$_.Exception.Message;Executável=""})
    }
    return $rows | Sort-Object Protocolo,Estado,Processo
}

function Mask-NetworkEndpoint {
    param([string]$Endpoint)
    if ([string]::IsNullOrWhiteSpace($Endpoint) -or $Endpoint -eq "—") { return $Endpoint }
    if ($Endpoint -match '^(\d{1,3}(?:\.\d{1,3}){3})(:\d+)$') {
        $address = $Matches[1]; $port = $Matches[2]; $parts = $address.Split('.')
        if ($address -eq "0.0.0.0" -or $parts[0] -eq "127") { return $Endpoint }
        $private = ($parts[0] -eq "10") -or ($parts[0] -eq "172" -and [int]$parts[1] -ge 16 -and [int]$parts[1] -le 31) -or ($parts[0] -eq "192" -and $parts[1] -eq "168")
        if ($private) { return ("{0}.{1}.{2}.*{3}" -f $parts[0],$parts[1],$parts[2],$port) }
        return ("{0}.{1}.*.*{2}" -f $parts[0],$parts[1],$port)
    }
    if ($Endpoint -match '^\[(.+)\]:(\d+)$') {
        $address = $Matches[1]; $port = $Matches[2]
        if ($address -eq "::" -or $address -eq "::1") { return $Endpoint }
        try {
            $ip = [System.Net.IPAddress]::Parse($address)
            if ($ip.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetworkV6) {
                $bytes = $ip.GetAddressBytes(); $prefix = @()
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
            "SessionStateChangeTrigger" { $descriptions += "Mudança de estado da sessão"; break }
            "RegistrationTrigger" { $descriptions += "Registro da tarefa"; break }
            default {
                $shortType = $type -replace '^MSFT_Task','' -replace 'Trigger$',''
                if (-not [string]::IsNullOrWhiteSpace($shortType)) {
                    $descriptions += "Gatilho: $shortType"
                }
            }
        }
    }
    $descriptions = @($descriptions | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
    if ($descriptions.Count -eq 0) { return "Não identificado" }
    return (($descriptions | Select-Object -Unique) -join "; ")
}

function Get-StartupApprovalStatus {
    param([string]$Name, [string]$Location, [string]$Command)

    # StartupApproved names for Startup-folder shortcuts may include the .lnk extension,
    # while Win32_StartupCommand.Name commonly omits it.
    $candidateNames = [System.Collections.Generic.List[string]]::new()
    if (-not [string]::IsNullOrWhiteSpace($Name)) { $candidateNames.Add($Name) }
    if (-not [string]::IsNullOrWhiteSpace($Command)) {
        $commandText = [Environment]::ExpandEnvironmentVariables($Command.Trim().Trim('"'))
        $firstToken = ($commandText -split '\s+', 2)[0].Trim('"')
        try { $commandFile = [System.IO.Path]::GetFileName($firstToken) } catch { $commandFile = "" }
        if ($commandFile -match '(?i)\.lnk$') {
            if (-not ($candidateNames -contains $commandFile)) { $candidateNames.Add($commandFile) }
            $withoutExtension = [System.IO.Path]::GetFileNameWithoutExtension($commandFile)
            if ($withoutExtension -and -not ($candidateNames -contains $withoutExtension)) {
                $candidateNames.Add($withoutExtension)
            }
        }
    }
    if ($candidateNames.Count -eq 0) { return "Estado não confirmado" }

    # Location helps narrow the registry branch. If it is ambiguous, inspect all
    # StartupApproved branches but accept only a unique, consistent state.
    $subPaths = @()
    if ($Location -match '(?i)Startup') {
        $subPaths = @("Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\StartupFolder")
    } elseif ($Location -match '(?i)Run') {
        $subPaths = @(
            "Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run",
            "Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run32"
        )
    } else {
        $subPaths = @(
            "Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run",
            "Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run32",
            "Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\StartupFolder"
        )
    }

    $states = [System.Collections.Generic.List[string]]::new()
    $hives = @(
        [Microsoft.Win32.RegistryHive]::CurrentUser,
        [Microsoft.Win32.RegistryHive]::LocalMachine,
        [Microsoft.Win32.RegistryHive]::Users
    )

    foreach ($hive in $hives) {
        $baseKey = $null
        try {
            $baseKey = [Microsoft.Win32.RegistryKey]::OpenBaseKey($hive, [Microsoft.Win32.RegistryView]::Default)
            $roots = @("")
            if ($hive -eq [Microsoft.Win32.RegistryHive]::Users) {
                $roots = @($baseKey.GetSubKeyNames() | Where-Object { $_ -match '^S-1-' })
            }

            foreach ($root in $roots) {
                foreach ($subPath in $subPaths) {
                    $fullPath = if ($root) { "$root\$subPath" } else { $subPath }
                    $key = $null
                    try {
                        $key = $baseKey.OpenSubKey($fullPath, $false)
                        if (-not $key) { continue }
                        $valueNames = @($key.GetValueNames())
                        foreach ($candidateName in $candidateNames) {
                            if ($valueNames -contains $candidateName) {
                                $value = $key.GetValue($candidateName, $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
                                if ($value -is [byte[]] -and $value.Length -gt 0) {
                                    if ($value[0] -eq 0x02 -or $value[0] -eq 0x06) { $states.Add("Habilitado") }
                                    elseif ($value[0] -eq 0x03 -or $value[0] -eq 0x07) { $states.Add("Desabilitado") }
                                }
                            }
                        }
                    } catch { }
                    finally {
                        if ($key) { $key.Dispose() }
                    }
                }
            }
        } catch { }
        finally {
            if ($baseKey) { $baseKey.Dispose() }
        }
    }

    $uniqueStates = @($states | Select-Object -Unique)
    if ($uniqueStates.Count -eq 1) { return $uniqueStates[0] }
    return "Estado não confirmado"
}

function Resolve-StartupComServer {
    param([string]$ClassId)

    if ([string]::IsNullOrWhiteSpace($ClassId)) { return $null }
    $guid = $ClassId.Trim().Trim("{}")
    if ($guid -notmatch '^[0-9a-fA-F-]{36}$') { return $null }

    $baseKey = $null
    try {
        $baseKey = [Microsoft.Win32.RegistryKey]::OpenBaseKey(
            [Microsoft.Win32.RegistryHive]::ClassesRoot,
            [Microsoft.Win32.RegistryView]::Default
        )

        # 1. Traditional COM registration: in-process DLL or local EXE server.
        foreach ($serverKeyName in @("CLSID\{$guid}\InprocServer32", "CLSID\{$guid}\LocalServer32")) {
            $serverKey = $null
            try {
                $serverKey = $baseKey.OpenSubKey($serverKeyName, $false)
                if (-not $serverKey) { continue }
                $rawServer = [string]$serverKey.GetValue("")
                if ([string]::IsNullOrWhiteSpace($rawServer)) { continue }
                $expanded = [Environment]::ExpandEnvironmentVariables($rawServer.Trim())
                $serverPath = ""
                if ($expanded -match '^"([^"]+)"') {
                    $serverPath = $Matches[1]
                } elseif ($expanded -match '(?i)^(.+?\.(?:dll|exe|ocx))(?:\s|$)') {
                    $serverPath = $Matches[1].Trim('"')
                }
                if ($serverPath) {
                    return [pscustomobject]@{
                        Path = [Environment]::ExpandEnvironmentVariables($serverPath)
                        Source = "COM tradicional"
                        Service = ""
                    }
                }
            } catch { }
            finally {
                if ($serverKey) { $serverKey.Dispose() }
            }
        }

        # 2. COM classes hosted by a Windows service:
        # CLSID -> AppID -> LocalService -> Services\<name>\Parameters\ServiceDll.
        $classKey = $null
        try {
            $classKey = $baseKey.OpenSubKey("CLSID\{$guid}", $false)
            if ($classKey) {
                $appId = [string]$classKey.GetValue("AppID")
                if ($appId) {
                    $appIdKey = $null
                    try {
                        $appIdKey = $baseKey.OpenSubKey(("AppID\" + $appId), $false)
                        if ($appIdKey) {
                            $serviceName = [string]$appIdKey.GetValue("LocalService")
                            if ($serviceName) {
                                $serviceKey = $null
                                try {
                                    $machineKey = [Microsoft.Win32.RegistryKey]::OpenBaseKey(
                                        [Microsoft.Win32.RegistryHive]::LocalMachine,
                                        [Microsoft.Win32.RegistryView]::Default
                                    )
                                    try {
                                        $serviceKey = $machineKey.OpenSubKey(
                                            ("SYSTEM\CurrentControlSet\Services\" + $serviceName),
                                            $false
                                        )
                                        if ($serviceKey) {
                                            $parametersKey = $null
                                            try {
                                                $parametersKey = $serviceKey.OpenSubKey("Parameters", $false)
                                                $rawDll = if ($parametersKey) {
                                                    [string]$parametersKey.GetValue("ServiceDll")
                                                } else { "" }

                                                if ($rawDll) {
                                                    $dllPath = [Environment]::ExpandEnvironmentVariables($rawDll.Trim().Trim('"'))
                                                    $dllPath = $dllPath -replace '(?i)^\\SystemRoot', $env:SystemRoot
                                                    if (-not [System.IO.Path]::IsPathRooted($dllPath)) {
                                                        $dllPath = Join-Path $env:SystemRoot $dllPath
                                                    }
                                                    return [pscustomobject]@{
                                                        Path = $dllPath
                                                        Source = "Serviço COM ($serviceName) — ServiceDll"
                                                        Service = $serviceName
                                                    }
                                                }
                                            } finally {
                                                if ($parametersKey) { $parametersKey.Dispose() }
                                            }

                                            # Some LocalService registrations point to a standalone EXE
                                            # rather than a svchost-hosted ServiceDll.
                                            $rawImage = [string]$serviceKey.GetValue("ImagePath")
                                            if (-not $rawImage) {
                                                try {
                                                    $serviceObject = Get-CimInstance Win32_Service -Filter "Name='$serviceName'" -ErrorAction Stop
                                                    if ($serviceObject) { $rawImage = [string]$serviceObject.PathName }
                                                } catch { }
                                            }
                                            if ($rawImage) {
                                                $image = [Environment]::ExpandEnvironmentVariables($rawImage.Trim())
                                                $image = $image -replace '(?i)^\\SystemRoot', $env:SystemRoot
                                                $imagePath = ""
                                                if ($image -match '^"([^"]+)"') {
                                                    $imagePath = $Matches[1]
                                                } elseif ($image -match '(?i)^(.+?\.(?:exe|dll|sys))(?:\s|$)') {
                                                    $imagePath = $Matches[1].Trim('"')
                                                }
                                                if ($imagePath) {
                                                    return [pscustomobject]@{
                                                        Path = $imagePath
                                                        Source = "Serviço COM ($serviceName) — executável"
                                                        Service = $serviceName
                                                    }
                                                }
                                            }
                                        }
                                    } finally {
                                        if ($serviceKey) { $serviceKey.Dispose() }
                                        if ($machineKey) { $machineKey.Dispose() }
                                    }
                                } catch { }
                            }
                        }
                    } catch { }
                    finally {
                        if ($appIdKey) { $appIdKey.Dispose() }
                    }
                }
            }
        } catch { }
        finally {
            if ($classKey) { $classKey.Dispose() }
        }

        # 3. Packaged COM registrations used by modern Windows apps.
        $packagesKey = $null
        try {
            $packagesKey = $baseKey.OpenSubKey("PackagedCom\Package", $false)
            if ($packagesKey) {
                foreach ($packageName in $packagesKey.GetSubKeyNames()) {
                    $packageKey = $null
                    try {
                        $packageKey = $packagesKey.OpenSubKey($packageName, $false)
                        if (-not $packageKey) { continue }

                        $classKey = $null
                        $serverKey = $null
                        try {
                            $classKey = $packageKey.OpenSubKey("Class\{$guid}", $false)
                            if (-not $classKey) { continue }

                            $serverId = [string]$classKey.GetValue("ServerId")
                            if ([string]::IsNullOrWhiteSpace($serverId)) { continue }

                            $serverKey = $packageKey.OpenSubKey(("Server\" + $serverId), $false)
                            if (-not $serverKey) { continue }

                            $rawExecutable = [string]$serverKey.GetValue("Executable")
                            if ([string]::IsNullOrWhiteSpace($rawExecutable)) {
                                $rawExecutable = [string]$serverKey.GetValue("DllPath")
                            }
                            if ([string]::IsNullOrWhiteSpace($rawExecutable)) { continue }

                            $packageLocation = ""
                            if (-not $script:PackageLocationCache) { $script:PackageLocationCache = @{} }
                            if ($script:PackageLocationCache.ContainsKey($packageName)) {
                                $packageLocation = [string]$script:PackageLocationCache[$packageName]
                            } else {
                                try {
                                    $package = Get-AppxPackage -AllUsers -ErrorAction Stop |
                                        Where-Object { $_.PackageFullName -eq $packageName } |
                                        Select-Object -First 1
                                    if ($package) { $packageLocation = [string]$package.InstallLocation }
                                } catch {
                                    try {
                                        $package = Get-AppxPackage -ErrorAction Stop |
                                            Where-Object { $_.PackageFullName -eq $packageName } |
                                            Select-Object -First 1
                                        if ($package) { $packageLocation = [string]$package.InstallLocation }
                                    } catch { }
                                }
                                $script:PackageLocationCache[$packageName] = $packageLocation
                            }

                            $expandedExecutable = [Environment]::ExpandEnvironmentVariables($rawExecutable.Trim().Trim('"'))
                            if ([System.IO.Path]::IsPathRooted($expandedExecutable)) {
                                return [pscustomobject]@{
                                    Path = $expandedExecutable
                                    Source = "Packaged COM"
                                    Service = ""
                                }
                            }
                            if ($packageLocation) {
                                return [pscustomobject]@{
                                    Path = [System.IO.Path]::GetFullPath((Join-Path $packageLocation $expandedExecutable))
                                    Source = "Packaged COM"
                                    Service = ""
                                }
                            }
                        } finally {
                            if ($serverKey) { $serverKey.Dispose() }
                            if ($classKey) { $classKey.Dispose() }
                        }
                    } catch { }
                    finally {
                        if ($packageKey) { $packageKey.Dispose() }
                    }
                }
            }
        } catch { }
        finally {
            if ($packagesKey) { $packagesKey.Dispose() }
        }
    } catch { }
    finally {
        if ($baseKey) { $baseKey.Dispose() }
    }
    return $null
}

function Get-StartupInventory {
    $rows = [System.Collections.Generic.List[object]]::new()
    try {
        Get-CimInstance Win32_StartupCommand -ErrorAction Stop | ForEach-Object {
            $entry = $_
            $command = [string]$entry.Command
            $executable = Resolve-StartupExecutable -Command $command
            $assessment = Get-StartupFileAssessment -Executable $executable -EntryName ([string]$entry.Name)
            $startupState = Get-StartupApprovalStatus -Name ([string]$entry.Name) -Location ([string]$entry.Location) -Command $command
            $rows.Add([pscustomobject]@{
                Tipo = "Programa de inicialização"
                Nome = [string]$entry.Name
                Usuário = [string]$entry.User
                Estado = $startupState
                Gatilho = "Logon/inicialização"
                "Tipo de ação" = "Aplicativo/atalho"
                Fabricante = $assessment.Fabricante
                Assinatura = $assessment.Assinatura
                Executável = $assessment.Executável
                Componente = "—"
                Contexto = $assessment.Contexto
                Detalhes = $command
            })
        }
    } catch {
        $rows.Add([pscustomobject]@{Tipo="Programa de inicialização";Nome="Consulta indisponível";Usuário="";Estado="";Gatilho="";"Tipo de ação"="";Fabricante="";Assinatura="";Executável="";Componente="";Contexto="";Detalhes=$_.Exception.Message})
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
            $actionDetails = [System.Collections.Generic.List[string]]::new()
            $actionTypes = [System.Collections.Generic.List[string]]::new()
            $executables = [System.Collections.Generic.List[string]]::new()
            $components = [System.Collections.Generic.List[string]]::new()
            $assessments = [System.Collections.Generic.List[object]]::new()

            foreach ($action in $actions) {
                if ($null -eq $action) { continue }
                $className = ""
                if ($action.CimClass -and $action.CimClass.CimClassName) {
                    $className = [string]$action.CimClass.CimClassName
                }
                if (-not $className) { $className = [string]$action.GetType().Name }

                if ($className -match '(?i)ExecAction') {
                    $execute = [string]$action.Execute
                    $arguments = [string]$action.Arguments
                    $workingDirectory = [string]$action.WorkingDirectory
                    $resolved = Resolve-StartupExecutable -Command $execute
                    if ($resolved) {
                        $executables.Add($resolved)
                        $assessments.Add((Get-StartupFileAssessment -Executable $resolved -EntryName $task.TaskName -TaskPath $task.TaskPath))
                    }
                    $detail = if ($resolved) { "Executar: $resolved" } else { "Executar: caminho não informado" }
                    if ($arguments) { $detail += " | Argumentos: $arguments" }
                    if ($workingDirectory) { $detail += " | Diretório de trabalho: $workingDirectory" }
                    $actionDetails.Add($detail)
                    $actionTypes.Add("Executável")
                } elseif ($className -match '(?i)ComHandlerAction') {
                    $classId = [string]$action.ClassId
                    $serverInfo = Resolve-StartupComServer -ClassId $classId
                    $actionTypes.Add("Manipulador COM")
                    $detail = if ($classId) { "Manipulador COM (CLSID: $classId)" } else { "Manipulador COM (CLSID não informado)" }
                    if ($serverInfo -and $serverInfo.Path) {
                        $serverPath = [string]$serverInfo.Path
                        $components.Add($serverPath)
                        $detail += " | Servidor: $serverPath"
                        if ($serverInfo.Service) { $detail += " | Serviço: $($serverInfo.Service)" }
                        if ($serverInfo.Source) { $detail += " | Resolução: $($serverInfo.Source)" }
                        $assessments.Add((Get-StartupFileAssessment -Executable $serverPath -EntryName $task.TaskName -TaskPath $task.TaskPath))
                    } else {
                        $detail += " | Servidor COM não localizado no Registro"
                    }
                    $actionDetails.Add($detail)
                } elseif ($className -match '(?i)EmailAction') {
                    $actionTypes.Add("Envio de e-mail (legado)")
                    $actionDetails.Add("Ação de envio de e-mail legada; conteúdo e destinatários omitidos")
                } elseif ($className -match '(?i)ShowMessageAction') {
                    $actionTypes.Add("Exibição de mensagem (legado)")
                    $actionDetails.Add("Ação de exibição de mensagem legada")
                } else {
                    $actionTypes.Add("Ação não reconhecida")
                    $actionDetails.Add("Tipo de ação não reconhecido: $className")
                }
            }

            if ($actions.Count -eq 0 -or $actionTypes.Count -eq 0) {
                $actionTypes.Add("Nenhuma ação retornada")
                $actionDetails.Add("O Agendador não retornou detalhes de ação para esta tarefa")
            }

            if ($assessments.Count -gt 0) {
                $manufacturer = (($assessments | ForEach-Object { $_.Fabricante } | Where-Object { $_ } | Select-Object -Unique) -join "; ")
                $signature = (($assessments | ForEach-Object { $_.Assinatura } | Where-Object { $_ } | Select-Object -Unique) -join "; ")
                $context = (($assessments | ForEach-Object { $_.Contexto } | Where-Object { $_ } | Select-Object -Unique) -join "; ")
                if (-not $manufacturer) { $manufacturer = "Não identificado" }
                if (-not $signature) { $signature = "Não consultada" }
                if (-not $context) { $context = "Arquivo associado; origem precisa ser avaliada" }
            } else {
                $isWindowsTask = $task.TaskPath -like "\Microsoft\Windows\*"
                $manufacturer = if ($isWindowsTask) { "Microsoft/Windows" } else { "Não identificado" }
                $signature = if ($actionTypes -contains "Manipulador COM") { "Servidor COM não localizado" } else { "Não aplicável à ação" }
                $context = if ($isWindowsTask) { "Tarefa do Windows; sem arquivo associado identificado" } else { "Ação sem arquivo associado identificado" }
            }

            $principal = [string]$task.Principal.UserId
            $rows.Add([pscustomobject]@{
                Tipo = "Tarefa agendada"
                Nome = [string]$task.TaskName
                Usuário = $principal
                Estado = $stateLabel
                Gatilho = Format-StartupTaskTrigger -Triggers $task.Triggers
                "Tipo de ação" = (($actionTypes | Select-Object -Unique) -join "; ")
                Fabricante = $manufacturer
                Assinatura = $signature
                Executável = if ($executables.Count) { (($executables | Select-Object -Unique) -join " | ") } else { "—" }
                Componente = if ($components.Count) { (($components | Select-Object -Unique) -join " | ") } else { "—" }
                Contexto = $context
                Detalhes = (($actionDetails | Select-Object -Unique) -join " | ")
            })
        }
    } catch {
        $rows.Add([pscustomobject]@{Tipo="Tarefa agendada";Nome="Consulta indisponível";Usuário="";Estado="";Gatilho="";"Tipo de ação"="";Fabricante="";Assinatura="";Executável="";Componente="";Contexto="";Detalhes=$_.Exception.Message})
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

            # Windows services may store ServiceDll either under Parameters or directly on the service key.
            if ([string]::IsNullOrWhiteSpace($serviceDll) -and $registryData) {
                $serviceDll = [string]$registryData.ServiceDll
            }

            # Per-user service instances store their shared ServiceDll on the base key.
            # Only remove the standard eight-hex-character instance suffix.
            if ([string]::IsNullOrWhiteSpace($serviceDll) -and [string]$service.Name -match '^(?<BaseName>.+)_[0-9a-fA-F]{8}$') {
                $baseServiceName = $Matches.BaseName
                $baseServiceKey = "HKLM:\SYSTEM\CurrentControlSet\Services\$baseServiceName"
                try {
                    $baseServiceDll = [string](Get-ItemProperty -LiteralPath "$baseServiceKey\Parameters" -Name ServiceDll -ErrorAction SilentlyContinue).ServiceDll
                    if ([string]::IsNullOrWhiteSpace($baseServiceDll)) {
                        $baseServiceData = Get-ItemProperty -LiteralPath $baseServiceKey -ErrorAction Stop
                        $baseServiceDll = [string]$baseServiceData.ServiceDll
                    }
                    if (-not [string]::IsNullOrWhiteSpace($baseServiceDll)) { $serviceDll = $baseServiceDll }
                } catch { }
            }

            $rawPath = [string]$service.PathName
            if ([string]::IsNullOrWhiteSpace($rawPath)) { $rawPath = $registryImagePath }
            $rawPath = [Environment]::ExpandEnvironmentVariables($rawPath).Trim()
            $serviceDll = [Environment]::ExpandEnvironmentVariables($serviceDll).Trim()
            $rawPath = $rawPath -replace '(?i)^\\SystemRoot', $env:SystemRoot
            $serviceDll = $serviceDll -replace '(?i)^\\SystemRoot', $env:SystemRoot
            $rawPath = $rawPath -replace '^\\\?\?\\', ''
            $serviceDll = $serviceDll -replace '^\\\?\?\\', ''

            $executable = ""
            if ($rawPath -match '^"([^"]+)"') {
                $executable = $Matches[1]
            } elseif ($rawPath -match '(?i)^(.+?\.exe)(?:\s|$)') {
                $executable = $Matches[1].Trim('"')
            } elseif ($rawPath -match '(?i)^(.+?\.sys)(?:\s|$)') {
                $executable = $Matches[1].Trim('"')
            }

            $isSharedHost = $executable -match '(?i)\\svchost\.exe$'
            $targetPath = if ($isSharedHost) { $serviceDll } else { $executable }
            $targetKind = if ($isSharedHost) { "DLL do serviço" } elseif ($executable) { "Executável do serviço" } else { "Arquivo do serviço não identificado" }
            $manufacturer = "Não identificado"
            $signature = "Arquivo do serviço não identificado"
            $hostSignature = "Não aplicável"
            $context = "Consulta limitada: arquivo real do serviço não identificado"

            # A assinatura do svchost.exe autentica somente o host.
            # Para serviços hospedados, a DLL configurada em ServiceDll é avaliada separadamente.
            if ($isSharedHost -and $executable -and (Test-Path -LiteralPath $executable -PathType Leaf)) {
                if (-not $script:SignatureCache.ContainsKey($executable)) {
                    try {
                        $hostSig = Get-AuthenticodeSignature -LiteralPath $executable -ErrorAction Stop
                        $script:SignatureCache[$executable] = if ($hostSig.Status -eq "Valid") { "Assinatura válida" } elseif ($hostSig.Status -eq "NotSigned") { "Não assinado" } else { "Assinatura: $($hostSig.Status)" }
                    } catch { $script:SignatureCache[$executable] = "Não verificada" }
                }
                $hostSignature = [string]$script:SignatureCache[$executable]
            } elseif ($executable -and -not (Test-Path -LiteralPath $executable -PathType Leaf)) {
                $hostSignature = "Arquivo do host não localizado"
            }

            if ($targetPath -and (Test-Path -LiteralPath $targetPath -PathType Leaf)) {
                try {
                    $targetFile = Get-Item -LiteralPath $targetPath -ErrorAction Stop
                    if ($targetFile.VersionInfo.CompanyName) { $manufacturer = [string]$targetFile.VersionInfo.CompanyName }
                } catch { }

                if (-not $script:SignatureCache.ContainsKey($targetPath)) {
                    try {
                        $targetSig = Get-AuthenticodeSignature -LiteralPath $targetPath -ErrorAction Stop
                        $script:SignatureCache[$targetPath] = if ($targetSig.Status -eq "Valid") { "Assinatura válida" } elseif ($targetSig.Status -eq "NotSigned") { "Não assinado" } else { "Assinatura: $($targetSig.Status)" }
                    } catch { $script:SignatureCache[$targetPath] = "Não verificada" }
                }
                $signature = [string]$script:SignatureCache[$targetPath]

                if ($manufacturer -eq "Não identificado") {
                    try {
                        $targetCertificate = Get-AuthenticodeSignature -LiteralPath $targetPath -ErrorAction Stop
                        if ($targetCertificate.SignerCertificate) {
                            $certificateName = [string]$targetCertificate.SignerCertificate.GetNameInfo([System.Security.Cryptography.X509Certificates.X509NameType]::SimpleName, $false)
                            if (-not [string]::IsNullOrWhiteSpace($certificateName)) { $manufacturer = $certificateName.Trim() }
                        }
                    } catch { }
                }

                if ($manufacturer -match '(?i)Microsoft|Windows') {
                    $context = "Componente do Windows"
                } elseif ($manufacturer -match '(?i)AVG|Gen Digital|NVIDIA|Logitech|Epson|Google|Adobe|Valve|Brave|Epic|Electronic Arts|Blizzard|Ollama|Proton|OpenAI|GOG|Facebook Technologies|SafeNet') {
                    $context = "Aplicativo conhecido"
                } elseif ($targetPath -match '^[A-Za-z]:\\Windows\\') {
                    $context = "Arquivo localizado na pasta do Windows"
                } elseif ($signature -eq "Assinatura válida") {
                    $context = "Arquivo assinado; fabricante não reconhecido"
                } elseif ($signature -eq "Não assinado") {
                    $context = "Arquivo sem assinatura digital; origem precisa ser avaliada"
                } else {
                    $context = "Arquivo localizado; assinatura não confirmada"
                }
                if ($isSharedHost) { $context = "Serviço hospedado; DLL avaliada separadamente — $context" }
            } elseif ($targetPath) {
                $signature = "Arquivo do serviço não localizado"
                $context = "Caminho configurado, mas arquivo real do serviço não localizado"
            } elseif ($isSharedHost) {
                $signature = "Não avaliada: DLL do serviço não identificada"
                $context = "Host svchost identificado; ServiceDll não localizada — assinatura do host não representa a DLL"
            } elseif ($executable) {
                $signature = "Executável do serviço não localizado"
                $context = "Caminho do executável não pôde ser resolvido"
            }

            $startMode = switch ([string]$service.StartMode) {
                "Auto" { "Automático" }
                "Manual" { "Manual" }
                "Disabled" { "Desativado" }
                "Boot" { "Inicialização (driver)" }
                "System" { "Sistema (driver)" }
                "Unknown" { "Não identificado" }
                default {
                    if ([string]::IsNullOrWhiteSpace([string]$service.StartMode)) { "Não identificado" }
                    else { [string]$service.StartMode }
                }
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
            if ($serviceDll) { $details = ($details + " | DLL configurada: " + $serviceDll).Trim(" |") }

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
                "Assinatura do host" = $hostSignature
                "Arquivo avaliado" = if ($targetPath) { $targetPath } else { "Não identificado" }
                Executável = if ($executable) { $executable } elseif ($serviceDll) { "DLL do serviço: $serviceDll" } else { "Executável não identificado" }
                Contexto = $context
                Detalhes = $details
            })
        }
    } catch {
        $rows.Add([pscustomobject]@{Serviço="Consulta indisponível";Nome="";Tipo="";Estado="";Inicialização="";Usuário="";PID="";Fabricante="";Assinatura="";"Assinatura do host"="";"Arquivo avaliado"="";Executável="";Contexto="";Detalhes=$_.Exception.Message})
    }
    return $rows
}
function Get-DriverInventory {
    $rows = [System.Collections.Generic.List[object]]::new()

    # Kernel and file-system drivers: evaluate the actual driver file when available.
    try {
        $systemDrivers = @(Get-CimInstance Win32_SystemDriver -ErrorAction Stop)
        foreach ($driver in $systemDrivers) {
            $rawPath = [Environment]::ExpandEnvironmentVariables([string]$driver.PathName).Trim()
            if ($rawPath -match '^"([^"]+)"') {
                $driverPath = $Matches[1]
            } elseif ($rawPath -match '(?i)^(.+?\.sys)(?:\s|$)') {
                $driverPath = $Matches[1].Trim('"')
            } elseif ($rawPath -match '(?i)^(.+?\.exe)(?:\s|$)') {
                $driverPath = $Matches[1].Trim('"')
            } else {
                $driverPath = $rawPath.Trim('"')
            }

            $driverPath = $driverPath -replace '(?i)^\\SystemRoot', $env:SystemRoot
            $driverPath = $driverPath -replace '(?i)^SystemRoot', $env:SystemRoot
            if ($driverPath.StartsWith('\??\', [System.StringComparison]::OrdinalIgnoreCase)) {
                $driverPath = $driverPath.Substring(4)
            }
            if ($driverPath -match '(?i)^system32\\') { $driverPath = Join-Path $env:SystemRoot $driverPath }

            $manufacturer = "Não identificado"
            $version = ""
            $signature = "Não avaliada: caminho indisponível"
            $signer = ""
            if ($driverPath -and (Test-Path -LiteralPath $driverPath -PathType Leaf)) {
                try {
                    $file = Get-Item -LiteralPath $driverPath -ErrorAction Stop
                    if ($file.VersionInfo.CompanyName) { $manufacturer = [string]$file.VersionInfo.CompanyName }
                    if ($file.VersionInfo.FileVersion) { $version = [string]$file.VersionInfo.FileVersion }
                } catch { }

                if (-not $script:SignatureCache.ContainsKey($driverPath)) {
                    try {
                        $sig = Get-AuthenticodeSignature -LiteralPath $driverPath -ErrorAction Stop
                        $script:SignatureCache[$driverPath] = if ($sig.Status -eq "Valid") {
                            "Assinatura válida"
                        } elseif ($sig.Status -eq "NotSigned") {
                            "Não assinado"
                        } else {
                            "Assinatura: $($sig.Status)"
                        }
                    } catch { $script:SignatureCache[$driverPath] = "Não verificada" }
                }
                $signature = [string]$script:SignatureCache[$driverPath]
                try {
                    $cert = Get-AuthenticodeSignature -LiteralPath $driverPath -ErrorAction Stop
                    if ($cert.SignerCertificate) {
                        $signer = [string]$cert.SignerCertificate.GetNameInfo(
                            [System.Security.Cryptography.X509Certificates.X509NameType]::SimpleName,
                            $false
                        )
                    }
                } catch { }
                if ($manufacturer -eq "Não identificado" -and $signer) { $manufacturer = $signer }
            } elseif ($driverPath) {
                $signature = "Não avaliada: arquivo não localizado"
            }

            $state = switch ([string]$driver.State) {
                "Running" { "Em execução" }
                "Stopped" { "Parado" }
                "Paused" { "Pausado" }
                default { [string]$driver.State }
            }
            $startMode = switch ([string]$driver.StartMode) {
                "Boot" { "Inicialização (boot)" }
                "System" { "Sistema" }
                "Auto" { "Automático" }
                "Manual" { "Manual" }
                "Disabled" { "Desativado" }
                default { [string]$driver.StartMode }
            }

            $rows.Add([pscustomobject]@{
                Categoria = "Sistema/kernel"
                Nome = [string]$driver.DisplayName
                Dispositivo = ""
                Estado = $state
                Inicialização = $startMode
                Fabricante = $manufacturer
                Fornecedor = ""
                Versão = $version
                Assinatura = $signature
                "Metadado PnP" = ""
                "Assinatura do pacote" = "Não aplicável: driver de sistema/kernel"
                Signatário = $signer
                Arquivo = if ($driverPath) { $driverPath } else { "Caminho não informado" }
                INF = ""
                Identificador = [string]$driver.Name
                Detalhes = [string]$driver.PathName
            })
        }
    } catch {
        $rows.Add([pscustomobject]@{
            Categoria="Sistema/kernel";Nome="Consulta indisponível";Dispositivo="";Estado="";Inicialização=""
            Fabricante="";Fornecedor="";Versão="";Assinatura="Não avaliada";"Metadado PnP"="";"Assinatura do pacote"="Não avaliada";Signatário="";Arquivo=""
            INF="";Identificador="";Detalhes=$_.Exception.Message
        })
    }

    # PnP metadata is cross-checked against the installed INF package through DISM.
    # Cache by INF so packages shared by multiple devices are queried only once.
    $packageCache = @{}
    try {
        $pnpDrivers = @(Get-CimInstance Win32_PnPSignedDriver -ErrorAction Stop)
        foreach ($driver in $pnpDrivers) {
            $infName = [string]$driver.InfName
            $packageInfo = $null
            $packageSignature = "Não consultada"
            $catalogSigner = [string]$driver.Signer
            $packageDetails = ""

            if ($infName -and $infName -match '(?i)^oem\d+\.inf$') {
                if (-not $packageCache.ContainsKey($infName)) {
                    try {
                        $package = @(Get-WindowsDriver -Online -Driver $infName -ErrorAction Stop | Select-Object -First 1)
                        if ($package.Count -gt 0) {
                            $packageInfo = $package[0]
                            $catPath = ""
                            if ($packageInfo.OriginalFileName -and $packageInfo.CatalogFile) {
                                $catPath = Join-Path (Split-Path ([string]$packageInfo.OriginalFileName)) ([string]$packageInfo.CatalogFile)
                            }
                            $catStatus = ""
                            $catSigner = ""
                            if ($catPath -and (Test-Path -LiteralPath $catPath -PathType Leaf)) {
                                try {
                                    $cat = Get-AuthenticodeSignature -LiteralPath $catPath -ErrorAction Stop
                                    $catStatus = [string]$cat.Status
                                    if ($cat.SignerCertificate) {
                                        $catSigner = [string]$cat.SignerCertificate.GetNameInfo(
                                            [System.Security.Cryptography.X509Certificates.X509NameType]::SimpleName,
                                            $false
                                        )
                                    }
                                } catch { $catStatus = "Não verificada" }
                            }
                            $packageCache[$infName] = [pscustomobject]@{
                                DriverSignature = [string]$packageInfo.DriverSignature
                                CatalogStatus = $catStatus
                                CatalogSigner = $catSigner
                                PackageFound = $true
                            }
                        } else {
                            $packageCache[$infName] = [pscustomobject]@{
                                DriverSignature = ""; CatalogStatus = ""; CatalogSigner = ""; PackageFound = $false
                            }
                        }
                    } catch {
                        $packageCache[$infName] = [pscustomobject]@{
                            DriverSignature = ""; CatalogStatus = ""; CatalogSigner = ""; PackageFound = $false
                        }
                    }
                }
                $packageInfo = $packageCache[$infName]
                if ($packageInfo.PackageFound) {
                    if ($packageInfo.DriverSignature -eq "Signed") {
                        $packageSignature = "Assinado (Windows/DISM)"
                    } elseif ($packageInfo.DriverSignature -eq "Unsigned") {
                        $packageSignature = "Não assinado (Windows/DISM)"
                    } else {
                        $packageSignature = "Não confirmado (Windows/DISM)"
                    }
                    if ($packageInfo.CatalogStatus) {
                        $packageDetails = "Catálogo: $($packageInfo.CatalogStatus)"
                    } else {
                        $packageDetails = "Catálogo: não localizado ou não avaliado"
                    }
                    if ($packageInfo.CatalogSigner) { $catalogSigner = [string]$packageInfo.CatalogSigner }
                } else {
                    $packageSignature = "Não consultada: pacote indisponível"
                }
            } elseif ($infName) {
                $packageSignature = "Não consultada: INF não publicado (OEM)"
            }

            $pnpMetadata = if ($driver.IsSigned -eq $true) {
                "Assinado"
            } elseif ($driver.IsSigned -eq $false) {
                "Não assinado"
            } else {
                "Não informado"
            }

            if ($packageInfo -and $packageInfo.PackageFound -and $packageInfo.DriverSignature -eq "Signed") {
                $pnpSignature = if ($driver.IsSigned -eq $false) {
                    "Pacote assinado (Windows; divergência no metadado PnP)"
                } else {
                    "Pacote assinado (Windows)"
                }
            } elseif ($packageInfo -and $packageInfo.PackageFound -and $packageInfo.DriverSignature -eq "Unsigned") {
                $pnpSignature = "Pacote não assinado (Windows)"
            } elseif ($driver.IsSigned -eq $true) {
                $pnpSignature = "Assinado (metadado PnP; pacote não confirmado)"
            } elseif ($driver.IsSigned -eq $false) {
                $pnpSignature = "Não confirmado (metadado PnP indica não assinado)"
            } else {
                $pnpSignature = "Não informado pelo Windows"
            }

            $details = [System.Collections.Generic.List[string]]::new()
            if ($driver.DriverDate) { $details.Add("Data do driver: $($driver.DriverDate)") }
            if ($packageDetails) { $details.Add($packageDetails) }

            $rows.Add([pscustomobject]@{
                Categoria = "Dispositivo (PnP)"
                Nome = if ($driver.FriendlyName) { [string]$driver.FriendlyName } else { [string]$driver.DeviceName }
                Dispositivo = [string]$driver.DeviceName
                Estado = "Não consultado nesta classe"
                Inicialização = ""
                Fabricante = [string]$driver.Manufacturer
                Fornecedor = [string]$driver.DriverProviderName
                Versão = [string]$driver.DriverVersion
                Assinatura = $pnpSignature
                "Metadado PnP" = $pnpMetadata
                "Assinatura do pacote" = $packageSignature
                Signatário = $catalogSigner
                Arquivo = "Não fornecido por Win32_PnPSignedDriver"
                INF = $infName
                Identificador = [string]$driver.DeviceID
                Detalhes = ($details -join "; ")
            })
        }
    } catch {
        $rows.Add([pscustomobject]@{
            Categoria="Dispositivo (PnP)";Nome="Consulta indisponível";Dispositivo="";Estado="";Inicialização=""
            Fabricante="";Fornecedor="";Versão="";Assinatura="Não avaliada";"Metadado PnP"="";"Assinatura do pacote"="Não avaliada";Signatário="";Arquivo=""
            INF="";Identificador="";Detalhes=$_.Exception.Message
        })
    }

    return $rows | Sort-Object Categoria, Nome, Identificador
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
        if ($column.Name -match "Caminho|Executável|Comando|Endereço remoto|Serviço|Contexto|Descrição|Dispositivo|Arquivo|Identificador") {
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
$tabDrivers = [System.Windows.Forms.TabPage]::new("Drivers")
@($tabOverview,$tabNetwork,$tabProcesses,$tabUsers,$tabStartup,$tabProtection,$tabServices,$tabDrivers) | ForEach-Object { $_.BackColor = [System.Drawing.Color]::White; $tabs.TabPages.Add($_) }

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
$gridDrivers = New-Grid $tabDrivers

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
function Mask-UserProfilePath {
    param([string]$Value)
    if ([string]::IsNullOrEmpty($Value)) { return $Value }

    $profilePath = [Environment]::GetFolderPath([Environment+SpecialFolder]::UserProfile)
    if ([string]::IsNullOrWhiteSpace($profilePath)) { $profilePath = [string]$env:USERPROFILE }
    if ([string]::IsNullOrWhiteSpace($profilePath)) { return $Value }

    $normalizedProfile = $profilePath.TrimEnd('\','/')
    if (-not $normalizedProfile) { return $Value }

    # Replace only the current user's profile root; keep the useful remainder
    # of the executable path (for example AppData\Local\Vendor\app.exe).
    $pattern = [regex]::Escape($normalizedProfile) + '(?=[\\/]|$)'
    return [regex]::Replace($Value, $pattern, '%USERPROFILE%', [System.Text.RegularExpressions.RegexOptions]::IgnoreCase)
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
                { $_ -eq $tabDrivers } { $gridDrivers; break }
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
                            if ($MaskNetworkAddresses -and $tab -eq $tabNetwork) {
                                if ($header -match '^Endereço (local|remoto)$') {
                                    $value = Mask-NetworkEndpoint -Endpoint $value
                                }
                                $value = Mask-UserProfilePath -Value $value
                            }
                            $value
                        })
                        [void]$builder.AppendLine(($values -join ([string][char]9)))
                    }
                }
            }
        }

        if ($MaskNetworkAddresses -and $tab -eq $tabNetwork) {
            [void]$builder.Insert(0, ("PRIVACIDADE | Endereços IP e caminhos pessoais mascarados para compartilhamento; portas e demais dados foram preservados." + [Environment]::NewLine))
        }
        [System.Windows.Forms.Clipboard]::SetText($builder.ToString())
        $copyMode = if ($MaskNetworkAddresses -and $tab -eq $tabNetwork) { " com censura de IPs e caminhos pessoais" } else { " sem censura adicional" }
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
        Set-GridData $gridDrivers (Get-DriverInventory)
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
        $script:NetworkCopyMenu = [System.Windows.Forms.ContextMenuStrip]::new()
        $maskedItem = $script:NetworkCopyMenu.Items.Add("Copiar com censura (recomendado)")
        $plainItem = $script:NetworkCopyMenu.Items.Add("Copiar sem censura")
        $maskedItem.Add_Click({ Copy-CurrentTab -MaskNetworkAddresses $true })
        $plainItem.Add_Click({ Copy-CurrentTab -MaskNetworkAddresses $false })
        $script:NetworkCopyMenu.Show($copyTab, [System.Drawing.Point]::new(0, $copyTab.Height))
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
) {
                if (-not $packageCache.ContainsKey($infName)) {
                    try {
                        $package = @(Get-WindowsDriver -Online -Driver $infName -ErrorAction Stop | Select-Object -First 1)
                        if ($package.Count -gt 0) {
                            $packageInfo = $package[0]
                            $catPath = ""
                            if ($packageInfo.OriginalFileName -and $packageInfo.CatalogFile) {
                                $catPath = Join-Path (Split-Path ([string]$packageInfo.OriginalFileName)) ([string]$packageInfo.CatalogFile)
                            }
                            $catStatus = ""
                            $catSigner = ""
                            if ($catPath -and (Test-Path -LiteralPath $catPath -PathType Leaf)) {
                                try {
                                    $cat = Get-AuthenticodeSignature -LiteralPath $catPath -ErrorAction Stop
                                    $catStatus = [string]$cat.Status
                                    if ($cat.SignerCertificate) {
                                        $catSigner = [string]$cat.SignerCertificate.GetNameInfo(
                                            [System.Security.Cryptography.X509Certificates.X509NameType]::SimpleName,
                                            $false
                                        )
                                    }
                                } catch { $catStatus = "Não verificada" }
                            }
                            $packageCache[$infName] = [pscustomobject]@{
                                DriverSignature = [string]$packageInfo.DriverSignature
                                CatalogStatus = $catStatus
                                CatalogSigner = $catSigner
                                PackageFound = $true
                            }
                        } else {
                            $packageCache[$infName] = [pscustomobject]@{
                                DriverSignature = ""; CatalogStatus = ""; CatalogSigner = ""; PackageFound = $false
                            }
                        }
                    } catch {
                        $packageCache[$infName] = [pscustomobject]@{
                            DriverSignature = ""; CatalogStatus = ""; CatalogSigner = ""; PackageFound = $false
                        }
                    }
                }
                $packageInfo = $packageCache[$infName]
                if ($packageInfo.PackageFound) {
                    if ($packageInfo.DriverSignature -eq "Signed") {
                        $packageSignature = "Assinado (Windows/DISM)"
                    } elseif ($packageInfo.DriverSignature -eq "Unsigned") {
                        $packageSignature = "Não assinado (Windows/DISM)"
                    } else {
                        $packageSignature = "Não confirmado (Windows/DISM)"
                    }
                    if ($packageInfo.CatalogStatus) {
                        $packageDetails = "Catálogo: $($packageInfo.CatalogStatus)"
                    } else {
                        $packageDetails = "Catálogo: não localizado ou não avaliado"
                    }
                    if ($packageInfo.CatalogSigner) { $catalogSigner = [string]$packageInfo.CatalogSigner }
                } else {
                    $packageSignature = "Não consultada: pacote indisponível"
                }
            } elseif ($infName) {
                $packageSignature = "Não consultada: INF não publicado (OEM)"
            }

            $pnpMetadata = if ($driver.IsSigned -eq $true) {
                "Assinado"
            } elseif ($driver.IsSigned -eq $false) {
                "Não assinado"
            } else {
                "Não informado"
            }

            if ($packageInfo -and $packageInfo.PackageFound -and $packageInfo.DriverSignature -eq "Signed") {
                $pnpSignature = if ($driver.IsSigned -eq $false) {
                    "Pacote assinado (Windows; divergência no metadado PnP)"
                } else {
                    "Pacote assinado (Windows)"
                }
            } elseif ($packageInfo -and $packageInfo.PackageFound -and $packageInfo.DriverSignature -eq "Unsigned") {
                $pnpSignature = "Pacote não assinado (Windows)"
            } elseif ($driver.IsSigned -eq $true) {
                $pnpSignature = "Assinado (metadado PnP; pacote não confirmado)"
            } elseif ($driver.IsSigned -eq $false) {
                $pnpSignature = "Não confirmado (metadado PnP indica não assinado)"
            } else {
                $pnpSignature = "Não informado pelo Windows"
            }

            $rows.Add([pscustomobject]@{
                Categoria = "Dispositivo (PnP)"
                Nome = if ($driver.FriendlyName) { [string]$driver.FriendlyName } else { [string]$driver.DeviceName }
                Dispositivo = [string]$driver.DeviceName
                Estado = "Não consultado nesta classe"
                Inicialização = ""
                Fabricante = [string]$driver.Manufacturer
                Fornecedor = [string]$driver.DriverProviderName
                Versão = [string]$driver.DriverVersion
                Assinatura = $pnpSignature
                "Metadado PnP" = $pnpMetadata
                "Assinatura do pacote" = $packageSignature
                Signatário = $catalogSigner
                Arquivo = "Não fornecido por Win32_PnPSignedDriver"
                INF = $infName
                Identificador = [string]$driver.DeviceID
                Detalhes = (@("Data do driver: $($driver.DriverDate)", $packageDetails) | Where-Object { $_ -and $_ -notmatch '^Data do driver: 

    return $rows | Sort-Object Categoria, Nome, Identificador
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
        if ($column.Name -match "Caminho|Executável|Comando|Endereço remoto|Serviço|Contexto|Descrição|Dispositivo|Arquivo|Identificador") {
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
$tabDrivers = [System.Windows.Forms.TabPage]::new("Drivers")
@($tabOverview,$tabNetwork,$tabProcesses,$tabUsers,$tabStartup,$tabProtection,$tabServices,$tabDrivers) | ForEach-Object { $_.BackColor = [System.Drawing.Color]::White; $tabs.TabPages.Add($_) }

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
$gridDrivers = New-Grid $tabDrivers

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
function Mask-UserProfilePath {
    param([string]$Value)
    if ([string]::IsNullOrEmpty($Value)) { return $Value }

    $profilePath = [Environment]::GetFolderPath([Environment+SpecialFolder]::UserProfile)
    if ([string]::IsNullOrWhiteSpace($profilePath)) { $profilePath = [string]$env:USERPROFILE }
    if ([string]::IsNullOrWhiteSpace($profilePath)) { return $Value }

    $normalizedProfile = $profilePath.TrimEnd('\','/')
    if (-not $normalizedProfile) { return $Value }

    # Replace only the current user's profile root; keep the useful remainder
    # of the executable path (for example AppData\Local\Vendor\app.exe).
    $pattern = [regex]::Escape($normalizedProfile) + '(?=[\\/]|$)'
    return [regex]::Replace($Value, $pattern, '%USERPROFILE%', [System.Text.RegularExpressions.RegexOptions]::IgnoreCase)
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
                { $_ -eq $tabDrivers } { $gridDrivers; break }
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
                            if ($MaskNetworkAddresses -and $tab -eq $tabNetwork) {
                                if ($header -match '^Endereço (local|remoto)$') {
                                    $value = Mask-NetworkEndpoint -Endpoint $value
                                }
                                $value = Mask-UserProfilePath -Value $value
                            }
                            $value
                        })
                        [void]$builder.AppendLine(($values -join ([string][char]9)))
                    }
                }
            }
        }

        if ($MaskNetworkAddresses -and $tab -eq $tabNetwork) {
            [void]$builder.Insert(0, ("PRIVACIDADE | Endereços IP e caminhos pessoais mascarados para compartilhamento; portas e demais dados foram preservados." + [Environment]::NewLine))
        }
        [System.Windows.Forms.Clipboard]::SetText($builder.ToString())
        $copyMode = if ($MaskNetworkAddresses -and $tab -eq $tabNetwork) { " com censura de IPs e caminhos pessoais" } else { " sem censura adicional" }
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
        Set-GridData $gridDrivers (Get-DriverInventory)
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
        $script:NetworkCopyMenu = [System.Windows.Forms.ContextMenuStrip]::new()
        $maskedItem = $script:NetworkCopyMenu.Items.Add("Copiar com censura (recomendado)")
        $plainItem = $script:NetworkCopyMenu.Items.Add("Copiar sem censura")
        $maskedItem.Add_Click({ Copy-CurrentTab -MaskNetworkAddresses $true })
        $plainItem.Add_Click({ Copy-CurrentTab -MaskNetworkAddresses $false })
        $script:NetworkCopyMenu.Show($copyTab, [System.Drawing.Point]::new(0, $copyTab.Height))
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
 }) -join "; "
            })
        }
    } catch {
        $rows.Add([pscustomobject]@{
            Categoria="Dispositivo (PnP)";Nome="Consulta indisponível";Dispositivo="";Estado="";Inicialização=""
            Fabricante="";Fornecedor="";Versão="";Assinatura="Não avaliada";"Metadado PnP"="";"Assinatura do pacote"="Não avaliada";Signatário="";Arquivo=""
            INF="";Identificador="";Detalhes=$_.Exception.Message
        })
    }

    return $rows | Sort-Object Categoria, Nome, Identificador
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
        if ($column.Name -match "Caminho|Executável|Comando|Endereço remoto|Serviço|Contexto|Descrição|Dispositivo|Arquivo|Identificador") {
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
$tabDrivers = [System.Windows.Forms.TabPage]::new("Drivers")
@($tabOverview,$tabNetwork,$tabProcesses,$tabUsers,$tabStartup,$tabProtection,$tabServices,$tabDrivers) | ForEach-Object { $_.BackColor = [System.Drawing.Color]::White; $tabs.TabPages.Add($_) }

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
$gridDrivers = New-Grid $tabDrivers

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
function Mask-UserProfilePath {
    param([string]$Value)
    if ([string]::IsNullOrEmpty($Value)) { return $Value }

    $profilePath = [Environment]::GetFolderPath([Environment+SpecialFolder]::UserProfile)
    if ([string]::IsNullOrWhiteSpace($profilePath)) { $profilePath = [string]$env:USERPROFILE }
    if ([string]::IsNullOrWhiteSpace($profilePath)) { return $Value }

    $normalizedProfile = $profilePath.TrimEnd('\','/')
    if (-not $normalizedProfile) { return $Value }

    # Replace only the current user's profile root; keep the useful remainder
    # of the executable path (for example AppData\Local\Vendor\app.exe).
    $pattern = [regex]::Escape($normalizedProfile) + '(?=[\\/]|$)'
    return [regex]::Replace($Value, $pattern, '%USERPROFILE%', [System.Text.RegularExpressions.RegexOptions]::IgnoreCase)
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
                { $_ -eq $tabDrivers } { $gridDrivers; break }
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
                            if ($MaskNetworkAddresses -and $tab -eq $tabNetwork) {
                                if ($header -match '^Endereço (local|remoto)$') {
                                    $value = Mask-NetworkEndpoint -Endpoint $value
                                }
                                $value = Mask-UserProfilePath -Value $value
                            }
                            $value
                        })
                        [void]$builder.AppendLine(($values -join ([string][char]9)))
                    }
                }
            }
        }

        if ($MaskNetworkAddresses -and $tab -eq $tabNetwork) {
            [void]$builder.Insert(0, ("PRIVACIDADE | Endereços IP e caminhos pessoais mascarados para compartilhamento; portas e demais dados foram preservados." + [Environment]::NewLine))
        }
        [System.Windows.Forms.Clipboard]::SetText($builder.ToString())
        $copyMode = if ($MaskNetworkAddresses -and $tab -eq $tabNetwork) { " com censura de IPs e caminhos pessoais" } else { " sem censura adicional" }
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
        Set-GridData $gridDrivers (Get-DriverInventory)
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
        $script:NetworkCopyMenu = [System.Windows.Forms.ContextMenuStrip]::new()
        $maskedItem = $script:NetworkCopyMenu.Items.Add("Copiar com censura (recomendado)")
        $plainItem = $script:NetworkCopyMenu.Items.Add("Copiar sem censura")
        $maskedItem.Add_Click({ Copy-CurrentTab -MaskNetworkAddresses $true })
        $plainItem.Add_Click({ Copy-CurrentTab -MaskNetworkAddresses $false })
        $script:NetworkCopyMenu.Show($copyTab, [System.Drawing.Point]::new(0, $copyTab.Height))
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
