# PC Inspector

Ferramenta local de diagnóstico e inspeção do Windows, com interface gráfica em Windows Forms. Reúne informações de processos, rede, contas, inicialização, proteção, serviços e drivers em um único lugar.

## Estado atual

**Versão funcional em consolidação.** O aplicativo possui oito abas e foi validado manualmente em Windows, incluindo a atualização das consultas, cópia dos dados e execução com privilégios elevados. Ainda não possui uma suíte abrangente de testes automatizados nem deve ser tratado como ferramenta forense ou antivírus.

### Abas

- **Visão geral:** identificação do computador e triagem básica de indicadores relacionados ao Defender, firewall e processos.
- **Rede:** conexões TCP, endpoints UDP e listeners HTTP.sys; apresenta endereços, portas, estados, processo, serviço, caminho e assinatura quando disponíveis.
- **Processos:** processos ativos, PID, uso de memória, contexto, caminho do executável e estado da assinatura digital.
- **Usuários:** contas locais e membros do grupo de administradores, quando a consulta é permitida.
- **Inicialização:** programas configurados para iniciar com o Windows e tarefas agendadas, incluindo estado, gatilhos, usuário, ações, fabricante, assinatura e contexto quando disponíveis.
- **Proteção:** informações consultáveis do Microsoft Defender, proteção em tempo real, assinaturas, firewall e registros de detecção.
- **Serviços:** serviços registrados no Windows, com estado, tipo de inicialização, usuário, PID, fabricante, arquivo avaliado e assinatura. Para serviços hospedados por `svchost.exe`, procura avaliar a DLL do serviço separadamente do executável hospedeiro, quando ela pode ser identificada.
- **Drivers:** inventário de drivers de sistema/kernel e de dispositivos Plug and Play (PnP). Para drivers de sistema/kernel, consulta a assinatura do arquivo indicado pelo Windows. Para dispositivos PnP, apresenta separadamente o metadado de assinatura informado pelo Windows e a classificação do pacote obtida pelo DISM; quando possível, também verifica a assinatura do catálogo.

### Ações da interface

- **Atualizar tudo:** executa novamente as consultas das abas.
- **Copiar aba:** copia os dados da aba selecionada para a área de transferência.
- **Executar como admin:** abre uma segunda instância com privilégios elevados, somente se o usuário autorizar a solicitação do Windows. A elevação pode liberar informações protegidas, mas não é obrigatória.

Na aba Rede, a cópia oferece dois modos:

- **Com censura:** mascara parcialmente endereços IPv4 e IPv6 e substitui a raiz do caminho do perfil do usuário por `%USERPROFILE%`. Portas e o restante útil dos caminhos são preservados.
- **Sem censura:** mantém os endereços e caminhos originais.

A censura afeta somente o texto copiado; os dados completos continuam visíveis na tabela. Nas demais abas, a cópia não aplica essa censura de rede.

## Requisitos

- Windows 10 ou Windows 11.
- Windows PowerShell 5.1 ou PowerShell 7.
- Alguns detalhes podem exigir execução como administrador.

## Como executar

Abra o PowerShell na pasta do projeto e execute:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -STA -File .\PC-Inspector.ps1
```

Se estiver usando PowerShell 7:

```powershell
pwsh.exe -NoProfile -ExecutionPolicy Bypass -STA -File .\PC-Inspector.ps1
```

A opção `-ExecutionPolicy Bypass` vale somente para essa execução; não altera a política permanente do computador. O parâmetro `-STA` é utilizado pela interface Windows Forms e pelos recursos de área de transferência.

## Segurança e privacidade

- O PC Inspector foi concebido para **somente leitura**: não encerra processos, não remove arquivos, não altera contas, serviços, firewall ou configurações do Windows.
- As consultas são executadas localmente usando recursos do próprio Windows.
- O aplicativo não envia inventário, nomes de processos ou arquivos para serviços externos.
- Não instala serviço, agente residente ou tarefa em segundo plano.
- A execução como administrador amplia o acesso a algumas consultas, mas não muda o caráter somente leitura do aplicativo.

## Como interpretar os resultados

Os resultados são indicadores para orientar uma investigação, não vereditos de segurança.

- Um executável sem assinatura digital não é necessariamente malicioso.
- Um serviço parado, manual ou desativado não é, por si só, suspeito.
- Uma conexão de rede, tarefa agendada ou driver instalado não indica ameaça automaticamente.
- Caminho inacessível, consulta indisponível ou informação não fornecida pelo Windows devem ser tratados como ausência de dados, não como prova de malware.
- Uma assinatura válida identifica a cadeia de assinatura reconhecida pelo Windows, mas não garante que o arquivo seja inofensivo.

### Assinaturas de drivers

A aba Drivers distingue fontes diferentes de informação:

- **Sistema/kernel:** a assinatura é consultada diretamente no arquivo do driver, quando o caminho está disponível.
- **Dispositivo (PnP):** o campo de metadado reflete o valor informado por `Win32_PnPSignedDriver`; ele não é, isoladamente, uma verificação direta do arquivo `.sys`.
- **Assinatura do pacote:** a classificação do pacote instalado é consultada pelo DISM. Quando há catálogo disponível, o aplicativo também tenta verificar sua assinatura.

Essas informações podem divergir porque representam verificações diferentes. Uma divergência deve ser investigada considerando o pacote, o catálogo, o arquivo e o contexto; não deve ser interpretada automaticamente como adulteração. A classe WMI PnP também não fornece necessariamente o caminho do arquivo do driver.

### Visão geral

A visão geral usa três rótulos principais:

- **NORMAL:** a verificação consultada apresentou o estado esperado.
- **ATENÇÃO:** há uma característica que vale conferir, mas que também aparece em programas legítimos.
- **INVESTIGAR:** uma configuração de proteção consultada parece desativada e merece confirmação no próprio Windows.
- **INFORMAÇÃO:** a consulta não estava disponível ou há contexto adicional que impede uma conclusão simples.

A triagem automática é deliberadamente limitada. Considera o estado consultável do Defender, o registro de antivírus de terceiros, os perfis do Firewall e indicadores simples de processos, como ausência de assinatura ou execução em Temp/Downloads. Ela não avalia profundamente cada conexão, tarefa agendada ou processo.

### Inicialização e serviços

Na aba Inicialização, o Inspector tenta resolver o executável de cada entrada, inclusive lendo o destino de atalhos `.lnk` sem executá-los. Algumas tarefas do Windows usam ações internas ou manipuladores COM e não possuem um executável direto para avaliar. O estado de uma tarefa habilitada indica que ela está apta a aguardar seu gatilho; não significa que esteja executando naquele momento.

Na aba Serviços, o Inspector consulta o cadastro do Windows sem iniciar, interromper ou reconfigurar serviços. Serviços hospedados por `svchost.exe` podem compartilhar o mesmo processo, mas a avaliação da DLL do serviço é apresentada separadamente quando o Windows permite identificá-la. Um serviço parado ou configurado para início manual pode ser perfeitamente legítimo.

## Limitações conhecidas

- A disponibilidade e a precisão de algumas informações dependem da versão, edição, idioma e permissões do Windows.
- O Windows protege determinados processos e arquivos mesmo em uma sessão elevada.
- A avaliação de assinaturas e catálogos durante a coleta pode levar alguns segundos.
- Alguns registros PnP podem não trazer nome amigável, versão, INF ou outras propriedades; o aplicativo apresenta os dados disponíveis sem presumir valores ausentes.
- A coleta é executada de forma sequencial; em computadores com muitos processos, serviços ou drivers, a atualização pode levar algum tempo.
- Ainda não há exportação de relatório estruturado, histórico de execuções ou integração com serviços externos de reputação, como VirusTotal.
- A validação atual é manual e não substitui testes sistemáticos em diferentes versões, edições e idiomas do Windows.

## Escopo

O PC Inspector é um painel local de consulta e triagem. Não substitui o Microsoft Defender, outro antivírus, ferramentas especializadas de resposta a incidentes ou uma análise forense. A ausência de alertas não garante que o computador esteja livre de ameaças.

## Testes automatizados

O projeto inclui testes simples das funções centrais de classificação de processos, identificação de faixas de endereços IP e censura de endpoints. Os testes não dependem do Pester nem instalam módulos adicionais.

Na pasta raiz do projeto, execute:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\tests\PC-Inspector.Tests.ps1
```

Também é possível executar com PowerShell 7:

```powershell
pwsh.exe -NoProfile -ExecutionPolicy Bypass -File .\tests\PC-Inspector.Tests.ps1
```

O teste analisa a sintaxe do script principal e carrega somente as funções isoladas necessárias. Não abre a interface, não consulta inventários do Windows e não altera configurações ou arquivos do sistema. Um código de saída diferente de zero indica que houve falha em pelo menos um teste.
