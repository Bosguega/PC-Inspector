# PC Inspector

Ferramenta local para visualizar informações básicas de diagnóstico e segurança do Windows.

## Estado atual

**Primeira versão experimental.** O aplicativo apresenta uma interface gráfica em Windows Forms e reúne consultas locais em abas:

- **Visão geral:** identificação do computador e indicadores básicos para investigação.
- **Rede:** conexões TCP e endpoints UDP, endereços, portas, estados em português, classificação do tipo de endereço e identificação de processo, serviço, caminho e assinatura quando disponíveis. Para listeners do HTTP.sys, tenta identificar a URL e o serviço que registrou a porta.
- **Processos:** processos ativos, PID, memória, contexto básico, caminho do executável e estado da assinatura digital.
- **Usuários:** contas locais e membros do grupo de administradores (quando a consulta é permitida).
- **Inicialização:** programas configurados para iniciar com o Windows e tarefas agendadas, com estado, gatilho, usuário, fabricante, assinatura digital, executável e contexto quando essas informações estão disponíveis.
- **Proteção:** estado consultável do Microsoft Defender, firewall e registros de detecção.
- **Serviços:** serviços e drivers registrados no Windows, com estado, tipo de inicialização, usuário, PID, fabricante, assinatura digital, executável e contexto quando essas informações estão disponíveis.

O botão **Executar como admin** permite abrir uma segunda janela com privilégios elevados, caso você autorize a solicitação do Windows. Isso pode liberar a consulta de alguns caminhos e detalhes protegidos; não é obrigatório e não altera configurações. O botão **Copiar aba** copia para a área de transferência o conteúdo da aba selecionada. Na aba Rede, oferece duas opções: **Copiar com censura (recomendado)**, que mascara parcialmente IPs privados e externos sem ocultar portas, processos ou serviços, e **Copiar sem censura**, que preserva os endereços originais. A censura afeta somente o texto copiado; a tabela continua exibindo os dados completos. Nas demais abas, a cópia mantém o comportamento anterior.

## Requisitos

- Windows 10 ou Windows 11.
- Windows PowerShell 5.1 ou PowerShell 7.
- Alguns detalhes podem exigir execução como administrador. O aplicativo não solicita elevação automaticamente.

## Como executar

Abra o PowerShell na pasta do projeto e execute:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -STA -File .\PC-Inspector.ps1
```

Se estiver usando PowerShell 7:

```powershell
pwsh.exe -NoProfile -ExecutionPolicy Bypass -STA -File .\PC-Inspector.ps1
```

A opção `-ExecutionPolicy Bypass` vale somente para essa execução; não altera a política permanente do computador.

## Segurança e privacidade

- O programa foi concebido para **somente leitura**: não encerra processos, não remove arquivos, não altera contas, serviços, firewall ou configurações.
- As consultas são executadas localmente usando recursos do Windows.
- Não envia inventário, nomes de processos ou arquivos para serviços externos.
- Não instala serviço, agente residente ou tarefa em segundo plano.
- Não substitui antivírus nem uma análise especializada.

## Como interpretar os resultados

Um executável sem assinatura digital, uma conexão de rede ou uma tarefa agendada não significa, por si só, que exista malware. Programas legítimos podem não ter assinatura, e muitos processos do Windows mantêm conexões ou tarefas agendadas. Use o caminho do arquivo, o editor, a origem da instalação e o contexto para investigar.

A classificação exibida é apenas orientativa. A ausência de alertas não garante que o computador esteja livre de ameaças.

## Como a visão geral interpreta os resultados

A visão geral usa três rótulos simples:

- **NORMAL:** a verificação consultada apresentou o estado esperado.
- **ATENÇÃO:** há uma característica que vale conferir, mas que também aparece em programas legítimos.
- **INVESTIGAR:** uma configuração de proteção consultada parece desativada e merece confirmação no próprio Windows.

Itens marcados como **INFORMAÇÃO** indicam que a consulta não estava disponível ou que o Defender está inativo enquanto outro antivírus aparece registrado no Centro de Segurança do Windows. O registro de outro produto é uma indicação útil, mas não comprova sozinho que sua proteção esteja ativa; confirme isso no próprio antivírus.

Nesta versão, a triagem automática considera somente o estado consultável do Defender, o registro de antivírus de terceiros, os perfis do Firewall e dois indicadores simples de processos (ausência de assinatura digital e execução a partir de Temp/Downloads). Processos cujo caminho não pôde ser consultado são apresentados como informação separada e não são contados como arquivos sem assinatura. A coluna Contexto identifica alguns componentes conhecidos do Windows pelo nome ou localização, mas isso não autentica o executável nem substitui a verificação de assinatura. A ausência de assinatura ou a localização em uma dessas pastas não prova comportamento malicioso.

A visão geral não faz uma avaliação profunda de conexões, tarefas agendadas ou de cada processo. Ela ajuda a apontar onde olhar, não decide se um arquivo é seguro e não executa ações corretivas.

Na aba Inicialização, o Inspector tenta resolver o executável de cada entrada, inclusive lendo o destino de atalhos `.lnk` sem executá-los. Quando o arquivo está acessível, consulta seus metadados e assinatura digital localmente. Nas tarefas agendadas, apresenta o estado, o usuário configurado, os gatilhos e as ações encontradas. O estado **Habilitada/pronta** significa que a tarefa está habilitada e aguardando seu gatilho; não significa que esteja executando naquele momento. A indicação de fabricante pode vir dos metadados do arquivo ou do certificado de assinatura.

Na aba **Serviços**, o Inspector consulta o cadastro de serviços do Windows sem iniciá-los, interrompê-los ou alterar suas configurações. A inicialização automática atrasada é identificada quando o Windows disponibiliza essa informação. Serviços hospedados por `svchost.exe` são identificados como processos compartilhados do Windows; drivers e serviços de sistema também podem aparecer na lista. Um serviço parado, manual ou desativado não é, por si só, um sinal de ameaça: muitos componentes são iniciados somente quando necessários. A assinatura válida ajuda a identificar o editor do arquivo, mas não é uma garantia absoluta de segurança.

Entradas sem executável identificável, sem assinatura ou com caminho não resolvido não são consideradas maliciosas automaticamente. Algumas tarefas do Windows usam ações internas e não possuem um executável direto para avaliar. O contexto **Aplicativo conhecido: Ollama** é apenas uma identificação informativa: o programa pode continuar instalado e ser iniciado manualmente. O PC Inspector não desativa nem modifica programas de inicialização ou tarefas.

## Limitações conhecidas desta versão

- A consulta de algumas informações depende dos módulos e permissões disponíveis no Windows. Executar como administrador pode ampliar o acesso, mas o Windows ainda protege determinados processos.
- O inventário de processos verifica assinaturas durante a coleta e pode levar alguns segundos.
- Ainda não há exportação de relatório, histórico de execuções ou consulta ao VirusTotal.
- A interface e as regras de interpretação ainda precisam de testes em diferentes versões e idiomas do Windows.
