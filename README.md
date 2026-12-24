# PC Inspector

Ferramenta local para visualizar informações básicas de diagnóstico e segurança do Windows.

## Estado atual

**Primeira versão experimental.** O aplicativo apresenta uma interface gráfica em Windows Forms e reúne consultas locais em abas:

- **Visão geral:** identificação do computador e indicadores básicos para investigação.
- **Rede:** conexões TCP, endereços, portas, estado e processo associado.
- **Processos:** processos ativos, PID, memória, caminho do executável e estado da assinatura digital.
- **Usuários:** contas locais e membros do grupo de administradores (quando a consulta é permitida).
- **Inicialização:** comandos de inicialização e tarefas agendadas.
- **Proteção:** estado consultável do Microsoft Defender, firewall e registros de detecção.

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

## Limitações conhecidas desta versão

- A consulta de algumas informações depende dos módulos e permissões disponíveis no Windows.
- O inventário de processos verifica assinaturas durante a coleta e pode levar alguns segundos.
- Ainda não há exportação de relatório, histórico de execuções ou consulta ao VirusTotal.
- A interface e as regras de interpretação ainda precisam de testes em diferentes versões e idiomas do Windows.
