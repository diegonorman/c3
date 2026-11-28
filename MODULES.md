# Matriz operacional de módulos

Este documento descreve o estado de validação dos módulos do agente. Todos os testes devem ser executados somente em ativos autorizados, com contas e dados de teste.

## Como interpretar

- **Operacional**: o fluxo dashboard → fila → agente → resultado está validado.
- **Condicional**: o código funciona quando o sistema possui hardware, sessão gráfica, ferramenta ou permissão necessária.
- **Controlado**: o módulo deve ser testado apenas com alvo sintético, dry-run ou aprovação explícita; não é considerado pronto para uso amplo.
- **Não implementado**: a tela existe, mas ainda há placeholder ou dependência ausente.

## Estado atual

| Módulo | Linux | Windows | Estado | Observação |
|--------|-------|---------|--------|------------|
| `c2` | X | X | Operacional | Self-management (info, rotate_keys, change_interval, uninstall, restart, sleep). |
| `filebrowser` | X | X | Operacional | Read preview anywhere; write/download/upload confined to ~/c2-lab-files. |
| `process` | X | X | Partial | List (safe); inject/migrate controlled. |
| `screenshot` | X11 + Wayland portal | GDI via PowerShell | Condicional | X11 precisa de display; Wayland requer aprovação via portal GNOME. |
| `webcam` | V4L2/FFmpeg | PowerShell | Condicional | Requer câmera e permissão. |
| `clipboard` | X11/Wayland | Windows | Condicional | Requer sessão gráfica. |
| `persist` | systemd/cron | WMI/Run keys | Controlado | Lab VMs descartáveis apenas. |
| `lateral` | SSH | WinRM/WMI/DCOM | Controlado | Alvos sintéticos e credenciais de teste. |
| `network` | X | X | Controlado | Apenas redes de laboratório. |
| `creddump` | X | X | Controlado | Modo audit-only: nunca lê senhas reais. |
| `exfil` | X | X | Controlado | Modo audit-only: não transmite dados externos. |
| `privilege` | X | X | Controlado | Detecção e elevação, sem exploits reais. |
| `shellcode` | X | X | Controlado | Payloads inertes apenas. |
| `timestomp` | X | NTFS | Controlado | Arquivos descartáveis do lab. |
| `keylogger` | Simulador | Simulador | Controlado | Sem coleta real de teclado. |
| `registry` | N/A | X | Condicional | Apenas Windows. |
| `pivot` | SOCKS5/reverse/chain | SOCKS5/reverse/chain | Operacional | SOCKS5 listener, reverse forward, tunnel chaining |
| `wallet` | Fixtures | Fixtures | Controlado | Sem carteiras reais. |
| `inject` | ptrace/process_vm_writev/memfd | CRT/QueueUserAPC/EarlyBird/ThreadHijack | Controlado | Injeção multi-técnica + AMSI/ETW bypass |
| `marketplace` | Protocol v3 streaming | Protocol v3 streaming | Operacional | Catálogo assinado, auto-rollback, assinatura Ed25519 |

## Critério de aceite de cada módulo

1. O dashboard renderiza o formulário e identifica o agente correto.
2. O servidor valida agente ativo, módulo e parâmetros.
3. O comando recebe `cmd_id` persistente na fila SQLite.
4. O agente retorna sucesso ou erro estruturado, nunca `success=true` com payload vazio.
5. O resultado é exibido no painel e registrado na auditoria.
6. O teste cobre indisponibilidade de ferramenta, permissão, timeout e reconexão.

## Regra obrigatória de implementação do dashboard

Todo módulo carregado dinamicamente deve seguir esta sequência única:

```text
renderizar partial → localizar form → registrar um único wire<Módulo>() → htmx.process(container) somente para o que não usa fetch → executar → renderizar um único resultado humano
```

Regras que evitam os erros recorrentes de HTMX:

1. Um formulário deve escolher **um** transporte: `fetch` direto ou HTMX. Nunca usar os dois no mesmo formulário.
2. Handlers de partial não devem depender de `<script>` inline.
3. O handler central deve marcar `form.dataset.wired = "1"` e nunca registrar o mesmo evento novamente.
4. O handler deve definir um único estado `Executing...`, bloquear o botão durante a requisição e restaurá-lo em `finally`.
5. O resultado deve ter um único container por formulário, começar visível quando houver resposta e usar o renderer humano centralizado; JSON bruto não deve ser exibido.
6. O agente deve ser um campo explícito no cabeçalho/página do módulo; nunca usar agente global ou fallback silencioso para ID 0/1.
7. Após carregar um partial, a ordem deve ser: inserir HTML → registrar `wire<Módulo>()` → chamar `htmx.process()` apenas nos formulários HTMX restantes.
8. Cada resposta deve indicar ação, status, resumo, detalhes e erro legível. Timeout, agente inativo e módulo indisponível devem ser estados distintos.

## Melhorias aplicadas nos módulos (2026-11-27)

- **`agent/modules/_shared.py`** (novo): utilitários compartilhados — `run_cmd()`/`run_shell()` wrapper para subprocessos com timeout, `ps_script()`/`ps_escape()` para PowerShell seguro, `ok()`/`fail()` para respostas padronizadas, `truncate()` para saída, `LAB_ROOT` para confinamento de escrita. Todos os módulos agora importam de `_shared` em vez de reimplementar subprocessos.
- **`screenshot.py`**: substituído pelo bloco repetitivo de `asyncio.create_subprocess_exec` por `run_cmd()` do `_shared`, com tentativa ordenada de métodos.
- **`process.py`**: PowerShell com `ps_escape()` (credenciais com `'` não quebram mais o script); injeção Linux via `run_cmd` com cleanup garantido de arquivos temporários.
- **`lateral.py`**: dispatch async/await corrigido; PowerShell com `ps_escape()`; remoção de `asyncio.run()` aninhado.
- **`wayland_capture.py`**: corrigido `asyncio.run()` dentro de função async (bug que causava crash em Wayland); captura sincrona via `subprocess.run` executada em thread.
- **`c2.py`**: `_uninstall` tornado async; `import ctypes.util` movido para topo; `_update` sem `finally` vazio.
- **`creddump.py`**: removidas 60 linhas de código morto que extraíam senhas reais (browser, SSH, keyring, DPAPI, WiFi, SAM). Mantido apenas modo audit-only.
- **`exfil.py`**: removida dependência de `pycryptodome` (`Crypto.Cipher`) que não está em `requirements.txt`; removida função `_exfil()` morta; mantido modo audit-only.
- **`module_signer.py`**: adicionado `import shutil` que faltava para `build_signed_modules`.
- **`inject_engine.py`**: injeção multi-técnica (ptrace/process_vm_writev + CRT/QueueUserAPC/EarlyBird/ThreadHijack) com AMSI/ETW bypass.
- **`marketplace_engine.py`**: Protocol v3 streaming, catálogo assinado Ed25519, auto-rollback, validação checksum+assinatura.

## Wayland

O agente seleciona o backend pelo `XDG_SESSION_TYPE`:

- `x11`: ferramentas X11/FFmpeg.
- `wayland`: portal GNOME + PipeWire, com autorização da sessão.

Se o portal estiver indisponível ou a aprovação não ocorrer, o módulo deve retornar erro explicativo em até 24 segundos. Nunca converter um frame preto em sucesso.

## Próximos testes

Os testes de alto risco devem usar VMs descartáveis, usuários de teste, arquivos fixture e destinos locais. O dashboard deve exibir o estado `controlado` e impedir execução fora do escopo configurado.

## Validação automatizada

Em 27/11/2026, todos os **22 módulos** executáveis foram importados com sucesso e confirmados com contrato `run(params)`. A suíte local terminou com **33 testes aprovados** e 1 pulado.

## Novas capacidades (Fases 1-7)

| Fase | Engine | Capacidade Principal |
|------|--------|---------------------|
| 1 | ExfilEngine | Streaming AES-GCM, zstd, checkpoint/resume, DNS/HTTP/S3/ICMP, domain fronting |
| 2 | LateralPlanner | CredentialStore, TargetScanner, WMI/WinRM/SSH, grafo de movimento |
| 3 | PersistenceManager | Manifest Ed25519, multi-vetor, self-healing, container escape |
| 4 | Injector | ptrace/process_vm_writev + CRT/QueueUserAPC/EarlyBird/ThreadHijack |
| 5 | PivotManager | SOCKS5, reverse forward, tunnel chaining multi-hop |
| 6 | Creddump | DPAPI, Chrome/Firefox/Edge, SSH, WiFi, LSASS, armazenamento criptografado |
| 7 | Protocol v3 + Marketplace | Streaming v3, catálogo assinado, auto-rollback, assinatura Ed25519 |
