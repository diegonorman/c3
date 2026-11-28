# Instruções para manutenção da PKI/TLS

## Regra obrigatória

Este projeto usa mTLS com verificação rigorosa (`CERT_REQUIRED`) e TLS 1.3. Nunca corrija falhas de certificado desativando a verificação TLS, ignorando o fingerprint ou usando `CERT_NONE`.

## Geração de certificados

- A CA deve conter `BasicConstraints(ca=True)`, `KeyUsage(key_cert_sign=True, crl_sign=True)` e `SubjectKeyIdentifier`.
- Todo certificado assinado pela CA (servidor e agente) deve conter `AuthorityKeyIdentifier.from_issuer_public_key(ca_cert.public_key())` e `SubjectKeyIdentifier.from_public_key(...)`.
- O certificado do servidor deve usar `IPAddress` no SAN quando o endpoint for um IP; `DNSName` é somente para nomes DNS. O SAN precisa corresponder ao `server_hostname` usado pelo agente.
- `setup_pki.py` e `crypto.py` mantêm implementações de geração de certificados e devem permanecer consistentes.

## Distribuição e fingerprint

Depois de regenerar a PKI, distribuir a mesma `ca.pem` ao servidor e aos agentes. O `server.pem`, `server.key` e `server_fingerprint.txt` precisam ser do mesmo conjunto. Recalcular o fingerprint sempre a partir do certificado instalado no servidor:

```bash
openssl x509 -in certs/server.pem -outform DER | sha256sum
```

O fingerprint passado ao agente deve ser exatamente esse SHA-256, sem `sha256:` e sem espaços. Não misturar certificados de execuções diferentes de `setup_pki.py`.

## Diagnóstico obrigatório

Ao aparecer `CERTIFICATE_VERIFY_FAILED`:

1. Inspecionar CA, servidor e agente com `openssl x509 -text`.
2. Confirmar SKI na CA e AKI/SKI nos certificados assinados.
3. Confirmar cadeia com `openssl verify -CAfile ca.pem server.pem` e `agent.pem`.
4. Confirmar SAN/hostname e datas de validade.
5. Confirmar que o fingerprint local corresponde ao certificado realmente servido pelo endpoint.

O erro `Missing Authority Key Identifier` indica certificado malformado/incompatível com a validação moderna do OpenSSL; a solução é regenerar a cadeia com as extensões acima, não relaxar a validação.

## Arquitetura canônica

Produção usa exclusivamente `agent/main.py` → `c2_async_server.py` → `web_dashboard.py`, com `secure_payload_server.py` apenas para entrega. Não iniciar `c2_server.py`, `c2_modern_server.py` ou um agente baseado em `agent_base.py` nos serviços oficiais. O protocolo vigente está em `PROTOCOL.md`.

O texto antigo que descreve o agente como `msgpack + zlib` está incorreto para o caminho ativo: o transporte protegido usa handshake JSON e envelope JSON com AES-GCM/HMAC. Não introduzir uma segunda serialização sem atualizar servidor, agente, testes e `PROTOCOL.md` juntos.

O loop principal do agente deve diferenciar timeout de socket fechado. Timeout apenas aguarda; socket fechado deve fechar o transporte, reconectar, repetir o handshake ECDH e só então voltar a enviar heartbeats. Nunca deixar um agente preso em loop infinito de `no data from transport` sem reconexão.

## Regra obrigatória do dashboard de agentes

O caminho de registro e exibição do agente é obrigatório e deve ser validado antes de alterar o dashboard:

`agent/main.py` → `c2_async_server.py` → `POST /internal/agent/bulk_update` → `web_dashboard.py` → `GET /api/agents`/WebSocket → `templates/dashboard.html`.

- Nunca considerar `GET /api/agents == []` como comportamento normal quando o C2 tem agente conectado.
- `DASHBOARD_INTERNAL_TOKEN`, quando configurado, deve ser exatamente o mesmo no `c2-server` e no `c2-dashboard`. Em instalação local sem token, callbacks só podem ser aceitos via loopback; não remover autenticação para corrigir sincronização.
- `web_dashboard.py` deve sempre definir `decorate_agent()` antes de `_load_agents_state()` e retornar `display_name`, `agent_id` numérico, `status`, `platform`, `hostname`, `username`, `ip` e `last_seen`.
- Callbacks podem receber chaves JSON como strings. Normalizar `agent_id` para `int` antes de gravar no dicionário; caso contrário, `/api/agents/{agent_id}` e comandos não encontram o agente.
- O callback de sincronização deve remover segredos (`session_key`, `hmac_key`, `_crypto`) antes do JSON. Nunca corrigir isso enviando chaves criptográficas ao dashboard.
- Qualquer alteração nesse fluxo deve manter um teste que injeta um agente via `bulk_update`, verifica `display_name`/`agent_id`/`status` e confirma que o heartbeat mantém o agente ativo.
- Depois de alterar serviço, reiniciar `c2-dashboard` e `c2-server` juntos; código alterado no disco não muda processos já rodando.

## Handshake ECDH

`ECDHKeyExchange.derive_shared_key()` deve retornar o segredo ECDH bruto. O handshake aplica HKDF uma vez para `c2-session` e uma vez para `c2-hmac`, exatamente como o servidor. Não aplicar HKDF novamente dentro de `derive_shared_key()`, pois isso faz o TLS conectar e o primeiro envelope AES-GCM falhar.

## Regras para qualquer alteração

Antes de editar:

- Ler este arquivo, `PROTOCOL.md` e os arquivos diretamente envolvidos.
- Mapear o fluxo completo da funcionalidade antes de escolher a correção.
- Verificar o estado atual e preservar alterações existentes.

Escopo e compatibilidade:

- Corrigir somente a causa comprovada; não reescrever módulos inteiros por conveniência.
- Não alterar API, protocolo, TLS, autenticação ou formato de dados sem autorização explícita.
- Não criar uma segunda implementação paralela para o caminho canônico.
- Manter compatibilidade entre agente, servidor, dashboard, testes e `PROTOCOL.md`.

Segurança:

- Nunca usar `CERT_NONE`, ignorar fingerprint ou remover autenticação para fazer um teste passar.
- Nunca imprimir, persistir ou enviar chaves, tokens, senhas ou payloads secretos.
- Nunca executar comandos destrutivos sem confirmação e sem identificar precisamente o alvo.

Validação obrigatória:

- Executar `python3 -m py_compile` nos arquivos Python alterados.
- Adicionar ou atualizar um teste de regressão para todo bug corrigido.
- Validar sucesso, estado vazio, erro HTTP, timeout e reconexão quando forem relevantes ao fluxo.
- Testar o caminho completo produtor → servidor → API → interface quando a alteração envolver dados exibidos.
- Informar exatamente quais testes passaram e quais falharam; não esconder falhas preexistentes.

Critérios de conclusão:

- O teste de regressão deve reproduzir o bug e passar depois da correção.
- O caminho normal existente deve continuar passando.
- O diff deve ser limitado ao problema solicitado.
- A causa raiz deve ser explicada em uma frase.
- Não afirmar que algo foi implantado se apenas foi alterado localmente.
- Lembrar que processos/serviços precisam ser reiniciados após alteração de código.

Se houver mais de uma causa possível, não fazer tentativas aleatórias. Primeiro
adicionar diagnóstico ou um teste que diferencie as hipóteses; depois corrigir a
causa comprovada.
