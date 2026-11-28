# Protocolo oficial

Este documento define o único caminho suportado em produção. Os arquivos legados continuam no repositório por compatibilidade, mas não devem ser iniciados pelos serviços ou pelo instalador.

## Componentes canônicos

```text
agent/main.py (C2Agent)
        │ TLS 1.3 + mTLS + certificate pinning
        │ JSON handshake + ECDH/X25519
        │ JSON envelope + AES-256-GCM + HMAC-SHA256
        ▼
c2_async_server.py
        │ HTTP interno em 127.0.0.1:8080
        │ /internal/agent/bulk_update e /internal/agent/result
        ▼
web_dashboard.py (FastAPI/JWT/WebSocket)
```

O `secure_payload_server.py` somente entrega o binário/stager pela porta 8000; ele não participa do protocolo mTLS.

## Handshake

1. O agente abre TLS 1.3, valida a CA, o SAN/hostname e o fingerprint SHA-256, e apresenta seu certificado de cliente.
2. O agente envia uma linha JSON `type=handshake` com `agent_id` e chave pública X25519.
3. O servidor responde uma linha JSON `type=handshake_ack` com sua chave pública X25519.
4. Ambos derivam o segredo ECDH bruto e aplicam HKDF exatamente uma vez para `c2-session` e uma vez para `c2-hmac`.
5. O servidor envia um envelope `welcome`; somente depois disso começam heartbeats, comandos e resultados.

## Envelope protegido

O envelope é JSON delimitado por newline. O plaintext é JSON; o payload não usa msgpack/zlib no caminho canônico.

```json
{
  "v": 2,
  "aid": 1,
  "ts": 0,
  "seq": 1,
  "nonce": "hex",
  "ct": "hex",
  "tag": "hex",
  "hmac": "hex"
}
```

`ct` e `tag` são AES-256-GCM. O HMAC-SHA256 cobre o plaintext original concatenado com `seq`. Sequências repetidas são rejeitadas.

## Dashboard

O servidor publica snapshots em `POST /internal/agent/bulk_update`. O dashboard mantém uma cópia em memória, protegida por JWT. A tela carrega a lista inicial por `/api/agents` e usa WebSocket para atualizações posteriores.

Comandos do dashboard não usam uma fila em memória do processo web. Eles são gravados em `data/command_bus.sqlite3` (ou no caminho definido por `COMMAND_BUS_DB`); o `c2_async_server` reivindica a próxima mensagem para o agente conectado e grava o resultado na mesma fila. Isso permite reinício dos serviços sem perder a arquitetura de despacho.

## Legado não suportado em produção

- `agent_base.py`: base de módulos (usada pelos módulos Linux/Windows); não é o entrypoint do agente.

Qualquer alteração no handshake, envelope, derivação de chaves ou campos JSON deve atualizar este documento e incluir teste de contrato agente-servidor.