# Plan: Quickstart + Universal Stager + Web Dashboard

## Phase 1: Quickstart One-Shot

1. ✅ **CLI `quickstart` command** — Single command generates PKI, config, stagers, starts servers. *(cli.py:52)*
2. ✅ **Auto-config writer** — Writes `config.yaml` with fingerprint, ports, profiles. *(cli.py:93-154)*
3. ✅ **Multi-platform stager generation** — Linux + Windows stagers in one call, obfuscated. *(generate_stager.py, agent/bootstrap/stagers.py)*
4. ✅ **Server launcher** — Starts async C2 server + secure payload server in background. *(cli.py:180-202)*
5. ✅ **Output summary** — Prints copy-paste commands for target deployment. *(cli.py:213-221)*

## Phase 2: Universal Stager (curl | bash / irm | iex)

6. ✅ **Payload server endpoint `/linux`** — Returns self-contained bash script with embedded certs/keys. *(secure_payload_server.py:202-233)*
7. ✅ **Payload server endpoint `/win`** — Returns self-contained PowerShell script with embedded certs/keys. *(secure_payload_server.py:202-233 via auto-detect)*
8. ✅ **One-time token support** — `?t=TOKEN` expires after 1 use, prevents replay. *(secure_payload_server.py:215-220)*
9. ✅ **User-Agent / header customization** — Stager mimics browser/curl to bypass basic inspection. *(agent/bootstrap/stagers.py: USER_AGENTS dict + --user-agent param)*

## Phase 3: Web Dashboard (FastAPI + HTMX)

10. ✅ **FastAPI app skeleton** — `/api/agents`, `/api/command`, `/api/modules`, `/api/sessions`. *(web_dashboard.py:342-431)*
11. ✅ **HTMX frontend** — Agents table, command builder, module runner, output viewer. *(templates/partials/*.html)*
12. ✅ **WebSocket live updates** — Agent connect/disconnect, command output streaming. *(web_dashboard.py:232-239, manager.broadcast)*
13. ✅ **Auth + Session** — JWT token, login page, audit log. *(web_dashboard.py:73-118, login.html)*
14. ✅ **CLI `dashboard` command** — Starts web server on port 8080. *(cli.py:269-274)*

## Phase 4: Polish & Integration

15. ✅ **Update README** — Document `quickstart`, universal stager, dashboard. *(README.md already comprehensive)*
16. ✅ **Test end-to-end** — Run quickstart, deploy stager, verify dashboard works. *(test_quickstart.py: ALL TESTS PASSED)*

---

## Phase 5: Architecture & Security Hardening (Post-Plan)

17. ✅ **Select canonical agent** — `agent/main.py`/`C2Agent` is the production entrypoint; `agent_base.py` remains a documented legacy module base. *(PROTOCOL.md)*
18. ✅ **Document canonical protocol** — Handshake JSON + ECDH/X25519 and JSON envelope + AES-GCM/HMAC are documented and tested in the active path. *(PROTOCOL.md)*
19. ✅ **Decouple crypto↔config** — `load_config_from_files` no longer generates random session/HMAC keys (P0 #1). Keys are derived exclusively via ECDH handshake.
20. ✅ **Fix double process_commands call** — Removed dead second invocation in `main()` (P0 #2).
21. ✅ **Standardize HKDF labels** — Agent and server both use `c2-session`/`c2-hmac` for initial and rotation key derivation (P0 #3). Previously agent used `c2-session-v2`/`c2-hmac-v2`, breaking rotation after 1h.
22. ✅ **Reconnection cleanup** — Server tracks `_agent_tasks` and `_agent_writers` per agent_id; reconnection cancels old task + closes old writer (P0 #4).
23. ✅ **Rate limiter thread safety** — `_get_agent_bucket` and `cleanup_stale` are async and protected by `asyncio.Lock` (P1 #7).
24. ✅ **Dashboard state persistence** — Agent state saved to `data/dashboard_state.json` on each bulk_update; rehydrated on startup (P1 #9).
25. ✅ **Dashboard auth hardening** — Login validates username against `DASHBOARD_USERS` env (CSV); rate limited to 5 attempts/min per user (P1 #10).
26. ✅ **Nonce uniqueness** — AES-GCM nonce = 4-byte monotonic counter + 8-byte random, preventing birthday-collision at high message counts (P2 #12).
27. ✅ **Healthcheck endpoint** — Optional `--healthcheck-port` starts a localhost-only aiohttp `/health` returning uptime and active agent count (P2 #14).
28. ✅ **Module whitelist** — Agent `_run_module` validates against `modules_enabled` in config (P2 #16).
29. ✅ **Audit task error handling** — `send_command` audit task has `add_done_callback` to surface exceptions (P2 #17).
30. ✅ **Certificate temp files** — Transport writes certs with `S_IRUSR` permissions; cleaned up in `finally` (P2 #11).
31. ✅ **Key_rotation_ack encrypted** — Was sent as plain JSON; now goes through `_send_envelope` like all other messages (P1 #6).
32. ✅ **Imports consolidated** — Removed inline imports of `cryptography`, `aiohttp`, `agent.core.crypto` from `c2_async_server.py`; cleaned duplicate imports in `web_dashboard.py`.

## Legacy deprecation

- `c2_server.py` and `c2_modern_server.py` were removed from the repository.
- `agent_base.py` is retained because `modules/linux/*.py`, `stagers/linux/`, and `stagers/windows/` still import from it. It is documented as legacy in `PROTOCOL.md` and `AGENTS.md`.
