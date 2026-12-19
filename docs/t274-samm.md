# T274 — preuve SAMM du correctif V-06

| Exigence | Menace STRIDE | Mise en œuvre | Vérification |
|---|---|---|---|
| [#274](https://github.com/Cezar277/heimdall/issues/274) — borner le coût du masquage de `define(...)` | Déni de service par le contenu analysé par MCP, `review` ou `cold_start` | [`heimdall/mcp/masking.py:675`](https://github.com/Cezar277/heimdall/blob/fc0fa522aa086c610baa6b0aa52cce3a73c6bc3a/heimdall/mcp/masking.py#L675) — parcours linéaire et masquage de la ligne entière avant troncature | [Syntaxes et échappements](https://github.com/Cezar277/heimdall/blob/fc0fa522aa086c610baa6b0aa52cce3a73c6bc3a/tests/test_mcp_masking.py#L220) et [budget de 0,2 s sur 64 Kio](https://github.com/Cezar277/heimdall/blob/fc0fa522aa086c610baa6b0aa52cce3a73c6bc3a/tests/test_mcp_hardening.py#L276) |
