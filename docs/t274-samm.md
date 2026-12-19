# T274 — preuve SAMM du correctif V-06

| Exigence | Menace STRIDE | Mise en œuvre | Vérification |
|---|---|---|---|
| [#274](https://github.com/Cezar277/heimdall/issues/274) — borner le coût du masquage de `define(...)` | Déni de service par le contenu analysé par MCP, `review` ou `cold_start` | [`heimdall/mcp/masking.py:715`](https://github.com/Cezar277/heimdall/blob/194e0a0976c508ebd58cc6daacc8225e437c95c3/heimdall/mcp/masking.py#L715) — parcours linéaire et masquage de la ligne entière avant troncature | [Syntaxes et échappements](https://github.com/Cezar277/heimdall/blob/194e0a0976c508ebd58cc6daacc8225e437c95c3/tests/test_mcp_masking.py#L220), [concaténations](https://github.com/Cezar277/heimdall/blob/194e0a0976c508ebd58cc6daacc8225e437c95c3/tests/test_mcp_masking.py#L240) et [budget de 0,2 s sur 64 Kio](https://github.com/Cezar277/heimdall/blob/194e0a0976c508ebd58cc6daacc8225e437c95c3/tests/test_mcp_hardening.py#L276) |
