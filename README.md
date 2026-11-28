# ai-security-incidents by cybrxprt

**Open, structured dataset and CLI** of 15 documented AI, LLM, RAG, MCP, and ML infrastructure security incidents mapped to **OWASP LLM Top 10** and **MITRE ATLAS**, built for CISOs, AI engineers, and red-team researchers.

Maintained by [cybrxprt](https://www.cybrxprt.com/open-source) · Explore [AI Red Teaming](https://www.cybrxprt.com/services/ai-red-teaming) and [Practitioner Insights](https://www.cybrxprt.com/insights).

---

## Quickstart

Validate the dataset, view breakdowns, or query incidents by OWASP/ATLAS/category:

```bash
npx -y github:cybrxprt/ai-security-incidents stats
npx -y github:cybrxprt/ai-security-incidents query --category mcp
npx -y github:cybrxprt/ai-security-incidents query --owasp LLM01 --format json
```

Machine-readable compiled catalog: [`data/incidents.json`](./data/incidents.json).

---

## Coverage Summary (`15` Validated Records)

| Category | Focus Area | Records |
| :--- | :--- | :--- |
| `llm` | Consumer AI leakage, prompt overrides, system prompt bypass | 2 |
| `rag` | Markdown image exfiltration, indirect workspace RAG poisoning, oversharing | 5 |
| `mcp` | Tool poisoning, over-scoped GitHub PAT triage, hosted cross-tenant cache | 3 |
| `infra` | Redis pooling leak, unauthenticated Ray (`8265`) & Ollama (`11434`), slopsquatting | 5 |

---

## Contributing New Incidents

1. Add a new JSON file under `incidents/` following [`schema/incident.schema.json`](./schema/incident.schema.json).
2. Run `npm run validate && npm run build && npm test`.
3. Open a pull request; our CI workflow validates schema compliance automatically.

---

## License

Code & tooling: MIT License. Dataset (`incidents/`, `data/incidents.json`): CC BY 4.0. See [LICENSE](./LICENSE).
