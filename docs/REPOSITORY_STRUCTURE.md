# Repository Structure

```text
.
├── .github/
│   ├── CODEOWNERS
│   ├── ISSUE_TEMPLATE/
│   ├── pull_request_template.md
│   └── workflows/
├── adapters/
│   └── reference/
├── assets/
├── docs/
├── mcp/
├── skill/
│   └── acltd/
├── tests/
├── CHANGELOG.md
├── CODE_OF_CONDUCT.md
├── CONTRIBUTING.md
├── GOVERNANCE.md
├── LICENSE
├── README.md
├── ROADMAP.md
├── SECURITY.md
└── pyproject.toml
```

## Public Layers

| Layer | Purpose |
| --- | --- |
| `README.md` | Public entry point and SEO anchor |
| `docs/` | Architecture, MCP alignment, recovery policy, publication guide |
| `.github/` | Collaboration workflow and CI |
| `skill/acltd/` | ACLTD v2.0.0 stable source package |
| `adapters/reference/` | Reference-only integration adapter (cipher, key service, witness); not production |
| `mcp/` | Reference-only MCP server built on the reference adapter; not production |
| `tests/` | Acceptance attacks and recorded evidence |
| `assets/` | Public figures and social preview assets |
