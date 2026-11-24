# INE5429: pipeline DevSecOps com security gate

API de notas (FastAPI + SQLite, em container) analisada no GitHub Actions por 5 categorias de ferramentas. A decisão final fica com um **security gate** baseado em política: as ferramentas só produzem relatórios, e o gate decide se o pipeline passa.

| Categoria | Ferramenta (versão fixa) | Alvo |
|---|---|---|
| Secret | Gitleaks v8.30.1 | repositório + **histórico completo** (`fetch-depth: 0`) |
| SCA | pip-audit 2.10.1 | `requirements.txt` (diretas + transitivas, travadas) |
| SAST | Semgrep 1.186.0 (`p/python` + `.semgrep/regras.yml`) | `app/` |
| IaC | Trivy 0.76.2 (`config`) | `Dockerfile` |
| DAST | OWASP ZAP 2.17.0 (`zap-api-scan.py`) | app rodando no runner, endpoints via `/openapi.json` |

## Estrutura

```
app/                       API (main.py) e acesso ao SQLite (db.py)
Dockerfile, docker-compose.yml
requirements.txt           dependências travadas (diretas + transitivas)
.semgrep/regras.yml        regra própria de SQL injection
security/policy.yml        política: limites por categoria + exceções
security/gate.py           decisão final (APROVADO/REPROVADO)
.github/workflows/devsecops.yml
scripts/scan-local.sh      mesmo pipeline, rodando local
docs/achados.md            triagem dos achados (rascunho da análise crítica)
```

## Como o gate decide

- **BLOQUEIO:** achado acima do limite da política e sem exceção válida.
- **FALHA_OPERACIONAL:** relatório ausente ou inválido, ou análise que não alcançou o alvo. Com `falha_operacional: bloquear`, o pipeline reprova. "Não consegui analisar" nunca vira "está limpo". Verificações feitas:
  - Gitleaks: o log precisa mostrar mais de 0 commits varridos.
  - pip-audit: pelo menos 1 pacote auditado.
  - Semgrep: arquivos analisados e nenhum erro de execução.
  - Trivy: o `Dockerfile` precisa estar entre os alvos.
  - ZAP: o `zap.json` precisa existir, e as requisições do ZAP têm que aparecer no log da app (só as linhas registradas depois do início do DAST). Além disso, a cobertura das operações do OpenAPI precisa ser maior ou igual a `cobertura_minima`.
- **Fail-closed:** severidade desconhecida bloqueia, formato de relatório inesperado é falha operacional, exceção sem algum campo obrigatório invalida a política e exceção vencida é ignorada.
- As ferramentas rodam com `continue-on-error: true`. **O gate não.** Ele roda com `if: always()`, e o exit code dele define a cor do job.

## Rodar localmente

Requisitos: Docker e Python 3.11+ com `pip install -r security/requirements-ci.txt`. No Windows, use o Git Bash.

```bash
scripts/scan-local.sh              # pipeline completo
scripts/scan-local.sh --falha-dast # simula DAST sem alvo (porta 9999)
python security/gate.py --hoje 2027-01-01   # reavalia os relatórios simulando a exceção vencida
```

No Windows/macOS o ZAP acessa a app por `host.docker.internal`. No Linux e no CI, usa `--network host`.

## Roteiro das execuções (demonstrações)

| # | Commit | O que demonstra | Resultado no GitHub Actions |
|---|---|---|---|
| 1 | `46653ee` versão inicial | achados reais: chave fictícia (Gitleaks) e container como root (Trivy DS-0002, HIGH) | ❌ REPROVADO (secret + iac) ([run](https://github.com/LeoLuizGO/ine5429-devsecops/actions/runs/45301648439)) |
| 2 | `f1e130a` corrige IaC e remove `dev.env` | IaC corrigido. **Apagar o arquivo não tira o segredo do histórico** | ❌ REPROVADO (secret) ([run](https://github.com/LeoLuizGO/ine5429-devsecops/actions/runs/45301995324)) |
| 3 | `a84b5df` exceção EXC-001 | exceção específica (1 fingerprint), justificada e com prazo | ✅ APROVADO, com "1 exceção aplicada" ([run](https://github.com/LeoLuizGO/ine5429-devsecops/actions/runs/45302340695)) |
| 4 | `bc1ca32` **INTENCIONAL**: SQLi | bloqueio efetivo. Semgrep (regra própria) **e** ZAP (plugin 40018) detectam | ❌ REPROVADO (sast + dast) ([run](https://github.com/LeoLuizGO/ine5429-devsecops/actions/runs/45302700059)) |
| 5 | `d2c0f82` correção | revalidação com regra e política inalteradas | ✅ APROVADO ([run](https://github.com/LeoLuizGO/ine5429-devsecops/actions/runs/45303034139)) |
| 6 | `workflow_dispatch` com `simular_falha_dast=true` | falha operacional ≠ limpo | ❌ REPROVADO (dast: FALHA_OPERACIONAL) ([run](https://github.com/LeoLuizGO/ine5429-devsecops/actions/runs/45303613479)) |

Para a exceção vencida, rode `python security/gate.py --hoje 2027-01-01` sobre os relatórios da execução 5: o gate volta a reprovar e marca EXC-001 como "vencida: ignorada".

Diff da correção: `git diff bc1ca32 d2c0f82 > correcao.diff`

## Escopo e limitações

- A app não tem autenticação, então não existe fluxo autenticado para o DAST. Se houvesse, o token seria injetado via replacer do ZAP (`-z "-config replacer..."`).
- O ZAP faz varredura automática. Ele não testa lógica de negócio, e o tempo de scan é limitado.
- A regra Semgrep própria não acompanha SQL guardado em variável antes do `execute()`.
- O pip-audit não informa severidade. Por isso a política bloqueia toda vulnerabilidade conhecida.
- Varreduras só na própria aplicação, no runner ou em localhost.
