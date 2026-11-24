# Triagem dos achados (rascunho para a análise crítica)

Fonte: execuções locais com `scripts/scan-local.sh` em 23/11/2026, com as mesmas versões e a mesma política do CI. Depois do push, substitua os dados pelos das execuções no GitHub Actions (links + hashes).

| ID | Cat. | Achado | Ferramenta / regra | Classificação | Evidência | Impacto no contexto | Decisão |
|---|---|---|---|---|---|---|---|
| F1 | SAST | SQL injection em `/notas/busca` (f-string no `execute`) | Semgrep `sqlite-sql-formatada` (ERROR), `app/main.py:49` | **Verdadeiro positivo, risco aplicável** (caso intencional) | Exploração local, abaixo | Leitura de todas as notas e do schema do banco | **Corrigido** (`d2c0f82`), consulta parametrizada |
| F2 | DAST | SQL Injection | ZAP plugin 40018 (High, confiança Low) | **Confirmado** (mesmo defeito do F1) | 1 instância em `/notas/busca?q=`, mais um HTTP 500 (plugin 100000) | idem F1 | Corrigido junto com o F1; some na revalidação |
| F3 | IaC | Container roda como root | Trivy DS-0002 (HIGH) | **Risco aplicável** | `Dockerfile` sem `USER` | Uma RCE na app vira root no container, o que facilita fuga e escrita em volumes | **Corrigido** (`f1e130a`), `USER 10001` dono só de `/data` |
| F4 | IaC | Sem `HEALTHCHECK` | Trivy DS-0026 (LOW) | Aplicável, **baixo** | `Dockerfile` | Container travado não é detectado | Corrigido junto com o F3 (não bloqueava: LOW < HIGH) |
| F5 | Secret | `generic-api-key` em `config/dev.env:5` (commit `46653ee`) | Gitleaks | **Verdadeiro positivo quanto ao padrão, mas a chave é fictícia** (caso intencional). Não é falso positivo: a ferramenta acertou que aquilo é uma chave. | Fingerprint no `gitleaks.json`. Continua sendo detectada depois de apagar o arquivo (execução 2) | Nenhum, porque a chave nunca foi válida | **Risco aceito por exceção** EXC-001 (só esse fingerprint, revisar até 31/12/2026) |
| F6 | DAST | `X-Content-Type-Options` ausente | ZAP 10021 (Low) | Confirmado, **baixo** | 5 instâncias (todas as rotas) | API só devolve JSON com `Content-Type` correto, então o risco de MIME sniffing é pequeno sem consumo por navegador | Aceito (abaixo do limite). Correção trivial: middleware com `nosniff` |
| F7 | DAST | `Cross-Origin-Resource-Policy` ausente | ZAP 90004 (Low) | Confirmado, **baixo / pouco aplicável** | 5 instâncias | Relevante contra vazamento cross-origin (Spectre) em recursos carregados por navegador. Aqui é uma API sem uso em navegador | Aceito (abaixo do limite) |
| F8 | DAST | "Storable and Cacheable Content" / "Non-Storable Content" | ZAP 10049 (Informational) | **Informativo, não é vulnerabilidade** | `/health`, `/notas` | Sem dado sensível por usuário (não há sessão) | Nenhuma ação. Se houvesse autenticação, usaria `Cache-Control: no-store` |
| F9 | DAST | "A Client Error response code was returned" | ZAP 100000 (Informational) | **Esperado, não é vulnerabilidade** | 404/422 para rotas e entradas inválidas | É o comportamento correto da validação do FastAPI/pydantic | Nenhuma ação |
| F10 | SCA | Nenhuma vulnerabilidade conhecida | pip-audit, 14 pacotes | **Ausência de alerta ≠ seguro** | `pip-audit.json` | Cobre só vulnerabilidades já publicadas em PyPI/OSV para as versões exatas | Dependências travadas e reavaliadas a cada push |

## Exploração local do F1 (só em localhost)

```
$ curl "localhost:8000/notas/busca?q=pub"
[{"titulo":"publica","corpo":"pode ver","id":1}]

$ curl "localhost:8000/notas/busca?q=zzz%27%20OR%201%3D1--"          # q = zzz' OR 1=1--
[{"titulo":"publica","corpo":"pode ver","id":1},{"titulo":"privada","corpo":"segredo do usuario B","id":2}]

$ curl "localhost:8000/notas/busca?q=zzz%27%20UNION%20SELECT%201%2Cname%2Csql%20FROM%20sqlite_master--"
[{"titulo":"notas","corpo":"CREATE TABLE notas ( id INTEGER PRIMARY KEY, titulo TEXT NOT NULL, corpo TEXT NOT NULL)","id":1}]
```

## Observações para a discussão

- **O ruleset `p/python` do Semgrep não detectou a SQLi.** Só a regra própria detectou (verificado: com a SQLi presente, o `p/python` sozinho teve 0 achados). É um bom argumento sobre os limites dos rulesets genéricos e sobre a importância de regras específicas para o projeto.
- **O ZAP marca a SQLi como WARN, não FAIL.** Com `-I`, o código de saída do ZAP seria 0. Sem o gate, o pipeline passaria verde com uma SQLi encontrada pelo próprio DAST. Esse é o motivo de a decisão ficar no gate, e não no exit code de cada ferramenta.
- **Duas categorias confirmaram o mesmo defeito** (F1 e F2): o SAST viu o padrão no código e o DAST explorou a app rodando. Isso aumenta a confiança na triagem.
- **Remover o arquivo não remove o segredo** (execução 2): o Gitleaks varre o histórico completo. As opções eram reescrever o histórico ou criar uma exceção com escopo mínimo e prazo. A exceção foi escolhida porque a chave é fictícia e o histórico serve de evidência do experimento.
- **Falha operacional:** com o alvo do DAST na porta 9999, o ZAP não gera `zap.json` e nenhuma requisição chega à app. O gate marca FALHA_OPERACIONAL, e não "0 alertas". Um "0 alertas" de uma ferramenta que nem chegou ao alvo seria um falso negativo perigoso.
