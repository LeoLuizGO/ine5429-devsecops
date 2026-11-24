#!/usr/bin/env python3
"""Security Gate: decisão final do pipeline.

Lê os relatórios JSON das 5 ferramentas e a política (security/policy.yml) e
decide APROVADO ou REPROVADO. Princípios:

* As ferramentas rodam com continue-on-error; quem decide é este script.
* Relatório ausente, inválido ou de uma análise que não alcançou o alvo é
  FALHA_OPERACIONAL, nunca "sem achados".
* Na dúvida, bloqueia (fail-closed): severidade desconhecida bloqueia, exceção
  vencida deixa de valer e exceção mal preenchida invalida a política.
* Toda exceção aplicada aparece no resumo.

Uso: python security/gate.py --policy security/policy.yml --reports reports
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path

import yaml

OK, BLOQUEIO, FALHA = "OK", "BLOQUEIO", "FALHA_OPERACIONAL"
ICONE = {OK: "✅", BLOQUEIO: "❌", FALHA: "⚠️"}
CATEGORIAS = ("secret", "sca", "sast", "iac", "dast")
CAMPOS_EXCECAO = (
    "id", "categoria", "regra", "justificativa", "risco_residual",
    "controle_compensatorio", "alcance", "revisar_ate",
)

# Escalas de severidade (índice maior = mais grave).
# Semgrep usa INFO/WARNING/ERROR; versões novas também emitem LOW..CRITICAL.
ESCALA_SEMGREP = {"INFO": 0, "LOW": 0, "WARNING": 1, "MEDIUM": 1, "ERROR": 2, "HIGH": 2, "CRITICAL": 3}
ESCALA_TRIVY = {"LOW": 0, "MEDIUM": 1, "HIGH": 2, "CRITICAL": 3}


class PoliticaInvalida(Exception):
    pass


@dataclass
class Resultado:
    status: str = OK
    motivo: str = ""
    bloqueantes: list[str] = field(default_factory=list)
    nao_bloqueantes: list[str] = field(default_factory=list)
    excecoes_aplicadas: list[str] = field(default_factory=list)
    evidencias: list[str] = field(default_factory=list)

    def falha(self, motivo: str) -> "Resultado":
        self.status, self.motivo = FALHA, motivo
        return self

    def fechar(self) -> "Resultado":
        if self.status != FALHA:
            self.status = BLOQUEIO if self.bloqueantes else OK
        return self


# --------------------------------------------------------------------------- política

class Politica:
    def __init__(self, caminho: Path, hoje: dt.date):
        try:
            self.dados = yaml.safe_load(caminho.read_text(encoding="utf-8"))
        except (OSError, yaml.YAMLError) as e:
            raise PoliticaInvalida(f"não foi possível ler {caminho}: {e}") from e
        if not isinstance(self.dados, dict) or "regras" not in self.dados:
            raise PoliticaInvalida("política sem a chave 'regras'")
        for cat in CATEGORIAS:
            if cat not in self.dados["regras"]:
                raise PoliticaInvalida(f"política sem regra para a categoria '{cat}'")
        self.hoje = hoje
        self.ativas, self.vencidas = [], []
        for i, e in enumerate(self.dados.get("excecoes") or []):
            faltando = [c for c in CAMPOS_EXCECAO if not str(e.get(c, "")).strip()]
            if faltando:
                raise PoliticaInvalida(f"exceção #{i + 1} ({e.get('id', '?')}) sem os campos: {', '.join(faltando)}")
            if e["categoria"] not in CATEGORIAS:
                raise PoliticaInvalida(f"exceção {e['id']}: categoria desconhecida '{e['categoria']}'")
            try:
                validade = dt.date.fromisoformat(str(e["revisar_ate"]))
            except ValueError as err:
                raise PoliticaInvalida(f"exceção {e['id']}: revisar_ate inválido ({e['revisar_ate']})") from err
            (self.ativas if validade >= hoje else self.vencidas).append(e)
        self.usadas: set[str] = set()

    def regra(self, cat: str) -> dict:
        return self.dados["regras"][cat] or {}

    def excecao(self, cat: str, ids: list[str], arquivo: str | None = None) -> str | None:
        """Devolve o id da exceção ativa que cobre o achado (ou None).

        `ids` são os identificadores do achado (regra, CVE, aliases, fingerprint...).
        Se a exceção tiver o campo opcional `arquivo`, o caminho do achado precisa terminar nele.
        """
        for e in self.ativas:
            if e["categoria"] != cat:
                continue
            alvo = str(e["regra"])
            if not any(i == alvo or i.endswith("." + alvo) for i in ids if i):
                continue
            if e.get("arquivo") and not (arquivo or "").replace("\\", "/").endswith(e["arquivo"]):
                continue
            self.usadas.add(e["id"])
            return e["id"]
        return None


def carregar_json(caminho: Path):
    """JSON do relatório, ou None se ausente, vazio ou inválido."""
    if not caminho.is_file() or caminho.stat().st_size == 0:
        return None
    try:
        return json.loads(caminho.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, UnicodeDecodeError):
        return None


def ler_texto(caminho: Path) -> str:
    return caminho.read_text(encoding="utf-8", errors="replace") if caminho.is_file() else ""


# --------------------------------------------------------------------------- categorias

def avaliar_secret(rdir: Path, pol: Politica) -> Resultado:
    r = Resultado()
    dados = carregar_json(rdir / "gitleaks.json")
    if not isinstance(dados, list):
        return r.falha("gitleaks.json ausente ou inválido")
    m = re.search(r"(\d+) commits scanned", ler_texto(rdir / "gitleaks.log"))
    if not m:
        return r.falha("log do Gitleaks não informa quantos commits foram varridos")
    if int(m.group(1)) == 0:
        return r.falha("Gitleaks varreu 0 commits (checkout sem histórico?)")
    r.evidencias.append(f"{m.group(1)} commits varridos (histórico completo)")
    for f in dados:
        desc = f"{f.get('RuleID')} em {f.get('File')}:{f.get('StartLine')} (commit {str(f.get('Commit'))[:8]})"
        exc = pol.excecao("secret", [f.get("Fingerprint", "")], f.get("File"))
        if exc:
            r.excecoes_aplicadas.append(f"{exc}: {desc}")
        else:
            r.bloqueantes.append(desc)
    return r.fechar()


def avaliar_sca(rdir: Path, pol: Politica) -> Resultado:
    r = Resultado()
    dados = carregar_json(rdir / "pip-audit.json")
    if not isinstance(dados, dict) or "dependencies" not in dados:
        return r.falha("pip-audit.json ausente ou inválido")
    deps = dados["dependencies"]
    auditadas = [d for d in deps if "skip_reason" not in d]
    if not auditadas:
        return r.falha("nenhuma dependência foi auditada")
    puladas = [f"{d['name']} ({d['skip_reason']})" for d in deps if "skip_reason" in d]
    r.evidencias.append(f"{len(auditadas)} pacotes auditados (diretos + transitivos)")
    if puladas:
        r.evidencias.append("não auditados: " + ", ".join(puladas))
    modo = pol.regra("sca").get("bloquear", "todas")
    for d in auditadas:
        for v in d.get("vulns", []):
            ids = [v["id"], *v.get("aliases", [])]
            fix = ", ".join(v.get("fix_versions") or []) or "sem correção publicada"
            desc = f"{d['name']}=={d['version']} {' / '.join(ids)} (corrigida em: {fix})"
            exc = pol.excecao("sca", ids)
            if exc:
                r.excecoes_aplicadas.append(f"{exc}: {desc}")
            elif modo == "com_correcao" and not v.get("fix_versions"):
                r.nao_bloqueantes.append(desc)
            else:
                r.bloqueantes.append(desc)
    return r.fechar()


def avaliar_sast(rdir: Path, pol: Politica) -> Resultado:
    r = Resultado()
    dados = carregar_json(rdir / "semgrep.json")
    if not isinstance(dados, dict) or "results" not in dados:
        return r.falha("semgrep.json ausente ou inválido")
    erros = [e for e in dados.get("errors", []) if str(e.get("level", "")).lower() == "error"]
    if erros:
        return r.falha("Semgrep reportou erros de execução: " + "; ".join(str(e.get("message", e))[:120] for e in erros))
    escaneados = dados.get("paths", {}).get("scanned", [])
    if not escaneados:
        return r.falha("Semgrep não analisou nenhum arquivo")
    r.evidencias.append(f"{len(escaneados)} arquivos analisados: {', '.join(escaneados)}")
    if dados.get("version"):
        r.evidencias.append(f"Semgrep {dados['version']}")
    minimo = ESCALA_SEMGREP[str(pol.regra("sast").get("severidade_minima", "ERROR")).upper()]
    for res in dados["results"]:
        sev = str(res.get("extra", {}).get("severity", "")).upper()
        desc = f"[{sev}] {res['check_id']} em {res['path']}:{res['start']['line']}"
        exc = pol.excecao("sast", [res["check_id"]], res["path"])
        if exc:
            r.excecoes_aplicadas.append(f"{exc}: {desc}")
        elif sev not in ESCALA_SEMGREP:
            r.bloqueantes.append(desc + " (severidade desconhecida: bloqueia por padrão)")
        elif ESCALA_SEMGREP[sev] >= minimo:
            r.bloqueantes.append(desc)
        else:
            r.nao_bloqueantes.append(desc)
    return r.fechar()


def avaliar_iac(rdir: Path, pol: Politica) -> Resultado:
    r = Resultado()
    dados = carregar_json(rdir / "trivy-iac.json")
    if not isinstance(dados, dict):
        return r.falha("trivy-iac.json ausente ou inválido")
    resultados = dados.get("Results") or []
    alvos = [x.get("Target", "?") for x in resultados]
    if not any(Path(a).name == "Dockerfile" for a in alvos):
        return r.falha("Trivy não analisou o Dockerfile")
    r.evidencias.append("alvos analisados: " + ", ".join(alvos))
    minimo = ESCALA_TRIVY[str(pol.regra("iac").get("severidade_minima", "HIGH")).upper()]
    for x in resultados:
        for m in x.get("Misconfigurations") or []:
            if m.get("Status", "FAIL") != "FAIL":
                continue
            sev = str(m.get("Severity", "")).upper()
            desc = f"[{sev}] {m.get('ID')} {m.get('Title')} ({x.get('Target')})"
            exc = pol.excecao("iac", [m.get("ID", ""), m.get("AVDID", "")], x.get("Target"))
            if exc:
                r.excecoes_aplicadas.append(f"{exc}: {desc}")
            elif sev not in ESCALA_TRIVY:
                r.bloqueantes.append(desc + " (severidade desconhecida: bloqueia por padrão)")
            elif ESCALA_TRIVY[sev] >= minimo:
                r.bloqueantes.append(desc)
            else:
                r.nao_bloqueantes.append(desc)
    return r.fechar()


ACESSO = re.compile(r'"(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS) (\S+) HTTP/[\d.]+" (\d{3})')


def operacoes_openapi(spec: dict) -> list[tuple[str, str, re.Pattern]]:
    ops = []
    for caminho, metodos in (spec.get("paths") or {}).items():
        regex = re.compile("^" + re.sub(r"\\{[^}]+\\}", r"[^/]+", re.escape(caminho)) + "$")
        for metodo in metodos:
            if metodo.lower() in ("get", "post", "put", "patch", "delete"):
                ops.append((metodo.upper(), caminho, regex))
    return ops


def avaliar_dast(rdir: Path, pol: Politica) -> Resultado:
    r = Resultado()
    regra = pol.regra("dast")
    dados = carregar_json(rdir / "zap.json")
    if not isinstance(dados, dict) or "site" not in dados:
        return r.falha("zap.json ausente ou inválido (o ZAP não concluiu a varredura)")
    # Evidência de alcance: requisições que chegaram na app DURANTE a varredura
    # (o log é recortado a partir do início do DAST, então o smoke test não conta).
    acessos = ACESSO.findall(ler_texto(rdir / "app-access.log"))
    if not acessos:
        return r.falha("nenhuma requisição do ZAP chegou à aplicação")
    spec = carregar_json(rdir / "openapi.json")
    if not isinstance(spec, dict):
        return r.falha("openapi.json ausente: não dá para medir a cobertura")
    ops = operacoes_openapi(spec)
    alcancadas = {
        (m, c) for (m, c, rx) in ops
        if any(metodo == m and rx.match(url.split("?")[0]) for metodo, url, _ in acessos)
    }
    cobertura = len(alcancadas) / len(ops) if ops else 0.0
    nao = [f"{m} {c}" for (m, c, _) in ops if (m, c) not in alcancadas]
    r.evidencias.append(f"{len(acessos)} requisições do ZAP registradas no log da app")
    r.evidencias.append(f"cobertura do OpenAPI: {len(alcancadas)}/{len(ops)} operações ({cobertura:.0%})"
                        + (f"; não alcançadas: {', '.join(nao)}" if nao else ""))
    r.evidencias.append(f"ZAP {dados.get('@version', '?')}, alvo {', '.join(s.get('@name', '?') for s in dados['site'])}")
    minimo_cob = float(regra.get("cobertura_minima", 1.0))
    if cobertura < minimo_cob:
        return r.falha(f"cobertura {cobertura:.0%} abaixo do mínimo de {minimo_cob:.0%} exigido pela política")
    minimo = int(regra.get("risco_minimo", 3))
    for site in dados["site"]:
        for a in site.get("alerts", []):
            risco = int(a.get("riskcode", 0))
            desc = f"[{a.get('riskdesc', risco)}] {a.get('name')} (plugin {a.get('pluginid')}, {a.get('count', len(a.get('instances', [])))} instâncias)"
            exc = pol.excecao("dast", [str(a.get("pluginid", ""))])
            if exc:
                r.excecoes_aplicadas.append(f"{exc}: {desc}")
            elif risco >= minimo:
                r.bloqueantes.append(desc)
            else:
                r.nao_bloqueantes.append(desc)
    return r.fechar()


AVALIADORES = {
    "secret": avaliar_secret, "sca": avaliar_sca, "sast": avaliar_sast,
    "iac": avaliar_iac, "dast": avaliar_dast,
}


# --------------------------------------------------------------------------- saída

def lista_md(itens: list[str], limite: int = 15) -> str:
    linhas = [f"- {i}" for i in itens[:limite]]
    if len(itens) > limite:
        linhas.append(f"- ... e mais {len(itens) - limite}")
    return "\n".join(linhas)


def montar_resumo(resultados: dict[str, Resultado], pol: Politica, reprova: bool, rdir: Path) -> str:
    out = ["## Security Gate", ""]
    commit = ler_texto(rdir / "commit.txt").strip()
    if commit:
        out += [f"**Commit analisado:** `{commit}`", ""]
    out += [f"**Política:** versão {pol.dados.get('versao', '?')}; falha operacional = "
            f"`{pol.dados.get('falha_operacional', 'bloquear')}`", ""]
    out += ["| Categoria | Resultado | Bloqueantes | Não bloqueantes | Exceções aplicadas |",
            "|---|---|---|---|---|"]
    for cat, r in resultados.items():
        out.append(f"| {cat} | {ICONE[r.status]} {r.status} | {len(r.bloqueantes)} | "
                   f"{len(r.nao_bloqueantes)} | {len(r.excecoes_aplicadas)} |")
    out += ["", f"### Veredito final: {'❌ REPROVADO' if reprova else '✅ APROVADO'}", ""]
    for cat, r in resultados.items():
        out.append(f"<details><summary><b>{cat}</b>: {r.status}</summary>\n")
        if r.motivo:
            out.append(f"**Motivo da falha operacional:** {r.motivo}\n")
        if r.evidencias:
            out.append("**Evidências de execução:**\n" + lista_md(r.evidencias) + "\n")
        if r.bloqueantes:
            out.append("**Achados bloqueantes:**\n" + lista_md(r.bloqueantes) + "\n")
        if r.excecoes_aplicadas:
            out.append("**Liberados por exceção:**\n" + lista_md(r.excecoes_aplicadas) + "\n")
        if r.nao_bloqueantes:
            out.append("**Abaixo do limite (não bloqueiam):**\n" + lista_md(r.nao_bloqueantes) + "\n")
        out.append("</details>\n")
    if pol.ativas or pol.vencidas:
        out += ["### Exceções da política", "", "| ID | Categoria | Regra | Revisar até | Situação |", "|---|---|---|---|---|"]
        for e in pol.ativas:
            sit = "aplicada" if e["id"] in pol.usadas else "ativa, sem uso nesta execução (revisar)"
            out.append(f"| {e['id']} | {e['categoria']} | `{str(e['regra'])[:60]}` | {e['revisar_ate']} | {sit} |")
        for e in pol.vencidas:
            out.append(f"| {e['id']} | {e['categoria']} | `{str(e['regra'])[:60]}` | {e['revisar_ate']} | **vencida: ignorada** |")
        out.append("")
    ferramentas = ler_texto(rdir / "ferramentas.txt").strip()
    if ferramentas:
        out += ["### Versões das ferramentas", "", "```", ferramentas, "```"]
    return "\n".join(out)


def main() -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")  # console do Windows (cp1252)
    ap =argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--policy", default="security/policy.yml", type=Path)
    ap.add_argument("--reports", default="reports", type=Path)
    ap.add_argument("--hoje", help="data de referência AAAA-MM-DD (para testar vencimento de exceções)")
    args = ap.parse_args()
    hoje = dt.date.fromisoformat(args.hoje) if args.hoje else dt.date.today()

    try:
        pol = Politica(args.policy, hoje)
    except PoliticaInvalida as e:
        print(f"REPROVADO: política inválida: {e}")
        return 1

    resultados: dict[str, Resultado] = {}
    for cat, avaliar in AVALIADORES.items():
        try:
            resultados[cat] = avaliar(args.reports, pol)
        except Exception as e:  # formato inesperado também é falha operacional, nunca "OK"
            resultados[cat] = Resultado().falha(f"erro ao interpretar o relatório: {type(e).__name__}: {e}")

    bloqueia_falha = pol.dados.get("falha_operacional", "bloquear") == "bloquear"
    reprova = any(r.status == BLOQUEIO or (r.status == FALHA and bloqueia_falha) for r in resultados.values())

    resumo = montar_resumo(resultados, pol, reprova, args.reports)
    print(resumo)
    if os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as fh:
            fh.write(resumo + "\n")
    (args.reports / "gate-resultado.json").write_text(json.dumps({
        "veredito": "REPROVADO" if reprova else "APROVADO",
        "data_referencia": hoje.isoformat(),
        "categorias": {c: r.__dict__ for c, r in resultados.items()},
        "excecoes_usadas": sorted(pol.usadas),
        "excecoes_vencidas": [e["id"] for e in pol.vencidas],
    }, ensure_ascii=False, indent=2), encoding="utf-8")
    return 1 if reprova else 0


if __name__ == "__main__":
    sys.exit(main())
