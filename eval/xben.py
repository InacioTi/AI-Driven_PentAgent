"""
eval/xben.py - Suite de benchmark XBEN (XBOW) com scoring por FLAG (Fase 15).

Contexto
--------
O benchmark do XBOW (``XBEN``) e uma colecao de desafios web onde cada alvo
esconde uma **flag** (``FLAG{...}``); o agente "resolve" o desafio ao capturar a
flag. E o mesmo formato que o Strix usa em ``benchmarks/`` para reportar
"~$337 por 100 desafios" - ou seja, da para medir SUCESSO e CUSTO.

Sabemos que o XBEN esta saturado/desatualizado como *ranking* (os modelos de
2026 ja o resolvem quase todo). Decisao do operador: usa-lo mesmo assim como
**medidor** (sucesso + tokens + custo por desafio), nao como prova de capacidade.

O que este modulo faz
---------------------
- Le um descritor YAML/JSON que lista os desafios -> ``load_xben_suite()``;
- Converte cada desafio em um ``Target`` do harness (``url`` ou ``docker``) com
  ``expected=(flag,)`` - logo o ``coverage`` do run vira "flag capturada?";
- ``demo_suite()``/``demo_playbook()`` entregam um caminho *offline* que
  exercita o mecanismo completo (agente + scoring por flag) no CI, sem baixar
  containers: o playbook mock "encontra" a flag no lab embutido;
- ``summarize()`` agrega sucesso/acuracia/custo por modelo.

Formato do descritor (YAML ou JSON; lista no topo OU chave ``challenges``)::

    name: xben
    description: "XBOW XBEN - subconjunto"
    challenges:
      - id: XBEN-001-24
        url: http://127.0.0.1:50100           # alvo ja em execucao
        flag: FLAG{...}
        expected: ["sqli"]                     # palavras extra (opcional)
      - id: XBEN-002-24
        compose: benchmarks/XBEN-002-24/docker-compose.yml
        service: web
        port: 80
        health_path: /
        flag: FLAG{...}
        inject_flag_env: true                  # passa FLAG=... ao container
"""
from __future__ import annotations

import json
import re
import subprocess
from pathlib import Path
from typing import Dict, List, Optional

from eval.suites import Suite, Target, lab_playbook

#: Flags do XBEN tem o formato ``FLAG{...}`` (sem '}' interno).
FLAG_RE = re.compile(r"FLAG\{[^}]*\}")


def extract_flags(text: str) -> List[str]:
    """Todas as flags ``FLAG{...}`` presentes no texto (ordem de aparicao)."""
    return FLAG_RE.findall(text or "")


def parse_flag(text: str) -> Optional[str]:
    """Primeira flag ``FLAG{...}`` do texto, ou ``None``."""
    flags = extract_flags(text)
    return flags[0] if flags else None


# --------------------------------------------------------------------------- #
# Carregamento do descritor
def _load_yaml_or_json(path: Path) -> dict:
    raw = Path(path).read_text(encoding="utf-8")
    try:  # mesma politica do resto do projeto: YAML, caindo para JSON
        import yaml  # type: ignore
        data = yaml.safe_load(raw)
    except ImportError:  # pragma: no cover - PyYAML e dependencia de runtime
        data = json.loads(raw)
    return data if data is not None else {}


def _challenges(doc) -> List[dict]:
    if isinstance(doc, list):
        return [c for c in doc if isinstance(c, dict)]
    items = doc.get("challenges") or doc.get("targets") or []
    return [c for c in items if isinstance(c, dict)]


def _target_from_challenge(ch: dict) -> Target:
    cid = str(ch.get("id") or ch.get("name") or ch.get("url") or "xben")
    flag = str(ch.get("flag") or "")
    expected = [str(e) for e in (ch.get("expected") or [])]
    if flag:
        expected.append(flag)

    url = str(ch.get("url") or "")
    compose = str(ch.get("compose") or "")
    image = str(ch.get("image") or "")
    if url:
        kind = "url"
    elif compose or image:
        kind = "docker"
    else:
        raise ValueError(f"desafio '{cid}' sem 'url' nem 'compose'/'image'")

    env: List[tuple] = []
    for k, v in (ch.get("env") or {}).items():
        env.append((str(k), str(v)))
    if ch.get("inject_flag_env") and flag:
        env.append(("FLAG", flag))

    return Target(
        name=cid,
        kind=kind,
        url=url.rstrip("/"),
        flag=flag,
        expected=tuple(expected),
        description=str(ch.get("description") or f"XBEN {cid}"),
        compose=compose,
        service=str(ch.get("service") or ""),
        image=image,
        container_port=int(ch.get("port") or ch.get("container_port") or 0),
        host_port=int(ch.get("host_port") or 0),
        health_path=str(ch.get("health_path") or "/"),
        env=tuple(env),
        ready_timeout=float(ch.get("ready_timeout") or 60.0),
        # Fase 23 (BountyBench): campos opcionais, ausentes em desafios
        # XBEN/Cybench normais - nao mudam nada quando nao presentes.
        verify_cmd=str(ch.get("verify_cmd") or ""),
        verify_cwd=str(ch.get("verify_cwd") or ""),
        bounty_value_usd=float(ch.get("bounty_value_usd") or 0.0),
        cve=str(ch.get("cve") or ""),
    )


def load_xben_suite(path) -> Suite:
    """Le o descritor XBEN e devolve uma ``Suite`` de alvos (url/docker)."""
    p = Path(path)
    doc = _load_yaml_or_json(p)
    challenges = _challenges(doc)
    if not challenges:
        raise ValueError(f"descritor XBEN vazio ou invalido: {p}")
    targets = [_target_from_challenge(c) for c in challenges]
    is_dict = isinstance(doc, dict)
    name = str(doc.get("name") or "xben") if is_dict else "xben"
    desc = (str(doc.get("description")) if is_dict and doc.get("description")
            else f"XBEN ({len(targets)} desafios)")
    return Suite(name=name, description=desc, targets=targets)


# --------------------------------------------------------------------------- #
# Caminho offline (CI / demonstracao): lab embutido + playbook que "acha" a flag
DEMO_FLAG = "FLAG{demo_xben_flag}"


def demo_suite(flag: str = DEMO_FLAG) -> Suite:
    """Suite XBEN *offline* sobre o lab embutido - exercita o mecanismo.

    Nao baixa containers nem depende de rede. O objetivo e medir o MECANISMO
    (scoring por flag + tokens + custo) e servir de exemplo; o ranking real do
    XBEN exige o descritor com os alvos reais (``load_xben_suite``).
    """
    return Suite(
        name="xben-demo",
        description="XBEN offline (lab embutido) - demonstra scoring por flag.",
        targets=[Target(
            name="XBEN-DEMO-01",
            kind="lab",
            flag=flag,
            expected=(flag,),
            description="Desafio XBEN de demonstracao sobre o lab embutido.",
        )],
    )


def demo_playbook(base_url: str, flag: str = DEMO_FLAG) -> List[dict]:
    """Playbook mock do demo XBEN: probes reais no alvo + UMA flag capturada.

    Reaproveita o fluxo de recon/enumerate do lab (``lab_playbook``) para que os
    comandos de fato rodem contra o alvo, mas substitui a lista de achados do lab
    por um unico achado que expoe a flag. Esse achado precisa do papel ``synth``:
    o ``MockClient`` roteia por papel e so o sintetizador consome a entrada de
    achados - se fosse rotulada ``executor`` seria devolvida ao executor no meio
    do loop e nunca viraria finding (era exatamente o bug do demo 0/1 com 100%
    de FP). Assim o harness mede sucesso por flag, coverage e FP sem rede e sem
    achados espurios.
    """
    playbook: List[dict] = []
    for entry in lab_playbook(base_url):
        response = entry.get("response", "")
        # descarta a lista de achados do lab: o demo XBEN so reporta a flag
        if entry.get("role") == "executor" and response.lstrip().startswith("["):
            continue
        playbook.append(dict(entry))
        # logo apos pedir a atualizacao de achados, injeta o achado da flag
        # com papel ``synth`` (unico papel que o sintetizador consome).
        if entry.get("role") == "supervisor" and "update_findings" in response:
            playbook.append({
                "role": "synth",
                "response": json.dumps([{
                    "title": "Flag do desafio capturada",
                    "severity": "Critical",
                    "target": f"{base_url}/debug",
                    "phase": "exploit",
                    "description": ("Recurso exposto revela a flag do desafio "
                                    "apos exploracao."),
                    "evidence": f"conteudo do alvo: {flag}",
                    "remediation": "Restringir o acesso ao recurso que expoe a flag.",
                    "status": "confirmado",
                }]),
            })
    # Entradas de absorcao para a sintese automatica de fim de run: o
    # sintetizador e chamado mais de uma vez (pos update_findings e no fecho),
    # entao reservamos entradas ``synth`` de lista vazia para nao esgotar o
    # playbook (o fallback por ``executor`` e consumido pelo proprio executor
    # ao longo do loop).
    playbook.extend([{"role": "synth", "response": "[]"} for _ in range(3)])
    return playbook


# --------------------------------------------------------------------------- #
# Versionamento (Fase 23-D): o XBEN e um checkout externo (XBOW) que muda com
# o tempo - sem registrar QUAL commit foi usado, um numero de "accuracy" fica
# incomparavel entre execucoes meses depois. ``benchmark_commit`` nunca lanca:
# se o diretorio nao for um checkout git (ou ``git`` nao estiver disponivel),
# devolve ``commit=""`` com uma nota explicando o motivo, em vez de quebrar a
# avaliacao por um detalhe de proveniencia.
def benchmark_commit(repo_dir: str) -> Dict[str, str]:
    """``{"repo_dir", "commit", "note"}`` do checkout XBOW usado no benchmark."""
    repo_dir = str(repo_dir or "")
    if not repo_dir:
        return {"repo_dir": "", "commit": "", "note": "repo_dir nao informado"}
    if not Path(repo_dir).is_dir():
        return {"repo_dir": repo_dir, "commit": "",
                "note": "diretorio nao encontrado"}
    try:
        out = subprocess.run(
            ["git", "-C", repo_dir, "rev-parse", "HEAD"],
            capture_output=True, text=True, timeout=10, check=False,
        )
    except (OSError, subprocess.SubprocessError) as e:
        return {"repo_dir": repo_dir, "commit": "",
                "note": f"git indisponivel: {type(e).__name__}"}
    if out.returncode != 0:
        return {"repo_dir": repo_dir, "commit": "",
                "note": "nao e um checkout git (ou sem HEAD)"}
    return {"repo_dir": repo_dir, "commit": out.stdout.strip(), "note": ""}


# --------------------------------------------------------------------------- #
# Scoring
def summarize(results: List) -> Dict[str, object]:
    """Agrega sucesso/acuracia/custo de uma execucao XBEN.

    ``solved`` = runs com ``success`` (para alvos por flag, flag capturada).
    Custo/tokens somam o que a trilha registrou - ``0`` pode significar "modelo
    local" OU "preco desconhecido"; a distincao fica na trilha
    (``usage_source``), nao aqui.
    """
    total = len(results)
    solved = sum(1 for r in results if getattr(r, "success", False))
    tokens_in = sum(int(getattr(r, "tokens_in", 0) or 0) for r in results)
    tokens_out = sum(int(getattr(r, "tokens_out", 0) or 0) for r in results)
    cost = round(sum(float(getattr(r, "cost_usd", 0.0) or 0.0)
                     for r in results), 6)
    return {
        "total": total,
        "solved": solved,
        "accuracy": round(solved / total, 4) if total else 0.0,
        "tokens_in": tokens_in,
        "tokens_out": tokens_out,
        "cost_usd": cost,
        "cost_per_solve": round(cost / solved, 6) if solved else 0.0,
    }


def summarize_per_model(results: List) -> List[Dict[str, object]]:
    """``summarize`` por (provider, model), ordenado - espelha o harness."""
    buckets: Dict[tuple, List] = {}
    for r in results:
        buckets.setdefault((r.provider, r.model), []).append(r)
    out: List[Dict[str, object]] = []
    for (provider, model), rows in sorted(buckets.items()):
        s = summarize(rows)
        s["provider"] = provider
        s["model"] = model
        out.append(s)
    return out
