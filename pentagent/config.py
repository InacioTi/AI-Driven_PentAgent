"""
pentagent.config - Roteamento de modelo por papel (Fase 1 do ROADMAP).

Permite que cada papel do agente (supervisor, executor, synth, verifier,
reporter) use um provedor/modelo diferente. Um supervisor de planejamento pode
rodar em um modelo forte e caro, enquanto o executor (alto volume) roda em um
modelo barato e rapido, o sintetizador em um modelo especializado em extracao
estruturada, e o reporter (Fase 28 - "multi-agente especializado": recon/
exploit/verify ja mapeiam para fases+verifier; "report" era o papel que
faltava) em um modelo bom de prosa para a narrativa executiva do relatorio
final - NUNCA decide nada nem altera achado algum, so escreve texto
descritivo sobre fatos ja apurados deterministicamente.

Fontes de configuracao, em ordem de precedencia (a primeira que existir vence):

  1. Variaveis de ambiente
       PENTAGENT_PROVIDER_<PAPEL>   ex.: PENTAGENT_PROVIDER_SUPERVISOR=anthropic
       PENTAGENT_MODEL_<PAPEL>      ex.: PENTAGENT_MODEL_SUPERVISOR=claude-opus-5.5
  2. Arquivo config/roles.yaml (mesmo formato de config/roles.example.yaml)
  3. Valores do CLI (--provider / --model), usados como default global

Sem nenhuma das fontes, cada papel usa os defaults do CLI. Assim o
comportamento antigo (um unico provedor para tudo) permanece intacto.
"""
from __future__ import annotations

import os
from pathlib import Path
from typing import Dict, Optional, Tuple

from pentagent.llm import LLMClient

PROJECT_ROOT = Path(__file__).resolve().parent.parent

# Papeis reconhecidos pelo agente.
ROLES = ["supervisor", "executor", "synth", "verifier", "reporter"]

DEFAULT_ROLES_PATH = PROJECT_ROOT / "config" / "roles.yaml"


def _as_pair(value, default: Tuple[str, str]) -> Tuple[str, str]:
    """Normaliza a entrada de um papel (dict) para (provider, model)."""
    if isinstance(value, dict):
        prov = str(value.get("provider") or "").strip()
        model = str(value.get("model") or "").strip()
        return (prov or default[0], model or default[1])
    return default


def load_roles_file(path: Optional[Path] = None) -> Dict[str, dict]:
    """Le config/roles.yaml. Retorna {} se ausente/vazio/invalido."""
    p = Path(path) if path else DEFAULT_ROLES_PATH
    if not p.exists():
        return {}
    try:
        import yaml
    except ImportError:  # pragma: no cover - PyYAML e dependencia do projeto
        return {}
    try:
        data = yaml.safe_load(p.read_text(encoding="utf-8")) or {}
    except (OSError, yaml.YAMLError):
        return {}
    if not isinstance(data, dict):
        return {}
    return {str(k).lower(): v for k, v in data.items() if isinstance(v, dict)}


def resolve_role(
    role: str,
    roles_cfg: Dict[str, dict],
    default_provider: str,
    default_model: str,
) -> Tuple[str, str]:
    """Resolve (provider, model) de um papel: env > roles.yaml > default CLI."""
    role = role.lower().strip()
    default = (default_provider, default_model)

    # 1) variaveis de ambiente (precedencia maxima)
    env_prov = os.getenv(f"PENTAGENT_PROVIDER_{role.upper()}")
    env_model = os.getenv(f"PENTAGENT_MODEL_{role.upper()}")
    if env_prov or env_model:
        base = _as_pair(roles_cfg.get(role), default)
        return (
            (env_prov or "").strip() or base[0],
            (env_model or "").strip() or base[1],
        )

    # 2) config/roles.yaml
    if role in roles_cfg:
        return _as_pair(roles_cfg[role], default)

    # 3) default global do CLI
    return default


def resolve_all(
    default_provider: str,
    default_model: str,
    roles_path: Optional[Path] = None,
) -> Dict[str, Tuple[str, str]]:
    """Resolve (provider, model) para todos os papeis."""
    roles_cfg = load_roles_file(roles_path)
    return {
        role: resolve_role(role, roles_cfg, default_provider, default_model)
        for role in ROLES
    }


def build_clients(
    default_provider: str,
    default_model: str,
    base_url: Optional[str] = None,
    api_key: Optional[str] = None,
    temperature: float = 0.2,
    roles_path: Optional[Path] = None,
) -> Dict[str, LLMClient]:
    """Constroi um LLMClient por papel, reutilizando clientes identicos."""
    mapping = resolve_all(default_provider, default_model, roles_path)
    cache: Dict[Tuple[str, str], LLMClient] = {}
    clients: Dict[str, LLMClient] = {}
    for role, (prov, model) in mapping.items():
        key = (prov, model)
        if key not in cache:
            cache[key] = LLMClient(
                provider=prov, model=model, base_url=base_url, api_key=api_key,
                temperature=temperature,
            )
        clients[role] = cache[key]
    return clients


def describe(mapping: Dict[str, Tuple[str, str]]) -> str:
    """Resumo legivel do roteamento por papel, para log/banner."""
    return " | ".join(f"{r}={p}/{m}" for r, (p, m) in mapping.items())
