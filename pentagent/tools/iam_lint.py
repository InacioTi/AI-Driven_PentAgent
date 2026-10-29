"""
pentagent.tools.iam_lint - Analise ESTATICA/heuristica de politica IAM
(Fase 21: cloud, analise de politicas IAM).

Ferramenta nativa "cloud_iam_policy_lint":

    cloud_iam_policy_lint <caminho-do-documento-de-politica.json>

Analisa um documento de politica IAM (formato AWS - Version/Statement com
Effect/Action/Resource/Principal/Condition) fornecido LOCALMENTE pelo
operador, sem chamar NENHUMA API de nuvem e sem exigir credenciais. O
documento e tratado como um ARTEFATO local (mesma convencao de bin_hash -
resolve_artifact + PENTAGENT_ARTIFACTS_DIR), nao como alvo de rede.

Por que estatico/local em vez de chamar a API (IAM::GetPolicy, etc.)? O
projeto ainda nao tem um fluxo seguro para gerenciar credenciais de nuvem
(mesmo so-leitura) - ver identity.py. Analisar o DOCUMENTO que o operador
ja tem em mãos (exportado do console, de Terraform/CloudFormation, ou de
um `aws iam get-policy-version`) cobre a necessidade mais comum - revisar
uma politica antes/depois de aplicada - sem exigir esse fluxo.

Heuristicas cobertas (deterministicas, cada achado cita o Statement/Sid):
  - admin efetivo: Action "*" com Resource "*" (Allow);
  - privilege escalation conhecido: acoes como iam:CreatePolicyVersion,
    iam:AttachUserPolicy, iam:PutUserPolicy, sts:AssumeRole (combinado
    com Resource "*"), iam:PassRole + servicos sensiveis, etc. (lista
    baseada no projeto publico de referencia "iam-privesc-by-rhino" /
    pesquisa amplamente publicada sobre privilege escalation em AWS IAM);
  - wildcard de servico perigoso: "s3:*", "iam:*", "ec2:*" + Resource "*";
  - Principal "*" em policy de recurso (acesso publico) sem Condition;
  - NotAction/NotResource (frequentemente mais permissivo do que parece).

Seguranca: SAFE por padrao - so leitura/analise de um arquivo local, zero
chamada de rede. Risco de FALSO POSITIVO/NEGATIVO existe (e uma heuristica,
nao um verificador formal) - o relatorio e sempre um PONTO DE PARTIDA para
revisao humana, nunca um veredito definitivo.

Limitacao conhecida: cobre so o FORMATO AWS IAM (Version/Statement). Azure
RBAC e GCP IAM (schemas bem diferentes) ficam para um incremento futuro.
"""
from __future__ import annotations

import json
import shlex
from typing import Any, Dict, List

# Acoes conhecidas de privilege escalation isolado (qualquer Resource) -
# lista baseada em pesquisa publica amplamente citada sobre AWS IAM privesc.
_PRIVESC_ACTIONS = {
    "iam:createpolicyversion", "iam:setdefaultpolicyversion",
    "iam:attachuserpolicy", "iam:attachgrouppolicy", "iam:attachrolepolicy",
    "iam:putuserpolicy", "iam:putgrouppolicy", "iam:putrolepolicy",
    "iam:createaccesskey", "iam:updateloginprofile",
    "iam:addusertogroup", "sts:assumerole",
    "iam:passrole", "iam:updateassumerolepolicy",
    "lambda:createfunction", "lambda:invokefunction",
    "lambda:updatefunctioncode", "ec2:runinstances",
    "cloudformation:createstack", "glue:createdevendpoint",
    "datapipeline:createpipeline",
}

_SENSITIVE_SERVICE_WILDCARDS = {
    "s3:*", "iam:*", "ec2:*", "kms:*", "sts:*", "lambda:*",
    "secretsmanager:*", "ssm:*", "rds:*", "dynamodb:*",
}


def _as_list(v: Any) -> List[Any]:
    if v is None:
        return []
    return v if isinstance(v, list) else [v]


def _lint_statement(idx: int, stmt: Dict[str, Any]) -> List[str]:
    """Retorna uma lista de achados (strings) para UM Statement."""
    achados: List[str] = []
    sid = stmt.get("Sid") or f"#{idx}"
    effect = str(stmt.get("Effect", "")).strip()
    if effect.lower() != "allow":
        return achados  # so Allow importa para privesc/exposicao

    actions = {str(a).lower() for a in _as_list(stmt.get("Action"))}
    not_actions = _as_list(stmt.get("NotAction"))
    resources = {str(r) for r in _as_list(stmt.get("Resource"))}
    not_resources = _as_list(stmt.get("NotResource"))
    principal = stmt.get("Principal")
    condition = stmt.get("Condition")

    admin_total = "*" in actions and "*" in resources
    if admin_total:
        achados.append(
            f"[{sid}] ADMIN EFETIVO: Action \"*\" + Resource \"*\" (Allow) - "
            f"equivalente a AdministratorAccess neste statement")

    for act in actions:
        if act in _PRIVESC_ACTIONS:
            extra = " + Resource \"*\"" if "*" in resources else ""
            achados.append(
                f"[{sid}] PRIVILEGE ESCALATION: acao sensivel '{act}'{extra}")

    for wc in _SENSITIVE_SERVICE_WILDCARDS:
        service = wc.split(":")[0] + ":*"
        if service in actions and "*" in resources:
            achados.append(
                f"[{sid}] WILDCARD DE SERVICO: '{service}' + Resource \"*\"")

    if not_actions:
        achados.append(
            f"[{sid}] NotAction usado ({', '.join(str(a) for a in not_actions)}) "
            f"- permite TUDO menos as acoes listadas, geralmente mais "
            f"permissivo do que aparenta")
    if not_resources:
        achados.append(
            f"[{sid}] NotResource usado - permite TODOS os recursos menos "
            f"os listados, revisar com cuidado")

    if principal == "*" or (isinstance(principal, dict) and
                            principal.get("AWS") == "*"):
        if not condition:
            achados.append(
                f"[{sid}] PRINCIPAL PUBLICO: Principal \"*\" sem Condition - "
                f"acesso publico irrestrito a este statement")
        else:
            achados.append(
                f"[{sid}] Principal \"*\" com Condition - confirmar que a "
                f"condicao de fato restringe o acesso (ex.: aws:SourceArn)")

    return achados


def cloud_iam_policy_lint_cli(args: str, timeout: float = 15.0) -> str:
    """Analisa heuristicamente um documento de politica IAM (AWS) local."""
    # import tardio: evita import circular com pentagent.tools.spec, que
    # importa o parser deste modulo (parse_cloud_iam_policy_lint).
    from pentagent.tools.spec import resolve_artifact

    toks = shlex.split((args or "").strip())
    if not toks:
        return "[erro] uso: cloud_iam_policy_lint <caminho-da-politica.json>"
    try:
        path = resolve_artifact(toks[0])
    except Exception as e:
        return f"[erro] {e}"

    try:
        with open(path, "r", encoding="utf-8") as fh:
            doc = json.load(fh)
    except (OSError, UnicodeDecodeError) as e:
        return f"[erro] nao foi possivel ler o arquivo: {e}"
    except ValueError as e:
        return f"[erro] JSON invalido: {e}"

    if not isinstance(doc, dict) or "Statement" not in doc:
        return "[erro] documento nao parece uma politica IAM (sem 'Statement')"

    statements = _as_list(doc.get("Statement"))
    achados: List[str] = []
    for i, stmt in enumerate(statements, 1):
        if isinstance(stmt, dict):
            achados.extend(_lint_statement(i, stmt))

    lines = [f"cloud_iam_policy_lint: {path}",
             f"  statements: {len(statements)} | achados: {len(achados)}"]
    if not achados:
        lines.append("  nenhum achado heuristico - revisao manual ainda "
                     "recomendada (toda heuristica tem falso negativo)")
    else:
        for a in achados:
            lines.append(f"  {a}")
    return "\n".join(lines)


def parse_cloud_iam_policy_lint(text: str) -> Dict[str, Any]:
    """Parser estruturado de cloud_iam_policy_lint para memoria/relatorio."""
    import re as _re
    out: Dict[str, Any] = {"path": "", "statements": 0, "achados": []}
    m = _re.search(r"cloud_iam_policy_lint:\s*(\S.*)$", text or "", _re.M)
    if m:
        out["path"] = m.group(1).strip()
    m = _re.search(r"statements:\s*(\d+)\s*\|\s*achados:\s*(\d+)", text or "")
    if m:
        out["statements"] = int(m.group(1))
    for line in (text or "").splitlines():
        line = line.strip()
        if line.startswith("[") and "]" in line:
            out["achados"].append(line)
    return out
