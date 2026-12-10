"""
pentagent.knowledge.external_ingest - Ingestao de trafego capturado
EXTERNAMENTE (Fase 69 - fundacao de proxy/extensao).

Inspirado na integracao de proxy/extensao de browser da CyberStrikeAI: alem
da execucao autonoma das ferramentas nativas, o operador pode capturar
trafego manualmente (um proxy local, uma extensao de browser) e alimentar o
MESMO TargetGraph com o que capturou. Esta fase cobre so a FUNDACAO - a
extensao de browser em si fica para depois; aqui so o pipeline que recebe
uma URL+status capturados e decide o que fazer com eles.

Dois principios nao-negociaveis, OS MESMOS do resto do projeto:
  1. "a IA nunca e a autoridade" se estende a "o canal externo tambem nao e
     autoridade": um dado capturado fora do loop do agente passa pelo MESMO
     Scope que qualquer comando nativo passaria (via Guard.evaluate) ANTES
     de entrar no grafo - nunca aceita silenciosamente dado fora de escopo.
  2. Reaproveita o pipeline de ingestao JA EXISTENTE
     (`TargetGraph.ingest("http_probe", ...)`, usado por http_probe/
     http_request/dir_fuzz) em vez de inventar um caminho paralelo que
     duplicaria logica de deduplicacao/edges - a URL capturada entra no
     grafo exatamente como se um http_probe nativo tivesse encontrado.
"""
from __future__ import annotations

from typing import Dict, Optional
from urllib.parse import urlparse


def ingest_external_http(graph, scope, url: str, *,
                         status: Optional[int] = None,
                         method: str = "GET",
                         source: str = "captura-externa") -> Dict[str, object]:
    """Tenta adicionar UMA requisicao/resposta HTTP capturada externamente
    ao TargetGraph. Verifica escopo PRIMEIRO - se o host nao estiver
    autorizado (ou estiver na denylist), devolve `accepted: False` com o
    motivo e NAO toca o grafo. Nunca levanta excecao por URL malformada -
    um proxy externo pode mandar lixo, isso e um `accepted: False`, nao uma
    falha do run inteiro.
    """
    url = (url or "").strip()
    if not url:
        return {"accepted": False, "reason": "URL vazia", "host": ""}
    try:
        host = urlparse(url).hostname or ""
    except ValueError:
        host = ""
    if not host:
        return {"accepted": False, "reason": f"URL invalida: '{url}'",
               "host": ""}
    if scope.is_denied(host):
        return {"accepted": False,
               "reason": f"alvo explicitamente NAO autorizado (denylist): '{host}'",
               "host": host}
    if not scope.contains_host(host):
        return {"accepted": False,
               "reason": f"alvo fora do escopo: '{host}'", "host": host}

    added = graph.ingest(
        "http_probe", {"urls": [{"url": url, "status": status}]},
        command=f"external_capture [{source}] {method} {url}")
    return {"accepted": True, "host": host, "url": url, **added}
