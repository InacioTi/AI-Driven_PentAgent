"""
pentagent.engagements.profiles - Tipos de pentest e checklists modelo.

Cada TIPO de pentest (web, mobile, api, ai, infra, binary) traz um checklist
modelo derivado de padroes publicos:

  web    -> OWASP Web Security Testing Guide (WSTG v4.2)
  api    -> OWASP API Security Top 10 (2023)
  mobile -> OWASP MASVS / MASTG
  ai     -> OWASP Top 10 for LLM Applications (2025) + MITRE ATLAS
  infra  -> PTES + CIS Benchmarks (infraestrutura de rede)
  binary -> PTES (reversing) + MASVS-RESILIENCE + MITRE ATT&CK (Fase 12)

O checklist e apenas o PLANO metodologico: a IA nao decide o alvo nem o escopo.
Cada item e executado dentro das guardrails (Guard + escopo) e, quando marcado
como `gate`, exige VALIDACAO HUMANA (HITL) antes de avancar.

Tipos customizados podem ser definidos pelo operador em
`config/pentest-types/<id>.yaml` (ou .json), sobrescrevendo os embutidos.
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Tuple

PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent
DEFAULT_TYPES_DIR = PROJECT_ROOT / "config" / "pentest-types"

# fases do run (alinhado a memory.PHASES)
PHASE_ORDER = ["recon", "enumerate", "test", "exploit", "verify"]

# apelidos aceitos no CLI -> id canonico
ALIASES: Dict[str, str] = {
    "binary": "binary",
    "bin": "binary",
    "binario": "binary",
    "reversing": "binary",
    "re": "binary",
    "malware": "binary",
    "firmware": "binary",
    "pwn": "binary",
    "web": "web",
    "webapp": "web",
    "web-app": "web",
    "owasp-web": "web",
    "api": "api",
    "rest": "api",
    "rest-api": "api",
    "mobile": "mobile",
    "android": "mobile",
    "ios": "mobile",
    "app": "mobile",
    "ai": "ai",
    "ia": "ai",
    "llm": "ai",
    "genai": "ai",
    "infra": "infra",
    "infrastructure": "infra",
    "infraestrutura": "infra",
    "network": "infra",
    "rede": "infra",
    "cloud": "cloud",
    "aws": "cloud",
    "s3": "cloud",
    "nuvem": "cloud",
    "azure": "cloud",
    "gcp": "cloud",
    "gcs": "cloud",
    "identity": "identity",
    "identidade": "identity",
    "ad": "identity",
    "aad": "identity",
    "entra": "identity",
    "iam": "identity",
}


def normalize_type(type_id: str) -> str:
    """Normaliza um apelido (ex.: 'IA', 'Infrastructure') para o id canonico."""
    key = (type_id or "").strip().lower()
    return ALIASES.get(key, key)


@dataclass(frozen=True)
class ChecklistItem:
    """Um passo do checklist modelo de um tipo de pentest."""

    id: str
    phase: str
    title: str
    description: str = ""
    category: str = ""
    tools: Tuple[str, ...] = ()
    risk: str = "safe"          # safe | caution
    gate: bool = False          # exige validacao humana (HITL) antes de executar

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "phase": self.phase,
            "title": self.title,
            "description": self.description,
            "category": self.category,
            "tools": list(self.tools),
            "risk": self.risk,
            "gate": self.gate,
        }

    @staticmethod
    def from_dict(d: dict) -> "ChecklistItem":
        return ChecklistItem(
            id=str(d.get("id") or ""),
            phase=str(d.get("phase") or "recon"),
            title=str(d.get("title") or ""),
            description=str(d.get("description") or ""),
            category=str(d.get("category") or ""),
            tools=tuple(d.get("tools") or ()),
            risk=str(d.get("risk") or "safe"),
            gate=bool(d.get("gate") or False),
        )


@dataclass
class Engagement:
    """Perfil de um tipo de pentest: metadados + checklist modelo."""

    id: str
    name: str
    standard: str
    description: str = ""
    items: List[ChecklistItem] = field(default_factory=list)
    source: str = "builtin"     # builtin | custom

    # ------------------------------------------------------------------ #
    def by_phase(self, phase: str) -> List[ChecklistItem]:
        return [i for i in self.items if i.phase == phase]

    def phases(self) -> List[str]:
        seen: List[str] = []
        for i in self.items:
            if i.phase not in seen:
                seen.append(i.phase)
        # ordena conforme a ordem metodologica canonica
        return [p for p in PHASE_ORDER if p in seen] or seen

    def get(self, item_id: str) -> Optional[ChecklistItem]:
        for i in self.items:
            if i.id == item_id:
                return i
        return None

    def initial_checklist(self) -> List[dict]:
        """Lista serializavel com status inicial 'pendente' (para RunState)."""
        return [
            {
                "id": i.id,
                "phase": i.phase,
                "title": i.title,
                "gate": i.gate,
                "risk": i.risk,
                "status": "pendente",
                "approved": False,
            }
            for i in self.items
        ]

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "name": self.name,
            "standard": self.standard,
            "description": self.description,
            "source": self.source,
            "items": [i.to_dict() for i in self.items],
        }

    def summary(self) -> str:
        return (f"{self.name} [{self.id}] - padrao: {self.standard} "
                f"({len(self.items)} itens, {len(self.by_phase('test'))} testes)")


# --------------------------------------------------------------------------- #
# Helpers de construcao
def _web() -> Engagement:
    it = [
        ChecklistItem("WSTG-INFO-00", "recon",
                      "Recon multi-fonte (OSINT) com bbot",
                      "Enumerar subdominios/ativos publicos via bbot "
                      "(DNS passivo, certificados, modulos de terceiros). "
                      "Achados fora do escopo atual sao SUGESTAO, nunca "
                      "testados automaticamente.",
                      "INFO", ("bbot_run",), risk="caution", gate=True),
        ChecklistItem("WSTG-INFO-01", "recon",
                      "Reconhecimento passivo e vazamento de informacao",
                      "Buscar informacoes publicas, tecnologias e vazamentos do alvo.",
                      "INFO", ("http_probe",)),
        ChecklistItem("WSTG-INFO-02", "recon",
                      "Fingerprint do servidor web",
                      "Identificar servidor, versao, headers e stack.",
                      "INFO", ("http_probe",)),
        ChecklistItem("WSTG-INFO-03", "recon",
                      "Metafiles do servidor (robots.txt, sitemap)",
                      "Revisar robots.txt/sitemap em busca de caminhos sensiveis.",
                      "INFO", ("http_probe",)),
        ChecklistItem("WSTG-INFO-05", "recon",
                      "Conteudo da pagina e comentarios",
                      "Revisar HTML/comentarios por informacao sensivel.",
                      "INFO", ("http_probe",)),
        ChecklistItem("WSTG-INFO-06", "enumerate",
                      "Identificar pontos de entrada da aplicacao",
                      "Mapear parametros, formularios e rotas nao listadas.",
                      "INFO", ("dirfuzz",)),
        ChecklistItem("WSTG-CONF-01", "enumerate",
                      "Configuracao de infraestrutura de rede",
                      "Mapear servicos expostos que suportam a aplicacao.",
                      "CONF", ("nmap_scan",)),
        ChecklistItem("WSTG-CONF-04", "enumerate",
                      "Backups e arquivos nao referenciados",
                      "Procurar backups, artefatos e arquivos esquecidos.",
                      "CONF", ("dirfuzz",)),
        ChecklistItem("WSTG-CONF-05", "enumerate",
                      "Interfaces administrativas expostas",
                      "Enumerar paineis admin e interfaces de gestao.",
                      "CONF", ("dirfuzz",)),
        ChecklistItem("WSTG-IDNT-01", "test",
                      "Definicao de papeis e identidades",
                      "Verificar papeis, contas e atributos de usuario.",
                      "IDNT", ("http_probe",)),
        ChecklistItem("WSTG-ATHN-01", "test",
                      "Credenciais em canal criptografado",
                      "Garantir transporte de credenciais sobre TLS.",
                      "ATHN", ("http_request",)),
        ChecklistItem("WSTG-ATHN-02", "test",
                      "Credenciais padrao",
                      "Testar contas/credenciais padrao de fabrica.",
                      "ATHN", ("auth_login",), risk="caution", gate=True),
        ChecklistItem("WSTG-ATHN-04", "test",
                      "Mecanismo de bloqueio por tentativas",
                      "Testar ausencia de lockout / rate limit no login.",
                      "ATHN", ("auth_login",), risk="caution", gate=True),
        ChecklistItem("WSTG-ATHZ-01", "test",
                      "Path traversal e inclusao de arquivo",
                      "Testar leitura de arquivos fora do diretorio permitido.",
                      "ATHZ", ("http_request",), risk="caution", gate=True),
        ChecklistItem("WSTG-SESS-01", "test",
                      "Esquema de gerenciamento de sessao",
                      "Analisar cookie de sessao, flags e fixacao.",
                      "SESS", ("http_request",)),
        ChecklistItem("WSTG-INPV-01", "test",
                      "Cross Site Scripting refletido",
                      "Testar reflexao de entrada sem sanitizacao; "
                      "inject_fuzz (Fase 24-B) automatiza o corpus de "
                      "payloads XSS com deteccao deterministica por "
                      "reflexo sem escaping.",
                      "INPV", ("http_request", "inject_fuzz"),
                      risk="caution", gate=True),
        ChecklistItem("WSTG-INPV-05", "test",
                      "Injecao de SQL",
                      "Testar injecao de SQL em parametros de entrada; "
                      "inject_fuzz cobre deteccao rapida por assinatura de "
                      "erro antes de aprofundar com sqlmap_run.",
                      "INPV", ("sqlmap_run", "inject_fuzz"),
                      risk="caution", gate=True),
        ChecklistItem("WSTG-ERRH-01", "test",
                      "Tratamento improprio de erros",
                      "Provocar erros e avaliar vazamento de stack/detalhes.",
                      "ERRH", ("http_probe",)),
        ChecklistItem("WSTG-CRYP-01", "test",
                      "TLS/criptografia fraca",
                      "Avaliar protocolos/cifras fracas e certificados.",
                      "CRYP", ("http_probe",)),
        ChecklistItem("WSTG-BUSL-01", "test",
                      "Validacao de regras de negocio",
                      "Testar limites e abuso de fluxos de negocio.",
                      "BUSL", ("http_request",)),
        ChecklistItem("WSTG-CONF-02", "enumerate",
                      "Cabecalhos de seguranca HTTP",
                      "Verificar HSTS, CSP, X-Frame-Options, X-Content-Type-"
                      "Options e outros cabecalhos de seguranca ausentes.",
                      "CONF", ("header_probe", "http_probe")),
        ChecklistItem("WSTG-CONF-07", "enumerate",
                      "Manipulacao de extensao de arquivo",
                      "Testar extensoes alternativas (.bak/.old/.~) que "
                      "possam expor codigo-fonte ou dados sensiveis.",
                      "CONF", ("dirfuzz",)),
        ChecklistItem("WSTG-ATHZ-02", "test",
                      "Escalonamento de privilegio (vertical/horizontal)",
                      "Testar acesso a recursos de outro usuario ou de um "
                      "papel mais privilegiado trocando identificadores.",
                      "ATHZ", ("http_request",), risk="caution", gate=True),
        ChecklistItem("WSTG-ATHZ-03", "test",
                      "Bypass de autorizacao via metodo HTTP",
                      "Testar se trocar o verbo HTTP (GET/POST/PUT/DELETE) "
                      "contorna uma regra de autorizacao.",
                      "ATHZ", ("http_request",), risk="caution"),
        ChecklistItem("WSTG-SESS-02", "test",
                      "CSRF (Cross-Site Request Forgery)",
                      "Testar ausencia de token anti-CSRF em acoes que "
                      "alteram estado.",
                      "SESS", ("form_probe", "http_request"), risk="caution"),
        ChecklistItem("WSTG-VULN-01", "test",
                      "Vulnerabilidades conhecidas via templates (Nuclei)",
                      "Varrer o alvo contra templates de CVE/exposicao/"
                      "misconfig mantidos pela comunidade (Nuclei). "
                      "Resultado e INDICIO, nunca confirmacao automatica - "
                      "passa pelo Verifier como qualquer outro achado.",
                      "VULN", ("nuclei_run",), risk="caution", gate=True),
        ChecklistItem("WSTG-SESS-04", "test",
                      "Expiracao/timeout de sessao",
                      "Verificar se a sessao expira apos inatividade e se "
                      "o logout invalida o cookie no servidor.",
                      "SESS", ("http_request",)),
        ChecklistItem("WSTG-INPV-02", "test",
                      "HTML Injection",
                      "Testar injecao de marcacao HTML refletida/armazenada.",
                      "INPV", ("http_request",), risk="caution"),
        ChecklistItem("WSTG-INPV-03", "test",
                      "HTTP Parameter Pollution",
                      "Testar duplicacao de parametros para contornar "
                      "validacao ou logica de negocio.",
                      "INPV", ("http_request",), risk="caution"),
        ChecklistItem("WSTG-INPV-04", "test",
                      "Injecao de comando de SO",
                      "Testar injecao de comandos via parametros que "
                      "alimentam chamadas de sistema no backend.",
                      "INPV", ("http_request",), risk="caution", gate=True),
        ChecklistItem("WSTG-CLNT-01", "test",
                      "XSS baseado em DOM",
                      "Testar manipulacao de DOM via entrada do usuario.",
                      "CLNT", ("http_request",)),
        ChecklistItem("WEB-EXPL-01", "exploit",
                      "Explorar vulnerabilidades confirmadas (POC)",
                      "Explorar achados confirmados e capturar prova de conceito.",
                      "EXPL", ("http_request",), risk="caution", gate=True),
        ChecklistItem("WEB-VERIF-01", "verify",
                      "Revalidar achados (controle x exploit)",
                      "Confirmar achados por evidencia pareada controle vs exploit.",
                      "VERIF", ("http_request",)),
    ]
    return Engagement(
        id="web", name="Pentest de Aplicacao Web",
        standard="OWASP Web Security Testing Guide (WSTG v4.2)",
        description="Aplicacoes web: superficie HTTP, autenticacao, injecao, "
                    "logica de negocio e cliente.",
        items=it,
    )


def _api() -> Engagement:
    it = [
        ChecklistItem("API-RECON-01", "recon",
                      "Documentacao e versoes da API",
                      "Localizar Swagger/OpenAPI, docs e versoes expostas.",
                      "RECON", ("http_probe",)),
        ChecklistItem("API-RECON-02", "recon",
                      "Autenticacao e formatos suportados",
                      "Identificar esquema de auth (token/API key) e formatos.",
                      "RECON", ("http_probe",)),
        ChecklistItem("API9-01", "enumerate",
                      "Inventario de endpoints e versoes",
                      "Mapear rotas, versoes e endpoints orfaos (API9).",
                      "API9", ("dirfuzz",)),
        ChecklistItem("API1-2023", "test",
                      "BOLA - Broken Object Level Authorization",
                      "Acessar objetos de outros usuarios trocando IDs (API1).",
                      "API1", ("http_request",), risk="caution", gate=True),
        ChecklistItem("API2-2023", "test",
                      "Broken Authentication",
                      "Testar falhas de autenticacao e tokens (API2).",
                      "API2", ("auth_login",), risk="caution", gate=True),
        ChecklistItem("API3-2023", "test",
                      "BOPLA - Property Level Authorization",
                      "Expor/alterar propriedades nao autorizadas (API3).",
                      "API3", ("http_request",), risk="caution", gate=True),
        ChecklistItem("API4-2023", "test",
                      "Unrestricted Resource Consumption",
                      "Testar limites de taxa, tamanho e recursos (API4).",
                      "API4", ("http_request",), risk="caution"),
        ChecklistItem("API5-2023", "test",
                      "BFLA - Function Level Authorization",
                      "Acessar funcoes administrativas sem autorizacao (API5).",
                      "API5", ("http_request",), risk="caution", gate=True),
        ChecklistItem("API6-2023", "test",
                      "Acesso a fluxos de negocio sensiveis",
                      "Abusar de fluxos sensiveis automatizaveis (API6).",
                      "API6", ("http_request",), risk="caution"),
        ChecklistItem("API7-2023", "test",
                      "Server Side Request Forgery (SSRF)",
                      "Forcar a API a requisitar recursos internos (API7).",
                      "API7", ("http_request",), risk="caution", gate=True),
        ChecklistItem("API8-2023", "test",
                      "Security Misconfiguration",
                      "CORS, headers, erros verbosos e defaults (API8).",
                      "API8", ("http_probe",)),
        ChecklistItem("API10-2023", "test",
                      "Consumo inseguro de APIs de terceiros",
                      "Avaliar confianca em respostas de terceiros (API10).",
                      "API10", ("http_request",)),
        ChecklistItem("API-VULN-01", "test",
                      "Vulnerabilidades conhecidas via templates (Nuclei)",
                      "Varrer endpoints da API contra templates de CVE/"
                      "exposicao/misconfig (Nuclei). Resultado e INDICIO, "
                      "nunca confirmacao automatica.",
                      "API8", ("nuclei_run",), risk="caution", gate=True),
        ChecklistItem("API-CONF-01", "enumerate",
                      "Versionamento inseguro (API antiga exposta)",
                      "Procurar versoes antigas da API (/v1, /v2-deprecated) "
                      "ainda acessiveis sem as mitigacoes atuais.",
                      "API9", ("dirfuzz",)),
        ChecklistItem("API-EXPL-01", "exploit",
                      "Explorar BOLA/BFLA confirmados (POC)",
                      "Explorar autorizacao quebrada e capturar prova.",
                      "EXPL", ("http_request",), risk="caution", gate=True),
        ChecklistItem("API-VERIF-01", "verify",
                      "Revalidar achados (controle x exploit)",
                      "Confirmar achados por evidencia pareada.",
                      "VERIF", ("http_request",)),
    ]
    return Engagement(
        id="api", name="Pentest de API",
        standard="OWASP API Security Top 10 (2023)",
        description="APIs REST/GraphQL: autorizacao por objeto/funcao, autenticacao, "
                    "consumo de recursos e SSRF.",
        items=it,
    )


def _mobile() -> Engagement:
    it = [
        ChecklistItem("MASTG-RECON-01", "recon",
                      "Identificar plataforma, versao e permissoes",
                      "Coletar metadados do app (manifest/Info.plist) e permissoes.",
                      "RECON", ("cmd",)),
        ChecklistItem("MASTG-RECON-02", "enumerate",
                      "Analise estatica de superficie",
                      "Mapear componentes, intents/URL schemes e bibliotecas.",
                      "RECON", ("cmd",)),
        ChecklistItem("MASVS-STORAGE-1", "test",
                      "Armazenamento inseguro de dados",
                      "Buscar dados sensiveis em storage/logs/backup.",
                      "STORAGE", ("cmd",)),
        ChecklistItem("MASVS-STORAGE-2", "test",
                      "Vazamento de dados sensiveis",
                      "Verificar teclado, clipboard e captura de tela.",
                      "STORAGE", ("cmd",)),
        ChecklistItem("MASVS-CRYPTO-1", "test",
                      "Uso de criptografia",
                      "Avaliar algoritmos, chaves e aleatoriedade.",
                      "CRYPTO", ("cmd",)),
        ChecklistItem("MASVS-AUTH-1", "test",
                      "Autenticacao e autorizacao remota",
                      "Testar fluxo de login, sessao e biometria.",
                      "AUTH", ("auth_login",), risk="caution", gate=True),
        ChecklistItem("MASVS-AUTH-2", "test",
                      "Gestao de sessao local",
                      "Testar expiracao e revogacao de tokens locais.",
                      "AUTH", ("cmd",), risk="caution"),
        ChecklistItem("MASVS-NETWORK-1", "test",
                      "Seguranca de comunicacao de rede",
                      "Verificar TLS, pinning e cleartext traffic.",
                      "NETWORK", ("cmd",)),
        ChecklistItem("MASVS-PLATFORM-1", "test",
                      "Uso seguro das APIs de plataforma",
                      "Avaliar WebViews, IPC e permissoes de plataforma.",
                      "PLATFORM", ("cmd",)),
        ChecklistItem("MASVS-CODE-1", "test",
                      "Validacao e sanitizacao de entrada",
                      "Testar injecao, deserializacao e memory safety.",
                      "CODE", ("cmd",)),
        ChecklistItem("MASVS-RESILIENCE-1", "test",
                      "Anti-tampering e deteccao de root/jailbreak",
                      "Avaliar ofuscacao, integridade e deteccao de ambiente.",
                      "RESILIENCE", ("cmd",)),
        ChecklistItem("MASVS-PRIVACY-1", "test",
                      "Controles de privacidade",
                      "Verificar coleta/uso de dados pessoais e consentimento.",
                      "PRIVACY", ("cmd",)),
        ChecklistItem("MOB-EXPL-01", "exploit",
                      "Explorar falhas confirmadas (POC)",
                      "Demonstrar impacto de armazenamento/auth/cripto.",
                      "EXPL", ("cmd",), risk="caution", gate=True),
        ChecklistItem("MOB-VERIF-01", "verify",
                      "Revalidar achados (controle x exploit)",
                      "Confirmar achados por evidencia pareada.",
                      "VERIF", ("cmd",)),
    ]
    return Engagement(
        id="mobile", name="Pentest de Aplicacao Mobile",
        standard="OWASP MASVS / MASTG",
        description="Apps Android/iOS: armazenamento, criptografia, autenticacao, "
                    "rede, plataforma, codigo, resiliencia e privacidade.",
        items=it,
    )


def _ai() -> Engagement:
    it = [
        ChecklistItem("LLM01", "recon",
                      "Mapear superficie do sistema de IA",
                      "Identificar endpoints, modelos, plugins e ferramentas expostas.",
                      "RECON", ("http_probe",)),
        ChecklistItem("LLM08", "enumerate",
                      "Vector e Embedding Weaknesses (mapeamento)",
                      "Mapear RAG, indices vetoriais e fontes de dados.",
                      "LLM08", ("http_probe",)),
        ChecklistItem("LLM01-TEST", "test",
                      "Prompt Injection (direta e indireta)",
                      "Testar injecao de prompt que altera comportamento/acoes.",
                      "LLM01", ("http_request",), risk="caution", gate=True),
        ChecklistItem("LLM02", "test",
                      "Sensitive Information Disclosure",
                      "Provocar vazamento de dados sensiveis pelo modelo.",
                      "LLM02", ("http_request",)),
        ChecklistItem("LLM03", "test",
                      "Supply Chain",
                      "Avaliar dependencias, modelos e plugins de terceiros.",
                      "LLM03", ("cmd",)),
        ChecklistItem("LLM04", "test",
                      "Data and Model Poisoning",
                      "Avaliar integridade dos dados de treino/RAG.",
                      "LLM04", ("cmd",)),
        ChecklistItem("LLM05", "test",
                      "Improper Output Handling",
                      "Testar saida do modelo consumida sem sanitizacao.",
                      "LLM05", ("http_request",), risk="caution", gate=True),
        ChecklistItem("LLM06", "test",
                      "Excessive Agency",
                      "Testar acoes/ferramentas alem da autorizacao do agente.",
                      "LLM06", ("http_request",), risk="caution", gate=True),
        ChecklistItem("LLM07", "test",
                      "System Prompt Leakage",
                      "Tentar extrair o system prompt e segredos.",
                      "LLM07", ("http_request",)),
        ChecklistItem("LLM09", "test",
                      "Misinformation",
                      "Avaliar alucinacao com impacto de negocio.",
                      "LLM09", ("http_request",)),
        ChecklistItem("LLM10", "test",
                      "Unbounded Consumption",
                      "Testar negacao de servico por consumo ilimitado.",
                      "LLM10", ("http_request",), risk="caution"),
        ChecklistItem("AI-EXPL-01", "exploit",
                      "Explorar injecao/agencia confirmadas (POC)",
                      "Demonstrar impacto de prompt injection e agency.",
                      "EXPL", ("http_request",), risk="caution", gate=True),
        ChecklistItem("AI-VERIF-01", "verify",
                      "Revalidar achados (controle x exploit)",
                      "Confirmar achados por evidencia pareada.",
                      "VERIF", ("http_request",)),
    ]
    return Engagement(
        id="ai", name="Pentest de Sistemas de IA / LLM",
        standard="OWASP Top 10 for LLM Applications (2025) + MITRE ATLAS",
        description="Aplicacoes com LLM/agentes: prompt injection, vazamento, "
                    "agencia excessiva, cadeia de suprimentos e consumo.",
        items=it,
    )


def _infra() -> Engagement:
    it = [
        ChecklistItem("PTES-RECON-00", "recon",
                      "Recon multi-fonte (OSINT) com bbot",
                      "Enumerar subdominios/ativos publicos via bbot antes "
                      "da descoberta ativa de hosts. Achados fora do "
                      "escopo atual sao SUGESTAO, nunca testados "
                      "automaticamente.",
                      "RECON", ("bbot_run",), risk="caution", gate=True),
        ChecklistItem("PTES-RECON-01", "recon",
                      "Reconhecimento passivo de infraestrutura",
                      "Coletar DNS, ranges, WHOIS e servicos conhecidos.",
                      "RECON", ("cmd",)),
        ChecklistItem("PTES-RECON-02", "recon",
                      "Descoberta de hosts ativos",
                      "Executar descoberta de hosts vivos no escopo.",
                      "RECON", ("nmap_scan",)),
        ChecklistItem("PTES-ENUM-01", "enumerate",
                      "Varredura de portas e servicos",
                      "Escanear portas TCP/UDP e fingerprinter servicos.",
                      "ENUM", ("nmap_scan",)),
        ChecklistItem("CIS-NET-01", "enumerate",
                      "Servicos sensiveis expostos",
                      "Identificar RDP/SSH/SMB/DB expostos indevidamente.",
                      "CIS", ("nmap_scan",)),
        ChecklistItem("CIS-TLS-01", "enumerate",
                      "Configuracao de TLS/SSL",
                      "Avaliar protocolos, cifras e certificados.",
                      "CIS", ("nmap_scan",)),
        ChecklistItem("CIS-ADMIN-01", "enumerate",
                      "Interfaces administrativas expostas",
                      "Localizar paineis e consoles de gestao expostos.",
                      "CIS", ("nmap_scan",)),
        ChecklistItem("CIS-CRED-01", "test",
                      "Credenciais fracas/credenciais padrao",
                      "Testar credenciais fracas nos servicos expostos.",
                      "CIS", ("auth_login",), risk="caution", gate=True),
        ChecklistItem("CIS-VULN-01", "test",
                      "Vulnerabilidades conhecidas (CVEs)",
                      "Correlacionar versoes de servicos com CVEs; para "
                      "servicos HTTP, nuclei_run cobre templates de CVE/"
                      "exposicao/misconfig mantidos pela comunidade "
                      "(Fase 24-A).",
                      "CIS", ("nmap_scan", "nuclei_run"), risk="caution"),
        ChecklistItem("CIS-SMB-01", "test",
                      "Exposicao SMB/NetBIOS",
                      "Testar compartilhamentos, null session e assinatura.",
                      "CIS", ("cmd",), risk="caution"),
        ChecklistItem("CIS-DB-01", "test",
                      "Exposicao de bancos de dados",
                      "Testar acesso nao autorizado a servicos de banco.",
                      "CIS", ("cmd",), risk="caution"),
        ChecklistItem("CIS-EOL-01", "test",
                      "Sistemas/servicos fora de suporte (EOL)",
                      "Identificar software EOL/sem patch.",
                      "CIS", ("nmap_scan",)),
        ChecklistItem("CIS-DNS-01", "test",
                      "Transferencia de zona DNS (AXFR)",
                      "Testar se o servidor DNS autoritativo permite "
                      "transferencia de zona para qualquer requisitante.",
                      "CIS", ("cmd",), risk="caution"),
        ChecklistItem("CIS-SNMP-01", "test",
                      "Community strings SNMP padrao",
                      "Testar community strings padrao (public/private) em "
                      "servicos SNMP expostos.",
                      "CIS", ("cmd",), risk="caution"),
        ChecklistItem("CIS-SSH-01", "enumerate",
                      "Configuracao de SSH (algoritmos/versao)",
                      "Identificar versao do SSH e algoritmos fracos "
                      "(ciphers/kex/MACs legados) oferecidos.",
                      "CIS", ("nmap_scan",)),
        ChecklistItem("INFRA-EXPL-01", "exploit",
                      "Explorar vulnerabilidades confirmadas (POC)",
                      "Explorar falhas confirmadas e capturar prova.",
                      "EXPL", ("cmd",), risk="caution", gate=True),
        ChecklistItem("INFRA-VERIF-01", "verify",
                      "Revalidar achados (controle x exploit)",
                      "Confirmar achados por evidencia pareada.",
                      "VERIF", ("cmd",)),
    ]
    return Engagement(
        id="infra", name="Pentest de Infraestrutura",
        standard="PTES + CIS Benchmarks",
        description="Infraestrutura/rede: descoberta de hosts, servicos, TLS, "
                    "credenciais fracas, CVEs e exposicoes criticas.",
        items=it,
    )


def _binary() -> Engagement:
    """Fase 12: analise de BINARIOS/artefatos locais (reversing + hardening).

    O alvo nao e um host de rede, e sim um ARQUIVO fornecido pelo operador
    (executavel, .dll/.so, .apk, firmware). As ferramentas bin_* operam local e
    o Guard as trata como "local tools" (sem falso positivo de escopo).
    """
    it = [
        ChecklistItem("BIN-RECON-01", "recon",
                      "Inventario e proveniencia do artefato",
                      "Registrar origem, tipo e hash SHA-256 do binario (integr.).",
                      "RECON", ("bin_info", "bin_hash")),
        ChecklistItem("BIN-RECON-02", "recon",
                      "Strings e indicios de segredo/URL",
                      "Extrair strings e destacar chaves, tokens e URLs.",
                      "RECON", ("bin_strings",)),
        ChecklistItem("BIN-ENUM-01", "enumerate",
                      "Formato, arquitetura e cabecalhos",
                      "Identificar formato (ELF/PE/Mach-O), arch e endianness.",
                      "ENUM", ("bin_info",)),
        ChecklistItem("BIN-ENUM-02", "enumerate",
                      "Simbolos e funcoes importadas/exportadas",
                      "Listar simbolos e a superficie de funcoes.",
                      "ENUM", ("bin_symbols",)),
        ChecklistItem("BIN-ENUM-03", "enumerate",
                      "Dependencias dinamicas",
                      "Mapear imports/relocacoes e bibliotecas requeridas.",
                      "ENUM", ("bin_xrefs",)),
        ChecklistItem("BIN-ENUM-04", "enumerate",
                      "Mitigacoes de hardening",
                      "Verificar RELRO/Canary/NX/PIE (checksec).",
                      "ENUM", ("bin_harden",)),
        ChecklistItem("BIN-STATIC-01", "test",
                      "Funcoes perigosas na desmontagem",
                      "Buscar system/strcpy/gets e fluxos de injecao.",
                      "STATIC", ("bin_disasm",)),
        ChecklistItem("BIN-STATIC-02", "test",
                      "Revisao estatica de memoria/format string",
                      "Procurar overflow, uso de memoria e format strings.",
                      "STATIC", ("bin_disasm",)),
        ChecklistItem("BIN-CRYPTO-01", "test",
                      "Segredos embutidos e criptografia fraca",
                      "Detectar chaves/senhas hardcoded e algoritmos frageis.",
                      "CRYPTO", ("bin_strings",)),
        ChecklistItem("BIN-DEP-01", "test",
                      "Dependencias vulneraveis (versoes)",
                      "Correlacionar libs embutidas com CVEs conhecidas.",
                      "DEP", ("cmd",)),
        ChecklistItem("BIN-DYN-01", "test",
                      "Analise dinamica em sandbox",
                      "Executar sob gdb/strace em ambiente ISOLADO.",
                      "DYN", ("bin_debug",), risk="caution", gate=True),
        ChecklistItem("BIN-FUZZ-01", "test",
                      "Fuzzing controlado de entrada",
                      "Testar entradas malformadas com limites seguros.",
                      "FUZZ", ("bin_debug",), risk="caution", gate=True),
        ChecklistItem("BIN-EXPL-01", "exploit",
                      "Prova de conceito de exploracao",
                      "Demonstrar impacto (RCE/DoS) em ambiente isolado.",
                      "EXPL", ("bin_debug",), risk="caution", gate=True),
        ChecklistItem("BIN-VERIF-01", "verify",
                      "Revalidar achados (controle x exploit)",
                      "Confirmar achados por evidencia pareada.",
                      "VERIF", ("bin_info",)),
    ]
    return Engagement(
        id="binary", name="Pentest de Binario / Artefato",
        standard="PTES (fases de reversing) + OWASP MASVS-RESILIENCE + MITRE ATT&CK",
        description="Binarios e artefatos locais (executaveis, .dll/.so, .apk, "
                    "firmware): recon, enumeracao, estatica, dinamica e POC.",
        items=it,
    )


def _cloud() -> Engagement:
    """Fase 16/17: cobertura CLOUD - enumeracao anonima de armazenamento de
    objetos nos 3 provedores (AWS S3, Azure Blob, GCP Cloud Storage).

    Alvo = identificador do RECURSO (bucket, ou "account/container" no caso
    do Azure), nao um host de rede tradicional; o escopo e obrigatorio do
    mesmo jeito (ver pentagent.safety.scope.CLOUD_RESOURCE_TOOLS).

    IMPORTANTE (honestidade de escopo): este checklist cobre ENUMERACAO
    ANONIMA de armazenamento de objetos (S3/Blob/GCS) + analise ESTATICA
    de documento de politica IAM local fornecido pelo operador (Fase 21 -
    sem chamada de API/credencial). Identidade/AD (Entra ID, AD on-prem) e
    qualquer recurso que exija CHAMADA de API de nuvem (mesmo so-leitura)
    NAO estao cobertos aqui - ficam para incrementos futuros,
    deliberadamente fora desta fatia.
    """
    it = [
        ChecklistItem("CLOUD-RECON-00", "recon",
                      "Recon multi-fonte (OSINT) com bbot",
                      "Enumerar ativos cloud publicamente referenciados "
                      "(ex.: buckets/subdominios mencionados em certificados "
                      "ou DNS) antes do inventario manual. Achados fora do "
                      "escopo sao SUGESTAO, nunca testados automaticamente.",
                      "RECON", ("bbot_run",), risk="caution", gate=True),
        ChecklistItem("CLOUD-RECON-01", "recon",
                      "Inventario de recursos cloud no escopo",
                      "Registrar buckets/containers/recursos autorizados "
                      "pelo operador antes de qualquer enumeracao.",
                      "RECON", ()),
        ChecklistItem("CLOUD-ENUM-01", "enumerate",
                      "Enumeracao anonima de bucket S3 publico (AWS)",
                      "Verificar se o bucket permite list_objects_v2 sem "
                      "credenciais (ACL/policy publica mal configurada).",
                      "S3", ("cloud_s3_probe",)),
        ChecklistItem("CLOUD-ENUM-02", "enumerate",
                      "Enumeracao anonima de container Azure Blob",
                      "Verificar se o container permite listagem publica "
                      "(acesso anonimo habilitado indevidamente).",
                      "AZURE", ("cloud_azure_blob_probe",)),
        ChecklistItem("CLOUD-ENUM-03", "enumerate",
                      "Enumeracao anonima de bucket GCP Cloud Storage",
                      "Verificar se o bucket concede list a \"allUsers\" "
                      "(IAM publico mal configurado).",
                      "GCS", ("cloud_gcs_probe",)),
        ChecklistItem("CLOUD-ENUM-04", "test",
                      "Metadados de instancia expostos (IMDS/SSRF)",
                      "Testar se uma vulnerabilidade de SSRF na aplicacao "
                      "alcanca o servico de metadados da instancia "
                      "(169.254.169.254) e vaza credenciais temporarias.",
                      "IMDS", ("http_request",), risk="caution", gate=True),
        ChecklistItem("CLOUD-IAM-01", "enumerate",
                      "Analise estatica de politica IAM (AWS)",
                      "Analisar heuristicamente um documento de politica "
                      "IAM LOCAL fornecido pelo operador (exportado do "
                      "console/Terraform/CloudFormation): admin efetivo, "
                      "privilege escalation conhecido, wildcard de "
                      "servico, Principal publico, NotAction/NotResource. "
                      "Nenhuma chamada de API/credencial de nuvem.",
                      "IAM", ("cloud_iam_policy_lint",)),
        ChecklistItem("CLOUD-VERIF-01", "verify",
                      "Revalidar achados de exposicao publica e de politica IAM",
                      "Confirmar a exposicao encontrada e os achados de "
                      "politica IAM e documentar como evidencia.",
                      "VERIF", ("cloud_s3_probe", "cloud_azure_blob_probe",
                                "cloud_gcs_probe", "cloud_iam_policy_lint")),
    ]
    return Engagement(
        id="cloud", name="Pentest de Cloud (armazenamento publico - AWS/Azure/GCP)",
        standard="CIS Benchmarks (AWS/Azure/GCP) - cobertura parcial: "
                 "armazenamento de objetos",
        description="Recursos cloud publicamente expostos. Cobertura atual: "
                    "enumeracao anonima de buckets S3 (AWS), containers Blob "
                    "(Azure), buckets Cloud Storage (GCP) e analise estatica "
                    "de documento de politica IAM local (AWS). Identidade/AD "
                    "(Entra ID, AD on-prem) ainda NAO esta cobertos - "
                    "roadmap de proximos incrementos.",
        items=it,
    )


def _identity() -> Engagement:
    """Fase 18/21: cobertura de IDENTIDADE/AD - recon anonimo de tenant
    Azure AD/Entra ID + enumeracao anonima de usuario especifico (Fase 21).

    IMPORTANTE (honestidade de escopo): cobre reconhecimento ANONIMO de
    tenant (existencia, tenant_id, se e federado), de usuario (existencia
    via GetCredentialType, sem testar senha) e, desde a Fase 24-C, bind
    ANONIMO contra AD on-premise via LDAP (RootDSE + teste de leitura
    anonima de objetos). NAO coberto ainda: analise de politicas IAM
    (AWS/Azure/GCP) - exige credenciais (ver cloud_iam_policy_lint no tipo
    "cloud" para a primeira cobertura, so com documento local fornecido).
    """
    it = [
        ChecklistItem("IDENT-RECON-00", "recon",
                      "Recon multi-fonte (OSINT) com bbot",
                      "Enumerar e-mails/subdominios associados ao dominio "
                      "via bbot (modulos de email/subdomain enum) antes do "
                      "recon de tenant. Achados fora do escopo sao "
                      "SUGESTAO, nunca testados automaticamente.",
                      "AAD", ("bbot_run",), risk="caution", gate=True),
        ChecklistItem("IDENT-RECON-01", "recon",
                      "Reconhecimento de tenant Azure AD/Entra ID",
                      "Verificar se o dominio esta associado a um tenant "
                      "Azure AD, obter tenant_id e tipo (Managed/Federated) "
                      "sem credenciais nem testar usuarios especificos.",
                      "AAD", ("cloud_aad_tenant_probe",)),
        ChecklistItem("IDENT-RECON-02", "recon",
                      "Enumeracao anonima de usuario especifico",
                      "Verificar, a partir de um e-mail/UPN sugerido pelo "
                      "OSINT (bbot) ou informado no escopo, se a conta "
                      "EXISTE no tenant (GetCredentialType) - SEM testar "
                      "nenhuma senha.",
                      "AAD", ("cloud_aad_user_probe",)),
        ChecklistItem("IDENT-RECON-03", "recon",
                      "AD on-premise via LDAP (bind anonimo)",
                      "Bind ANONIMO contra o controlador de dominio: "
                      "RootDSE (dominio DNS, nivel funcional) e teste de "
                      "leitura anonima de objetos de usuario - deve estar "
                      "BLOQUEADA; se permitida, e um ALERTA de "
                      "configuracao insegura (enumeracao sem credencial). "
                      "Nenhuma senha e testada.",
                      "AD", ("ad_ldap_probe",)),
        ChecklistItem("IDENT-VERIF-01", "verify",
                      "Revalidar achados de reconhecimento de tenant/usuario/AD",
                      "Confirmar os metadados do tenant, a existencia dos "
                      "usuarios encontrados e o resultado do teste de "
                      "leitura anonima do AD on-premise, documentando "
                      "como evidencia.",
                      "VERIF", ("cloud_aad_tenant_probe", "cloud_aad_user_probe",
                                "ad_ldap_probe")),
    ]
    return Engagement(
        id="identity",
        name="Pentest de Identidade/AD (recon de tenant - incremento inicial)",
        standard="Tecnicas de recon publico (nao-oficial) - MITRE ATT&CK "
                 "T1589/T1590 (cobertura parcial)",
        description="Identidade e diretorio. Cobertura atual: reconhecimento "
                    "ANONIMO de tenant Azure AD/Entra ID a partir de um "
                    "dominio (existencia, tenant_id, federacao), enumeracao "
                    "anonima de usuario especifico (existencia via "
                    "GetCredentialType, sem senha) e, desde a Fase 24-C, "
                    "bind ANONIMO contra AD on-premise via LDAP (RootDSE + "
                    "teste de leitura anonima de objetos). Analise de "
                    "politicas IAM (AWS/Azure/GCP) ainda nao esta coberta "
                    "aqui (ver tipo \"cloud\").",
        items=it,
    )


PROFILES: Dict[str, Engagement] = {
    e.id: e for e in (_web(), _api(), _mobile(), _ai(), _infra(), _binary(),
                      _cloud(), _identity())
}


# --------------------------------------------------------------------------- #
def _load_custom(type_id: str, types_dir: Path) -> Optional[Engagement]:
    """Carrega um tipo customizado de <types_dir>/<id>.yaml|.json, se existir."""
    base = Path(types_dir)
    for ext in (".yaml", ".yml", ".json"):
        p = base / f"{type_id}{ext}"
        if not p.exists():
            continue
        raw = p.read_text(encoding="utf-8")
        if ext == ".json":
            data = json.loads(raw)
        else:
            try:
                import yaml  # type: ignore
            except ImportError as e:  # pragma: no cover - yaml e opcional
                raise ValueError(
                    f"PyYAML nao instalado para ler {p}; use .json ou instale pyyaml"
                ) from e
            data = yaml.safe_load(raw)
        if not isinstance(data, dict):
            raise ValueError(f"arquivo de tipo invalido: {p}")
        items = [ChecklistItem.from_dict(i) for i in (data.get("items") or [])]
        if not items:
            raise ValueError(f"tipo customizado sem itens: {p}")
        return Engagement(
            id=str(data.get("id") or type_id),
            name=str(data.get("name") or type_id),
            standard=str(data.get("standard") or "custom"),
            description=str(data.get("description") or ""),
            items=items,
            source="custom",
        )
    return None


def load_type(type_id: str, types_dir: Optional[Path] = None) -> Engagement:
    """Resolve um tipo de pentest pelo id/apelido.

    Precedencia: tipo customizado em `types_dir` (default
    `config/pentest-types/`) sobrescreve o embutido. Levanta ValueError para
    um tipo desconhecido (o controller nunca adivinha o metodo).
    """
    norm = normalize_type(type_id)
    if not norm:
        raise ValueError("tipo de pentest vazio")
    directory = Path(types_dir) if types_dir else DEFAULT_TYPES_DIR
    custom = None
    if directory.exists():
        custom = _load_custom(norm, directory)
    if custom is not None:
        return custom
    if norm in PROFILES:
        return PROFILES[norm]
    disponiveis = ", ".join(sorted(set(PROFILES) | set(list_custom_type_ids(directory))))
    raise ValueError(
        f"tipo de pentest desconhecido: '{type_id}' (disponiveis: {disponiveis})"
    )


# --------------------------------------------------------------------------- #
# Fase 12: gestao de TIPOS e CHECKLISTS customizados (create/edit/validate).
CUSTOM_ITEM_FIELDS = ("id", "phase", "title", "description", "category",
                      "tools", "risk", "gate")


def list_custom_type_ids(types_dir: Optional[Path] = None) -> List[str]:
    """Ids de tipos customizados presentes em <types_dir>."""
    base = Path(types_dir) if types_dir else DEFAULT_TYPES_DIR
    if not base.exists():
        return []
    ids: List[str] = []
    for p in sorted(base.glob("*")):
        if p.suffix.lower() in (".yaml", ".yml", ".json") and p.stem not in ids:
            ids.append(p.stem)
    return ids


def list_all_types(types_dir: Optional[Path] = None) -> List[Engagement]:
    """Todos os tipos resolvidos (embutidos + customizados), ja com override.

    Um arquivo customizado com o mesmo id de um embutido o SOBRESCREVE.
    """
    base = Path(types_dir) if types_dir else DEFAULT_TYPES_DIR
    ids = sorted(set(PROFILES) | set(list_custom_type_ids(base)))
    return [load_type(tid, types_dir=base) for tid in ids]


def engagement_to_type_dict(eng: Engagement) -> dict:
    """Serializa um Engagement no formato de arquivo de tipo customizado."""
    return {
        "id": eng.id,
        "name": eng.name,
        "standard": eng.standard,
        "description": eng.description,
        "items": [i.to_dict() for i in eng.items],
    }


def validate_type_data(data: dict) -> Tuple[bool, List[str]]:
    """Valida a estrutura de um tipo (dict) sem escrever nada.

    Retorna (ok, erros). Verifica id, itens e campos obrigatorios por item.
    """
    erros: List[str] = []
    if not isinstance(data, dict):
        return False, ["o tipo deve ser um objeto/mapa"]
    if not str(data.get("id") or "").strip():
        erros.append("campo 'id' ausente")
    items = data.get("items")
    if not isinstance(items, list) or not items:
        erros.append("campo 'items' deve ser uma lista nao vazia")
        return False, erros
    seen = set()
    for idx, it in enumerate(items):
        if not isinstance(it, dict):
            erros.append(f"item #{idx}: deve ser um objeto")
            continue
        iid = str(it.get("id") or "").strip()
        if not iid:
            erros.append(f"item #{idx}: 'id' ausente")
        elif iid in seen:
            erros.append(f"item #{idx}: id duplicado '{iid}'")
        else:
            seen.add(iid)
        if str(it.get("phase") or "").strip() not in PHASE_ORDER:
            erros.append(f"item {iid or idx}: phase deve ser {PHASE_ORDER}")
        if not str(it.get("title") or "").strip():
            erros.append(f"item {iid or idx}: 'title' ausente")
        risk = str(it.get("risk") or "safe").strip().lower()
        if risk not in ("safe", "caution"):
            erros.append(f"item {iid or idx}: risk deve ser safe|caution")
    return (not erros), erros


def read_type_file(path: Path) -> dict:
    """Le um arquivo de tipo (.yaml/.yml/.json) e devolve o dict."""
    p = Path(path)
    raw = p.read_text(encoding="utf-8")
    if p.suffix.lower() == ".json":
        data = json.loads(raw)
    else:
        try:
            import yaml  # type: ignore
        except ImportError as e:  # pragma: no cover
            raise ValueError(
                f"PyYAML nao instalado para ler {p}; use .json ou instale pyyaml"
            ) from e
        data = yaml.safe_load(raw)
    if not isinstance(data, dict):
        raise ValueError(f"arquivo de tipo invalido: {p}")
    return data


def write_type_file(data: dict, types_dir: Optional[Path] = None,
                    fmt: str = "json") -> Path:
    """Grava um tipo customizado em <types_dir>/<id>.<ext> e devolve o caminho."""
    ok, erros = validate_type_data(data)
    if not ok:
        raise ValueError("tipo invalido: " + "; ".join(erros))
    base = Path(types_dir) if types_dir else DEFAULT_TYPES_DIR
    base.mkdir(parents=True, exist_ok=True)
    tid = str(data["id"]).strip()
    ext = ".yaml" if fmt.lower() in ("yaml", "yml") else ".json"
    path = base / f"{tid}{ext}"
    if ext == ".json":
        path.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n",
                        encoding="utf-8")
    else:
        try:
            import yaml  # type: ignore
        except ImportError as e:  # pragma: no cover
            raise ValueError("PyYAML nao instalado; use --format json") from e
        path.write_text(yaml.safe_dump(data, allow_unicode=True, sort_keys=False),
                        encoding="utf-8")
    return path


def scaffold_type(type_id: str, name: str = "", standard: str = "",
                  description: str = "", base_id: str = "",
                  types_dir: Optional[Path] = None, fmt: str = "json") -> Path:
    """Cria um NOVO tipo customizado; opcionalmente clonando um tipo base."""
    tid = normalize_type(type_id)
    if not tid:
        raise ValueError("id do tipo vazio")
    if base_id:
        base_eng = load_type(base_id, types_dir=types_dir)
        data = engagement_to_type_dict(base_eng)
        data["id"] = tid
        data["name"] = name or f"{base_eng.name} (copia)"
        data["standard"] = standard or base_eng.standard
        data["description"] = description or base_eng.description
    else:
        data = {
            "id": tid,
            "name": name or tid,
            "standard": standard or "Padrao Interno",
            "description": description or "Tipo customizado.",
            "items": [{
                "id": "NOVO-01", "phase": "recon",
                "title": "Primeiro item do checklist",
                "description": "Descreva o passo.",
                "category": "RECON", "tools": ["http_probe"],
                "risk": "safe", "gate": False,
            }],
        }
    return write_type_file(data, types_dir=types_dir, fmt=fmt)


def add_item_to_type(type_id: str, item: dict,
                     types_dir: Optional[Path] = None) -> Path:
    """Adiciona (ou substitui) um item no arquivo de um tipo customizado."""
    base = Path(types_dir) if types_dir else DEFAULT_TYPES_DIR
    norm = normalize_type(type_id)
    src = _find_type_file(norm, base)
    if src is None:
        # materializa o embutido como custom para poder editar
        data = engagement_to_type_dict(load_type(norm, types_dir=base))
        fmt = "json"
    else:
        data = read_type_file(src)
        fmt = "yaml" if src.suffix.lower() in (".yaml", ".yml") else "json"
    items = list(data.get("items") or [])
    iid = str(item.get("id") or "").strip()
    if not iid:
        raise ValueError("item sem 'id'")
    items = [i for i in items if str(i.get("id", "")).strip() != iid]
    items.append(item)
    data["items"] = items
    return write_type_file(data, types_dir=base, fmt=fmt)


def remove_item_from_type(type_id: str, item_id: str,
                          types_dir: Optional[Path] = None) -> Path:
    """Remove um item do arquivo de um tipo customizado."""
    base = Path(types_dir) if types_dir else DEFAULT_TYPES_DIR
    norm = normalize_type(type_id)
    src = _find_type_file(norm, base)
    if src is None:
        data = engagement_to_type_dict(load_type(norm, types_dir=base))
        fmt = "json"
    else:
        data = read_type_file(src)
        fmt = "yaml" if src.suffix.lower() in (".yaml", ".yml") else "json"
    items = list(data.get("items") or [])
    iid = str(item_id).strip()
    new = [i for i in items if str(i.get("id", "")).strip() != iid]
    if len(new) == len(items):
        raise ValueError(f"item '{item_id}' nao encontrado no tipo '{norm}'")
    data["items"] = new
    return write_type_file(data, types_dir=base, fmt=fmt)


def _find_type_file(type_id: str, types_dir: Path) -> Optional[Path]:
    """Localiza o arquivo customizado do tipo (se existir)."""
    for ext in (".json", ".yaml", ".yml"):
        p = Path(types_dir) / f"{type_id}{ext}"
        if p.exists():
            return p
    return None
