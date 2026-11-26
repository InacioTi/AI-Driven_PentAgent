"""
pentagent.tools.useragent - User-Agent realista e compartilhado (task).

Ate aqui, cada ferramenta nativa HTTP anunciava a propria identidade no
cabecalho User-Agent (ex.: "pentagent-auth_login/0.1", "pentagent-cloud-
probe/0.1") e as ferramentas de mercado chamadas via shell usavam o
default de cada uma (`sqlmap/1.x (http://sqlmap.org)`, `Go-http-client/1.1`
do Nuclei, `feroxbuster/x.y.z`) - um IOC (indicador de deteccao) TRIVIAL:
qualquer EDR/XDR/WAF com uma regra de assinatura basica ("User-Agent
contem 'sqlmap'/'pentagent'/vazio de navegador") bloqueia ou alerta no
PRIMEIRO request, antes mesmo do agente comecar a testar qualquer coisa.

Isso NAO e evasao de controle de autorizacao - e pratica padrao de
qualquer Red Team AUTORIZADO: anunciar "sou uma ferramenta de scanner" de
cara destroi o proprio teste de deteccao que o cliente contratou (o
controle de seguranca nunca chega a ser exercitado contra trafego
realista). A autorizacao continua sendo o Scope/Guard deterministico
(`pentagent/safety/`), que NUNCA olha pro User-Agent pra decidir nada -
este modulo so evita que o PRIMEIRO byte da requisicao seja uma
assinatura obvia de ferramenta.

Limitacao conhecida e documentada (nao escondida): trocar o cabecalho
User-Agent NAO muda a impressao digital TLS (JA3/JA4) do handshake. Um
binario Go (Nuclei) carrega a pilha `crypto/tls` do Go embutida no
binario - a ordem de cifras/extensoes do ClientHello fica identica
independente de qualquer flag de linha de comando, e so mudaria trocando
o binario por outro com pilha TLS diferente (fora do escopo deste modulo,
que so cobre HTTP). O proprio `httpx`/OpenSSL do Python tambem produz uma
JA3/JA4 distinta da de um navegador real - reduzir ISSO exigiria uma
biblioteca de impersonation de TLS (ex.: `curl_cffi`), uma dependencia
nova que este modulo deliberadamente NAO adiciona sem decisao explicita
do operador.
"""
from __future__ import annotations

import os

# UA de navegador comum (Chrome/Windows) - generico o bastante para nao
# chamar atencao em logs de acesso normais, e consistente em TODAS as
# ferramentas nativas/de mercado desta engine (um fingerprint estavel ao
# longo do engajamento e mais crivel que um UA diferente por ferramenta).
_DEFAULT_UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
)


def user_agent() -> str:
    """User-Agent a usar em TODAS as ferramentas nativas/de mercado.

    `PENTAGENT_USER_AGENT` deixa o operador substituir pelo UA real do
    parque de navegadores do cliente (ainda mais crivel que o default
    generico, ex.: alinhar com o navegador corporativo padronizado); sem
    a env var, usa o default de navegador comum acima. Lido a cada
    chamada (nao congelado em import) para que o operador possa trocar
    entre engajamentos/fases sem reiniciar o processo.
    """
    return os.environ.get("PENTAGENT_USER_AGENT", "").strip() or _DEFAULT_UA


def apply_boto_user_agent(client, service: str = "s3") -> None:
    """Substitui (nao so acrescenta) o User-Agent de um client boto3.

    O parametro `user_agent_extra` do `botocore.config.Config` so
    ACRESCENTA ao UA padrao do botocore (`Boto3/x.y Python/x.y ... `) - a
    propria assinatura "Boto3/.../Botocore/..." continua lá, tao
    reconhecivel quanto antes. Para realmente substituir, e preciso um
    hook no ciclo de eventos do client (`before-sign`), que e o unico
    ponto documentado onde o header ja montado pode ser reescrito antes
    da assinatura/envio.
    """
    def _rewrite(request, **_kwargs) -> None:
        request.headers["User-Agent"] = user_agent()

    client.meta.events.register(f"before-sign.{service}.*", _rewrite)
