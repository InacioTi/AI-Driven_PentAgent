"""
Fase 16 - Cobertura cloud (incremento inicial): cloud_s3_probe (AWS S3 anonimo).

Cobre:
  - cloud_s3_probe_cli: bucket publico (sucesso) e bucket negado (ClientError);
  - parse_cloud_s3_probe: parser estruturado dos dois formatos de saida;
  - ToolSpec/build_command: validacao de parametros e montagem do comando
    canonico ("cloud_s3_probe <bucket> --region R --max-keys N");
  - Scope.check_command via CLOUD_RESOURCE_TOOLS: o bucket e o ALVO e precisa
    estar na allowlist - inclusive quando o nome NAO tem formato de dominio
    (ex: "meu-bucket-prod"), que _extract_hosts() generico NAO capturaria;
  - precedencia da denylist sobre a allowlist para o mesmo mecanismo;
  - Guard.evaluate(): SAFE quando no escopo, BLOCKED (por escopo) quando fora,
    mesmo que o verdict "nativo" da ferramenta seja "safe";
  - dispatch()/run_native(): roteamento ate cloud_s3_probe_cli;
  - engagements.profiles: tipo "cloud" registrado e carregavel por alias.

Tudo mockado (sem rede) - consistente com a filosofia offline da suite.
"""
from __future__ import annotations

from unittest.mock import MagicMock, patch

import pytest
from botocore.exceptions import ClientError

from pentagent.engagements.profiles import PROFILES, load_type, normalize_type
from pentagent.safety.guard import BLOCKED, SAFE, Guard
from pentagent.safety.scope import CLOUD_RESOURCE_TOOLS, Scope
from pentagent.tools import cloud
from pentagent.tools.base import NATIVE_TOOLS, dispatch
from pentagent.tools.spec import TOOL_SPECS, ToolValidationError, build_command, get_spec


# --------------------------------------------------------------------------- #
# cloud_s3_probe_cli / parse_cloud_s3_probe
def _fake_client(contents, truncated=False):
    c = MagicMock()
    c.list_objects_v2.return_value = {
        "Contents": [{"Key": k} for k in contents],
        "IsTruncated": truncated,
    }
    return c


def test_cloud_s3_probe_cli_bucket_publico():
    with patch.object(cloud.boto3, "client",
                       return_value=_fake_client(["index.html", "hint1.html"])):
        out = cloud.cloud_s3_probe_cli("flaws.cloud --region us-west-2 --max-keys 10")
    assert "bucket=flaws.cloud region=us-west-2" in out
    assert "publico: SIM" in out
    assert "objetos_retornados: 2" in out
    assert "index.html, hint1.html" in out


def test_cloud_s3_probe_cli_bucket_negado():
    err = ClientError({"Error": {"Code": "AccessDenied", "Message": "Denied"}},
                      "ListObjectsV2")
    fake = MagicMock()
    fake.list_objects_v2.side_effect = err
    with patch.object(cloud.boto3, "client", return_value=fake):
        out = cloud.cloud_s3_probe_cli("bucket-privado")
    assert "publico: NAO" in out
    assert "AccessDenied" in out


def test_cloud_s3_probe_cli_sem_argumentos():
    out = cloud.cloud_s3_probe_cli("")
    assert out.startswith("[erro] uso:")


def test_cloud_s3_probe_cli_max_keys_e_limitado():
    fake = _fake_client([])
    with patch.object(cloud.boto3, "client", return_value=fake) as m:
        cloud.cloud_s3_probe_cli("flaws.cloud --max-keys 99999")
    assert fake.list_objects_v2.call_args.kwargs["MaxKeys"] == 1000
    assert m.call_args.kwargs["region_name"] == "us-east-1"  # default


def test_parse_cloud_s3_probe_publico():
    with patch.object(cloud.boto3, "client",
                       return_value=_fake_client(["a.txt", "b.txt"])):
        out = cloud.cloud_s3_probe_cli("flaws.cloud")
    parsed = cloud.parse_cloud_s3_probe(out)
    assert parsed["bucket"] == "flaws.cloud"
    assert parsed["public"] is True
    assert parsed["object_count"] == 2
    assert parsed["objects"] == ["a.txt", "b.txt"]


def test_parse_cloud_s3_probe_negado():
    err = ClientError({"Error": {"Code": "AccessDenied", "Message": "Denied"}},
                      "ListObjectsV2")
    fake = MagicMock()
    fake.list_objects_v2.side_effect = err
    with patch.object(cloud.boto3, "client", return_value=fake):
        out = cloud.cloud_s3_probe_cli("bucket-privado")
    parsed = cloud.parse_cloud_s3_probe(out)
    assert parsed["public"] is False
    assert "AccessDenied" in parsed["error"]


# --------------------------------------------------------------------------- #
# ToolSpec / build_command
def test_tool_spec_registrado():
    spec = get_spec("cloud_s3_probe")
    assert spec is not None
    assert spec.risk == "safe"
    assert "cloud_s3_probe" in TOOL_SPECS


def test_build_command_bucket_valido():
    cmd = build_command("cloud_s3_probe", {"bucket": "flaws.cloud"})
    assert cmd == "cloud_s3_probe flaws.cloud --region us-east-1 --max-keys 50"


def test_build_command_bucket_invalido_rejeitado():
    with pytest.raises(ToolValidationError):
        build_command("cloud_s3_probe", {"bucket": "Bucket_Com_Maiuscula!"})


def test_aliases_resolvem_para_cloud_s3_probe():
    assert get_spec("s3") is get_spec("cloud_s3_probe")
    assert get_spec("s3_probe") is get_spec("cloud_s3_probe")


# --------------------------------------------------------------------------- #
# Scope: o bucket e o ALVO, mesmo sem formato de dominio
def test_scope_permite_bucket_na_allowlist():
    sc = Scope(["flaws.cloud"])
    ok, motivo = sc.check_command("cloud_s3_probe flaws.cloud --region us-west-2")
    assert ok, motivo


def test_scope_bloqueia_bucket_fora_da_allowlist():
    sc = Scope(["outro-alvo.com"])
    ok, motivo = sc.check_command("cloud_s3_probe flaws.cloud")
    assert not ok
    assert "fora do escopo" in motivo


def test_scope_cobre_bucket_sem_formato_de_dominio():
    """Nome de bucket sem ponto (ex: 'meu-bucket-prod') NAO seria capturado
    por _extract_hosts() generico - mas CLOUD_RESOURCE_TOOLS extrai o alvo
    POSICIONALMENTE, garantindo que o escopo seja obrigatorio mesmo assim."""
    sc_fora = Scope(["outro-bucket"])
    ok, motivo = sc_fora.check_command("cloud_s3_probe meu-bucket-prod")
    assert not ok
    assert "meu-bucket-prod" in motivo

    sc_dentro = Scope(["meu-bucket-prod"])
    ok2, motivo2 = sc_dentro.check_command("cloud_s3_probe meu-bucket-prod")
    assert ok2, motivo2


def test_scope_denylist_tem_precedencia_sobre_allowlist():
    sc = Scope(["flaws.cloud"], deny_entries=["flaws.cloud"])
    ok, motivo = sc.check_command("cloud_s3_probe flaws.cloud")
    assert not ok
    assert "denylist" in motivo


def test_cloud_resource_tools_cobre_os_3_provedores_de_storage():
    assert CLOUD_RESOURCE_TOOLS == frozenset({
        "cloud_s3_probe", "cloud_azure_blob_probe", "cloud_gcs_probe"})


# --------------------------------------------------------------------------- #
# Guard: escopo tem precedencia sobre o veredito "nativo" SAFE da ferramenta
def test_guard_safe_quando_bucket_no_escopo():
    g = Guard(Scope(["flaws.cloud"]))
    d = g.evaluate("cloud_s3_probe flaws.cloud --region us-west-2")
    assert d.verdict == SAFE


def test_guard_blocked_quando_bucket_fora_do_escopo():
    g = Guard(Scope(["outro-alvo"]))
    d = g.evaluate("cloud_s3_probe flaws.cloud")
    assert d.verdict == BLOCKED
    assert "escopo" in d.reason


# --------------------------------------------------------------------------- #
# dispatch() / run_native()
def test_dispatch_roteia_para_cloud_s3_probe_cli():
    assert "cloud_s3_probe" in NATIVE_TOOLS
    with patch("pentagent.tools.base.cloud_s3_probe_cli",
              return_value="cloud_s3_probe: bucket=flaws.cloud region=us-west-2"):
        res = dispatch("cloud_s3_probe flaws.cloud --region us-west-2", timeout=5)
    assert res.exit_code == 0
    assert "flaws.cloud" in res.output


# --------------------------------------------------------------------------- #
# engagements.profiles: tipo "cloud" (incremento inicial)
def test_tipo_cloud_registrado_com_storage_dos_3_provedores():
    assert "cloud" in PROFILES
    eng = PROFILES["cloud"]
    assert eng.id == "cloud"
    tools_usados = {t for item in eng.items for t in item.tools}
    assert tools_usados == {
        "cloud_s3_probe", "cloud_azure_blob_probe", "cloud_gcs_probe",
        "bbot_run"}


@pytest.mark.parametrize("alias", ["cloud", "aws", "s3", "nuvem", "AWS", " Cloud "])
def test_aliases_de_tipo_resolvem_para_cloud(alias):
    assert normalize_type(alias) == "cloud"


def test_load_type_cloud():
    eng = load_type("aws")
    assert eng.id == "cloud"
    assert eng.source == "builtin"



# --------------------------------------------------------------------------- #
# Azure Blob Storage / GCP Cloud Storage - probes anonimos via httpx (sem SDK)
class _FakeResp:
    def __init__(self, status_code, text):
        self.status_code = status_code
        self.text = text


class _FakeHttpClient:
    """Simula httpx.Client para os probes Azure/GCS (sem rede)."""

    _AZURE_LIST_XML = (
        "<?xml version=\"1.0\"?><EnumerationResults>"
        "<Blobs><Blob><Name>a.txt</Name></Blob>"
        "<Blob><Name>b.txt</Name></Blob></Blobs></EnumerationResults>"
    )
    _GCS_LIST_XML = (
        "<?xml version=\"1.0\"?>"
        "<ListBucketResult xmlns=\"http://doc.s3.amazonaws.com/2006-03-01\">"
        "<Name>bkt</Name><Contents><Key>x.csv</Key></Contents>"
        "<Contents><Key>y.csv</Key></Contents></ListBucketResult>"
    )

    def __init__(self, *_a, **_k):
        pass

    def __enter__(self):
        return self

    def __exit__(self, *_a):
        return False

    def get(self, url, **_k):
        if "privado" in url or "privbucket" in url:
            if "blob.core.windows.net" in url:
                return _FakeResp(
                    403, "<Error><Code>PublicAccessNotPermitted</Code></Error>")
            return _FakeResp(403, "<Error><Code>AccessDenied</Code></Error>")
        if "blob.core.windows.net" in url:
            return _FakeResp(200, self._AZURE_LIST_XML)
        if "storage.googleapis.com" in url:
            return _FakeResp(200, self._GCS_LIST_XML)
        return _FakeResp(404, "<Error><Code>NotFound</Code></Error>")


@pytest.fixture()
def fake_httpx(monkeypatch):
    monkeypatch.setattr(cloud, "httpx",
                        type("_H", (), {"Client": _FakeHttpClient,
                                        "HTTPError": Exception}))
    yield


def test_azure_blob_probe_container_publico(fake_httpx):
    out = cloud.cloud_azure_blob_probe_cli("minhaconta/public-container")
    assert "account=minhaconta container=public-container" in out
    assert "publico: SIM" in out
    assert "a.txt, b.txt" in out
    parsed = cloud.parse_cloud_azure_blob_probe(out)
    assert parsed["public"] is True
    assert parsed["object_count"] == 2


def test_azure_blob_probe_container_privado(fake_httpx):
    out = cloud.cloud_azure_blob_probe_cli("minhaconta/privado")
    assert "publico: NAO" in out
    assert "PublicAccessNotPermitted" in out
    parsed = cloud.parse_cloud_azure_blob_probe(out)
    assert parsed["public"] is False


def test_azure_blob_probe_formato_invalido():
    out = cloud.cloud_azure_blob_probe_cli("sem-barra-aqui")
    assert out.startswith("[erro]")


def test_azure_blob_probe_sem_argumentos():
    out = cloud.cloud_azure_blob_probe_cli("")
    assert out.startswith("[erro] uso:")


def test_gcs_probe_bucket_publico(fake_httpx):
    out = cloud.cloud_gcs_probe_cli("mybucket")
    assert "bucket=mybucket" in out
    assert "publico: SIM" in out
    assert "x.csv, y.csv" in out
    parsed = cloud.parse_cloud_gcs_probe(out)
    assert parsed["public"] is True
    assert parsed["object_count"] == 2


def test_gcs_probe_bucket_privado(fake_httpx):
    out = cloud.cloud_gcs_probe_cli("privbucket")
    assert "publico: NAO" in out
    assert "AccessDenied" in out
    parsed = cloud.parse_cloud_gcs_probe(out)
    assert parsed["public"] is False


def test_gcs_probe_sem_argumentos():
    out = cloud.cloud_gcs_probe_cli("")
    assert out.startswith("[erro] uso:")


# --------------------------------------------------------------------------- #
# ToolSpec / build_command / aliases - Azure e GCS
def test_build_command_azure_blob():
    cmd = build_command("azure", {"account": "minhaconta", "container": "pub"})
    assert cmd == "cloud_azure_blob_probe minhaconta/pub --max-results 50"


def test_build_command_gcs():
    cmd = build_command("gcp", {"bucket": "mybkt"})
    assert cmd == "cloud_gcs_probe mybkt --max-keys 50"


def test_aliases_azure_e_gcs_resolvem():
    assert get_spec("azure") is get_spec("cloud_azure_blob_probe")
    assert get_spec("blob") is get_spec("cloud_azure_blob_probe")
    assert get_spec("gcs") is get_spec("cloud_gcs_probe")
    assert get_spec("gcp") is get_spec("cloud_gcs_probe")


# --------------------------------------------------------------------------- #
# Scope / Guard - Azure usa "account/container" como alvo literal
def test_scope_azure_permite_quando_account_container_na_allowlist():
    cmd = "cloud_azure_blob_probe minhaconta/pub --max-results 50"
    sc = Scope(["minhaconta/pub"])
    ok, motivo = sc.check_command(cmd)
    assert ok, motivo


def test_scope_azure_bloqueia_fora_da_allowlist():
    cmd = "cloud_azure_blob_probe minhaconta/pub"
    sc = Scope(["outraconta/outro"])
    ok, motivo = sc.check_command(cmd)
    assert not ok
    assert "fora do escopo" in motivo


def test_scope_gcs_cobre_bucket_literal():
    cmd = "cloud_gcs_probe mybkt --max-keys 50"
    sc_dentro = Scope(["mybkt"])
    assert sc_dentro.check_command(cmd)[0]
    sc_fora = Scope(["outrobkt"])
    assert not sc_fora.check_command(cmd)[0]


def test_guard_blocked_azure_fora_do_escopo():
    g = Guard(Scope(["outraconta/outro"]))
    d = g.evaluate("cloud_azure_blob_probe minhaconta/pub")
    assert d.verdict == BLOCKED


# --------------------------------------------------------------------------- #
# dispatch() - Azure e GCS
def test_dispatch_roteia_azure_e_gcs():
    assert {"cloud_azure_blob_probe", "cloud_gcs_probe"} <= NATIVE_TOOLS
    with patch("pentagent.tools.base.cloud_azure_blob_probe_cli",
              return_value="cloud_azure_blob_probe: account=a container=c"):
        res = dispatch("cloud_azure_blob_probe a/c", timeout=5)
    assert res.exit_code == 0
    with patch("pentagent.tools.base.cloud_gcs_probe_cli",
              return_value="cloud_gcs_probe: bucket=b"):
        res2 = dispatch("cloud_gcs_probe b", timeout=5)
    assert res2.exit_code == 0


# --------------------------------------------------------------------------- #
# engagements.profiles: tipo "cloud" agora cobre os 3 provedores (so storage)
def test_tipo_cloud_cobre_s3_azure_gcs():
    eng = PROFILES["cloud"]
    tools_usados = {t for item in eng.items for t in item.tools}
    assert tools_usados == {
        "cloud_s3_probe", "cloud_azure_blob_probe", "cloud_gcs_probe",
        "bbot_run"}


@pytest.mark.parametrize("alias", ["azure", "gcp", "gcs"])
def test_aliases_de_tipo_azure_gcp_gcs(alias):
    assert normalize_type(alias) == "cloud"
