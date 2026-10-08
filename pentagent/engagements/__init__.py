"""
pentagent.engagements - Perfis de tipo de pentest e escopo estruturado.

Fase 10: permite escolher o TIPO de pentest (web, mobile, api, ai, infra) com
um checklist modelo baseado em padroes publicos (OWASP WSTG/API Top 10/MASVS,
OWASP Top 10 for LLM Applications, PTES/CIS), alem de um arquivo de escopo
com alvos autorizados e NAO autorizados (allowlist + denylist).
"""
from __future__ import annotations

from pentagent.engagements.profiles import (
    ALIASES,
    DEFAULT_TYPES_DIR,
    PROFILES,
    ChecklistItem,
    Engagement,
    add_item_to_type,
    engagement_to_type_dict,
    list_all_types,
    list_custom_type_ids,
    load_type,
    normalize_type,
    read_type_file,
    remove_item_from_type,
    scaffold_type,
    validate_type_data,
    write_type_file,
)
from pentagent.engagements.scope_file import ScopeFile, load_scope_file
from pentagent.engagements.store import (
    DEFAULT_DB_PATH,
    DEFAULT_ENGAGEMENT,
    EngagementStore,
    finding_key,
    sha256_secret,
)

__all__ = [
    "ALIASES",
    "DEFAULT_DB_PATH",
    "DEFAULT_ENGAGEMENT",
    "DEFAULT_TYPES_DIR",
    "PROFILES",
    "ChecklistItem",
    "Engagement",
    "EngagementStore",
    "ScopeFile",
    "add_item_to_type",
    "engagement_to_type_dict",
    "finding_key",
    "list_all_types",
    "list_custom_type_ids",
    "load_scope_file",
    "load_type",
    "normalize_type",
    "read_type_file",
    "remove_item_from_type",
    "scaffold_type",
    "sha256_secret",
    "validate_type_data",
    "write_type_file",
]
