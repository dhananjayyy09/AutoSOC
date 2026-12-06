"""
AutoSOC Phase 3 Day 50-51 — MITRE ATT&CK Enterprise Knowledge Package.

Provides canonical ATT&CK contracts, bounded STIX 2.1 Enterprise bundle parsing,
offline fixture catalog aligned with AutoSOC's Sigma detection corpus, strict
quarantine for malformed/orphan records, and REQ-OUTPUT-004 ID validation.
"""

from app.mitre.contracts import (
    DEFAULT_MITRE_SOURCE_VERSION,
    MAX_MITRE_DESCRIPTION_LENGTH,
    MAX_MITRE_NAME_LENGTH,
    MITRE_ENTERPRISE_TACTICS,
    MITRE_TACTIC_ID_RE,
    MITRE_TECHNIQUE_ID_RE,
    MitreExternalReferenceDTO,
    MitreKnowledgeChunkContract,
    MitreKnowledgeProvenance,
    MitreRelatedIOCDTO,
    MitreTacticDisplayDTO,
    MitreTacticRecord,
    MitreTechniqueDisplayDTO,
    MitreTechniqueRecord,
    build_mitre_record_from_raw,
    default_mitre_external_reference,
    normalize_mitre_tactic_id,
    normalize_mitre_technique_id,
    split_mitre_technique_id,
)
from app.mitre.knowledge import (
    DEFAULT_FIXTURE_INGESTED_AT,
    DEFAULT_MITRE_TECHNIQUE_FIXTURES,
    MAX_MITRE_BATCH_RECORDS,
    MAX_MITRE_BUNDLE_BYTES,
    MAX_MITRE_LIST_LIMIT,
    MAX_MITRE_STIX_OBJECTS,
    MitreAttackKnowledgeBase,
    MitreIngestionReport,
    MitreQuarantinedRecord,
    MitreValidationResult,
    build_default_tactic_fixtures,
)
from app.mitre.knowledge_adapter import (
    MitreKnowledgeBatchIngestSummary,
    MitreToKnowledgeAdapter,
)

__all__ = [
    "DEFAULT_FIXTURE_INGESTED_AT",
    "DEFAULT_MITRE_SOURCE_VERSION",
    "DEFAULT_MITRE_TECHNIQUE_FIXTURES",
    "MAX_MITRE_BATCH_RECORDS",
    "MAX_MITRE_BUNDLE_BYTES",
    "MAX_MITRE_DESCRIPTION_LENGTH",
    "MAX_MITRE_LIST_LIMIT",
    "MAX_MITRE_NAME_LENGTH",
    "MAX_MITRE_STIX_OBJECTS",
    "MITRE_ENTERPRISE_TACTICS",
    "MITRE_TACTIC_ID_RE",
    "MITRE_TECHNIQUE_ID_RE",
    "MitreAttackKnowledgeBase",
    "MitreExternalReferenceDTO",
    "MitreIngestionReport",
    "MitreKnowledgeBatchIngestSummary",
    "MitreKnowledgeChunkContract",
    "MitreKnowledgeProvenance",
    "MitreQuarantinedRecord",
    "MitreRelatedIOCDTO",
    "MitreTacticDisplayDTO",
    "MitreTacticRecord",
    "MitreTechniqueDisplayDTO",
    "MitreTechniqueRecord",
    "MitreToKnowledgeAdapter",
    "MitreValidationResult",
    "build_default_tactic_fixtures",
    "build_mitre_record_from_raw",
    "default_mitre_external_reference",
    "normalize_mitre_tactic_id",
    "normalize_mitre_technique_id",
    "split_mitre_technique_id",
]
