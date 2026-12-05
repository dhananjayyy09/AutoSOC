# Frontend Architecture: AutoSOC

## Overview
This document outlines the architectural decisions, component structure, and design system for the AutoSOC frontend. It's built with Next.js 15, TypeScript, Tailwind CSS, and uses a custom component library inspired by shadcn/ui.

## 1. Routing Strategy
The application uses the Next.js App Router (`app/`).
- **`/login`**: Standalone authentication view.
- **`(dashboard)/`**: All authenticated routes are wrapped in a dashboard layout.
  - `/dashboard`: Main overview.
  - `/alerts`: Real-time triage.
  - `/incidents`: Escalated cases.
  - `/investigations`: Deep dive threat correlations.
  - `/threat-intelligence`: IoC management.
  - `/threat-hunting`: Proactive querying.
  - `/mitre`: ATT&CK framework mapping.
  - `/agents`: Multi-agent AI configuration.
  - `/audit`: Security logging.
  - `/settings`: Platform configuration.

## 2. Component Organization
- **`src/components/ui/`**: Reusable, pure presentational components (Buttons, Cards, Badges, Tables, etc.).
- **`src/components/layout/`**: Application shell components (Sidebar, TopNav, PageContainer).
- **`src/components/`**: Feature-specific or composite components (e.g., `health-check.tsx`).

## 3. API Client Abstraction
A lightweight API client wrapper (`src/lib/api.ts`) handles common HTTP requests, using `fetch` with standard headers. It utilizes the environment variable `NEXT_PUBLIC_API_BASE_URL` to route requests to the Python backend.

## 4. Design System
The UI utilizes a professional, dark-mode-first aesthetic suited for a SOC environment.
- **Colors**: Slate/Zinc/Neutral backgrounds. Distinct semantic colors for severities (INFO, LOW, MEDIUM, HIGH, CRITICAL).
- **Typography**: Inter/Geist font family.
- **Micro-animations**: Subtle pulsing for live statuses, clean hover states.
- Avoids overly "flashy AI" generic styles; focuses on high information density, readability, and immediate threat visibility.

## 5. Future Real-Time Strategy
- Future updates will migrate standard polling to WebSockets or Server-Sent Events (SSE) for instant alert delivery.
- State management will likely involve a lightweight global store (like Zustand) to handle real-time AI agent status updates and live attack graphs without prop-drilling.

## 6. Verified Backend HTTP Boundaries & Day 39 Dependency Status
- **Verified Live Detection Endpoints (Day 28â€“29 Baseline):**
  - `GET /api/v1/detections/rules` (`fetchDetectionRules`): optional `enabled_only` query parameter; returns `{ items, count }`.
  - `POST /api/v1/detections/evaluate` (`evaluateDetections`): enforces client-side pre-validation matching backend limits (`MAX_DETECTIONS_RULE_IDS = 32`, `MAX_RULE_ID_LENGTH = 64` via `isValidRuleId()`, `MAX_DETECTIONS_EVALUATE_LIMIT = 2000`).
  - `GET /api/v1/detections` (`queryDetections`): validated query parameters (`limit <= 100`, `offset <= 10000`, `rule_id <= 64`, `severity`, `status`, `start_time`, `end_time`, `sort_by`, `sort_order`).
  - `GET /api/v1/detections/{detection_id}` (`fetchDetectionById`), `PATCH /api/v1/detections/{detection_id}/status`, and `GET /api/v1/detections/{detection_id}/history`.
- **Verified Normalization & Ingestion Endpoints:** `POST /api/v1/events/ingest`, `GET /api/v1/events/ingested`, `GET /api/v1/events/normalized`.
- **Client Normalization, Safety & Provenance Adapters (`src/lib/api.ts`):**
  - Network/HTTP failures map through `ApiError` and `classifyApiFailure` while masking credentials and multiline stack traces via `redactSensitiveText` and `sanitizeOperationalText`.
  - Pure Week 6 domain adapters (`sanitizeBoundedDetectionJson`, `normalizeEventFeatures`, `normalizeDetectionEvidenceItem`, `normalizeDetectionResult`, `extractSafeRuleProvenance`, `extractSafeExplanationSummary`, `formatSafeDetectionEvidenceValue`, `extractSafeFeatureSnapshotGroups`) validate depth bounds (`16`), enforce `MAX_RULE_ID_LENGTH = 64` vs `MAX_DETECTOR_ID_LENGTH = 128`, strip internal `source_path`, separate `rule_metadata` from `explanation_data`, and restrict snapshots to the 6 approved deterministic namespaces (`categorical`, `network`, `process`, `file`, `dns`, `temporal`).
- **Verified Day 39â€“40 Read-Only Results & Sigma Contracts (`develop` `0cc505b` / `feature/shreyash/day40`):**
  - `GET /api/v1/detections/results` (`queryDetectionResults`) & `GET /api/v1/detections/results/{detection_id}` (`fetchDetectionResultById`): bounded pagination (`limit <= 100`, `offset <= 10000`), allowlisted filters (`detector_type`, `detector_id <= 128` distinct from `rule_id <= 64`, `source_event_id`, `severity`, `min_severity`, `start_time`, `end_time`, `sort_by`, `sort_order`), timezone-aware UTC timestamps (`formatDetectionUtcTimestamp`), preserved filter/offset state across detail inspection, and out-of-range page recovery surfaced via `DetectionResultsPanel` and `DetectionResultDetailPanel`.
  - `GET /api/v1/detections/rules/sigma` (`fetchSigmaRules`) & `GET /api/v1/detections/rules/sigma/status` (`fetchSigmaEngineStatus`): paginated, sanitized Sigma catalog (`31` curated experimental rules across Days 36â€“40 on `integration/day40`) and read-only operational status (`disabled` by default), surfaced via `SigmaCatalogPanel` inside the keyboard-accessible WAI-ARIA `DetectionDashboard` without adding activation controls or implying active scanning when `runtime_enabled === false`.
- **Deferred Scope / Limitations:**
  - Standalone `EventFeatures` HTTP endpoints (`/api/v1/events/features`, `/api/v1/detections/features`) remain intentionally deferred; approved deterministic features across the 6 namespaces (`categorical`, `network`, `process`, `file`, `dns`, `temporal`) are consumed exclusively via `DetectionResult.feature_snapshot`. User authentication, RBAC, tenant isolation, and HTTP rate limiting remain unimplemented project-level limitations.
