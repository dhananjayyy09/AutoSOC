"use client"

import * as React from "react"
import { useSearchParams } from "next/navigation"
import { PageContainer } from "@/components/layout/page-container"
import { useApiRequest } from "@/hooks/use-api-request"
import {
  EVENTS_CONFIG,
  EventIngestionForm,
  NormalizedEventExplorer,
  NormalizedEventView,
  ProviderStatusPanel,
  RecentEventsList,
  getNormalizedEventKey,
} from "@/features/events"
import {
  fetchNormalizedEventById,
  fetchNormalizedEvents,
  fetchThreatIntelProvidersStatus,
  retryNormalizedEventEnrichment,
} from "@/lib/api"
import { classifyApiFailure } from "@/hooks/error-classification"
import type {
  IngestedEventRecord,
  NormalizedSecurityEvent,
  ThreatIntelProvidersStatusResult,
} from "@/types"

function ExplorerWithUrlSearch({
  refreshTrigger,
  selectedEventKey,
  onSelectNormalizedEvent,
}: {
  refreshTrigger: number
  selectedEventKey: string | null
  onSelectNormalizedEvent: (event: NormalizedSecurityEvent) => void
}) {
  const searchParams = useSearchParams()
  const initialSearch = searchParams?.get("search") ?? ""

  return (
    <NormalizedEventExplorer
      key={initialSearch || "__default__"}
      refreshTrigger={refreshTrigger}
      selectedEventKey={selectedEventKey}
      initialSearch={initialSearch}
      onSelectNormalizedEvent={onSelectNormalizedEvent}
    />
  )
}

export default function EventsPage() {
  const [refreshTrigger, setRefreshTrigger] = React.useState(0)
  const [selectedEvent, setSelectedEvent] = React.useState<IngestedEventRecord | null>(null)
  const [normalizedEvent, setNormalizedEvent] = React.useState<NormalizedSecurityEvent | null>(null)
  const [isLoadingNormalized, setIsLoadingNormalized] = React.useState(false)
  const [normalizedError, setNormalizedError] = React.useState<string | null>(null)
  const [normalizedErrorCorrelationId, setNormalizedErrorCorrelationId] = React.useState<string | null>(null)
  const [isRetryingEnrichment, setIsRetryingEnrichment] = React.useState(false)
  const [retryEnrichmentError, setRetryEnrichmentError] = React.useState<string | null>(null)
  const requestCounterRef = React.useRef(0)
  const isMountedRef = React.useRef(true)
  const isRetryingEnrichmentRef = React.useRef(false)
  const retryEnrichmentCounterRef = React.useRef(0)

  React.useEffect(() => {
    isMountedRef.current = true
    return () => {
      isMountedRef.current = false
    }
  }, [])

  const {
    status: providersRequestStatus,
    data: providersData,
    error: providersError,
    errorCategory: providersErrorCategory,
    errorCorrelationId: providersErrorCorrelationId,
    lastSuccessAt: providersLastSuccess,
    execute: executeProvidersStatus,
  } = useApiRequest<ThreatIntelProvidersStatusResult>(fetchThreatIntelProvidersStatus)

  React.useEffect(() => {
    void executeProvidersStatus()
  }, [executeProvidersStatus, refreshTrigger])

  const loadNormalizedForEvent = React.useCallback(async (evt: IngestedEventRecord | null) => {
    const requestId = ++requestCounterRef.current
    setRetryEnrichmentError(null)

    if (!evt) {
      setNormalizedEvent(null)
      setNormalizedError(null)
      setNormalizedErrorCorrelationId(null)
      setIsLoadingNormalized(false)
      return
    }

    setNormalizedEvent(null)
    setNormalizedError(null)
    setNormalizedErrorCorrelationId(null)
    setIsLoadingNormalized(true)

    try {
      let resolved: NormalizedSecurityEvent | null = null

      if (evt.event_id) {
        try {
          resolved = await fetchNormalizedEventById(evt.event_id)
        } catch (err) {
          const isNotFound =
            err &&
            typeof err === "object" &&
            (err as { name?: unknown; status?: unknown }).name === "ApiError" &&
            (err as { status?: unknown }).status === 404
          if (!isNotFound) {
            throw err
          }
        }
      }

      if (!resolved) {
        const recentNormalized = await fetchNormalizedEvents(100)
        resolved =
          recentNormalized.find((item) => item.ingestion_id === evt.ingestion_id) ?? null
      }

      if (!isMountedRef.current || requestCounterRef.current !== requestId) return
      setNormalizedEvent(resolved)
    } catch (err) {
      if (!isMountedRef.current || requestCounterRef.current !== requestId) return
      const isNotFound =
        err &&
        typeof err === "object" &&
        (err as { name?: unknown; status?: unknown }).name === "ApiError" &&
        (err as { status?: unknown }).status === 404
      const classified = classifyApiFailure(err, "Unable to load normalized event details.")
      setNormalizedError(
        isNotFound
          ? "Normalized event record was not found (HTTP 404). It may not be indexed or has been removed."
          : classified.category === "network"
            ? "Unable to reach the backend normalization endpoint."
            : classified.userMessage
      )
      setNormalizedErrorCorrelationId(classified.correlationId ?? null)
    } finally {
      if (isMountedRef.current && requestCounterRef.current === requestId) {
        setIsLoadingNormalized(false)
      }
    }
  }, [])

  const handleSelectEvent = React.useCallback(
    (evt: IngestedEventRecord) => {
      setSelectedEvent(evt)
      void loadNormalizedForEvent(evt)
    },
    [loadNormalizedForEvent]
  )

  const handleSelectNormalizedFromExplorer = React.useCallback(
    async (evt: NormalizedSecurityEvent) => {
      const requestId = ++requestCounterRef.current
      setSelectedEvent(null)
      setNormalizedError(null)
      setNormalizedErrorCorrelationId(null)
      setRetryEnrichmentError(null)

      if (!evt.event_id) {
        setNormalizedEvent(evt)
        setIsLoadingNormalized(false)
        return
      }

      setNormalizedEvent(evt)
      setIsLoadingNormalized(true)

      try {
        const detail = await fetchNormalizedEventById(evt.event_id)
        if (!isMountedRef.current || requestCounterRef.current !== requestId) return
        setNormalizedEvent(detail)
      } catch (err) {
        if (!isMountedRef.current || requestCounterRef.current !== requestId) return
        const isNotFound =
          err &&
          typeof err === "object" &&
          (err as { name?: unknown; status?: unknown }).name === "ApiError" &&
          (err as { status?: unknown }).status === 404
        const classified = classifyApiFailure(err, "Unable to load normalized event details.")
        setNormalizedError(
          isNotFound
            ? `Normalized event '${evt.event_id}' was not found (HTTP 404).`
            : classified.category === "network"
              ? "Unable to reach the backend normalization endpoint."
              : classified.userMessage
        )
        setNormalizedErrorCorrelationId(classified.correlationId ?? null)
      } finally {
        if (isMountedRef.current && requestCounterRef.current === requestId) {
          setIsLoadingNormalized(false)
        }
      }
    },
    []
  )

  const handleIngestionSuccess = () => {
    setRefreshTrigger((prev) => prev + 1)
  }

  const handleRetryEnrichment = React.useCallback(async (eventId: string) => {
    if (isRetryingEnrichmentRef.current) return
    isRetryingEnrichmentRef.current = true
    const retryId = ++retryEnrichmentCounterRef.current
    setIsRetryingEnrichment(true)
    setRetryEnrichmentError(null)
    try {
      const updatedEnrichment = await retryNormalizedEventEnrichment(eventId, true)
      if (!isMountedRef.current || retryEnrichmentCounterRef.current !== retryId) return
      setNormalizedEvent((prev) => {
        if (!prev || prev.event_id !== eventId) return prev
        return {
          ...prev,
          enrichment_status: updatedEnrichment.status ?? prev.enrichment_status ?? null,
          enrichment: updatedEnrichment,
        }
      })
      void executeProvidersStatus()
    } catch (err) {
      if (!isMountedRef.current || retryEnrichmentCounterRef.current !== retryId) return
      const classified = classifyApiFailure(err, "Unable to retry enrichment for this event.")
      const cidSuffix = classified.correlationId ? ` (Request ID: ${classified.correlationId})` : ""
      setRetryEnrichmentError(
        (classified.category === "network"
          ? "Unable to reach the backend enrichment retry endpoint."
          : classified.userMessage) + cidSuffix
      )
    } finally {
      isRetryingEnrichmentRef.current = false
      if (isMountedRef.current) {
        setIsRetryingEnrichment(false)
      }
    }
  }, [executeProvidersStatus])

  return (
    <PageContainer
      title={EVENTS_CONFIG.title}
      description={EVENTS_CONFIG.description}
    >
      <div className="space-y-6">
        <div className="grid gap-6 xl:grid-cols-12">
          <div className="min-w-0 xl:col-span-5">
            <EventIngestionForm onSuccess={handleIngestionSuccess} />
          </div>
          <div className="min-w-0 xl:col-span-7">
            <RecentEventsList
              refreshTrigger={refreshTrigger}
              selectedIngestionId={selectedEvent?.ingestion_id ?? null}
              onSelectEvent={handleSelectEvent}
            />
          </div>
        </div>

        <React.Suspense
          fallback={
            <NormalizedEventExplorer
              refreshTrigger={refreshTrigger}
              selectedEventKey={normalizedEvent ? getNormalizedEventKey(normalizedEvent) : null}
              onSelectNormalizedEvent={handleSelectNormalizedFromExplorer}
            />
          }
        >
          <ExplorerWithUrlSearch
            refreshTrigger={refreshTrigger}
            selectedEventKey={normalizedEvent ? getNormalizedEventKey(normalizedEvent) : null}
            onSelectNormalizedEvent={handleSelectNormalizedFromExplorer}
          />
        </React.Suspense>

        <NormalizedEventView
          rawEnvelope={selectedEvent}
          normalizedEvent={normalizedEvent}
          isLoading={isLoadingNormalized}
          error={normalizedError}
          errorCorrelationId={normalizedErrorCorrelationId}
          onRetry={() => {
            if (selectedEvent) {
              void loadNormalizedForEvent(selectedEvent)
            } else if (normalizedEvent) {
              void handleSelectNormalizedFromExplorer(normalizedEvent)
            }
          }}
          onRetryEnrichment={(eventId) => {
            void handleRetryEnrichment(eventId)
          }}
          isRetryingEnrichment={isRetryingEnrichment}
          retryEnrichmentError={retryEnrichmentError}
        />

        <ProviderStatusPanel
          providers={providersData?.supported ? providersData.providers : undefined}
          tiEnabled={typeof providersData?.ti_enabled === "boolean" ? providersData.ti_enabled : null}
          generatedAt={providersData?.generated_at ?? null}
          lastSuccessAt={providersLastSuccess}
          isLoading={providersRequestStatus === "loading" || providersRequestStatus === "idle"}
          error={providersError}
          errorCategory={providersErrorCategory}
          errorCorrelationId={providersErrorCorrelationId}
          backendSupported={
            providersData
              ? providersData.supported
              : providersError
                ? true
                : undefined
          }
          onRetry={() => {
            void executeProvidersStatus()
          }}
        />
      </div>
    </PageContainer>
  )
}
