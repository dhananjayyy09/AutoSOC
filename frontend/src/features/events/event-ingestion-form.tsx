"use client"

import * as React from "react"
import { AlertCircle, CheckCircle2, Loader2, Send, RotateCcw, XCircle } from "lucide-react"
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card"
import { Button } from "@/components/ui/button"
import { Badge } from "@/components/ui/badge"
import { ApiError, ingestSecurityEvent } from "@/lib/api"
import { classifyApiFailure } from "@/hooks/error-classification"
import {
  buildIngestionEnvelope,
  getUtf8ByteLength,
  MAX_RAW_PAYLOAD_BYTES,
} from "./envelope-utils"
import { EnrichmentStatusBadge } from "./enrichment-status-badge"
import { getNormalizationStatusPresentation } from "./normalization-status-badge"
import type {
  BackendValidationErrorItem,
  EventIngestionRequest,
  EventIngestionResponse,
  SupportedParserSource,
  ZeekLogType,
} from "@/types"

type IngestionSourceSelection = "" | SupportedParserSource

interface SourceOption {
  value: SupportedParserSource
  label: string
  defaultSensorId: string
  hint: string
  placeholder: string
}

interface ZeekLogOptionConfig {
  value: ZeekLogType
  optionLabel: string
  payloadLabel: string
  hint: string
  directives: string
  exampleButtonLabel: string
  sampleTsv: string
}

const ZEEK_CONN_TSV_EXAMPLE =
  "#separator \\x09\n#set_separator\t,\n#empty_field\t(empty)\n#unset_field\t-\n#path\tconn\n#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\tservice\tduration\torig_bytes\tresp_bytes\tconn_state\torig_pkts\tresp_pkts\n#types\ttime\tstring\taddr\tport\taddr\tport\tenum\tstring\tinterval\tcount\tcount\tstring\tcount\tcount\n1732530000.123456\tCHhAvVGS1DHFjwGM9\t10.0.1.15\t51234\t198.51.100.42\t443\ttcp\ttls\t1.25\t512\t1024\tSF\t6\t8"

const ZEEK_DNS_TSV_EXAMPLE =
  "#separator \\x09\n#set_separator\t,\n#empty_field\t(empty)\n#unset_field\t-\n#path\tdns\n#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\ttrans_id\trtt\tquery\tqclass\tqclass_name\tqtype\tqtype_name\trcode\trcode_name\tAA\tTC\tRD\tRA\tZ\tanswers\tTTLs\trejected\n#types\ttime\tstring\taddr\tport\taddr\tport\tenum\tcount\tinterval\tstring\tcount\tstring\tcount\tstring\tcount\tstring\tbool\tbool\tbool\tbool\tcount\tvector[string]\tvector[interval]\tbool\n1732530000.123456\tC9xY1z2AbCdEf345\t10.0.1.15\t53535\t10.0.0.53\t53\tudp\t41234\t0.012\tapi.example.com\t1\tC_INTERNET\t1\tA\t0\tNOERROR\tF\tF\tT\tT\t0\t93.184.216.34\t300.0\tF"

const ZEEK_HTTP_TSV_EXAMPLE =
  "#separator \\x09\n#set_separator\t,\n#empty_field\t(empty)\n#unset_field\t-\n#path\thttp\n#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\ttrans_depth\tmethod\thost\turi\tuser_agent\tstatus_code\n#types\ttime\tstring\taddr\tport\taddr\tport\tcount\tstring\tstring\tstring\tstring\tcount\n1732530002.500000\tCHttp01AbCdEf\t10.0.1.15\t49100\t93.184.216.34\t80\t1\tGET\tportal.example.com\t/health\tMozilla/5.0\t200"

const ZEEK_SSL_TSV_EXAMPLE =
  "#separator \\x09\n#set_separator\t,\n#empty_field\t(empty)\n#unset_field\t-\n#path\tssl\n#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tversion\tcipher\tserver_name\tresumed\testablished\tvalidation_status\n#types\ttime\tstring\taddr\tport\taddr\tport\tstring\tstring\tstring\tbool\tbool\tstring\n1732530003.000000\tCSsl01AbCdEf\t10.0.1.15\t52100\t93.184.216.34\t443\tTLSv13\tTLS_AES_256_GCM_SHA384\ttls.example.com\tF\tT\tok"

const ZEEK_FILES_TSV_EXAMPLE =
  "#separator \\x09\n#set_separator\t,\n#empty_field\t(empty)\n#unset_field\t-\n#path\tfiles\n#fields\tts\tfuid\ttx_hosts\trx_hosts\tconn_uids\tsource\tdepth\tmime_type\tfilename\tseen_bytes\tmd5\tsha256\n#types\ttime\tstring\tset[addr]\tset[addr]\tset[string]\tstring\tcount\tstring\tstring\tcount\tstring\tstring\n1732530004.000000\tFFile01AbCdEf\t198.51.100.80\t10.0.1.15\tCHhAvVGS1DHFjwGM9\tHTTP\t0\tapplication/pdf\treport.pdf\t1024\t0123456789abcdef0123456789abcdef\t0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

const ZEEK_WEIRD_TSV_EXAMPLE =
  "#separator \\x09\n#set_separator\t,\n#empty_field\t(empty)\n#unset_field\t-\n#path\tweird\n#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tname\taddl\tnotice\tpeer\n#types\ttime\tstring\taddr\tport\taddr\tport\tstring\tstring\tbool\tstring\n1732530005.000000\tCWeird01AbCdEf\t10.0.1.15\t51234\t198.51.100.42\t443\tbad_TCP_checksum\t-\tF\tzeek-worker-01"

const ZEEK_NOTICE_TSV_EXAMPLE =
  "#separator \\x09\n#set_separator\t,\n#empty_field\t(empty)\n#unset_field\t-\n#path\tnotice\n#fields\tts\tuid\tnote\tmsg\tsub\tsrc\tdst\tp\tproto\tn\tactions\tsuppress_for\tseverity\n#types\ttime\tstring\tenum\tstring\tstring\taddr\taddr\tport\tenum\tcount\tset[enum]\tinterval\tstring\n1732530006.000000\tCNotice01AbCdEf\tScan::Port_Scan\t198.51.100.77 scanned 25 ports\t-\t198.51.100.77\t10.0.1.15\t22\ttcp\t25\tNotice::ACTION_LOG\t3600.0\tHigh"

const ZEEK_LOG_CONFIGS: readonly ZeekLogOptionConfig[] = [
  {
    value: "conn",
    optionLabel: "Zeek conn.log (TSV / JSON)",
    payloadLabel: "Raw Payload (Zeek conn.log (TSV))",
    hint: "Paste raw Zeek conn.log TSV (#separator, #fields, and one data row) or a Zeek JSON object.",
    directives:
      "Expected directives: #separator \\x09 · #path conn · #fields ts uid id.orig_h id.orig_p id.resp_h id.resp_p proto service conn_state",
    exampleButtonLabel: "Load Example conn TSV",
    sampleTsv: ZEEK_CONN_TSV_EXAMPLE,
  },
  {
    value: "dns",
    optionLabel: "Zeek dns.log (TSV / JSON)",
    payloadLabel: "Raw Payload (Zeek dns.log (TSV))",
    hint: "Paste raw Zeek dns.log TSV (#separator, #path dns, #fields, #types, and one data row) or a Zeek DNS JSON object.",
    directives:
      "Expected directives: #separator \\x09 · #path dns · #fields ts uid id.orig_h id.orig_p id.resp_h id.resp_p proto trans_id query qtype_name rcode_name answers TTLs",
    exampleButtonLabel: "Load Example DNS TSV",
    sampleTsv: ZEEK_DNS_TSV_EXAMPLE,
  },
  {
    value: "http",
    optionLabel: "Zeek http.log (TSV / JSON)",
    payloadLabel: "Raw Payload (Zeek http.log (TSV))",
    hint: "Paste raw Zeek http.log TSV (#path http) or Zeek JSON (submitted under source_type 'zeek').",
    directives:
      "Expected directives: #separator \\x09 · #path http · #fields ts uid id.orig_h id.orig_p id.resp_h id.resp_p trans_depth method host uri user_agent status_code",
    exampleButtonLabel: "Load Example HTTP TSV",
    sampleTsv: ZEEK_HTTP_TSV_EXAMPLE,
  },
  {
    value: "ssl",
    optionLabel: "Zeek ssl.log (TSV / JSON)",
    payloadLabel: "Raw Payload (Zeek ssl.log (TSV))",
    hint: "Paste raw Zeek ssl.log TSV (#path ssl) or Zeek JSON (submitted under source_type 'zeek').",
    directives:
      "Expected directives: #separator \\x09 · #path ssl · #fields ts uid id.orig_h id.orig_p id.resp_h id.resp_p version cipher server_name resumed established validation_status",
    exampleButtonLabel: "Load Example SSL TSV",
    sampleTsv: ZEEK_SSL_TSV_EXAMPLE,
  },
  {
    value: "files",
    optionLabel: "Zeek files.log (TSV / JSON)",
    payloadLabel: "Raw Payload (Zeek files.log (TSV))",
    hint: "Paste raw Zeek files.log TSV (#path files) or Zeek JSON (submitted under source_type 'zeek').",
    directives:
      "Expected directives: #separator \\x09 · #path files · #fields ts fuid tx_hosts rx_hosts conn_uids source depth mime_type filename seen_bytes md5 sha256",
    exampleButtonLabel: "Load Example FILES TSV",
    sampleTsv: ZEEK_FILES_TSV_EXAMPLE,
  },
  {
    value: "weird",
    optionLabel: "Zeek weird.log (TSV / JSON)",
    payloadLabel: "Raw Payload (Zeek weird.log (TSV))",
    hint: "Paste raw Zeek weird.log TSV (#path weird) or Zeek JSON (submitted under source_type 'zeek').",
    directives:
      "Expected directives: #separator \\x09 · #path weird · #fields ts uid id.orig_h id.orig_p id.resp_h id.resp_p name addl notice peer",
    exampleButtonLabel: "Load Example WEIRD TSV",
    sampleTsv: ZEEK_WEIRD_TSV_EXAMPLE,
  },
  {
    value: "notice",
    optionLabel: "Zeek notice.log (TSV / JSON)",
    payloadLabel: "Raw Payload (Zeek notice.log (TSV))",
    hint: "Paste raw Zeek notice.log TSV (#path notice) or Zeek JSON (submitted under source_type 'zeek').",
    directives:
      "Expected directives: #separator \\x09 · #path notice · #fields ts uid note msg sub src dst p proto n actions suppress_for severity",
    exampleButtonLabel: "Load Example NOTICE TSV",
    sampleTsv: ZEEK_NOTICE_TSV_EXAMPLE,
  },
]

const AUTH_SYSLOG_EXAMPLES = {
  sshd: "2026-12-03T10:00:00Z host-01 sshd[1234]: Failed password for invalid user admin from 203.0.113.10 port 54321 ssh2",
  sudo: "2026-12-03T10:01:00Z bastion-01 sudo[4100]: alice : TTY=pts/0 ; PWD=/home/alice ; USER=root ; COMMAND=/usr/bin/systemctl status nginx",
  su: "2026-12-03T10:02:00Z bastion-01 su[4200]: pam_unix(su:session): session opened for user root(uid=0) by alice(uid=1000)",
}

const WINDOWS_EVENT_LOG_AUTH_XML_EXAMPLE =
  '<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><Provider Name="Microsoft-Windows-Security-Auditing"/><EventID>4624</EventID><EventRecordID>44001</EventRecordID><TimeCreated SystemTime="2026-12-03T10:00:00Z"/><Computer>DC-01.corp.local</Computer><Channel>Security</Channel></System><EventData><Data Name="TargetUserName">alice</Data><Data Name="TargetDomainName">CORP</Data><Data Name="LogonType">3</Data><Data Name="IpAddress">192.0.2.50</Data><Data Name="IpPort">51422</Data></EventData></Event>'

const SUPPORTED_INGESTION_SOURCES: readonly SourceOption[] = [
  {
    value: "zeek",
    label: "Zeek (conn, dns, http, ssl, files, weird, notice)",
    defaultSensorId: "zeek-sensor-01",
    hint: "Paste raw Zeek TSV or JSON telemetry under source_type 'zeek'.",
    placeholder: ZEEK_CONN_TSV_EXAMPLE,
  },
  {
    value: "suricata",
    label: "Suricata (EVE JSON)",
    defaultSensorId: "suricata-sensor-01",
    hint: "Paste raw Suricata EVE JSON telemetry to wrap in an ingestion envelope.",
    placeholder: '{"timestamp":"2026-11-25T10:00:00Z","event_type":"alert","src_ip":"10.0.1.15","dest_ip":"198.51.100.42"}',
  },
  {
    value: "sysmon",
    label: "Sysmon (XML only)",
    defaultSensorId: "sysmon-sensor-01",
    hint: "Paste raw Sysmon XML event telemetry with System.EventID and System.TimeCreated SystemTime (Sysmon JSON is not accepted by the backend parser).",
    placeholder:
      '<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><EventID>1</EventID><EventRecordID>1042</EventRecordID><TimeCreated SystemTime="2026-12-03T10:00:00Z"/><Computer>win-ws-01.corp.local</Computer></System><EventData><Data Name="User">CORP\\analyst</Data><Data Name="Image">C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe</Data><Data Name="CommandLine">powershell.exe -NoProfile -Command Get-Date</Data><Data Name="ProcessId">4120</Data><Data Name="ParentProcessId">2048</Data><Data Name="ParentImage">C:\\Windows\\explorer.exe</Data><Data Name="Hashes">SHA256=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef</Data></EventData></Event>',
  },
  {
    value: "auth",
    label: "Auth Log (Linux sshd / sudo / su Syslog)",
    defaultSensorId: "auth-sensor-01",
    hint: "Paste strict ISO-8601 Linux sshd, sudo, su, or pam_unix syslog lines (for Windows EventLog XML, select Windows EventLog Auth).",
    placeholder: AUTH_SYSLOG_EXAMPLES.sshd,
  },
  {
    value: "windows_event_log",
    label: "Windows EventLog Auth (XML only)",
    defaultSensorId: "win-dc-01",
    hint: "Paste raw Windows EventLog XML for supported auth EventIDs (4624, 4625, 4634, 4648, 4768, 4769, 4776; no <!DOCTYPE>/<!ENTITY>).",
    placeholder: WINDOWS_EVENT_LOG_AUTH_XML_EXAMPLE,
  },
]

interface EventIngestionFormProps {
  onSuccess?: (response: EventIngestionResponse) => void
}

interface SubmissionError {
  title: string
  message: string
  correlationId?: string
  fieldErrors?: BackendValidationErrorItem[]
  retryable?: boolean
}

interface IngestionOutcomePresentation {
  containerClass: string
  heading: string
  detailNote: string
  noteClass: string
  Icon: React.ComponentType<{ className?: string }>
}

function getIngestionOutcomePresentation(
  result: EventIngestionResponse
): IngestionOutcomePresentation {
  const normStatus =
    typeof result.normalization_status === "string"
      ? result.normalization_status.trim().toLowerCase()
      : ""
  const ingStatus =
    typeof result.status === "string" ? result.status.trim().toLowerCase() : ""
  const isDupRaw = Boolean(result.possible_duplicate)

  if (normStatus === "failed") {
    return {
      containerClass: "border-red-500/40 bg-red-500/10 text-red-300",
      heading: "Event Ingested — Normalization Failed",
      detailNote:
        "The raw envelope was recorded for forensics, but backend normalization failed for this payload. No normalized event record was created.",
      noteClass: "text-xs text-red-200/90",
      Icon: XCircle,
    }
  }

  if (normStatus === "rejected") {
    return {
      containerClass: "border-red-500/40 bg-red-500/10 text-red-300",
      heading: "Event Ingested — Normalization Rejected",
      detailNote:
        "The raw envelope was recorded, but normalization rejected this payload.",
      noteClass: "text-xs text-red-200/90",
      Icon: XCircle,
    }
  }

  if (normStatus === "unsupported") {
    return {
      containerClass: "border-amber-500/30 bg-amber-500/10 text-amber-300",
      heading: "Event Ingested — Normalization Unsupported",
      detailNote:
        "The raw envelope was recorded, but normalization for this source or payload format is unsupported. No normalized fields were fabricated.",
      noteClass: "text-xs text-amber-200/90",
      Icon: AlertCircle,
    }
  }

  if (normStatus === "normalized_with_warnings") {
    return {
      containerClass: "border-amber-500/30 bg-amber-500/10 text-amber-300",
      heading: "Event Accepted for Ingestion — Normalized with Warnings",
      detailNote: isDupRaw
        ? "Duplicate raw_hash detected; event normalized with warnings listed below."
        : "Raw envelope persisted and normalized with validation warnings listed below.",
      noteClass: "text-xs text-amber-200/90",
      Icon: AlertCircle,
    }
  }

  if (normStatus === "normalized") {
    if (isDupRaw) {
      return {
        containerClass: "border-amber-500/30 bg-amber-500/10 text-amber-300",
        heading: "Event Accepted for Ingestion — Duplicate Raw Evidence",
        detailNote:
          "Identical raw evidence (matching raw_hash) was previously ingested. Normalized event details are shown below.",
        noteClass: "text-xs text-amber-200/90",
        Icon: AlertCircle,
      }
    }
    return {
      containerClass: "border-emerald-500/30 bg-emerald-500/10 text-emerald-300",
      heading: "Event Accepted for Ingestion — Normalized",
      detailNote: "Raw telemetry envelope persisted and deterministically normalized.",
      noteClass: "text-xs text-emerald-200/90",
      Icon: CheckCircle2,
    }
  }

  if (isDupRaw) {
    return {
      containerClass: "border-amber-500/30 bg-amber-500/10 text-amber-300",
      heading: "Event Accepted for Ingestion — Duplicate Raw Evidence",
      detailNote:
        "Identical raw evidence (matching raw_hash) was previously ingested.",
      noteClass: "text-xs text-amber-200/90",
      Icon: AlertCircle,
    }
  }

  if (ingStatus === "accepted_with_warnings") {
    return {
      containerClass: "border-amber-500/30 bg-amber-500/10 text-amber-300",
      heading: "Event Accepted for Ingestion — Accepted with Warnings",
      detailNote: "The raw telemetry envelope was accepted with validation warnings.",
      noteClass: "text-xs text-amber-200/90",
      Icon: AlertCircle,
    }
  }

  return {
    containerClass: "border-green-500/30 bg-green-500/10 text-green-400",
    heading: "Event Accepted for Ingestion — Raw Envelope Stored",
    detailNote:
      "The raw telemetry envelope was persisted; no synchronous normalized event ID was returned.",
    noteClass: "text-xs text-green-300/90",
    Icon: CheckCircle2,
  }
}

function classifyApiSubmissionError(err: ApiError): SubmissionError {
  const fieldErrors = err.validationErrors
  const title =
    err.status === 400
      ? "Bad Request"
      : err.status === 401 || err.status === 403
        ? "Authorization Required"
        : err.status === 409
          ? "Duplicate Event"
          : err.status === 413
            ? "Payload Too Large"
            : err.status === 422
              ? "Validation Error"
              : err.status === 429
                ? "Rate Limit Exceeded"
                : err.status === 502
                  ? "Bad Gateway"
                  : err.status === 503
                    ? "Service Unavailable"
                    : err.status === 504
                      ? "Gateway Timeout"
                      : err.status >= 500
                        ? "Server Error"
                        : `Request Failed (HTTP ${err.status})`

  return {
    title,
    message: err.userMessage,
    correlationId: err.correlationId,
    fieldErrors: fieldErrors.length > 0 ? fieldErrors : undefined,
    retryable: err.status === 429 || err.status >= 500,
  }
}

export function EventIngestionForm({ onSuccess }: EventIngestionFormProps) {
  const [selectedSource, setSelectedSource] = React.useState<IngestionSourceSelection>("")
  const [zeekLogType, setZeekLogType] = React.useState<ZeekLogType>("conn")
  const [sensorId, setSensorId] = React.useState("sensor-01")
  const [rawJson, setRawJson] = React.useState("")
  const [isSubmitting, setIsSubmitting] = React.useState(false)
  const [validationError, setValidationError] = React.useState<string | null>(null)
  const [submissionError, setSubmissionError] = React.useState<SubmissionError | null>(null)
  const [successResult, setSuccessResult] = React.useState<EventIngestionResponse | null>(null)
  const isMountedRef = React.useRef(true)
  const isSubmittingRef = React.useRef(false)

  React.useEffect(() => {
    isMountedRef.current = true
    return () => {
      isMountedRef.current = false
    }
  }, [])

  const activeSourceOption = React.useMemo(
    () => SUPPORTED_INGESTION_SOURCES.find((option) => option.value === selectedSource) ?? null,
    [selectedSource]
  )

  const validateJsonInput = (input: string): { valid: true; payload: EventIngestionRequest } | { valid: false; error: string } => {
    const trimmed = input.trim()
    if (!trimmed) {
      return { valid: false, error: "Event JSON payload is required." }
    }

    let parsed: unknown
    try {
      parsed = JSON.parse(trimmed)
    } catch {
      return { valid: false, error: "Invalid JSON syntax. Please verify brackets, quotes, and commas." }
    }

    if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
      return { valid: false, error: "Payload must be a JSON object (e.g. {\"source_type\": \"sysmon\", ...})." }
    }

    const envelope = parsed as Record<string, unknown>
    if (typeof envelope.raw_payload === "string") {
      const rawBytes = getUtf8ByteLength(envelope.raw_payload)
      if (rawBytes > MAX_RAW_PAYLOAD_BYTES) {
        return {
          valid: false,
          error: `Envelope raw_payload is ${rawBytes.toLocaleString()} bytes, exceeding the ${MAX_RAW_PAYLOAD_BYTES.toLocaleString()}-byte (64 KiB) backend limit.`,
        }
      }
    }

    return { valid: true, payload: parsed as EventIngestionRequest }
  }

  const handleSourceChange = (e: React.ChangeEvent<HTMLSelectElement>) => {
    const nextSource = e.target.value as IngestionSourceSelection
    setSelectedSource(nextSource)
    if (nextSource) {
      const option = SUPPORTED_INGESTION_SOURCES.find((item) => item.value === nextSource)
      if (option) {
        setSensorId(option.defaultSensorId)
      }
    }
    if (validationError) setValidationError(null)
    if (submissionError) setSubmissionError(null)
    if (successResult) setSuccessResult(null)
  }

  const handleZeekLogTypeChange = (e: React.ChangeEvent<HTMLSelectElement>) => {
    const candidate = e.target.value
    const matched = ZEEK_LOG_CONFIGS.find((cfg) => cfg.value === candidate)
    setZeekLogType(matched ? matched.value : "conn")
    if (validationError) setValidationError(null)
    if (submissionError) setSubmissionError(null)
    if (successResult) setSuccessResult(null)
  }

  const activeZeekConfig = React.useMemo(
    () => ZEEK_LOG_CONFIGS.find((cfg) => cfg.value === zeekLogType) ?? ZEEK_LOG_CONFIGS[0],
    [zeekLogType]
  )

  const handleInsertZeekSample = () => {
    setRawJson(activeZeekConfig.sampleTsv)
    if (validationError) setValidationError(null)
    if (submissionError) setSubmissionError(null)
    if (successResult) setSuccessResult(null)
  }

  const handleInsertAuthSample = (kind: keyof typeof AUTH_SYSLOG_EXAMPLES) => {
    setRawJson(AUTH_SYSLOG_EXAMPLES[kind])
    if (validationError) setValidationError(null)
    if (submissionError) setSubmissionError(null)
    if (successResult) setSuccessResult(null)
  }

  const handleInsertWindowsAuthEnvelope = async () => {
    const envelope = await buildIngestionEnvelope(
      "windows_event_log",
      "win-dc-01",
      WINDOWS_EVENT_LOG_AUTH_XML_EXAMPLE
    )
    if (!isMountedRef.current) return
    setRawJson(JSON.stringify(envelope, null, 2))
    if (validationError) setValidationError(null)
    if (submissionError) setSubmissionError(null)
    if (successResult) setSuccessResult(null)
  }

  const handleSensorIdChange = (e: React.ChangeEvent<HTMLInputElement>) => {
    setSensorId(e.target.value)
    if (validationError) setValidationError(null)
    if (submissionError) setSubmissionError(null)
  }

  const handleInputChange = (e: React.ChangeEvent<HTMLTextAreaElement>) => {
    setRawJson(e.target.value)
    if (validationError) setValidationError(null)
    if (submissionError) setSubmissionError(null)
  }

  const handleClear = () => {
    setRawJson("")
    setValidationError(null)
    setSubmissionError(null)
    setSuccessResult(null)
  }

  const submitEvent = async () => {
    if (isSubmitting || isSubmittingRef.current) return

    setValidationError(null)
    setSubmissionError(null)
    setSuccessResult(null)

    let directPayload: EventIngestionRequest | null = null
    if (!selectedSource) {
      const validation = validateJsonInput(rawJson)
      if (!validation.valid) {
        setValidationError(validation.error)
        return
      }
      directPayload = validation.payload
    } else {
      if (!sensorId.trim()) {
        setValidationError("Sensor ID is required when submitting raw telemetry.")
        return
      }
      if (!rawJson.trim()) {
        setValidationError(
          selectedSource === "zeek"
            ? `Raw Zeek ${zeekLogType}.log payload is required.`
            : "Raw telemetry payload is required."
        )
        return
      }
      const rawBytes = getUtf8ByteLength(rawJson)
      if (rawBytes > MAX_RAW_PAYLOAD_BYTES) {
        setValidationError(
          `Raw payload is ${rawBytes.toLocaleString()} bytes, exceeding the ${MAX_RAW_PAYLOAD_BYTES.toLocaleString()}-byte (64 KiB) backend limit (POST /api/v1/events/ingest rejects oversized payloads with HTTP 422).`
        )
        return
      }
      if (selectedSource === "zeek") {
        const pathMatch = rawJson.match(/^#path\s+([A-Za-z0-9_-]+)/m)
        if (pathMatch && pathMatch[1].toLowerCase() !== zeekLogType) {
          setValidationError(
            `Payload contains '#path ${pathMatch[1]}' while Zeek ${zeekLogType}.log (TSV) is selected. Switch Zeek Log Type to match or verify the payload.`
          )
          return
        }
      }
    }

    isSubmittingRef.current = true
    setIsSubmitting(true)
    try {
      const payload = directPayload
        ? directPayload
        : await buildIngestionEnvelope(selectedSource as SupportedParserSource, sensorId.trim(), rawJson)
      const response = await ingestSecurityEvent(payload)
      if (!isMountedRef.current) return
      setSuccessResult(response)
      onSuccess?.(response)
    } catch (err) {
      if (!isMountedRef.current) return

      if (err instanceof ApiError) {
        setSubmissionError(classifyApiSubmissionError(err))
      } else if (
        err instanceof Error &&
        (err.message.includes("Malformed response") ||
          err.message.includes("Unexpected response") ||
          err.message.includes("Invalid JSON response"))
      ) {
        setSubmissionError({
          title: "Unexpected Response Format",
          message:
            "The ingestion endpoint returned an unexpected or incomplete response. Check Recent Ingestions before retrying to avoid duplicates.",
          retryable: false,
        })
      } else {
        const classified = classifyApiFailure(
          err,
          "An unexpected error occurred while submitting the event."
        )
        setSubmissionError({
          title:
            classified.category === "timeout"
              ? "Request Timed Out"
              : classified.category === "network"
                ? "Network Error"
                : "Ingestion Failed",
          message:
            classified.category === "network"
              ? "Unable to reach the ingestion backend. Check your connection and try again."
              : classified.userMessage,
          retryable: classified.category === "timeout" || classified.category === "network",
        })
      }
    } finally {
      isSubmittingRef.current = false
      if (isMountedRef.current) {
        setIsSubmitting(false)
      }
    }
  }

  const handleSubmit = async (e: React.FormEvent<HTMLFormElement>) => {
    e.preventDefault()
    await submitEvent()
  }

  const hasInputError = Boolean(validationError)
  const errorId = "event-json-error"
  const payloadByteCount = React.useMemo(() => getUtf8ByteLength(rawJson), [rawJson])

  const activePayloadLabel = activeSourceOption
    ? selectedSource === "zeek"
      ? activeZeekConfig.payloadLabel
      : `Raw Payload (${activeSourceOption.label})`
    : "Event Payload (JSON)"
  const activeHint = activeSourceOption
    ? selectedSource === "zeek"
      ? activeZeekConfig.hint
      : activeSourceOption.hint
    : "Enter a valid JSON object matching the backend ingestion schema. Windows EventLog authentication XML supports EventIDs 4624, 4625, 4634, 4648, 4768, 4769, and 4776 under source_type 'windows_event_log'."
  const activePlaceholder = activeSourceOption
    ? selectedSource === "zeek"
      ? activeZeekConfig.sampleTsv
      : activeSourceOption.placeholder
    : '{\n  "ingestion_id": "11111111-1111-4111-8111-111111111111",\n  "source_type": "windows_event_log",\n  "sensor_id": "win-dc-01",\n  "ingest_time": "2026-12-03T10:00:00Z",\n  "raw_hash": "sha256:...",\n  "raw_payload": "<Event xmlns=\'http://schemas.microsoft.com/win/2004/08/events/event\'><System><EventID>4624</EventID><TimeCreated SystemTime=\'2026-12-03T10:00:00Z\'/><Computer>DC-01.corp.local</Computer></System></Event>"\n}'

  return (
    <Card>
      <CardHeader>
        <CardTitle className="text-lg">Submit Security Event</CardTitle>
        <CardDescription>
          Submit a full ingestion envelope JSON or select a supported telemetry parser (Zeek TSV/JSON, Suricata, Sysmon XML, Linux Auth syslog, Windows EventLog XML).
        </CardDescription>
      </CardHeader>
      <CardContent>
        <form onSubmit={handleSubmit} className="space-y-4" noValidate>
          <div className="grid gap-4 sm:grid-cols-2">
            <div className="min-w-0 space-y-2">
              <label
                htmlFor="ingestion-source-type"
                className="block text-sm font-medium leading-none"
              >
                Telemetry Format
              </label>
              <select
                id="ingestion-source-type"
                name="sourceType"
                value={selectedSource}
                onChange={handleSourceChange}
                disabled={isSubmitting}
                className="flex h-9 w-full rounded-md border border-input bg-background px-3 py-1 text-sm shadow-sm focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring disabled:cursor-not-allowed disabled:opacity-50"
              >
                <option value="">Full Envelope JSON (Manual)</option>
                {SUPPORTED_INGESTION_SOURCES.map((option) => (
                  <option key={option.value} value={option.value}>
                    {option.label}
                  </option>
                ))}
              </select>
            </div>

            {selectedSource === "zeek" && (
              <div className="min-w-0 space-y-2">
                <label
                  htmlFor="zeek-log-type"
                  className="block text-sm font-medium leading-none"
                >
                  Zeek Log Type
                </label>
                <select
                  id="zeek-log-type"
                  name="zeekLogType"
                  value={zeekLogType}
                  onChange={handleZeekLogTypeChange}
                  disabled={isSubmitting}
                  className="flex h-9 w-full rounded-md border border-input bg-background px-3 py-1 text-sm shadow-sm focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring disabled:cursor-not-allowed disabled:opacity-50"
                >
                  {ZEEK_LOG_CONFIGS.map((cfg) => (
                    <option key={cfg.value} value={cfg.value}>
                      {cfg.optionLabel}
                    </option>
                  ))}
                </select>
              </div>
            )}

            {activeSourceOption && (
              <div className="min-w-0 space-y-2">
                <label
                  htmlFor="ingestion-sensor-id"
                  className="block text-sm font-medium leading-none"
                >
                  Sensor ID
                </label>
                <input
                  id="ingestion-sensor-id"
                  name="sensorId"
                  type="text"
                  value={sensorId}
                  onChange={handleSensorIdChange}
                  disabled={isSubmitting}
                  placeholder={activeSourceOption.defaultSensorId}
                  className="flex h-9 w-full rounded-md border border-input bg-background px-3 py-1 font-mono text-sm shadow-sm placeholder:text-muted-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring disabled:cursor-not-allowed disabled:opacity-50"
                />
              </div>
            )}
          </div>

          <div className="space-y-2">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <label
                htmlFor="event-json-input"
                className="block text-sm font-medium leading-none"
              >
                {activePayloadLabel}
              </label>
              {selectedSource === "zeek" && (
                <Button
                  type="button"
                  variant="ghost"
                  size="sm"
                  onClick={handleInsertZeekSample}
                  disabled={isSubmitting}
                  className="h-7 px-2 text-xs"
                >
                  {activeZeekConfig.exampleButtonLabel}
                </Button>
              )}
              {selectedSource === "auth" && (
                <div className="flex flex-wrap items-center gap-1">
                  <Button
                    type="button"
                    variant="ghost"
                    size="sm"
                    onClick={() => handleInsertAuthSample("sshd")}
                    disabled={isSubmitting}
                    className="h-7 px-2 text-xs"
                  >
                    Load sshd Example
                  </Button>
                  <Button
                    type="button"
                    variant="ghost"
                    size="sm"
                    onClick={() => handleInsertAuthSample("sudo")}
                    disabled={isSubmitting}
                    className="h-7 px-2 text-xs"
                  >
                    Load sudo Example
                  </Button>
                  <Button
                    type="button"
                    variant="ghost"
                    size="sm"
                    onClick={() => handleInsertAuthSample("su")}
                    disabled={isSubmitting}
                    className="h-7 px-2 text-xs"
                  >
                    Load su Example
                  </Button>
                </div>
              )}
              {selectedSource === "windows_event_log" && (
                <Button
                  type="button"
                  variant="ghost"
                  size="sm"
                  onClick={() => {
                    setRawJson(WINDOWS_EVENT_LOG_AUTH_XML_EXAMPLE)
                    if (validationError) setValidationError(null)
                    if (submissionError) setSubmissionError(null)
                    if (successResult) setSuccessResult(null)
                  }}
                  disabled={isSubmitting}
                  className="h-7 px-2 text-xs"
                >
                  Load Example 4624 XML
                </Button>
              )}
              {!activeSourceOption && (
                <Button
                  type="button"
                  variant="ghost"
                  size="sm"
                  onClick={handleInsertWindowsAuthEnvelope}
                  disabled={isSubmitting}
                  className="h-7 px-2 text-xs"
                >
                  Load Windows EventLog XML Envelope
                </Button>
              )}
            </div>
            <textarea
              id="event-json-input"
              name="eventJson"
              rows={10}
              value={rawJson}
              onChange={handleInputChange}
              disabled={isSubmitting}
              aria-invalid={hasInputError}
              aria-describedby={hasInputError ? errorId : "event-json-hint"}
              placeholder={activePlaceholder}
              className="flex min-h-[200px] w-full rounded-md border border-input bg-background px-3 py-2 font-mono text-sm leading-relaxed shadow-sm placeholder:text-muted-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring disabled:cursor-not-allowed disabled:opacity-50"
            />
            <div className="flex flex-wrap items-center justify-between gap-2 text-xs text-muted-foreground">
              <p id="event-json-hint">{activeHint}</p>
              <span
                aria-label="Payload byte size"
                className={
                  activeSourceOption && payloadByteCount > MAX_RAW_PAYLOAD_BYTES
                    ? "font-mono font-medium text-destructive"
                    : "font-mono"
                }
              >
                {activeSourceOption
                  ? `${payloadByteCount.toLocaleString()} / ${MAX_RAW_PAYLOAD_BYTES.toLocaleString()} bytes (64 KiB max)`
                  : `${payloadByteCount.toLocaleString()} bytes (${MAX_RAW_PAYLOAD_BYTES.toLocaleString()}-byte raw_payload limit)`}
              </span>
            </div>
            {selectedSource === "zeek" && (
              <p className="overflow-x-auto break-words rounded border bg-muted/30 px-2.5 py-1.5 font-mono text-[11px] text-muted-foreground">
                {activeZeekConfig.directives}
              </p>
            )}
            {payloadByteCount > MAX_RAW_PAYLOAD_BYTES && (
              <p
                role="status"
                aria-live="polite"
                className="rounded border border-amber-500/40 bg-amber-500/10 px-2.5 py-1.5 text-xs text-amber-200"
              >
                Payload exceeds the 65,536-byte (64 KiB) raw_payload boundary. Current backend HTTP ingestion rejects oversized payloads with HTTP 422; any stored truncated records report metadata.raw_truncated.
              </p>
            )}
          </div>

          {validationError && (
            <div
              id={errorId}
              role="alert"
              className="flex items-start gap-2.5 rounded-md border border-destructive/30 bg-destructive/10 p-3 text-sm text-destructive"
            >
              <AlertCircle className="mt-0.5 h-4 w-4 shrink-0" aria-hidden="true" />
              <span>{validationError}</span>
            </div>
          )}

          {submissionError && (
            <div
              role="alert"
              aria-live="assertive"
              className="space-y-2 rounded-md border border-destructive/30 bg-destructive/10 p-3 text-sm text-destructive"
            >
              <div className="flex flex-wrap items-start justify-between gap-2">
                <div className="flex items-start gap-2.5">
                  <AlertCircle className="mt-0.5 h-4 w-4 shrink-0" aria-hidden="true" />
                  <div className="min-w-0 space-y-1">
                    <p className="font-medium">{submissionError.title}</p>
                    <p className="break-words text-destructive/90">{submissionError.message}</p>
                    {submissionError.correlationId && (
                      <p className="break-all font-mono text-xs text-destructive/80">
                        Request ID: {submissionError.correlationId}
                      </p>
                    )}
                  </div>
                </div>
                {submissionError.retryable && (
                  <Button
                    type="button"
                    variant="outline"
                    size="sm"
                    onClick={() => void submitEvent()}
                    disabled={isSubmitting}
                    className="h-7 shrink-0 border-destructive/40 bg-background/60 px-2.5 text-xs text-destructive hover:bg-destructive/15"
                  >
                    Retry Submission
                  </Button>
                )}
              </div>
              {submissionError.fieldErrors && (
                <ul className="ml-6 list-disc space-y-1 text-xs text-destructive/90">
                  {submissionError.fieldErrors.map((item, idx) => (
                    <li key={`${item.field ?? "field"}-${idx}`}>
                      {item.field ? <span className="font-mono font-semibold">{item.field}: </span> : null}
                      {item.message}
                    </li>
                  ))}
                </ul>
              )}
            </div>
          )}

          {successResult && (() => {
            const presentation = getIngestionOutcomePresentation(successResult)
            const OutcomeIcon = presentation.Icon
            return (
              <div
                role="status"
                aria-live="polite"
                className={`space-y-2 rounded-md border p-3 text-sm ${presentation.containerClass}`}
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex items-center gap-2 font-medium">
                    <OutcomeIcon className="h-4 w-4 shrink-0" aria-hidden="true" />
                    <span>{presentation.heading}</span>
                  </div>
                  <div className="flex flex-wrap items-center gap-2">
                    {successResult.possible_duplicate && (
                      <Badge variant="outline" className="border-amber-500/40 text-amber-300">
                        duplicate raw_hash
                      </Badge>
                    )}
                    {successResult.raw_truncated === true && (
                      <Badge variant="outline" className="border-amber-500/40 text-amber-300">
                        Raw Payload Truncated
                      </Badge>
                    )}
                    <Badge
                      variant="outline"
                      className={
                        successResult.status === "accepted_with_warnings"
                          ? "border-amber-500/40 text-amber-300"
                          : "border-green-500/40 text-green-300"
                      }
                    >
                      {typeof successResult.status === "string" && successResult.status.trim()
                        ? successResult.status
                        : "unknown"}
                    </Badge>
                    {successResult.normalization_status && (
                      <Badge
                        variant="outline"
                        className={
                          getNormalizationStatusPresentation(successResult.normalization_status)
                            .className
                        }
                      >
                        {successResult.normalization_status}
                      </Badge>
                    )}
                    {successResult.enrichment_status && (
                      <EnrichmentStatusBadge status={successResult.enrichment_status} />
                    )}
                  </div>
                </div>
                <p className={presentation.noteClass}>{presentation.detailNote}</p>
                <dl className="grid gap-1 text-xs text-muted-foreground sm:grid-cols-2">
                  <div>
                    <dt className="inline font-medium text-foreground">Ingestion ID: </dt>
                    <dd className="inline break-all font-mono">{successResult.ingestion_id}</dd>
                  </div>
                  {successResult.source_type && (
                    <div>
                      <dt className="inline font-medium text-foreground">Source Type: </dt>
                      <dd className="inline font-mono">{successResult.source_type}</dd>
                    </div>
                  )}
                  {successResult.event_id && (
                    <div>
                      <dt className="inline font-medium text-foreground">Event ID: </dt>
                      <dd className="inline break-all font-mono">{successResult.event_id}</dd>
                    </div>
                  )}
                  {(successResult.received_at || successResult.ingest_time || successResult.timestamp) && (
                    <div>
                      <dt className="inline font-medium text-foreground">
                        {successResult.received_at ? "Received At: " : "Ingest Time: "}
                      </dt>
                      <dd className="inline font-mono">
                        {successResult.received_at || successResult.ingest_time || successResult.timestamp}
                      </dd>
                    </div>
                  )}
                </dl>
                {Array.isArray(successResult.warnings) &&
                  successResult.warnings.filter(
                    (warning): warning is string =>
                      typeof warning === "string" && warning.trim().length > 0
                  ).length > 0 && (
                    <ul className="ml-5 list-disc space-y-0.5 text-xs text-amber-300">
                      {successResult.warnings
                        .filter(
                          (warning): warning is string =>
                            typeof warning === "string" && warning.trim().length > 0
                        )
                        .map((warning, idx) => (
                          <li key={idx}>{warning}</li>
                        ))}
                    </ul>
                  )}
                {typeof successResult.message === "string" && successResult.message.trim() && (
                  <p className="text-xs text-muted-foreground">{successResult.message}</p>
                )}
              </div>
            )
          })()}

          <div className="flex flex-wrap items-center gap-3 pt-1">
            <Button
              type="submit"
              disabled={isSubmitting}
              aria-busy={isSubmitting}
            >
              {isSubmitting ? (
                <>
                  <Loader2 className="mr-2 h-4 w-4 animate-spin" aria-hidden="true" />
                  Submitting...
                </>
              ) : (
                <>
                  <Send className="mr-2 h-4 w-4" aria-hidden="true" />
                  Submit Event
                </>
              )}
            </Button>
            <Button
              type="button"
              variant="outline"
              onClick={handleClear}
              disabled={isSubmitting}
            >
              <RotateCcw className="mr-2 h-4 w-4" aria-hidden="true" />
              Clear
            </Button>
          </div>
        </form>
      </CardContent>
    </Card>
  )
}
