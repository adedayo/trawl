package store

import (
	"context"
	"time"
)

// AssetType defines the category of asset tracked by Trawl.
type AssetType string

const (
	AssetTypeDomain     AssetType = "domain"
	AssetTypeSubdomain  AssetType = "subdomain"
	AssetTypeIP         AssetType = "ip"
	AssetTypeCIDR       AssetType = "cidr"
	AssetTypeRepository AssetType = "repository"
)

// AssetStatus defines the lifecycle status of an asset.
//
// There is only one status. Discovery is high-fidelity, so an asset is not
// held pending approval, and the operator's only ruling is removal, which
// deletes the record rather than archiving it. The field is kept as a named
// type so that a future state has somewhere to go, but naming states nothing
// ever sets would imply a review workflow that does not exist.
type AssetStatus string

const (
	AssetStatusActive AssetStatus = "active"
)

// Asset represents a tracked attack-surface asset.
type Asset struct {
	ID              string      `json:"id"`
	Type            AssetType   `json:"type"`
	Value           string      `json:"value"`
	Status          AssetStatus `json:"status"`
	DiscoverySource string      `json:"discoverySource"`
	Confidence      float64     `json:"confidence"`
	FirstSeen       time.Time   `json:"firstSeen"`
	LastSeen        time.Time   `json:"lastSeen"`
	Metadata        string      `json:"metadata"` // JSON string
}

// FindingSeverity defines the risk rating of a security finding.
type FindingSeverity string

const (
	SeverityCritical FindingSeverity = "critical"
	SeverityHigh     FindingSeverity = "high"
	SeverityMedium   FindingSeverity = "medium"
	SeverityLow      FindingSeverity = "low"
	SeverityInfo     FindingSeverity = "info"
)

// Rank orders severities so they can be compared and maximised. An unknown or
// empty severity ranks below info: it is the absence of a rating, and must not
// sort above one that was actually assigned.
func (s FindingSeverity) Rank() int {
	switch s {
	case SeverityCritical:
		return 5
	case SeverityHigh:
		return 4
	case SeverityMedium:
		return 3
	case SeverityLow:
		return 2
	case SeverityInfo:
		return 1
	default:
		return 0
	}
}

// ComputeFindingPriority is the deterministic priority function for a finding.
//
// Any CISA KEV listing forces critical priority regardless of base severity,
// because documented exploitation in the wild dominates static severity. For
// non-KEV findings, high EPSS scores elevate priority with a floor while never
// demoting a finding below its own assessed severity.
func ComputeFindingPriority(severity FindingSeverity, epss float64, kevListed bool) string {
	if kevListed {
		return string(SeverityCritical)
	}
	floor := SeverityInfo
	switch {
	case epss >= 0.7:
		floor = SeverityCritical
	case epss >= 0.3:
		floor = SeverityHigh
	case epss >= 0.1:
		floor = SeverityMedium
	default:
		floor = severity
	}
	if severity.Rank() >= floor.Rank() {
		return string(severity)
	}
	return string(floor)
}

// Significant reports whether a severity is high enough to warrant attention
// on its own. The line sits at medium because that is where vantage's
// catalogue stops describing preferences and starts describing weaknesses.
//
// This is a presentation threshold, not a filter: nothing below it is hidden
// or discarded anywhere. It exists only so that an aggregate can distinguish
// "one control has a problem" from "one control has a preference recorded
// against it", which the posture model alone cannot express.
func (s FindingSeverity) Significant() bool { return s.Rank() >= SeverityMedium.Rank() }

type FindingStatus string

const (
	FindingOpen     FindingStatus = "open"
	FindingResolved FindingStatus = "resolved"
	FindingReopened FindingStatus = "reopened"
)

// Finding represents a vulnerability or posture finding.
type Finding struct {
	ID           string              `json:"id"`
	AssetID      string              `json:"assetId"`
	Title        string              `json:"title"`
	Description  string              `json:"description"`
	Severity     FindingSeverity     `json:"severity"`
	Status       FindingStatus       `json:"status"`
	Priority     string              `json:"priority"`
	CVE          string              `json:"cve,omitempty"`
	EPSS         float64             `json:"epss,omitempty"`
	KEVListed    bool                `json:"kevListed"`
	Category     string              `json:"category"`
	Proof        string              `json:"proof"`
	AIAnnotation string              `json:"aiAnnotation,omitempty"`
	FirstSeen    time.Time           `json:"firstSeen"`
	LastSeen     time.Time           `json:"lastSeen"`
	ResolvedAt   *time.Time          `json:"resolvedAt,omitempty"`
	Enrichments  []FindingEnrichment `json:"enrichments,omitempty"`
}

// FeedSnapshot identifies one complete, immutable feed payload.
type FeedSnapshot struct {
	ID            string    `json:"id"`
	Feed          string    `json:"feed"`
	SourceURL     string    `json:"sourceUrl"`
	RetrievedAt   time.Time `json:"retrievedAt"`
	ContentDigest string    `json:"contentDigest"`
	RecordCount   int       `json:"recordCount"`

	// Records are the catalogue entries behind the snapshot. They are written
	// with the snapshot, in one transaction, so a stored snapshot is never one
	// whose content is missing. Reads of a snapshot do not populate them; use
	// GetFeedRecords. Only catalogues small enough to keep whole are stored
	// (CISA KEV); the snapshot row alone describes the others.
	Records []FeedRecord `json:"-"`
}

// FeedRecord is one catalogue entry: what a feed said about one CVE.
type FeedRecord struct {
	CVE       string   `json:"cve"`
	KEVListed *bool    `json:"kevListed,omitempty"`
	EPSS      *float64 `json:"epss,omitempty"`
}

// FeedStatus records the current operational state of one external catalogue:
// its latest valid snapshot (preserved across failed refreshes) alongside the
// latest failure if the most recent attempt did not complete.
type FeedStatus struct {
	Feed     string        `json:"feed"`
	Snapshot *FeedSnapshot `json:"snapshot,omitempty"`
	// LastCheckedAt is the last time the source was successfully consulted,
	// whether or not its content had changed. Snapshot.RetrievedAt is when the
	// content in force first arrived, which stops moving while the catalogue
	// is unchanged; staleness is judged on this field, so a source that was
	// reconfirmed an hour ago is not reported as two days old.
	LastCheckedAt *time.Time `json:"lastCheckedAt,omitempty"`
	// RecordsStored reports whether the snapshot's entries are held locally,
	// and therefore whether findings can be re-evaluated without the network.
	RecordsStored bool       `json:"recordsStored"`
	LastFailureAt *time.Time `json:"lastFailureAt,omitempty"`
	LastError     string     `json:"lastError,omitempty"`
	Stale         bool       `json:"stale"`
}

// EnrichmentState describes what is known about a finding's external feed
// enrichment. NotChecked is distinct from NotFound: the latter is an answer.
type EnrichmentState string

const (
	FeedKEV  = "cisa-kev"
	FeedEPSS = "epss"
	FeedNVD  = "nvd"
)

const (
	EnrichmentOK          EnrichmentState = "ok"
	EnrichmentNotFound    EnrichmentState = "not_found"
	EnrichmentNotChecked  EnrichmentState = "not_checked"
	EnrichmentCheckFailed EnrichmentState = "check_failed"
)

// FindingEnrichment records the feed-backed state of one CVE-bearing finding.
type FindingEnrichment struct {
	FindingID  string          `json:"findingId"`
	Feed       string          `json:"feed"`
	CVE        string          `json:"cve"`
	State      EnrichmentState `json:"state"`
	SnapshotID string          `json:"snapshotId,omitempty"`
	EPSS       *float64        `json:"epss,omitempty"`
	KEVListed  *bool           `json:"kevListed,omitempty"`
	CheckedAt  *time.Time      `json:"checkedAt,omitempty"`
	Snapshot   *FeedSnapshot   `json:"snapshot,omitempty"`
}

// SecretFinding represents exposed credentials or secrets scanned by CheckMate.
type SecretFinding struct {
	ID          string    `json:"id"`
	AssetID     string    `json:"assetId"`
	RepoURL     string    `json:"repoUrl"`
	RuleID      string    `json:"ruleId"`
	SecretType  string    `json:"secretType"`
	RedactedRef string    `json:"redactedRef"` // Redacted / hashed secret reference
	FilePath    string    `json:"filePath"`
	StartLine   int       `json:"startLine"`
	Verified    bool      `json:"verified"`
	IsReused    bool      `json:"isReused"`
	FirstSeen   time.Time `json:"firstSeen"`
	LastSeen    time.Time `json:"lastSeen"`
	// Status is open, resolved or reopened. A secret resolves only when a
	// completed scan of its repository no longer finds it.
	Status     FindingStatus `json:"status"`
	ResolvedAt *time.Time    `json:"resolvedAt,omitempty"`
}

// Regression represents a confirmed posture degradation between checks.
type Regression struct {
	ID               string    `json:"id"`
	AssetID          string    `json:"assetId"`
	AttributeType    string    `json:"attributeType"` // e.g. "tls_version", "dmarc_policy"
	PreviousValue    string    `json:"previousValue"`
	CurrentValue     string    `json:"currentValue"`
	ConsecutiveFails int       `json:"consecutiveFails"`
	ConfirmedAt      time.Time `json:"confirmedAt"`
}

// EmailPosture is declared in email.go, alongside the deterministic severity
// it is the input to.

// JobStatus defines the lifecycle state of a queued worker job.
type JobStatus string

const (
	JobStatusPending   JobStatus = "pending"
	JobStatusRunning   JobStatus = "running"
	JobStatusCompleted JobStatus = "completed"
	JobStatusFailed    JobStatus = "failed"
)

// Job is a unit of work claimed by an external worker container.
//
// The JSON tag on ID is `_id` for wire compatibility with the worker
// entrypoints, which were written against a document-store shape.
type Job struct {
	ID          string     `json:"_id"`
	ProfileID   string     `json:"profileId,omitempty"`
	Type        string     `json:"type"` // "discovery" | "scan" | "secret_scan"
	Status      JobStatus  `json:"status"`
	Targets     []string   `json:"targets"`
	CreatedAt   time.Time  `json:"createdAt"`
	StartedAt   *time.Time `json:"startedAt,omitempty"`
	CompletedAt *time.Time `json:"completedAt,omitempty"`
	Error       string     `json:"error,omitempty"`
}

// Store defines the interface for Trawl's universal storage engine.
type Store interface {
	ProfileStore
	FeedStore
	ExposureHistoryStore
	CalibrationStore
	HistoryStore
	SoftwareStore
	CryptoStore

	// Assets
	GetAssets(ctx context.Context, status AssetStatus) ([]Asset, error)
	GetAssetByID(ctx context.Context, id string) (*Asset, error)
	SaveAsset(ctx context.Context, asset *Asset) error

	// DeleteAsset removes an asset and everything recorded against it.
	//
	// Discovery is high-fidelity, so an asset is not held for approval;
	// deletion is the operator's only ruling. The record is discarded
	// entirely, so a later discovery may legitimately surface it again as new.
	DeleteAsset(ctx context.Context, id string) error

	// Findings
	GetFindings(ctx context.Context, assetID string) ([]Finding, error)
	SaveFinding(ctx context.Context, finding *Finding) error

	// Secret Findings
	GetSecretFindings(ctx context.Context, repoURL string) ([]SecretFinding, error)
	SaveSecretFinding(ctx context.Context, sf *SecretFinding) error

	// Regressions
	GetRegressions(ctx context.Context) ([]Regression, error)
	RecordPostureObservation(ctx context.Context, assetID string, attributeType string, value string) (*Regression, error)

	// RecordPostureBaseline records an observation that must not raise a
	// regression, for a change whose cause is known not to be the estate.
	//
	// The snapshot is still written. Not writing it would leave the baseline
	// at the pre-change value, so the next comparison would raise the same
	// change a run later — suppression that merely defers.
	RecordPostureBaseline(ctx context.Context, assetID string, attributeType string, value string) error

	// Email Posture
	GetEmailPostures(ctx context.Context) ([]EmailPosture, error)
	SaveEmailPosture(ctx context.Context, ep *EmailPosture) error

	// Measured-state signals and assessment coverage.
	//
	// SaveSignalObservation upserts on (assetId, signalId), preserving
	// FirstSeen. ReplaceSignalRegistry swaps the registry atomically so that
	// no observation is ever mapped against a half-loaded registry.
	SaveSignalObservation(ctx context.Context, obs *SignalObservation) error
	// GetSignalObservations returns the live observations: those not resolved.
	// Posture, scenario coverage and contact derivation read this, so a fixed
	// weakness stops counting against its domain. GetAllSignalObservations
	// includes resolved ones, for history and the findings list.
	GetSignalObservations(ctx context.Context, assetID string) ([]SignalObservation, error)
	GetAllSignalObservations(ctx context.Context, assetID string) ([]SignalObservation, error)
	ReplaceSignalRegistry(ctx context.Context, entries []SignalRegistryEntry) error
	GetSignalRegistry(ctx context.Context) ([]SignalRegistryEntry, error)
	GetSignalRegistryEntry(ctx context.Context, signalID string) (*SignalRegistryEntry, error)
	RecordAssessmentCoverage(ctx context.Context, cov *AssessmentCoverage) error
	GetAssessmentCoverage(ctx context.Context, assetID string) ([]AssessmentCoverage, error)
	ComputeCoverage(ctx context.Context, assetID string) (CoverageSummary, error)

	// Assessment runs.
	//
	// RecordAssessmentRun upserts on assetId: only the latest run is kept.
	// GetAssessmentRuns follows the coverage convention, where an empty
	// assetId means every asset, so a portfolio view fetches once.
	RecordAssessmentRun(ctx context.Context, run *AssessmentRun) error
	GetAssessmentRuns(ctx context.Context, assetID string) ([]AssessmentRun, error)

	// Service reachability observations. These are append-only raw evidence;
	// exposure history is derived from them and stored separately.
	SaveServiceObservation(ctx context.Context, observation *ServiceObservation) error
	GetServiceObservations(ctx context.Context, assetID string) ([]ServiceObservation, error)

	// Network attribution.
	//
	// ReplaceAssetAttribution swaps an asset's attribution wholesale, within
	// one transaction, because these rows are a snapshot of one moment and
	// not a history. Merging would leave an address the estate no longer uses
	// sitting alongside one it does, with nothing to tell a reader which is
	// current.
	//
	// Replacement with an empty set is meaningful and is honoured: it records
	// that the last assessment attributed nothing. The caller must therefore
	// only call this when attribution was actually attempted — writing an
	// empty set after a check that never ran would assert an absence nobody
	// observed.
	ReplaceAssetAttribution(ctx context.Context, assetID string, rows []AssetAttribution, provenance []AttributionProvenance) error
	GetAssetAttribution(ctx context.Context, assetID string) ([]AssetAttribution, error)
	GetAttributionProvenance(ctx context.Context, assetID string) ([]AttributionProvenance, error)

	// Settings
	GetSetting(ctx context.Context, key string) (string, error)
	SaveSetting(ctx context.Context, key string, value string) error

	// EraseDiscoveredData removes everything the engine observed about the
	// estate — assets and everything hanging off them, email postures, and any
	// queued or completed work — while preserving what the operator
	// configured: settings, authorised scope, and the signal registry.
	//
	// It is one call rather than a sequence the caller composes, because the
	// erasure must be atomic. A partial wipe leaves findings attached to
	// assets that no longer exist, and an operator who asked to start over
	// would be left with a state neither they nor the engine can account for.
	EraseDiscoveredData(ctx context.Context) error

	// Job queue
	//
	// PopJob atomically claims the oldest pending job of the given type and
	// transitions it to running. It returns (nil, nil) when the queue is empty
	// — an empty queue is the normal steady state, not an error.
	EnqueueJob(ctx context.Context, jobType string, targets []string) (*Job, error)
	PopJob(ctx context.Context, jobType string) (*Job, error)
	CompleteJob(ctx context.Context, jobID string, status JobStatus, errMsg string) error
	GetJobs(ctx context.Context, status JobStatus) ([]Job, error)

	// Lifecycle & Health
	RangeStore() interface {
		Get(ctx context.Context, url string) ([]byte, time.Time, bool)
		Put(ctx context.Context, url string, data []byte, at time.Time) error
	}
	Close() error
}
