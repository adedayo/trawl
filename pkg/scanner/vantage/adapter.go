// Package vantage adapts the vantage assessment library to Trawl's domain
// types.
//
// This is deliberately the only package in Trawl that imports vantage. Every
// other package speaks in terms of store.SignalObservation and
// store.AssessmentCoverage, so an upgrade that reshapes vantage's types is
// contained here and surfaces as a compile error in one place rather than
// spreading through the codebase.
package vantage

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"

	vantage "github.com/adedayo/vantage/pkg"
	vaudit "github.com/adedayo/vantage/pkg/audit"
	vdiscovery "github.com/adedayo/vantage/pkg/discovery"
	vfinding "github.com/adedayo/vantage/pkg/finding"

	"github.com/adedayo/trawl/pkg/event"
	"github.com/adedayo/trawl/pkg/store"
)

// Outcome classifies how an assessment ended, as distinct from what it found.
//
// A consumer needs this to decide whether an absent signal is meaningful. An
// assessment that was refused or cancelled says nothing about the asset, and
// treating its silence as a clean bill of health is precisely the error the
// four-state model exists to prevent.
type Outcome string

const (
	// OutcomeCompleted means every requested check reached a conclusion.
	OutcomeCompleted Outcome = "completed"
	// OutcomePartial means the assessment ran but at least one check could not
	// reach a conclusion. The results that did complete remain valid.
	OutcomePartial Outcome = "partial"
	// OutcomeFailed means the assessment could not be performed at all.
	OutcomeFailed Outcome = "failed"
	// OutcomeRefused means the caller's own policy declined the assessment,
	// typically a scope guard. Nothing was attempted.
	OutcomeRefused Outcome = "refused"
	// OutcomeCancelled means the caller withdrew before completion.
	OutcomeCancelled Outcome = "cancelled"
)

// Registry resolves a vantage finding identifier to what it bears on. It is
// satisfied by the Phase 4 signal registry loader; until that lands, a nil
// Registry means every observation is recorded as unmapped rather than being
// dropped.
type Registry interface {
	Lookup(signalID string) (store.SignalRegistryEntry, bool)
	Version() string
}

// Request is one assessment of one asset.
type Request struct {
	// AssetID is the Trawl asset the results attach to.
	AssetID string
	// Domain is the name to assess.
	Domain string
	// Checks, when non-empty, replaces the profile's membership entirely.
	Checks []string
	// Profile selects the breadth of assessment. Empty means standard.
	Profile string
	// NoNetwork restricts the assessment to DNS.
	NoNetwork bool
	// Hosts are additional names within the domain to assess.
	Hosts []string
	// Discover enables Vantage's multi-source external hostname discovery
	// (Cert Spotter, historical crt.sh, HackerTarget) before selected checks
	// run. Only sources whose endpoints are permitted by Scope can be reached.
	Discover bool
	// DiscoverActive explicitly permits bounded generic DNS candidate guessing
	// inside Discover. Requires Discover and never guesses without it.
	DiscoverActive bool
	// DiscoverBudget bounds active candidate generation; zero uses Vantage's default.
	DiscoverBudget int
	// ProbeAddresses explicitly enables the opt-in dangling cloud-address
	// TLS/HTTP identity check (`dangle`). Never enabled implicitly by profiles.
	ProbeAddresses bool
	// ProbeAddressBudget bounds name/address pairs probed by `dangle`; zero uses default.
	ProbeAddressBudget int
	// ExpectJurisdictions are the countries the operator declares their
	// infrastructure should be in.
	ExpectJurisdictions []string
	// Scope is the authorisation names discovered during the assessment are
	// admitted against.
	//
	// It is the same scope the transport enforces, supplied here because
	// discovery writes as well as reads: a certificate names every identity
	// on it, so enumeration surfaces hosts belonging to whoever else shares
	// the certificate. Without this, those would enter the inventory, and the
	// next scheduled run would assess somebody else's infrastructure — the
	// guard defeated not by a query slipping past it, but by a name walking
	// in through the front.
	//
	// A nil scope admits nothing, so a caller who omits it discovers nothing
	// rather than everything.
	Scope *Scope
}

// Result is an assessment translated into Trawl's types.
type Result struct {
	// Outcome says how the assessment ended.
	Outcome Outcome
	// Observations are the findings, in Trawl's form.
	Observations []store.SignalObservation
	// Coverage records, per check, whether it reached a conclusion. Every
	// requested check appears here, including those that did not run, so that
	// a coverage figure can always accompany an aggregate.
	Coverage []store.AssessmentCoverage
	// Attribution is where each address the domain resolves to is hosted.
	//
	// Attempted distinguishes an assessment that attributed nothing from one
	// that never attributed at all — an empty slice is a claim about the
	// estate, and only the first of those two is entitled to make it.
	Attribution []store.AssetAttribution
	// AttributionProvenance records where the range data came from, so a
	// later run can tell a host that moved from a basis that was refreshed.
	AttributionProvenance []store.AttributionProvenance
	// AttributionAttempted reports whether the network check ran and produced
	// an observation at all.
	AttributionAttempted bool
	// Discovered are names certificate transparency disclosed, which resolve,
	// and which lie inside the authorised scope. They are additions to the
	// inventory, never replacements: an absent name is not evidence that
	// anything was withdrawn.
	Discovered []store.Asset
	// DiscoveryUndetermined names hosts a log disclosed whose existence the
	// resolver neither confirmed nor denied.
	//
	// They are carried rather than dropped because their absence from
	// Discovered means nothing at all, and a reader who cannot see them would
	// take the inventory for complete. The coverage reason names them too;
	// this is the machine-readable form.
	DiscoveryUndetermined []string
	// EmailPosture is the domain's email-authentication posture, or nil when
	// no check bearing on it ran.
	//
	// Nil rather than an empty posture: writing seven not_checked controls
	// would imply an assessment took place, and would overwrite a
	// better-evidenced posture from an earlier run with a record of having
	// looked at nothing.
	EmailPosture *store.EmailPosture
	// LibraryVersion is the vantage build that produced the result.
	LibraryVersion string
	// Err carries the reason when Outcome is not completed or partial.
	Err error
}

// Adapter translates between vantage and Trawl.
type Adapter struct {
	assessor vaudit.Assessor
	registry Registry
	bus      event.Bus
	now      func() time.Time
	version  string

	policy   *EgressPolicy
	selOnce  sync.Once
	selCache Selection
	selErr   error
}

// Option configures an Adapter.
type Option func(*Adapter)

// WithRegistry supplies the signal registry used to map identifiers.
func WithRegistry(r Registry) Option { return func(a *Adapter) { a.registry = r } }

// WithEventBus publishes progress onto the bus as the assessment advances.
func WithEventBus(b event.Bus) Option { return func(a *Adapter) { a.bus = b } }

// WithClock overrides the time source, for deterministic tests.
func WithClock(now func() time.Time) Option { return func(a *Adapter) { a.now = now } }

// WithLibraryVersion overrides the version stamped on observations. It exists
// for tests and for builds whose dependency metadata has been stripped; an
// ordinary build resolves the version from its own build info.
func WithLibraryVersion(v string) Option { return func(a *Adapter) { a.version = v } }

// WithEgressPolicy makes the deployment's egress policy the arbiter of which
// checks run.
//
// With a policy set, the requested check set is derived by filtering the
// library's catalogue rather than taken from a caller-supplied list, and
// checks the policy refuses are recorded as not_checked with the excluding
// reason named. Without one, the caller's Request.Checks and Request.Profile
// are used as given — which is appropriate for a test or an operator-driven
// one-off, but not for a scheduled deployment.
func WithEgressPolicy(p EgressPolicy) Option { return func(a *Adapter) { a.policy = &p } }

// New builds an Adapter over an assessor.
func New(assessor vaudit.Assessor, opts ...Option) (*Adapter, error) {
	if assessor == nil {
		return nil, errors.New("vantage: an assessor is required")
	}
	a := &Adapter{assessor: assessor, now: time.Now}
	for _, opt := range opts {
		opt(a)
	}
	if a.policy != nil {
		if err := a.policy.Validate(); err != nil {
			return nil, err
		}
	}
	if a.version == "" {
		a.version = libraryVersion()
	}
	return a, nil
}

// Assess runs one assessment and translates the result.
//
// It returns a Result even on failure. A caller must be able to record that an
// assessment was attempted and did not conclude — recording nothing would be
// indistinguishable from never having tried, which is the distinction the
// coverage model exists to preserve.
func (a *Adapter) Assess(ctx context.Context, req Request) (Result, error) {
	if req.Domain == "" {
		return Result{Outcome: OutcomeFailed}, errors.New("vantage: a domain is required")
	}

	selection := vaudit.Selection{
		Only:           req.Checks,
		NoNetwork:      req.NoNetwork,
		ProbeAddresses: req.ProbeAddresses,
	}
	if req.Profile != "" {
		p, err := vaudit.ParseProfile(req.Profile)
		if err != nil {
			return Result{Outcome: OutcomeFailed, Err: err}, err
		}
		selection.Profile = p
	}

	discover := req.Discover && !req.NoNetwork
	probeAddresses := req.ProbeAddresses && !req.NoNetwork

	// A deployment policy overrides both, because a policy that a caller can
	// widen by naming checks is not a policy. The excluded checks are carried
	// forward and written as coverage, so the assessment reports what it
	// declined to do as well as what it did.
	var excluded []Exclusion
	if a.policy != nil {
		sel, err := a.policySelection(ctx)
		if err != nil {
			return Result{Outcome: OutcomeFailed, Err: err}, err
		}
		selection.Only = sel.Checks
		selection.Profile = vaudit.Profile("")
		excluded = sel.Excluded
		if req.NoNetwork {
			selection.Only, excluded = sel.withoutOptInNetwork()
		}
		if probeAddresses && !containsCheck(selection.Only, "dangle") {
			probeAddresses = false
			selection.ProbeAddresses = false
		}

		// Every check refused: there is nothing to ask, and pretending
		// otherwise would let an empty run present as a clean one.
		if len(selection.Only) == 0 {
			now := a.now()
			return Result{
				Outcome:        OutcomeRefused,
				Coverage:       Selection{Excluded: excluded}.ExclusionCoverage(req.AssetID, a.version, now),
				LibraryVersion: a.version,
				Err:            errEveryCheckExcluded,
			}, errEveryCheckExcluded
		}
	}
	selection.ProbeAddresses = probeAddresses

	var discOpts vdiscovery.Options
	if discover && req.DiscoverActive {
		discOpts.Active = true
		discOpts.Budget = req.DiscoverBudget
	}

	vres, err := a.assessor.Assess(ctx, vaudit.Request{
		Discover:            discover,
		Discovery:           discOpts,
		Targets:             []string{req.Domain},
		Selection:           selection,
		Hosts:               req.Hosts,
		ProbeAddresses:      probeAddresses,
		ProbeAddressBudget:  req.ProbeAddressBudget,
		ExpectJurisdictions: req.ExpectJurisdictions,
		Observer:            a.observer(ctx, req),
	})

	// A nil result with an error means the assessment never started: the
	// selection was invalid, or the context was already done.
	if vres == nil {
		out := Result{Outcome: classifyOutcome(err), Err: err}
		out.Coverage = appendExclusions(out.Coverage, excluded, req.AssetID, a.version, a.now())
		return out, err
	}

	res := a.translate(req, vres)
	res.Coverage = appendExclusions(res.Coverage, excluded, req.AssetID, res.LibraryVersion, a.now())
	if len(excluded) > 0 && res.Outcome == OutcomeCompleted {
		// Checks were withheld, so the assessment is not complete in the sense
		// a reader would take "completed" to mean.
		res.Outcome = OutcomePartial
	}
	res.Err = err
	if err != nil {
		res.Outcome = classifyOutcome(err)
	}
	return res, err
}

// errEveryCheckExcluded is returned when policy leaves nothing to run.
var errEveryCheckExcluded = errors.New(
	"vantage: the deployment egress policy excludes every available check")

// policySelection derives and caches the check set implied by the policy.
//
// The catalogue is a property of the linked library, so it is fetched once and
// reused across assessments rather than re-derived per domain.
func (a *Adapter) policySelection(ctx context.Context) (Selection, error) {
	a.selOnce.Do(func() {
		caps, err := a.assessor.Catalogue(ctx)
		if err != nil {
			a.selErr = fmt.Errorf("vantage: cannot apply egress policy without the catalogue: %w", err)
			return
		}
		a.selCache, a.selErr = SelectChecks(caps, *a.policy)
	})
	return a.selCache, a.selErr
}

func containsCheck(checks []string, want string) bool {
	for _, c := range checks {
		if c == want {
			return true
		}
	}
	return false
}

// Selection reports the checks the configured policy admits, so a caller can
// show an operator what will and will not run before anything is assessed.
func (a *Adapter) Selection(ctx context.Context) (Selection, error) {
	if a.policy == nil {
		return Selection{}, errors.New("vantage: no egress policy is configured")
	}
	return a.policySelection(ctx)
}

func appendExclusions(cov []store.AssessmentCoverage, ex []Exclusion, assetID, version string, at time.Time) []store.AssessmentCoverage {
	if len(ex) == 0 {
		return cov
	}
	return append(cov, Selection{Excluded: ex}.ExclusionCoverage(assetID, version, at)...)
}

// Catalogue reports what the underlying library can assess, so that a caller
// can verify its signal registry covers every identifier before relying on it.
func (a *Adapter) Catalogue(ctx context.Context) (vaudit.Capabilities, error) {
	return a.assessor.Catalogue(ctx)
}

// translate converts a vantage result into Trawl's types.
func (a *Adapter) translate(req Request, vres *vfinding.Result) Result {
	now := a.now()

	// The library version is resolved from this build's dependencies, not
	// taken from the result. vres.Tool.Version reports whatever the embedder
	// stamped, and Trawl stamps nothing, so it arrives as the literal string
	// "unknown" — a placeholder that would be recorded on every observation as
	// though it were provenance.
	libVersion := a.version
	if libVersion == "" {
		// Nothing to be had from the build either. The result's own stamp is
		// then the only claim available, and it is preserved rather than
		// discarded so that a caller who did configure one still gets it.
		libVersion = vres.Tool.Version
	}

	res := Result{
		Outcome:        OutcomeCompleted,
		LibraryVersion: libVersion,
	}

	// Coverage first, so that the state each check settled on is available
	// when attributing findings to it.
	states := make(map[string]store.CoverageState, len(vres.Checks))
	reasons := make(map[string]string, len(vres.Checks))
	for _, c := range vres.Checks {
		// A check that could not load the provider ranges it attributes
		// against has not concluded, whatever state it reported.
		state, reason := attributionGap(coverageState(c.State), reasonFor(c.Check, vres.Errors), c.Observation)

		// Certificate transparency discloses names; resolution settles which
		// of them exist. Both the assets and the gap come from the same pass,
		// so the coverage record and the inventory can never disagree about
		// how much was established.
		found, undetermined := discoveredHosts(req.Domain, c.Observation, req.Scope, now)
		res.Discovered = append(res.Discovered, found...)
		res.DiscoveryUndetermined = append(res.DiscoveryUndetermined, undetermined...)
		state, reason = discoveryGap(state, reason, c.Observation, undetermined)

		states[c.Check] = state
		reasons[c.Check] = reason

		// An observation arriving at all is what licenses writing attribution
		// for this asset, including writing none. A check that never ran
		// produces no observation, and an empty set written on its behalf
		// would assert an absence nobody looked for.
		if c.Observation != nil && c.Observation.Network != nil {
			res.AttributionAttempted = true
			res.Attribution = append(res.Attribution, attributionRows(req.AssetID, c.Observation, libVersion, now)...)
			res.AttributionProvenance = append(res.AttributionProvenance, attributionProvenanceRows(req.AssetID, c.Observation)...)
		}

		if state == store.CoverageCheckFailed || state == store.CoverageNotChecked {
			res.Outcome = OutcomePartial
		}
		res.Coverage = append(res.Coverage, store.AssessmentCoverage{
			ID:             uuid.NewString(),
			AssetID:        req.AssetID,
			CheckID:        c.Check,
			State:          state,
			Reason:         reason,
			LibraryVersion: libVersion,
			AssessedAt:     now,
		})
	}

	// The email-authentication posture is assembled from the same coverage
	// states recorded above, so the capability's view and the assessment's
	// view of what was established cannot drift apart.
	res.EmailPosture = emailPosture(req.Domain, vres.Checks, states, reasons, now)

	for _, f := range vres.Findings {
		// A finding is evidence that the check reached a conclusion, so its
		// observation state is OK — the signal was positively observed. The
		// check's own state stays on the coverage record, where it belongs.
		state := store.CoverageOK
		if s, ok := states[f.Check]; ok && !s.Assessed() {
			// A finding arriving from a check that did not conclude is a
			// contradiction. Recording it at the check's state rather than
			// discarding it keeps the anomaly visible.
			state = s
		}

		obs := store.SignalObservation{
			ID:             uuid.NewString(),
			AssetID:        req.AssetID,
			SignalID:       f.ID,
			CheckID:        f.Check,
			State:          state,
			Severity:       severity(f.Severity),
			Evidence:       evidence(f),
			Detail:         detail(f),
			LibraryVersion: libVersion,
			ObservedAt:     now,
			FirstSeen:      now,
			LastSeen:       now,
		}

		// An identifier the registry does not know is retained and marked,
		// never dropped. A library upgrade that adds a finding must be
		// visible as an unmapped signal rather than vanishing silently.
		if a.registry != nil {
			if entry, ok := a.registry.Lookup(f.ID); ok {
				obs.Mapped = true
				obs.RegistryVersion = entry.RegistryVersion
			} else {
				obs.RegistryVersion = a.registry.Version()
			}
		}

		res.Observations = append(res.Observations, obs)
	}

	return res
}

// observer bridges vantage progress onto Trawl's event bus.
func (a *Adapter) observer(ctx context.Context, req Request) func(vaudit.Progress) {
	if a.bus == nil {
		return nil
	}
	return func(p vaudit.Progress) {
		if p.Phase != vaudit.PhaseCheckCompleted {
			return
		}
		profileID := store.ProfileFrom(ctx)
		a.bus.Publish(ctx, event.Event{
			Type:      event.EventScanProgress,
			ProfileID: profileID,
			Timestamp: a.now(),
			Payload: ProgressPayload{
				ProfileID:   profileID,
				AssetID:     req.AssetID,
				Domain:      p.Target,
				Check:       p.Check,
				State:       coverageState(p.State),
				ChecksDone:  p.ChecksDone,
				ChecksTotal: p.ChecksTotal,
			},
		})
	}
}

// ProgressPayload is the event bus payload for assessment progress.
type ProgressPayload struct {
	ProfileID   string              `json:"profileId,omitempty"`
	AssetID     string              `json:"assetId"`
	Domain      string              `json:"domain"`
	Check       string              `json:"check"`
	State       store.CoverageState `json:"state"`
	ChecksDone  int                 `json:"checksDone"`
	ChecksTotal int                 `json:"checksTotal"`
}

// coverageState maps vantage's four states onto Trawl's.
//
// The mapping is total and exhaustive by design. An unrecognised state maps to
// check_failed rather than to ok, so that a vantage upgrade introducing a
// fifth state degrades into "we could not tell" rather than silently
// asserting a control is present.
func coverageState(s vfinding.State) store.CoverageState {
	switch s {
	case vfinding.StateOK:
		return store.CoverageOK
	case vfinding.StateNotFound:
		return store.CoverageNotFound
	case vfinding.StateNotChecked:
		return store.CoverageNotChecked
	case vfinding.StateCheckFailed:
		return store.CoverageCheckFailed
	default:
		return store.CoverageCheckFailed
	}
}

// severity maps vantage severities onto Trawl's.
func severity(s vfinding.Severity) store.FindingSeverity {
	switch s {
	case vfinding.SeverityCritical:
		return store.SeverityCritical
	case vfinding.SeverityHigh:
		return store.SeverityHigh
	case vfinding.SeverityMedium:
		return store.SeverityMedium
	case vfinding.SeverityLow:
		return store.SeverityLow
	default:
		return store.SeverityInfo
	}
}

// evidence renders a finding's evidence into a single human-readable string,
// falling back to the description so that an observation is never stored
// without justification.
func evidence(f vfinding.Finding) string {
	if len(f.Evidence) == 0 {
		return f.Description
	}
	out := ""
	for i, e := range f.Evidence {
		if i > 0 {
			out += "; "
		}
		out += fmt.Sprintf("%s=%s", e.Name, e.Value)
	}
	return out
}

// detail extracts the part of a finding's description that belongs to this
// occurrence rather than to the identifier.
//
// vantage builds every finding's description from its catalogue entry and then
// appends to it: which include term is broken, which selector carries the weak
// key, why the severity was adjusted from the catalogue default. The catalogue
// half is library text that Trawl reads at view-build time, so storing it per
// row would duplicate prose a library upgrade should be free to correct. The
// appended half cannot be recovered that way — the catalogue has never seen
// this domain — so it is what gets stored.
//
// Taking the difference rather than asking vantage for the two parts keeps the
// coupling to one field. The cost is that an upgrade which reworded a
// catalogue description without changing the finding would make the prefix
// stop matching; that case is handled by keeping the whole description, which
// is redundant but never loses the specifics.
func detail(f vfinding.Finding) string {
	described := strings.TrimSpace(f.Description)
	if described == "" {
		return ""
	}

	entry, ok := vfinding.Lookup(f.ID)
	if !ok {
		// An identifier this build's catalogue does not know. The description
		// is all there is, and it is certainly not duplicated library text.
		return described
	}

	base := strings.TrimSpace(entry.Description)
	if base == "" || !strings.HasPrefix(described, base) {
		return described
	}
	return strings.TrimSpace(strings.TrimPrefix(described, base))
}

// reasonFor finds the recorded error for a check, so that a non-conclusive
// coverage record names why. A coverage gap without a reason cannot be acted
// on, and is indistinguishable from a bug in the adapter.
func reasonFor(check string, errs []vfinding.CheckError) string {
	for _, e := range errs {
		if e.Check == check {
			return fmt.Sprintf("%s: %s", e.Code, e.Message)
		}
	}
	return ""
}

// classifyOutcome maps an assessment error onto an outcome.
func classifyOutcome(err error) Outcome {
	switch {
	case err == nil:
		return OutcomeCompleted
	case errors.Is(err, context.Canceled):
		return OutcomeCancelled
	case errors.Is(err, vantage.ErrOutOfScope):
		return OutcomeRefused
	default:
		return OutcomeFailed
	}
}
