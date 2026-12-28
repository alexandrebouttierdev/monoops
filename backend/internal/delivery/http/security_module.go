package httpdelivery

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"monoops/backend/internal/domain"
	"monoops/backend/internal/usecase"

	"github.com/go-chi/chi/v5/middleware"
	"github.com/google/uuid"
)

// The security module (docs/SECURITY_MODULE.md): what the configured tools
// reported, and the sources themselves. It is not the security policy of
// MonoOps, served by security.go.

// sourceSettingsDTO holds the settings of every type of source, in answers
// and in requests; the ones a source does not use are empty.
type sourceSettingsDTO struct {
	URL             string   `json:"url"`
	MachineID       string   `json:"machineId"`
	CACertificate   string   `json:"caCertificate"`
	AllowPlainHTTP  bool     `json:"allowPlainHttp"`
	IntervalSeconds int      `json:"intervalSeconds"`
	Path            string   `json:"path"`
	Protocol        string   `json:"protocol"`
	Port            int      `json:"port"`
	Senders         []string `json:"senders"`
	Certificate     string   `json:"certificate"`
	EventTypes      []string `json:"eventTypes"`
}

// sensorDTO is the last report of Suricata on itself.
type sensorDTO struct {
	ReportedAt    time.Time `json:"reportedAt"`
	UptimeSeconds int64     `json:"uptimeSeconds"`
	Packets       int64     `json:"packets"`
	Dropped       int64     `json:"dropped"`
}

type securitySourceDTO struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Type    string `json:"type"`
	Enabled bool   `json:"enabled"`
	Status  string `json:"status"`
	Access  string `json:"access"`
	// Protocol is null for a source that opens no port.
	Protocol *string `json:"protocol"`
	// EventTypes are the network records a Suricata source keeps besides its
	// alerts.
	EventTypes []string `json:"eventTypes"`
	// Settings is null for who cannot manage the sources: the address of a
	// source and its login are not for everyone. The secret is never served.
	Settings           *sourceSettingsDTO `json:"settings"`
	LastSuccessAt      *time.Time         `json:"lastSuccessAt"`
	LastReceivedAt     *time.Time         `json:"lastReceivedAt"`
	FailingSince       *time.Time         `json:"failingSince"`
	LastError          *string            `json:"lastError"`
	LastErrorStatus    *int               `json:"lastErrorStatus"`
	DecisionsTruncated bool               `json:"decisionsTruncated"`
	Sensor             *sensorDTO         `json:"sensor"`
	// CertificateExpiresAt is null for a source without certificate.
	CertificateExpiresAt *time.Time `json:"certificateExpiresAt"`
}

type securitySourceRequest struct {
	Name     string            `json:"name"`
	Type     string            `json:"type"`
	Enabled  *bool             `json:"enabled"`
	Access   string            `json:"access"`
	Settings sourceSettingsDTO `json:"settings"`
	// Secret: absent or null keeps the stored one.
	Secret *string `json:"secret"`
	// CertificateName asks for a new certificate and its key.
	CertificateName string `json:"certificateName"`
}

type securityWindowDTO struct {
	Name       string    `json:"name"`
	Start      time.Time `json:"start"`
	End        time.Time `json:"end"`
	BarSeconds int       `json:"barSeconds"`
}

type securityTimelineDTO struct {
	SourceID string           `json:"sourceId"`
	Total    int              `json:"total"`
	Bars     []map[string]int `json:"bars"`
}

type crowdSecAlertsDTO struct {
	Total     int `json:"total"`
	Recent    int `json:"recent"`
	Addresses int `json:"addresses"`
}

type crowdSecDecisionsDTO struct {
	Active       int  `json:"active"`
	Addresses    int  `json:"addresses"`
	OtherTargets int  `json:"otherTargets"`
	Expired      int  `json:"expired"`
	Lifted       int  `json:"lifted"`
	Truncated    bool `json:"truncated"`
}

type rankedItemDTO struct {
	Name  string `json:"name"`
	Count int    `json:"count"`
}

// crowdSecSummaryDTO: alerts and decisions are null when they are not known,
// which is not zero.
type crowdSecSummaryDTO struct {
	Alerts    *crowdSecAlertsDTO    `json:"alerts"`
	Decisions *crowdSecDecisionsDTO `json:"decisions"`
	Scenarios []rankedItemDTO       `json:"scenarios"`
}

// suricataAlertsDTO counts alerts, and the distinct values they hold.
type suricataAlertsDTO struct {
	Total      int            `json:"total"`
	Recent     int            `json:"recent"`
	Severities map[string]int `json:"severities"`
	Signatures int            `json:"signatures"`
	Categories int            `json:"categories"`
	Addresses  int            `json:"addresses"`
	Protocols  int            `json:"protocols"`
}

type rankedSignatureDTO struct {
	Name     string    `json:"name"`
	Category *string   `json:"category"`
	Severity string    `json:"severity"`
	LastAt   time.Time `json:"lastAt"`
	Count    int       `json:"count"`
}

// suricataSummaryDTO: alerts is null when they are not known, which is not
// zero.
type suricataSummaryDTO struct {
	Alerts      *suricataAlertsDTO   `json:"alerts"`
	Signatures  []rankedSignatureDTO `json:"signatures"`
	Categories  []rankedItemDTO      `json:"categories"`
	Addresses   []rankedItemDTO      `json:"addresses"`
	Protocols   []rankedItemDTO      `json:"protocols"`
	LastAlertAt *time.Time           `json:"lastAlertAt"`
}

type intakeDTO struct {
	SourceID   string `json:"sourceId"`
	Received   int    `json:"received"`
	Unreadable int    `json:"unreadable"`
	Dropped    int    `json:"dropped"`
	Refused    int    `json:"refused"`
}

type securityEventDTO struct {
	ID            string     `json:"id"`
	SourceID      string     `json:"sourceId"`
	SourceName    string     `json:"sourceName"`
	SourceType    string     `json:"sourceType"`
	Kind          string     `json:"kind"`
	Severity      string     `json:"severity"`
	Title         string     `json:"title"`
	Message       *string    `json:"message"`
	Category      *string    `json:"category"`
	SignatureID   *int64     `json:"signatureId"`
	ToolSeverity  *int       `json:"toolSeverity"`
	Scope         *string    `json:"scope"`
	Address       *string    `json:"address"`
	Port          *int       `json:"port"`
	TargetAddress *string    `json:"targetAddress"`
	TargetPort    *int       `json:"targetPort"`
	Protocol      *string    `json:"protocol"`
	AppProtocol   *string    `json:"appProtocol"`
	Country       *string    `json:"country"`
	ASName        *string    `json:"asName"`
	Action        *string    `json:"action"`
	EventCount    *int       `json:"eventCount"`
	OccurredAt    time.Time  `json:"occurredAt"`
	StartedAt     *time.Time `json:"startedAt"`
	ReceivedAt    time.Time  `json:"receivedAt"`
}

// securityEventDetailDTO: raw is null for who may not read it.
type securityEventDetailDTO struct {
	securityEventDTO
	Raw json.RawMessage `json:"raw"`
}

type securityDecisionDTO struct {
	ID         string     `json:"id"`
	SourceID   string     `json:"sourceId"`
	SourceName string     `json:"sourceName"`
	Type       string     `json:"type"`
	Scope      *string    `json:"scope"`
	Value      string     `json:"value"`
	Origin     *string    `json:"origin"`
	Scenario   *string    `json:"scenario"`
	StartedAt  *time.Time `json:"startedAt"`
	ExpiresAt  time.Time  `json:"expiresAt"`
	EndedAt    *time.Time `json:"endedAt"`
	EndReason  *string    `json:"endReason"`
}

type sourceErrorDTO struct {
	Code   string `json:"code"`
	Status *int   `json:"status"`
}

type sourceTestStepDTO struct {
	Name   string          `json:"name"`
	Status string          `json:"status"`
	Error  *sourceErrorDTO `json:"error"`
}

type sourceTestDTO struct {
	OK        bool                `json:"ok"`
	Steps     []sourceTestStepDTO `json:"steps"`
	Alerts    *int                `json:"alerts"`
	Decisions *int                `json:"decisions"`
	Lines     *int                `json:"lines"`

	CertificateExpiresAt *time.Time `json:"certificateExpiresAt"`
	LastReceivedAt       *time.Time `json:"lastReceivedAt"`
}

func optionalStatus(status int) *int {
	if status == 0 {
		return nil
	}
	return &status
}

func toSecuritySourceDTO(source domain.SecuritySource, withSettings bool) securitySourceDTO {
	dto := securitySourceDTO{
		ID: source.ID.String(), Name: source.Name, Type: string(source.Type), Enabled: source.Enabled, Status: string(source.Status()),
		Access: string(source.Settings.Access), Protocol: optional(string(source.Settings.Protocol)),
		LastSuccessAt: source.LastSuccessAt, LastReceivedAt: source.LastReceivedAt, FailingSince: source.FailingSince,
		LastError: optional(string(source.LastError)), LastErrorStatus: optionalStatus(source.LastErrorStatus),
		DecisionsTruncated: source.DecisionsTruncated, CertificateExpiresAt: source.CertificateExpiresAt(),
		EventTypes: make([]string, 0, len(source.Settings.EventTypes)),
	}
	for _, kind := range source.Settings.EventTypes {
		dto.EventTypes = append(dto.EventTypes, string(kind))
	}
	if s := source.Sensor; s != nil {
		dto.Sensor = &sensorDTO{ReportedAt: s.ReportedAt, UptimeSeconds: s.UptimeSeconds, Packets: s.Packets, Dropped: s.Dropped}
	}
	if withSettings {
		s := source.Settings
		dto.Settings = &sourceSettingsDTO{
			URL: s.URL, MachineID: s.MachineID, CACertificate: s.CACertificate, AllowPlainHTTP: s.AllowPlainHTTP, IntervalSeconds: s.IntervalSeconds,
			Path: s.Path, Protocol: string(s.Protocol), Port: s.Port, Senders: append([]string{}, s.Senders...), Certificate: s.Certificate,
			EventTypes: dto.EventTypes,
		}
	}
	return dto
}

func toSecuritySourceDTOs(sources []domain.SecuritySource, withSettings bool) []securitySourceDTO {
	response := make([]securitySourceDTO, 0, len(sources))
	for _, source := range sources {
		response = append(response, toSecuritySourceDTO(source, withSettings))
	}
	return response
}

func toSecurityWindowDTO(window domain.SecurityWindow) securityWindowDTO {
	return securityWindowDTO{Name: window.Name, Start: window.Start, End: window.End, BarSeconds: int(window.Bar / time.Second)}
}

func toSecurityTimelineDTOs(timelines []domain.SecurityTimeline) []securityTimelineDTO {
	response := make([]securityTimelineDTO, 0, len(timelines))
	for _, timeline := range timelines {
		dto := securityTimelineDTO{SourceID: timeline.SourceID.String(), Total: timeline.Total, Bars: make([]map[string]int, 0, len(timeline.Bars))}
		for _, bar := range timeline.Bars {
			dto.Bars = append(dto.Bars, toSeverityCounts(bar))
		}
		response = append(response, dto)
	}
	return response
}

func toCrowdSecSummaryDTO(summary *domain.CrowdSecSummary) *crowdSecSummaryDTO {
	if summary == nil {
		return nil
	}
	dto := &crowdSecSummaryDTO{}
	if summary.Alerts != nil {
		dto.Alerts = &crowdSecAlertsDTO{Total: summary.Alerts.Total, Recent: summary.Alerts.Recent, Addresses: summary.Alerts.Addresses}
	}
	if d := summary.Decisions; d != nil {
		dto.Decisions = &crowdSecDecisionsDTO{Active: d.Active, Addresses: d.Addresses, OtherTargets: d.OtherTargets, Expired: d.Expired, Lifted: d.Lifted, Truncated: d.Truncated}
	}
	dto.Scenarios = toRankedItemDTOs(summary.Scenarios)
	return dto
}

func toRankedItemDTOs(items []domain.RankedItem) []rankedItemDTO {
	response := make([]rankedItemDTO, 0, len(items))
	for _, item := range items {
		response = append(response, rankedItemDTO{Name: item.Name, Count: item.Count})
	}
	return response
}

func toSuricataSummaryDTO(summary *domain.SuricataSummary) *suricataSummaryDTO {
	if summary == nil {
		return nil
	}
	dto := &suricataSummaryDTO{
		Signatures: make([]rankedSignatureDTO, 0, len(summary.Signatures)), Categories: toRankedItemDTOs(summary.Categories),
		Addresses: toRankedItemDTOs(summary.Addresses), Protocols: toRankedItemDTOs(summary.Protocols), LastAlertAt: summary.LastAlertAt,
	}
	for _, s := range summary.Signatures {
		dto.Signatures = append(dto.Signatures, rankedSignatureDTO{Name: s.Name, Category: optional(s.Category), Severity: string(s.Severity), LastAt: s.LastAt, Count: s.Count})
	}
	if a := summary.Alerts; a != nil {
		dto.Alerts = &suricataAlertsDTO{
			Total: a.Total, Recent: a.Recent, Severities: toSeverityCounts(a.Severities),
			Signatures: a.Signatures, Categories: a.Categories, Addresses: a.Addresses, Protocols: a.Protocols,
		}
	}
	return dto
}

func toSeverityCounts(counts map[domain.SecuritySeverity]int) map[string]int {
	response := map[string]int{}
	for _, severity := range domain.SecuritySeverities {
		response[string(severity)] = counts[severity]
	}
	return response
}

func toSecurityEventDTO(event domain.SecurityEvent) securityEventDTO {
	return securityEventDTO{
		ID: event.ID.String(), SourceID: event.SourceID.String(), SourceName: event.SourceName, SourceType: string(event.SourceType),
		Kind: string(event.Kind), Severity: string(event.Severity), Title: event.Title, Message: optional(event.Message),
		Category: optional(event.Category), SignatureID: event.SignatureID, ToolSeverity: event.ToolSeverity,
		Scope: optional(event.Scope), Address: optional(event.Address), Port: event.Port,
		TargetAddress: optional(event.TargetAddress), TargetPort: event.TargetPort,
		Protocol: optional(event.Protocol), AppProtocol: optional(event.AppProtocol), Country: optional(event.Country), ASName: optional(event.ASName), Action: optional(event.Action),
		EventCount: event.EventCount, OccurredAt: event.OccurredAt, StartedAt: event.StartedAt, ReceivedAt: event.ReceivedAt,
	}
}

func toSecurityEventDTOs(events []domain.SecurityEvent) []securityEventDTO {
	response := make([]securityEventDTO, 0, len(events))
	for _, event := range events {
		response = append(response, toSecurityEventDTO(event))
	}
	return response
}

func toSourceTestDTO(test domain.SourceTest) sourceTestDTO {
	dto := sourceTestDTO{
		OK: test.OK(), Steps: make([]sourceTestStepDTO, 0, len(test.Steps)), Alerts: test.Alerts, Decisions: test.Decisions,
		Lines: test.Lines, CertificateExpiresAt: test.CertificateExpiresAt, LastReceivedAt: test.LastReceivedAt,
	}
	for _, step := range test.Steps {
		item := sourceTestStepDTO{Name: string(step.Name), Status: string(step.Status)}
		if step.Error != nil {
			item.Error = &sourceErrorDTO{Code: string(step.Error.Code), Status: optionalStatus(step.Error.Status)}
		}
		dto.Steps = append(dto.Steps, item)
	}
	return dto
}

// sessionCan reports whether the request comes from a session, not from an
// API token, whose role grants p. A token reads the events, not the
// addresses of the sources nor the original logs.
func sessionCan(r *http.Request, p domain.Permission) bool {
	if _, token := r.Context().Value(apiTokenKey{}).(domain.APIToken); token {
		return false
	}
	user, ok := sessionUser(r)
	return ok && user.Role.Can(p)
}

// requireSecurityModule answers 503 without a database.
func requireSecurityModule(sources *usecase.SecuritySourceUsecase, events *usecase.SecurityEventUsecase) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if sources == nil || events == nil {
				writeError(w, r, http.StatusServiceUnavailable, "SECURITY_UNAVAILABLE", "The security module is unavailable.")
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

// singleValues returns the query of a request whose parameters are all known
// and given once.
func singleValues(r *http.Request, names ...string) (url.Values, bool) {
	query := r.URL.Query()
	known := 0
	for _, name := range names {
		if values, ok := query[name]; ok {
			if len(values) != 1 {
				return nil, false
			}
			known++
		}
	}
	return query, known == len(query)
}

func securityOverviewHandler(events *usecase.SecurityEventUsecase) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		query, ok := singleValues(r, "window")
		if !ok {
			writeSecurityError(w, r, domain.ErrInvalidSecurityWindow)
			return
		}
		overview, err := events.Overview(r.Context(), query.Get("window"))
		if err != nil {
			writeSecurityError(w, r, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"window": toSecurityWindowDTO(overview.Window), "sources": toSecuritySourceDTOs(overview.Sources, false),
			"timelines": toSecurityTimelineDTOs(overview.Timelines), "crowdsec": toCrowdSecSummaryDTO(overview.CrowdSec),
			"suricata": toSuricataSummaryDTO(overview.Suricata), "latestEvents": toSecurityEventDTOs(overview.Latest),
			"seriousEvents": map[string]any{"count": overview.SeriousCount, "events": toSecurityEventDTOs(overview.Serious)},
		})
	}
}

func suricataHandler(events *usecase.SecurityEventUsecase) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		query, ok := singleValues(r, "window")
		if !ok {
			writeSecurityError(w, r, domain.ErrInvalidSecurityWindow)
			return
		}
		overview, err := events.Suricata(r.Context(), query.Get("window"))
		if err != nil {
			writeSecurityError(w, r, err)
			return
		}
		intake := make([]intakeDTO, 0, len(overview.Sources))
		for _, source := range overview.Sources {
			c := overview.Intake[source.ID]
			intake = append(intake, intakeDTO{SourceID: source.ID.String(), Received: c.Received, Unreadable: c.Unreadable, Dropped: c.Dropped, Refused: c.Refused})
		}
		records := map[string]int{}
		for kind, count := range overview.Records {
			records[string(kind)] = count
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"window": toSecurityWindowDTO(overview.Window), "sources": toSecuritySourceDTOs(overview.Sources, false),
			"timelines": toSecurityTimelineDTOs(overview.Timelines), "summary": toSuricataSummaryDTO(overview.Summary),
			"latestEvents": toSecurityEventDTOs(overview.Latest), "intake": intake, "records": records,
		})
	}
}

func crowdSecHandler(events *usecase.SecurityEventUsecase) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		query, ok := singleValues(r, "window")
		if !ok {
			writeSecurityError(w, r, domain.ErrInvalidSecurityWindow)
			return
		}
		overview, err := events.CrowdSec(r.Context(), query.Get("window"))
		if err != nil {
			writeSecurityError(w, r, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"window": toSecurityWindowDTO(overview.Window), "sources": toSecuritySourceDTOs(overview.Sources, false),
			"timelines": toSecurityTimelineDTOs(overview.Timelines), "summary": toCrowdSecSummaryDTO(overview.Summary),
		})
	}
}

// commonSecurityFilter reads the parameters shared by the two lists; false
// means an invalid value.
func commonSecurityFilter(query url.Values) (sourceID *uuid.UUID, cursor *domain.EventCursor, limit int, ok bool) {
	if value := query.Get("sourceId"); value != "" {
		id, err := uuid.Parse(value)
		if err != nil || !lowercaseUUIDPattern.MatchString(value) {
			return nil, nil, 0, false
		}
		sourceID = &id
	}
	cursor, err := decodeEventCursor(query.Get("cursor"))
	if err != nil {
		return nil, nil, 0, false
	}
	if value := query.Get("limit"); value != "" {
		if limit, err = strconv.Atoi(value); err != nil || limit < 1 {
			return nil, nil, 0, false
		}
	}
	return sourceID, cursor, limit, true
}

func securityEventFilterFromQuery(r *http.Request) (domain.SecurityEventFilter, bool) {
	query, ok := singleValues(r, "sourceId", "sourceType", "kind", "severity", "search", "address", "from", "to", "cursor", "limit")
	if !ok {
		return domain.SecurityEventFilter{}, false
	}
	filter := domain.SecurityEventFilter{
		SourceType: domain.SecuritySourceType(query.Get("sourceType")), Search: query.Get("search"), Address: query.Get("address"),
	}
	if filter.SourceID, filter.Cursor, filter.Limit, ok = commonSecurityFilter(query); !ok {
		return domain.SecurityEventFilter{}, false
	}
	if value := query.Get("severity"); value != "" {
		for severity := range strings.SplitSeq(value, ",") {
			filter.Severities = append(filter.Severities, domain.SecuritySeverity(severity))
		}
	}
	if value := query.Get("kind"); value != "" {
		for kind := range strings.SplitSeq(value, ",") {
			filter.Kinds = append(filter.Kinds, domain.SecurityEventKind(kind))
		}
	}
	for name, destination := range map[string]**time.Time{"from": &filter.From, "to": &filter.To} {
		if value := query.Get(name); value != "" {
			parsed, err := time.Parse(time.RFC3339, value)
			if err != nil {
				return domain.SecurityEventFilter{}, false
			}
			*destination = &parsed
		}
	}
	return filter, true
}

func listSecurityEventsHandler(events *usecase.SecurityEventUsecase) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		filter, ok := securityEventFilterFromQuery(r)
		if !ok {
			writeSecurityError(w, r, domain.ErrInvalidSecurityEventFilter)
			return
		}
		list, next, err := events.Events(r.Context(), filter)
		if err != nil {
			writeSecurityError(w, r, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"events": toSecurityEventDTOs(list), "nextCursor": encodeEventCursor(next)})
	}
}

func securityEventHandler(events *usecase.SecurityEventUsecase) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id, ok := uuidParam(w, r, "eventID")
		if !ok {
			return
		}
		event, err := events.Event(r.Context(), id)
		if err != nil {
			writeSecurityError(w, r, err)
			return
		}
		detail := securityEventDetailDTO{securityEventDTO: toSecurityEventDTO(event)}
		if sessionCan(r, domain.PermViewSecurityLogs) && json.Valid([]byte(event.Raw)) {
			detail.Raw = json.RawMessage(event.Raw)
		}
		writeJSON(w, http.StatusOK, map[string]any{"event": detail})
	}
}

func listSecurityDecisionsHandler(events *usecase.SecurityEventUsecase) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		query, ok := singleValues(r, "sourceId", "state", "search", "cursor", "limit")
		state := query.Get("state")
		if !ok || (state != "" && state != "active" && state != "ended") {
			writeSecurityError(w, r, domain.ErrInvalidSecurityDecisionList)
			return
		}
		filter := domain.SecurityDecisionFilter{Ended: state == "ended", Search: query.Get("search")}
		if filter.SourceID, filter.Cursor, filter.Limit, ok = commonSecurityFilter(query); !ok {
			writeSecurityError(w, r, domain.ErrInvalidSecurityDecisionList)
			return
		}
		decisions, next, err := events.Decisions(r.Context(), filter)
		if err != nil {
			writeSecurityError(w, r, err)
			return
		}
		response := make([]securityDecisionDTO, 0, len(decisions))
		for _, d := range decisions {
			response = append(response, securityDecisionDTO{
				ID: d.ID.String(), SourceID: d.SourceID.String(), SourceName: d.SourceName, Type: d.Type, Scope: optional(d.Scope), Value: d.Value,
				Origin: optional(d.Origin), Scenario: optional(d.Scenario), StartedAt: d.StartedAt, ExpiresAt: d.ExpiresAt,
				EndedAt: d.EndedAt, EndReason: optional(string(d.EndReason)),
			})
		}
		writeJSON(w, http.StatusOK, map[string]any{"decisions": response, "nextCursor": encodeEventCursor(next)})
	}
}

func listSecuritySourcesHandler(sources *usecase.SecuritySourceUsecase) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		list, err := sources.Sources(r.Context())
		if err != nil {
			writeSecurityError(w, r, err)
			return
		}
		days, err := sources.RetentionDays(r.Context())
		if err != nil {
			writeSecurityError(w, r, err)
			return
		}
		// The directories of the machine are for who can choose a file there.
		manages, directories := sessionCan(r, domain.PermManageSecurity), []string{}
		if manages {
			directories = append(directories, sources.EVEDirectories()...)
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"sources": toSecuritySourceDTOs(list, manages), "secretsAvailable": sources.SecretsAvailable(),
			"retentionDays": days, "maxEvents": domain.MaxSecurityEvents, "maxRecords": domain.MaxSecurityRecords,
			"eveDirectories": directories, "syslogEnabled": sources.SyslogEnabled(),
		})
	}
}

// decodeSecuritySource reads the request body; false means a response was
// written.
func decodeSecuritySource(w http.ResponseWriter, r *http.Request) (usecase.SecuritySourceInput, bool) {
	var request securitySourceRequest
	if err := decodeJSON(r, &request); err != nil || request.Enabled == nil {
		writeError(w, r, http.StatusBadRequest, "VALIDATION_ERROR", "The request body is invalid; enabled is required.")
		return usecase.SecuritySourceInput{}, false
	}
	s := request.Settings
	input := usecase.SecuritySourceInput{
		Name: request.Name, Type: domain.SecuritySourceType(request.Type), Enabled: *request.Enabled, Secret: request.Secret,
		CertificateName: request.CertificateName,
		Settings: domain.SecuritySourceSettings{
			URL: s.URL, Access: domain.SourceAccess(request.Access), MachineID: s.MachineID, CACertificate: s.CACertificate,
			AllowPlainHTTP: s.AllowPlainHTTP, IntervalSeconds: s.IntervalSeconds,
			Path: s.Path, Protocol: domain.SyslogProtocol(s.Protocol), Port: s.Port, Senders: s.Senders, Certificate: s.Certificate,
		},
	}
	for _, kind := range s.EventTypes {
		input.Settings.EventTypes = append(input.Settings.EventTypes, domain.SecurityEventKind(kind))
	}
	return input, true
}

// securityActor returns the user of the request; false means a response was
// written.
func securityActor(w http.ResponseWriter, r *http.Request) (domain.User, bool) {
	actor, ok := sessionUser(r)
	if !ok {
		writeError(w, r, http.StatusUnauthorized, "SESSION_NOT_FOUND", "Authentication is required.")
	}
	return actor, ok
}

func createSecuritySourceHandler(sources *usecase.SecuritySourceUsecase) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		input, ok := decodeSecuritySource(w, r)
		if !ok {
			return
		}
		actor, ok := securityActor(w, r)
		if !ok {
			return
		}
		source, err := sources.CreateSource(r.Context(), actor, input, middleware.GetReqID(r.Context()))
		if err != nil {
			writeSecurityError(w, r, err)
			return
		}
		writeJSON(w, http.StatusCreated, map[string]any{"source": toSecuritySourceDTO(source, true)})
	}
}

func updateSecuritySourceHandler(sources *usecase.SecuritySourceUsecase) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id, ok := uuidParam(w, r, "sourceID")
		if !ok {
			return
		}
		input, ok := decodeSecuritySource(w, r)
		if !ok {
			return
		}
		actor, ok := securityActor(w, r)
		if !ok {
			return
		}
		source, err := sources.UpdateSource(r.Context(), actor, id, input, middleware.GetReqID(r.Context()))
		if err != nil {
			writeSecurityError(w, r, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"source": toSecuritySourceDTO(source, true)})
	}
}

func deleteSecuritySourceHandler(sources *usecase.SecuritySourceUsecase) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id, ok := uuidParam(w, r, "sourceID")
		if !ok {
			return
		}
		actor, ok := securityActor(w, r)
		if !ok {
			return
		}
		if err := sources.DeleteSource(r.Context(), actor, id, middleware.GetReqID(r.Context())); err != nil {
			writeSecurityError(w, r, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]bool{"deleted": true})
	}
}

// testSecuritySourceHandler checks the values of the body, or the stored
// source when stored is true and the body is empty. A failed check answers
// 200 with its steps.
func testSecuritySourceHandler(sources *usecase.SecuritySourceUsecase, stored bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var id *uuid.UUID
		if stored {
			value, ok := uuidParam(w, r, "sourceID")
			if !ok {
				return
			}
			id = &value
		}
		var input *usecase.SecuritySourceInput
		if !stored || r.ContentLength != 0 {
			typed, ok := decodeSecuritySource(w, r)
			if !ok {
				return
			}
			input = &typed
		}
		actor, ok := securityActor(w, r)
		if !ok {
			return
		}
		test, err := sources.TestSource(r.Context(), actor, id, input, middleware.GetReqID(r.Context()))
		if err != nil {
			writeSecurityError(w, r, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"test": toSourceTestDTO(test)})
	}
}

func updateSecurityRetentionHandler(sources *usecase.SecuritySourceUsecase) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var request struct {
			RetentionDays int `json:"retentionDays"`
		}
		if err := decodeJSON(r, &request); err != nil {
			writeError(w, r, http.StatusBadRequest, "VALIDATION_ERROR", "The request body is invalid.")
			return
		}
		actor, ok := securityActor(w, r)
		if !ok {
			return
		}
		if err := sources.SetRetentionDays(r.Context(), actor, request.RetentionDays, middleware.GetReqID(r.Context())); err != nil {
			writeSecurityError(w, r, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]int{"retentionDays": request.RetentionDays})
	}
}

func writeSecurityError(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, domain.ErrInvalidSecuritySource):
		writeError(w, r, http.StatusBadRequest, "VALIDATION_ERROR", err.Error())
	case errors.Is(err, domain.ErrInvalidSecurityWindow):
		writeError(w, r, http.StatusBadRequest, "VALIDATION_ERROR", "window must be 24h, 7d or 30d.")
	case errors.Is(err, domain.ErrInvalidSecurityRetention):
		writeError(w, r, http.StatusBadRequest, "VALIDATION_ERROR", "retentionDays must be 1 to 365.")
	case errors.Is(err, domain.ErrInvalidSecurityEventFilter), errors.Is(err, domain.ErrInvalidSecurityDecisionList):
		writeError(w, r, http.StatusBadRequest, "VALIDATION_ERROR", "The security filter is invalid.")
	case errors.Is(err, domain.ErrPlainHTTPNotConfirmed):
		writeError(w, r, http.StatusBadRequest, "PLAIN_HTTP_NOT_CONFIRMED", "Plain HTTP outside this machine must be confirmed.")
	case errors.Is(err, domain.ErrSourceSecretRequired):
		writeError(w, r, http.StatusBadRequest, "SOURCE_SECRET_REQUIRED", "The secret is required for a new source, address, access, login, authority or certificate.")
	case errors.Is(err, domain.ErrSecuritySourceNotFound):
		writeError(w, r, http.StatusNotFound, "NOT_FOUND", "The security source does not exist.")
	case errors.Is(err, domain.ErrSecurityEventNotFound):
		writeError(w, r, http.StatusNotFound, "NOT_FOUND", "The security event does not exist.")
	case errors.Is(err, domain.ErrTooManySecuritySources):
		writeError(w, r, http.StatusConflict, "TOO_MANY_SOURCES", "At most 20 security sources.")
	case errors.Is(err, domain.ErrSecuritySourceExists):
		writeError(w, r, http.StatusConflict, "SOURCE_EXISTS", "Another security source reads the same address, file or port.")
	case errors.Is(err, domain.ErrSyslogDisabled):
		writeError(w, r, http.StatusConflict, "SYSLOG_DISABLED", "security_syslog_enabled is false in manager.yaml.")
	case errors.Is(err, domain.ErrSourceTestRunning):
		writeError(w, r, http.StatusConflict, "SOURCE_TEST_RUNNING", "A test of a security source is already running.")
	case errors.Is(err, domain.ErrSecretsUnavailable):
		writeError(w, r, http.StatusServiceUnavailable, "SECRETS_UNAVAILABLE", "The secrets key is unavailable.")
	default:
		writeError(w, r, http.StatusInternalServerError, "SECURITY_FAILED", "Could not read or update the security module.")
	}
}
