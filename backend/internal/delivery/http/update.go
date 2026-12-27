package httpdelivery

import (
	"errors"
	"net/http"
	"time"

	"monoops/backend/internal/domain"
	"monoops/backend/internal/usecase"

	"github.com/go-chi/chi/v5/middleware"
	"github.com/google/uuid"
)

type releaseDTO struct {
	Version     string    `json:"version"`
	PublishedAt time.Time `json:"publishedAt"`
	Notes       string    `json:"notes"`
	URL         string    `json:"url"`
	Newer       bool      `json:"newer"`
	Major       bool      `json:"major"`
	Installable bool      `json:"installable"`
}

type updateRunDTO struct {
	ID         uuid.UUID  `json:"id"`
	From       *string    `json:"from"`
	To         string     `json:"to"`
	State      string     `json:"state"`
	Stage      string     `json:"stage"`
	Failure    *string    `json:"failure"`
	Rollback   *string    `json:"rollback"`
	Message    *string    `json:"message"`
	StartedAt  time.Time  `json:"startedAt"`
	FinishedAt *time.Time `json:"finishedAt"`
}

type updateDTO struct {
	CurrentVersion string        `json:"currentVersion"`
	CheckEnabled   bool          `json:"checkEnabled"`
	CheckedAt      *time.Time    `json:"checkedAt"`
	CheckFailure   *string       `json:"checkFailure"`
	Latest         *releaseDTO   `json:"latest"`
	CanInstall     bool          `json:"canInstall"`
	Unavailable    *string       `json:"unavailable"`
	Run            *updateRunDTO `json:"run"`
}

type updateRequest struct {
	Version      string `json:"version"`
	Confirmation string `json:"confirmation"`
}

func toUpdateDTO(status usecase.UpdateStatus) updateDTO {
	dto := updateDTO{
		CurrentVersion: status.CurrentVersion, CheckEnabled: status.CheckEnabled, CheckedAt: status.CheckedAt,
		CheckFailure: optionalString(string(status.CheckFailure)), CanInstall: status.Updater == domain.UpdaterReady,
		Unavailable: optionalString(string(status.Updater)),
	}
	if release := status.Latest; release != nil {
		dto.Latest = &releaseDTO{
			Version: release.Version.String(), PublishedAt: release.PublishedAt, Notes: release.Notes, URL: release.URL,
			Newer: status.Newer, Major: status.Major, Installable: status.Installable,
		}
	}
	if run := status.Run; run != nil {
		dto.Run = &updateRunDTO{
			ID: run.Request.ID, From: optionalString(run.From), To: run.Request.Target.String(),
			State: string(run.State), Stage: string(run.Stage), Failure: optionalString(string(run.Failure)),
			Rollback: optionalString(string(run.Rollback)), Message: optionalString(run.Message),
			StartedAt: run.StartedAt, FinishedAt: run.FinishedAt,
		}
	}
	return dto
}

func requireUpdates(updates *usecase.UpdateUsecase) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if updates == nil {
				writeError(w, r, http.StatusServiceUnavailable, "UPDATES_UNAVAILABLE", "Updates are unavailable.")
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

func updateStatusHandler(updates *usecase.UpdateUsecase) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, toUpdateDTO(updates.Status(r.Context())))
	}
}

func checkUpdateHandler(updates *usecase.UpdateUsecase) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, toUpdateDTO(updates.Check(r.Context())))
	}
}

func requestUpdateHandler(updates *usecase.UpdateUsecase) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var request updateRequest
		if err := decodeJSON(r, &request); err != nil {
			writeError(w, r, http.StatusBadRequest, "VALIDATION_ERROR", "version is required.")
			return
		}
		actor, ok := sessionUser(r)
		if !ok {
			writeError(w, r, http.StatusUnauthorized, "SESSION_NOT_FOUND", "Authentication is required.")
			return
		}
		if err := updates.Request(r.Context(), actor, request.Version, request.Confirmation, middleware.GetReqID(r.Context())); err != nil {
			writeUpdateError(w, r, err)
			return
		}
		writeJSON(w, http.StatusAccepted, map[string]any{"requested": true, "version": request.Version})
	}
}

func writeUpdateError(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, domain.ErrInvalidVersion):
		writeError(w, r, http.StatusBadRequest, "VALIDATION_ERROR", "version must be MAJOR.MINOR.PATCH.")
	case errors.Is(err, domain.ErrUpdateConfirmation):
		writeError(w, r, http.StatusBadRequest, "UPDATE_CONFIRMATION_MISMATCH", "A major version must be confirmed by typing its number.")
	case errors.Is(err, domain.ErrUpdateDisabled):
		writeError(w, r, http.StatusConflict, "UPDATES_DISABLED", "Updates from the interface are disabled in the service configuration.")
	case errors.Is(err, domain.ErrUpdateVersionChanged):
		writeError(w, r, http.StatusConflict, "UPDATE_VERSION_CHANGED", "This version is not the latest known release.")
	case errors.Is(err, domain.ErrNoUpdate):
		writeError(w, r, http.StatusConflict, "UPDATE_NOT_INSTALLABLE", "This release is not newer, not signed or not built for this machine.")
	case errors.Is(err, domain.ErrActionInProgress):
		writeError(w, r, http.StatusConflict, "ACTION_IN_PROGRESS", "An update is already running.")
	case errors.Is(err, domain.ErrBackupAlreadyRunning):
		writeError(w, r, http.StatusConflict, "BACKUP_IN_PROGRESS", "A backup operation is running.")
	case errors.Is(err, domain.ErrUpdateNotAllowed):
		writeError(w, r, http.StatusServiceUnavailable, "UPDATE_REFUSED", "The system refused to start the update.")
	case errors.Is(err, domain.ErrUpdaterUnavailable):
		writeError(w, r, http.StatusServiceUnavailable, "UPDATER_UNAVAILABLE", "The update service is not installed or not reachable.")
	default:
		writeError(w, r, http.StatusInternalServerError, "UPDATE_FAILED", "The update could not be requested.")
	}
}
