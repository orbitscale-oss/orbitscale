package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"

	"github.com/jackc/pgx/v5"

	"github.com/orbitscale-oss/orbitscale/internal/query"
)

type errorBody struct {
	Code     string `json:"code"`
	Message  string `json:"message"`
	Hint     string `json:"hint,omitempty"`
	Position int    `json:"position,omitempty"`
	Request  string `json:"request_id,omitempty"`
}

type errorEnvelope struct {
	Error errorBody `json:"error"`
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(v)
}

func writeErr(w http.ResponseWriter, r *http.Request, status int, code, msg, hint string) {
	writeJSON(w, status, errorEnvelope{Error: errorBody{
		Code: code, Message: msg, Hint: hint, Request: requestID(r.Context()),
	}})
}

func writeQueryErr(w http.ResponseWriter, r *http.Request, err error) {
	if qe, ok := errors.AsType[*query.Error](err); ok {
		writeJSON(w, http.StatusBadRequest, errorEnvelope{Error: errorBody{
			Code: "invalid_query", Message: qe.Message, Hint: qe.Hint, Position: qe.Position, Request: requestID(r.Context()),
		}})
		return
	}
	writeErr(w, r, http.StatusBadRequest, "invalid_request", err.Error(), "call /v1/schema for the query grammar and fields")
}

func writeStoreErr(w http.ResponseWriter, r *http.Request, logger *slog.Logger, err error) {
	if errors.Is(err, pgx.ErrNoRows) {
		writeErr(w, r, http.StatusNotFound, "not_found", "resource not found", "")
		return
	}
	if _, ok := errors.AsType[*query.Error](err); ok {
		writeQueryErr(w, r, err)
		return
	}
	logger.Error("request failed", "error", err, "path", r.URL.Path, "request_id", requestID(r.Context()))
	writeErr(w, r, http.StatusInternalServerError, "internal_error", "internal server error", "")
}

func decodeJSON(w http.ResponseWriter, r *http.Request, dst any, maxBytes int64) error {
	if maxBytes <= 0 {
		maxBytes = 4 * 1024 * 1024
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxBytes)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		if _, ok := errors.AsType[*http.MaxBytesError](err); ok {
			return &bodyTooLargeError{limit: maxBytes}
		}
		return fmt.Errorf("invalid JSON body: %w", err)
	}
	return nil
}

type bodyTooLargeError struct{ limit int64 }

func (e *bodyTooLargeError) Error() string {
	return fmt.Sprintf("request body exceeds %d bytes", e.limit)
}

func writeBodyReadErr(w http.ResponseWriter, r *http.Request, err error, maxBytes int64) {
	if _, ok := errors.AsType[*http.MaxBytesError](err); ok {
		writeErr(w, r, http.StatusRequestEntityTooLarge, "request_too_large",
			fmt.Sprintf("request body exceeds %d bytes", maxBytes), "send a smaller body or split the request")
		return
	}
	writeErr(w, r, http.StatusBadRequest, "invalid_request", "body too large or unreadable", "check Content-Length and the request encoding")
}

func writeDecodeErr(w http.ResponseWriter, r *http.Request, err error) {
	if _, ok := errors.AsType[*bodyTooLargeError](err); ok {
		writeErr(w, r, http.StatusRequestEntityTooLarge, "request_too_large",
			err.Error(), "send a smaller body or split the request")
		return
	}
	writeErr(w, r, http.StatusBadRequest, "invalid_request", err.Error(), "")
}
