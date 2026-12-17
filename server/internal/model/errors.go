package model

import "errors"

var (
	ErrUnauthorized        = errors.New("unauthorized")
	ErrForbidden           = errors.New("forbidden")
	ErrNotFound            = errors.New("not found")
	ErrConflict            = errors.New("conflict")
	ErrRateLimited         = errors.New("rate limited")
	ErrBadRequest          = errors.New("bad request")
	ErrPayloadTooLarge     = errors.New("payload too large")
	ErrServiceUnavailable  = errors.New("service unavailable")
	ErrInvalidPath         = errors.New("invalid path")
	ErrUnsafeURL           = errors.New("unsafe URL")
	ErrInvalidPairingCode  = errors.New("invalid or expired pairing code")
	ErrPendingConfirmation = errors.New("device pairing pending laptop confirmation")
	ErrTooManyProcesses    = errors.New("maximum concurrent ACP sessions reached")
	ErrTooManyClients      = errors.New("maximum concurrent WebSocket clients reached")
	ErrFunnelDetected      = errors.New("tailscale funnel is active; refusing public internet exposure")
	ErrTimeout             = errors.New("timed out")
)
