package model

import (
	"context"
	"time"
)

// EventPublisher broadcasts typed real-time events to connected mobile clients.
type EventPublisher interface {
	Broadcast(eventType string, payload any)
}

// SessionTerminator disconnects live WebSocket connections belonging to a revoked device.
type SessionTerminator interface {
	DisconnectDevice(deviceID string)
}

// PermissionPrompter mediates interactive tool approval prompts for both hooks and ACP.
type PermissionPrompter interface {
	Request(ctx context.Context, req ApprovalRequest, timeout time.Duration) (ApprovalDecision, error)
}

// PushCleaner removes push subscriptions belonging to a revoked or logged-out device.
type PushCleaner interface {
	UnsubscribeDevice(deviceID string) error
}

// Notifier delivers push alerts via VAPID Web Push and optional host-local webhooks.
type Notifier interface {
	Send(ctx context.Context, n Notification)
}
