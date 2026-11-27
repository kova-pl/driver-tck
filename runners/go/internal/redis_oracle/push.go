package redis_oracle

import (
	"context"

	"github.com/redis/go-redis/v9/push"
)

// go-redis reserves Pub/Sub pushes for its dedicated PubSub connection.
// Extend its processor to capture messages on our existing RESP3 connection,
// while leaving SUBSCRIBE and UNSUBSCRIBE acknowledgements to the command.
type pushReader interface {
	PeekPushNotificationName() (string, error)
	ReadReply() (any, error)
}

type subscriptionProcessor[R pushReader] struct {
	*push.Processor
	process func(*push.Processor, context.Context, push.NotificationHandlerContext, R) error
	session *Session
}

// The method expression infers the driver's internal RESP reader type without
// accessing unexported state or taking over the socket's buffered reader.
func newSubscriptionProcessor[R pushReader](
	processor *push.Processor,
	process func(*push.Processor, context.Context, push.NotificationHandlerContext, R) error,
	session *Session,
) subscriptionProcessor[R] {
	return subscriptionProcessor[R]{processor, process, session}
}

func (p subscriptionProcessor[R]) ProcessPendingNotifications(ctx context.Context, handlerCtx push.NotificationHandlerContext, reader R) error {
	for {
		if err := p.process(p.Processor, ctx, handlerCtx, reader); err != nil {
			return err
		}
		name, err := reader.PeekPushNotificationName()
		if err != nil {
			return nil // The command reader handles the next reply or error.
		}
		switch name {
		case "message", "pmessage", "smessage":
			reply, err := reader.ReadReply()
			if err != nil {
				return err
			}
			if notification, ok := reply.([]any); ok {
				_ = p.session.HandlePushNotification(ctx, handlerCtx, notification)
			}
		default:
			return nil
		}
	}
}
