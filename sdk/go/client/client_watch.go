package client

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/yellowdking/synctool/sdk/go/envelope"
)

const watchDedupRingCap = 4096

type watchDedupRing struct {
	ring  [watchDedupRingCap]string
	head  int
	count int
	set   map[string]struct{}
}

func newWatchDedupRing() *watchDedupRing {
	return &watchDedupRing{
		set: make(map[string]struct{}, 128),
	}
}

func (r *watchDedupRing) seenOrAdd(id string) bool {
	if _, ok := r.set[id]; ok {
		return true
	}
	if r.count == watchDedupRingCap {
		oldest := r.ring[r.head]
		delete(r.set, oldest)
		r.ring[r.head] = id
		r.head = (r.head + 1) % watchDedupRingCap
	} else {
		idx := (r.head + r.count) % watchDedupRingCap
		r.ring[idx] = id
		r.count++
	}
	r.set[id] = struct{}{}
	return false
}

// WatchInbox subscribes to GET /v1/mailboxes/{mailbox_id}/events via SSE (reopening cleanly
// on 90s reconnect events with since_ts-1 + 4096 FIFO dedup, 60s SSE idle read timeout,
// 250ms..5s backoff, falling back to 20s Long-Poll if SSE is unavailable, and self-healing
// automatically on 404 scope="mailbox" if a memory-spool relay restarts).
func (c *Client) WatchInbox(ctx context.Context, onEvent func(InboxWatchEvent) error) error {
	done, err := c.beginOp()
	if err != nil {
		return err
	}
	defer done()

	boundCtx, cancelBound := c.bindCtx(ctx)
	defer cancelBound()

	watermarkTS := c.authNowUnix()
	if watermarkTS < 0 {
		watermarkTS = 0
	}
	dedup := newWatchDedupRing()
	usePoll := false
	healed404 := false
	backoffAttempt := 0
	var lastFastReconnect time.Time

	checkCancelled := func() error {
		if ctx != nil && ctx.Err() != nil {
			return envelope.WrapError(envelope.ErrCodeCancelled, false, 0, "watch inbox cancelled", ctx.Err())
		}
		if c.closeCtx != nil && c.closeCtx.Err() != nil {
			return envelope.NewError(envelope.ErrCodeCancelled, false, 0, "client closed", nil)
		}
		return nil
	}

	for {
		if cerr := checkCancelled(); cerr != nil {
			return cerr
		}

		querySince := watermarkTS - 1
		if querySince < 0 {
			querySince = 0
		}

		if !usePoll {
			path := fmt.Sprintf("/v1/mailboxes/%s/events?mode=sse&since_ts=%d", c.mailboxKeys.MailboxID, querySince)
			streamBody, err := c.openSSEStreamWithIdleTimeout(boundCtx, path, reqOptions{
				MailboxID:     c.mailboxKeys.MailboxID,
				MailboxAuthSK: c.mailboxKeys.AuthPriv,
			})
			if err != nil {
				if cerr := checkCancelled(); cerr != nil {
					return cerr
				}
				if isMailboxNotFoundErr(err) && !healed404 {
					healed404 = true
					if healErr := c.syncMailboxInternal(boundCtx); healErr == nil {
						continue
					}
				}
				if isFatalWatchOrRoomErr(err) || envelope.IsCode(err, envelope.ErrCodeSpoolDisabled) || envelope.IsCode(err, envelope.ErrCodeNotFound) {
					return err
				}
				if serr := sleepWithBackoff(boundCtx, backoffAttempt, err); serr != nil {
					if cerr := checkCancelled(); cerr != nil {
						return cerr
					}
					return envelope.WrapError(envelope.ErrCodeCancelled, false, 0, "watch inbox cancelled", serr)
				}
				backoffAttempt++
				usePoll = true
				continue
			}
			healed404 = false

			var cbErr error
			sawReconnect := false
			sawAnyEvent := false
			parseErr := parseSSEStream(streamBody, func(ev sseEvent) error {
				sawAnyEvent = true
				switch ev.Event {
				case "new_item":
					var item InboxWatchEvent
					if err := json.Unmarshal([]byte(ev.Data), &item); err != nil {
						return nil
					}
					if item.CreatedAt > watermarkTS {
						watermarkTS = item.CreatedAt
					}
					if dedup.seenOrAdd(item.ItemID) {
						return nil
					}
					if onEvent != nil {
						if err := onEvent(item); err != nil {
							cbErr = err
							return errStopSSE
						}
					}
				case "reconnect":
					sawReconnect = true
					return errStopSSE
				}
				return nil
			})
			_ = streamBody.Close()

			if cbErr != nil {
				return cbErr
			}
			if cerr := checkCancelled(); cerr != nil {
				return cerr
			}
			if sawReconnect {
				backoffAttempt = 0
				now := time.Now()
				if !lastFastReconnect.IsZero() && now.Sub(lastFastReconnect) < 100*time.Millisecond {
					if serr := sleepWithBackoff(boundCtx, 0, nil); serr != nil {
						if cerr := checkCancelled(); cerr != nil {
							return cerr
						}
						return envelope.WrapError(envelope.ErrCodeCancelled, false, 0, "watch inbox cancelled", serr)
					}
				}
				lastFastReconnect = now
				continue
			}
			if parseErr != nil && !errors.Is(parseErr, errStopSSE) {
				usePoll = true
			} else if !sawAnyEvent {
				usePoll = true
			}
			if serr := sleepWithBackoff(boundCtx, backoffAttempt, parseErr); serr != nil {
				if cerr := checkCancelled(); cerr != nil {
					return cerr
				}
				return envelope.WrapError(envelope.ErrCodeCancelled, false, 0, "watch inbox cancelled", serr)
			}
			backoffAttempt++
			continue
		}

		// Long-poll fallback
		path := fmt.Sprintf("/v1/mailboxes/%s/events?mode=poll&wait_sec=20&since_ts=%d", c.mailboxKeys.MailboxID, querySince)
		resp, err := c.doControl(boundCtx, http.MethodGet, path, nil, reqOptions{
			MailboxID:     c.mailboxKeys.MailboxID,
			MailboxAuthSK: c.mailboxKeys.AuthPriv,
		})
		if err != nil {
			if cerr := checkCancelled(); cerr != nil {
				return cerr
			}
			if isMailboxNotFoundErr(err) && !healed404 {
				healed404 = true
				if healErr := c.syncMailboxInternal(boundCtx); healErr == nil {
					continue
				}
			}
			if isFatalWatchOrRoomErr(err) || envelope.IsCode(err, envelope.ErrCodeSpoolDisabled) || envelope.IsCode(err, envelope.ErrCodeNotFound) {
				return err
			}
			if serr := sleepWithBackoff(boundCtx, backoffAttempt, err); serr != nil {
				if cerr := checkCancelled(); cerr != nil {
					return cerr
				}
				return envelope.WrapError(envelope.ErrCodeCancelled, false, 0, "watch inbox cancelled", serr)
			}
			backoffAttempt++
			continue
		}
		healed404 = false
		backoffAttempt = 0
		var out struct {
			Items    []InboxWatchEvent `json:"items"`
			ServerTS int64             `json:"server_ts"`
		}
		if err := json.Unmarshal(resp.Body, &out); err != nil {
			return envelope.WrapError(envelope.ErrCodeBadRequest, false, resp.StatusCode, "decode mailbox poll", err)
		}
		for _, item := range out.Items {
			if item.CreatedAt > watermarkTS {
				watermarkTS = item.CreatedAt
			}
			if dedup.seenOrAdd(item.ItemID) {
				continue
			}
			if onEvent != nil {
				if err := onEvent(item); err != nil {
					return err
				}
			}
		}
		if out.ServerTS > watermarkTS {
			watermarkTS = out.ServerTS
		}
		// Retry SSE after a healthy poll cycle so temporary SSE proxy blips self-recover.
		usePoll = false
	}
}
