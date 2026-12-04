package client

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	synccrypto "github.com/yellowdking/synctool/sdk/go/crypto"
	"github.com/yellowdking/synctool/sdk/go/envelope"
)

// --- Room signaling helpers ---

type roomCreateResp struct {
	RoomID      string `json:"room_id"`
	PipeID      string `json:"pipe_id"`
	SenderToken string `json:"sender_token"`
	ExpiresAt   int64  `json:"expires_at"`
	Seq         int    `json:"seq"`
}

type roomMessageWire struct {
	Seq    int    `json:"seq"`
	From   string `json:"from"`
	Kind   string `json:"kind"`
	MsgB64 string `json:"msg_b64"`
}

type roomJoinResp struct {
	RoomID        string            `json:"room_id"`
	PipeID        string            `json:"pipe_id"`
	ReceiverToken string            `json:"receiver_token"`
	ExpiresAt     int64             `json:"expires_at"`
	Seq           int               `json:"seq"`
	Messages      []roomMessageWire `json:"messages"`
}

type roomPollResp struct {
	State    string            `json:"state"`
	Seq      int               `json:"seq"`
	Messages []roomMessageWire `json:"messages"`
	Reason   string            `json:"reason"`
}

var errStopSSE = errors.New("stop sse")

func (c *Client) createRoom(ctx context.Context, roomID string, ttlSec int, initialMsg []byte) (*roomCreateResp, error) {
	if ttlSec <= 0 {
		ttlSec = 300
	}
	body := map[string]any{
		"room_id": roomID,
		"ttl_sec": ttlSec,
	}
	if len(initialMsg) > 0 {
		body["initial_msg_b64"] = base64.RawURLEncoding.EncodeToString(initialMsg)
	}
	resp, err := c.doControl(ctx, http.MethodPost, "/v1/rooms", body, reqOptions{})
	if err != nil {
		return nil, err
	}
	var out roomCreateResp
	if err := json.Unmarshal(resp.Body, &out); err != nil {
		return nil, envelope.WrapError(envelope.ErrCodeBadRequest, false, resp.StatusCode, "decode room create", err)
	}
	return &out, nil
}

func (c *Client) joinRoom(ctx context.Context, roomID string) (*roomJoinResp, error) {
	resp, err := c.doControl(ctx, http.MethodPost, "/v1/rooms/"+roomID+"/join", map[string]any{}, reqOptions{})
	if err != nil {
		return nil, err
	}
	var out roomJoinResp
	if err := json.Unmarshal(resp.Body, &out); err != nil {
		return nil, envelope.WrapError(envelope.ErrCodeBadRequest, false, resp.StatusCode, "decode room join", err)
	}
	return &out, nil
}

func (c *Client) postRoomMessage(ctx context.Context, roomID, roomToken, kind string, payload []byte) (int, error) {
	body := map[string]string{
		"kind":    kind,
		"msg_b64": base64.RawURLEncoding.EncodeToString(payload),
	}
	resp, err := c.doControl(ctx, http.MethodPost, "/v1/rooms/"+roomID+"/messages", body, reqOptions{
		RoomToken: roomToken,
	})
	if err != nil {
		return 0, err
	}
	var out struct {
		Seq int `json:"seq"`
	}
	_ = json.Unmarshal(resp.Body, &out)
	return out.Seq, nil
}

func (c *Client) closeRoom(ctx context.Context, roomID, roomToken, reason string) {
	closeCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	_, _ = c.doControl(closeCtx, http.MethodPost, "/v1/rooms/"+roomID+"/close", map[string]string{
		"reason": reason,
	}, reqOptions{RoomToken: roomToken})
}

func classifyRoomCtxErr(ctx context.Context, closeCtx context.Context) error {
	if ctx != nil && ctx.Err() == context.DeadlineExceeded {
		return envelope.WrapError(envelope.ErrCodeHandshakeTimeout, true, 0, "timed out waiting for peer in room", context.DeadlineExceeded)
	}
	if closeCtx != nil && closeCtx.Err() != nil {
		return envelope.NewError(envelope.ErrCodeCancelled, false, 0, "client closed", nil)
	}
	if ctx != nil && ctx.Err() != nil {
		return envelope.WrapError(envelope.ErrCodeCancelled, false, 0, "waiting for peer cancelled", ctx.Err())
	}
	return nil
}

// waitForPeerRoomMessage waits via SSE (with transparent Long-Poll fallback, 60s SSE idle timeout,
// 250ms..5s backoff, and immediate security/auth error rethrow) for the next message from expectedFrom.
func (c *Client) waitForPeerRoomMessage(ctx context.Context, roomID, roomToken, expectedFrom string, sinceSeq int) (roomMessageWire, int, error) {
	boundCtx, cancelBound := c.bindCtx(ctx)
	defer cancelBound()

	curSince := sinceSeq
	usePoll := false
	backoffAttempt := 0
	var lastFastReconnect time.Time

	for {
		if cerr := classifyRoomCtxErr(ctx, c.closeCtx); cerr != nil {
			return roomMessageWire{}, curSince, cerr
		}
		if !usePoll {
			path := fmt.Sprintf("/v1/rooms/%s/events?since=%d&mode=sse", roomID, curSince)
			streamBody, err := c.openSSEStreamWithIdleTimeout(boundCtx, path, reqOptions{
				RoomToken: roomToken,
			})
			if err != nil {
				if cerr := classifyRoomCtxErr(ctx, c.closeCtx); cerr != nil {
					return roomMessageWire{}, curSince, cerr
				}
				if isFatalWatchOrRoomErr(err) {
					return roomMessageWire{}, curSince, err
				}
				if se, ok := envelope.AsSyncError(err); ok && (se.Code == envelope.ErrCodeRoomBurned || se.Code == envelope.ErrCodeNotFound || se.Code == envelope.ErrCodeInvalidState) {
					return roomMessageWire{}, curSince, se
				}
				if serr := sleepWithBackoff(boundCtx, backoffAttempt, err); serr != nil {
					return roomMessageWire{}, curSince, classifyRoomCtxErr(ctx, c.closeCtx)
				}
				backoffAttempt++
				usePoll = true
				continue
			}

			var found *roomMessageWire
			var termErr error
			sawReconnect := false
			sawAnyEvent := false
			parseErr := parseSSEStream(streamBody, func(ev sseEvent) error {
				sawAnyEvent = true
				switch ev.Event {
				case "message":
					var m roomMessageWire
					if err := json.Unmarshal([]byte(ev.Data), &m); err != nil {
						return nil
					}
					if m.Seq > curSince {
						curSince = m.Seq
					}
					if m.From == expectedFrom {
						found = &m
						return errStopSSE
					}
				case "burned":
					termErr = envelope.NewError(envelope.ErrCodeRoomBurned, false, 410, "room burned by peer", nil)
					return errStopSSE
				case "closed":
					termErr = envelope.NewError(envelope.ErrCodeNotFound, false, 404, "room closed by peer", nil)
					return errStopSSE
				case "reconnect":
					sawReconnect = true
					return errStopSSE
				}
				return nil
			})
			_ = streamBody.Close()

			if found != nil {
				return *found, curSince, nil
			}
			if termErr != nil {
				return roomMessageWire{}, curSince, termErr
			}
			if cerr := classifyRoomCtxErr(ctx, c.closeCtx); cerr != nil {
				return roomMessageWire{}, curSince, cerr
			}
			if sawReconnect {
				backoffAttempt = 0
				now := time.Now()
				if !lastFastReconnect.IsZero() && now.Sub(lastFastReconnect) < 100*time.Millisecond {
					if serr := sleepWithBackoff(boundCtx, 0, nil); serr != nil {
						return roomMessageWire{}, curSince, classifyRoomCtxErr(ctx, c.closeCtx)
					}
				}
				lastFastReconnect = now
				continue
			}
			// Immediate unexpected EOF or stream error -> backoff and try Long-Poll fallback.
			if parseErr != nil || !sawAnyEvent {
				usePoll = true
			}
			if serr := sleepWithBackoff(boundCtx, backoffAttempt, parseErr); serr != nil {
				return roomMessageWire{}, curSince, classifyRoomCtxErr(ctx, c.closeCtx)
			}
			backoffAttempt++
			continue
		}

		// Long-poll fallback
		path := fmt.Sprintf("/v1/rooms/%s/events?since=%d&mode=poll&wait_sec=20", roomID, curSince)
		resp, err := c.doControl(boundCtx, http.MethodGet, path, nil, reqOptions{RoomToken: roomToken})
		if err != nil {
			if cerr := classifyRoomCtxErr(ctx, c.closeCtx); cerr != nil {
				return roomMessageWire{}, curSince, cerr
			}
			if isFatalWatchOrRoomErr(err) {
				return roomMessageWire{}, curSince, err
			}
			if se, ok := envelope.AsSyncError(err); ok && (se.Code == envelope.ErrCodeRoomBurned || se.Code == envelope.ErrCodeNotFound || se.Code == envelope.ErrCodeInvalidState || !se.Retryable) {
				return roomMessageWire{}, curSince, se
			}
			if serr := sleepWithBackoff(boundCtx, backoffAttempt, err); serr != nil {
				return roomMessageWire{}, curSince, classifyRoomCtxErr(ctx, c.closeCtx)
			}
			backoffAttempt++
			continue
		}
		backoffAttempt = 0
		var pr roomPollResp
		if err := json.Unmarshal(resp.Body, &pr); err != nil {
			return roomMessageWire{}, curSince, envelope.WrapError(envelope.ErrCodeBadRequest, false, resp.StatusCode, "decode room poll", err)
		}
		for _, m := range pr.Messages {
			if m.Seq > curSince {
				curSince = m.Seq
			}
			if m.From == expectedFrom {
				return m, curSince, nil
			}
		}
		if pr.State == "burned" {
			return roomMessageWire{}, curSince, envelope.NewError(envelope.ErrCodeRoomBurned, false, 410, "room burned: "+pr.Reason, nil)
		}
		if pr.State == "closed" {
			return roomMessageWire{}, curSince, envelope.NewError(envelope.ErrCodeNotFound, false, 404, "room closed: "+pr.Reason, nil)
		}
		// Try SSE again on next cycle if poll returned cleanly with no messages yet.
		usePoll = false
	}
}

func parseRoomInput(input string) (roomID string, oobSecret []byte, err error) {
	trimmed := strings.TrimSpace(input)
	if strings.HasPrefix(strings.ToLower(trimmed), "synctool://") {
		offer, err := envelope.ParsePairURI(trimmed)
		if err != nil {
			return "", nil, err
		}
		return offer.RoomID, offer.OOBSecret, nil
	}
	roomID, err = synccrypto.NormalizeRoomID(trimmed)
	if err != nil {
		return "", nil, envelope.NewError(envelope.ErrCodeURIInvalid, false, 0, "invalid pair URI or 8-char room code", nil)
	}
	return roomID, nil, nil
}

func (c *Client) joinAndReadRawM1(ctx context.Context, roomID string) (*roomJoinResp, []byte, error) {
	joined, err := c.joinRoom(ctx, roomID)
	if err != nil {
		return nil, nil, err
	}
	if len(joined.Messages) == 0 {
		m1Wire, nextSeq, err := c.waitForPeerRoomMessage(ctx, roomID, joined.ReceiverToken, "sender", joined.Seq)
		if err != nil {
			return nil, nil, err
		}
		joined.Seq = nextSeq
		joined.Messages = append(joined.Messages, m1Wire)
	}
	rawM1, err := base64.RawURLEncoding.DecodeString(joined.Messages[0].MsgB64)
	if err != nil {
		c.closeRoom(ctx, roomID, joined.ReceiverToken, "verify_failed")
		return nil, nil, envelope.NewError(envelope.ErrCodeCryptoHandshakeFailed, false, 0, "decode M1 b64", nil)
	}
	return joined, rawM1, nil
}

func (c *Client) joinAndReadM1(ctx context.Context, roomID string) (*roomJoinResp, hsM1Wire, error) {
	joined, rawM1, err := c.joinAndReadRawM1(ctx, roomID)
	if err != nil {
		return nil, hsM1Wire{}, err
	}
	var m1 hsM1Wire
	if err := json.Unmarshal(rawM1, &m1); err != nil {
		c.closeRoom(ctx, roomID, joined.ReceiverToken, "verify_failed")
		return nil, hsM1Wire{}, envelope.NewError(envelope.ErrCodeCryptoHandshakeFailed, false, 0, "invalid M1 json", nil)
	}
	if m1.ProtoV > 1 {
		c.closeRoom(ctx, roomID, joined.ReceiverToken, "verify_failed")
		return nil, hsM1Wire{}, envelope.NewError(envelope.ErrCodeUnsupportedVersion, false, 0, fmt.Sprintf("unsupported M1 proto_v %d", m1.ProtoV), map[string]any{"proto_v": m1.ProtoV, "supported_proto_v": 1})
	}
	if m1.ProtoV != 1 {
		c.closeRoom(ctx, roomID, joined.ReceiverToken, "verify_failed")
		return nil, hsM1Wire{}, envelope.NewError(envelope.ErrCodeCryptoHandshakeFailed, false, 0, "invalid M1 json", nil)
	}
	return joined, m1, nil
}
