package client

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"strings"
	"time"

	synccrypto "github.com/yellowdking/synctool/sdk/go/crypto"
	"github.com/yellowdking/synctool/sdk/go/envelope"
)

// --- Flow 1 Device Binding (StartDeviceBind / AcceptDeviceBind) ---

func (c *Client) buildLocalPairBind(ctx context.Context, label string) (envelope.PairBindPayload, string, string, error) {
	if label == "" {
		label = c.deviceLabel
	}
	// ST-P1-6: Always use local wall clock for Ed25519-signed DeviceCard.IssuedAt.
	issuedAt := time.Now().Unix()
	cardSig, err := synccrypto.SignDeviceCard(c.deviceKeys.SignPriv, c.deviceKeys.KEMPubBytes[:], issuedAt)
	if err != nil {
		return envelope.PairBindPayload{}, "", "", envelope.WrapError(envelope.ErrCodeCryptoHandshakeFailed, false, 0, "sign device card", err)
	}
	payload := envelope.PairBindPayload{
		DeviceCard: envelope.DeviceCardPayload{
			DeviceID: c.deviceKeys.DeviceID,
			SignPK:   base64.RawURLEncoding.EncodeToString(c.deviceKeys.SignPub),
			KEMPK:    base64.RawURLEncoding.EncodeToString(c.deviceKeys.KEMPubBytes[:]),
			IssuedAt: issuedAt,
			CardSig:  base64.RawURLEncoding.EncodeToString(cardSig),
			Label:    label,
			Platform: c.platform,
		},
	}

	caps, err := c.capabilitiesInternal(ctx)
	if err != nil {
		return envelope.PairBindPayload{}, "", "", err
	}
	var inboundTokenID, inboundTokenHash string
	if caps.Spool.Enabled {
		if err := c.syncMailboxInternal(ctx); err != nil {
			if !envelope.IsCode(err, envelope.ErrCodeSpoolDisabled) {
				return envelope.PairBindPayload{}, "", "", err
			}
		} else {
			tokID, tokHash, rawTok, regErr := c.registerPeerDepositToken(ctx)
			if regErr != nil {
				// ST-P1-8: Gracefully treat 403 ERR_SPOOL_DISABLED as non-fatal so --spool=off relays pair cleanly.
				if !envelope.IsCode(regErr, envelope.ErrCodeSpoolDisabled) {
					return envelope.PairBindPayload{}, "", "", regErr
				}
			} else {
				inboundTokenID = tokID
				inboundTokenHash = tokHash
				payload.Mailbox = &envelope.MailboxBindPayload{
					RelayOrigin:  c.profile.Endpoint,
					MailboxID:    c.mailboxKeys.MailboxID,
					DepositToken: rawTok,
				}
			}
		}
	}
	return payload, inboundTokenID, inboundTokenHash, nil
}

func (c *Client) deleteRelayDepositToken(ctx context.Context, tokenID string) error {
	if tokenID == "" {
		return nil
	}
	path := "/v1/mailboxes/" + c.mailboxKeys.MailboxID + "/deposit-tokens/" + tokenID
	_, err := c.doControl(ctx, http.MethodDelete, path, nil, reqOptions{
		MailboxID:     c.mailboxKeys.MailboxID,
		MailboxAuthSK: c.mailboxKeys.AuthPriv,
	})
	if err != nil && !envelope.IsCode(err, envelope.ErrCodeNotFound) && !envelope.IsCode(err, envelope.ErrCodeSpoolDisabled) {
		return err
	}
	return nil
}

func (c *Client) rollbackDepositTokenBestEffort(ctx context.Context, tokenID string) {
	if tokenID == "" {
		return
	}
	delCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	if err := c.deleteRelayDepositToken(delCtx, tokenID); err != nil {
		if pks, ok := c.keyStore.(pendingTokenDeletesKeyStore); ok {
			_ = pks.AddPendingTokenDelete(tokenID)
		}
	}
}

func (c *Client) verifyAndSavePeerBind(ctx context.Context, peerBind envelope.PairBindPayload, inboundTokenID, inboundTokenHash string) (*envelope.DeviceCard, error) {
	signPK, err1 := base64.RawURLEncoding.DecodeString(peerBind.DeviceCard.SignPK)
	kemPK, err2 := base64.RawURLEncoding.DecodeString(peerBind.DeviceCard.KEMPK)
	cardSig, err3 := base64.RawURLEncoding.DecodeString(peerBind.DeviceCard.CardSig)
	if err1 != nil || err2 != nil || err3 != nil {
		return nil, envelope.NewError(envelope.ErrCodeCryptoSignatureInvalid, false, 0, "invalid peer device card encoding", nil)
	}
	if err := synccrypto.VerifyDeviceCard(peerBind.DeviceCard.DeviceID, signPK, kemPK, peerBind.DeviceCard.IssuedAt, cardSig); err != nil {
		return nil, envelope.WrapError(envelope.ErrCodeCryptoSignatureInvalid, false, 0, "peer device card signature invalid", err)
	}

	devID := strings.ToLower(peerBind.DeviceCard.DeviceID)
	prev, _ := c.keyStore.GetDevice(devID)

	card := envelope.DeviceCard{
		DeviceID:           devID,
		Label:              peerBind.DeviceCard.Label,
		Platform:           peerBind.DeviceCard.Platform,
		SignPK:             peerBind.DeviceCard.SignPK,
		KEMPK:              peerBind.DeviceCard.KEMPK,
		IssuedAt:           peerBind.DeviceCard.IssuedAt,
		CardSig:            peerBind.DeviceCard.CardSig,
		RelayOrigin:        c.profile.Endpoint,
		RelayID:            c.profile.RelayID,
		InboundTokenID:     inboundTokenID,
		InboundTokenHash:   inboundTokenHash,
		PendingTokenDelete: false,
		PairedAt:           time.Now().Unix(),
		Revoked:            false,
	}
	if peerBind.Mailbox != nil {
		card.RelayOrigin = peerBind.Mailbox.RelayOrigin
		if canon, err := synccrypto.CanonicalRelayOrigin(peerBind.Mailbox.RelayOrigin); err == nil {
			card.RelayOrigin = canon
			card.RelayID = synccrypto.DeriveRelayID(canon)
		}
		card.MailboxID = peerBind.Mailbox.MailboxID
		card.OutboundDepositToken = peerBind.Mailbox.DepositToken
	}
	if err := c.keyStore.PutDevice(card); err != nil {
		return nil, err
	}

	// ST-P1-8: Delete superseded relay deposit_token when re-pairing an existing device_id.
	if prev != nil && prev.InboundTokenID != "" && prev.InboundTokenID != inboundTokenID {
		if delErr := c.deleteRelayDepositToken(ctx, prev.InboundTokenID); delErr != nil {
			if pks, ok := c.keyStore.(pendingTokenDeletesKeyStore); ok {
				_ = pks.AddPendingTokenDelete(prev.InboundTokenID)
			}
		} else if pks, ok := c.keyStore.(pendingTokenDeletesKeyStore); ok {
			_ = pks.RemovePendingTokenDelete(prev.InboundTokenID)
		}
	}
	return &card, nil
}

// InitiateDeviceBind is an alias for StartDeviceBind.
func (c *Client) InitiateDeviceBind(ctx context.Context, opts PairOptions) (*envelope.DeviceCard, error) {
	return c.StartDeviceBind(ctx, opts)
}

// StartDeviceBind initiates a Flow 1 bidirectional DeviceCard pairing (compatible with --spool=off).
func (c *Client) StartDeviceBind(ctx context.Context, opts PairOptions) (*envelope.DeviceCard, error) {
	done, err := c.beginOp()
	if err != nil {
		return nil, err
	}
	defer done()

	sess, err := c.runInitiatorHandshake(ctx, synccrypto.PurposePair, opts)
	if err != nil {
		return nil, err
	}
	defer sess.HS.Zero()

	myBind, inboundTokenID, inboundTokenHash, err := c.buildLocalPairBind(ctx, opts.Label)
	if err != nil {
		c.closeRoom(ctx, sess.RoomID, sess.Token, "cancelled")
		return nil, err
	}
	savedOk := false
	defer func() {
		if !savedOk && inboundTokenID != "" {
			c.rollbackDepositTokenBestEffort(ctx, inboundTokenID)
		}
	}()

	myJSON, _ := json.Marshal(myBind)
	ctA, err := synccrypto.SealPairBind(sess.HS.SessionKey, sess.HS.PRK[:], sess.HS.TH[:], true, myJSON)
	clear(myJSON)
	if err != nil {
		c.closeRoom(ctx, sess.RoomID, sess.Token, "cancelled")
		return nil, envelope.WrapError(envelope.ErrCodeCryptoHandshakeFailed, false, 0, "seal pair_bind A", err)
	}
	frameA, _ := json.Marshal(pairBindWire{
		ProtoV: 1,
		Op:     "pair_bind",
		CT:     base64.RawURLEncoding.EncodeToString(ctA),
	})
	seq, err := c.postRoomMessage(ctx, sess.RoomID, sess.Token, "handshake", frameA)
	if err != nil {
		return nil, err
	}
	sess.LastSeq = seq

	peerMsg, _, err := c.waitForPeerRoomMessage(ctx, sess.RoomID, sess.Token, "receiver", sess.LastSeq)
	if err != nil {
		return nil, err
	}
	peerRaw, err := base64.RawURLEncoding.DecodeString(peerMsg.MsgB64)
	if err != nil {
		c.closeRoom(ctx, sess.RoomID, sess.Token, "verify_failed")
		return nil, envelope.NewError(envelope.ErrCodeCryptoDecryptFailed, false, 0, "decode peer pair_bind", nil)
	}
	var pbWire pairBindWire
	if err := json.Unmarshal(peerRaw, &pbWire); err != nil || pbWire.Op != "pair_bind" {
		c.closeRoom(ctx, sess.RoomID, sess.Token, "verify_failed")
		return nil, envelope.NewError(envelope.ErrCodeCryptoDecryptFailed, false, 0, "invalid peer pair_bind envelope", nil)
	}
	ctB, err := base64.RawURLEncoding.DecodeString(pbWire.CT)
	if err != nil {
		c.closeRoom(ctx, sess.RoomID, sess.Token, "verify_failed")
		return nil, envelope.NewError(envelope.ErrCodeCryptoDecryptFailed, false, 0, "decode peer pair_bind ct", nil)
	}
	ptB, err := synccrypto.OpenPairBind(sess.HS.SessionKey, sess.HS.PRK[:], sess.HS.TH[:], false, ctB)
	if err != nil {
		c.closeRoom(ctx, sess.RoomID, sess.Token, "verify_failed")
		return nil, envelope.WrapError(envelope.ErrCodeCryptoDecryptFailed, false, 0, "decrypt peer pair_bind", err)
	}
	var peerBind envelope.PairBindPayload
	if err := json.Unmarshal(ptB, &peerBind); err != nil {
		clear(ptB)
		c.closeRoom(ctx, sess.RoomID, sess.Token, "verify_failed")
		return nil, envelope.WrapError(envelope.ErrCodeCryptoDecryptFailed, false, 0, "parse peer pair_bind", err)
	}
	clear(ptB)
	card, err := c.verifyAndSavePeerBind(ctx, peerBind, inboundTokenID, inboundTokenHash)
	if err != nil {
		c.closeRoom(ctx, sess.RoomID, sess.Token, "verify_failed")
		return nil, err
	}
	savedOk = true
	c.closeRoom(ctx, sess.RoomID, sess.Token, "completed")
	return card, nil
}

// AcceptDeviceBind accepts a Flow 1 pairing offer (synctool://pair URI or 8-char room code).
func (c *Client) AcceptDeviceBind(ctx context.Context, pairInput string, opts PairOptions) (*envelope.DeviceCard, error) {
	done, err := c.beginOp()
	if err != nil {
		return nil, err
	}
	defer done()

	roomID, oob, err := parseRoomInput(pairInput)
	if err != nil {
		return nil, err
	}
	defer clear(oob)

	joined, m1, err := c.joinAndReadM1(ctx, roomID)
	if err != nil {
		return nil, err
	}
	if m1.Purpose != synccrypto.PurposePair {
		c.closeRoom(ctx, roomID, joined.ReceiverToken, "verify_failed")
		return nil, envelope.NewError(envelope.ErrCodeInvalidState, false, 0, "room purpose is not pair", nil)
	}
	sess, err := c.runResponderHandshake(ctx, joined, m1, oob, opts.OnSASDisplay, opts.OnSASConfirm)
	if err != nil {
		return nil, err
	}
	defer sess.HS.Zero()

	// Wait for Alice's encrypted PairBindPayload
	peerMsg, nextSeq, err := c.waitForPeerRoomMessage(ctx, sess.RoomID, sess.Token, "sender", sess.LastSeq)
	if err != nil {
		return nil, err
	}
	sess.LastSeq = nextSeq
	peerRaw, err := base64.RawURLEncoding.DecodeString(peerMsg.MsgB64)
	if err != nil {
		c.closeRoom(ctx, sess.RoomID, sess.Token, "verify_failed")
		return nil, envelope.NewError(envelope.ErrCodeCryptoDecryptFailed, false, 0, "decode peer pair_bind", nil)
	}
	var pbWire pairBindWire
	if err := json.Unmarshal(peerRaw, &pbWire); err != nil || pbWire.Op != "pair_bind" {
		c.closeRoom(ctx, sess.RoomID, sess.Token, "verify_failed")
		return nil, envelope.NewError(envelope.ErrCodeCryptoDecryptFailed, false, 0, "invalid peer pair_bind envelope", nil)
	}
	ctA, err := base64.RawURLEncoding.DecodeString(pbWire.CT)
	if err != nil {
		c.closeRoom(ctx, sess.RoomID, sess.Token, "verify_failed")
		return nil, envelope.NewError(envelope.ErrCodeCryptoDecryptFailed, false, 0, "decode peer pair_bind ct", nil)
	}
	ptA, err := synccrypto.OpenPairBind(sess.HS.SessionKey, sess.HS.PRK[:], sess.HS.TH[:], true, ctA)
	if err != nil {
		c.closeRoom(ctx, sess.RoomID, sess.Token, "verify_failed")
		return nil, envelope.WrapError(envelope.ErrCodeCryptoDecryptFailed, false, 0, "decrypt peer pair_bind", err)
	}
	var peerBind envelope.PairBindPayload
	if err := json.Unmarshal(ptA, &peerBind); err != nil {
		clear(ptA)
		c.closeRoom(ctx, sess.RoomID, sess.Token, "verify_failed")
		return nil, envelope.WrapError(envelope.ErrCodeCryptoDecryptFailed, false, 0, "parse peer pair_bind", err)
	}
	clear(ptA)

	myBind, inboundTokenID, inboundTokenHash, err := c.buildLocalPairBind(ctx, opts.Label)
	if err != nil {
		c.closeRoom(ctx, sess.RoomID, sess.Token, "cancelled")
		return nil, err
	}
	savedOk := false
	defer func() {
		if !savedOk && inboundTokenID != "" {
			c.rollbackDepositTokenBestEffort(ctx, inboundTokenID)
		}
	}()

	card, err := c.verifyAndSavePeerBind(ctx, peerBind, inboundTokenID, inboundTokenHash)
	if err != nil {
		c.closeRoom(ctx, sess.RoomID, sess.Token, "verify_failed")
		return nil, err
	}
	myJSON, _ := json.Marshal(myBind)
	ctB, err := synccrypto.SealPairBind(sess.HS.SessionKey, sess.HS.PRK[:], sess.HS.TH[:], false, myJSON)
	clear(myJSON)
	if err != nil {
		c.closeRoom(ctx, sess.RoomID, sess.Token, "cancelled")
		return nil, envelope.WrapError(envelope.ErrCodeCryptoHandshakeFailed, false, 0, "seal pair_bind B", err)
	}
	frameB, _ := json.Marshal(pairBindWire{
		ProtoV: 1,
		Op:     "pair_bind",
		CT:     base64.RawURLEncoding.EncodeToString(ctB),
	})
	if _, err := c.postRoomMessage(ctx, sess.RoomID, sess.Token, "handshake", frameB); err != nil {
		return nil, err
	}
	savedOk = true
	return card, nil
}
