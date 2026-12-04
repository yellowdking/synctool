package envelope

const (
	// DefaultSeenMsgRetentionDays is the 30-day rolling replay protection window (ENVELOPE_AND_SDK.md §5.1).
	DefaultSeenMsgRetentionDays = 30
	// DefaultSeenMsgMinEntries guarantees at least 4,096 most recent msg_ids are retained.
	DefaultSeenMsgMinEntries = 4096
	// DefaultSeenMsgMaxEntries caps SeenMsgs growth and advances ReplayWatermarkTS on eviction.
	DefaultSeenMsgMaxEntries = 65536

	manifestCacheAADPrefix = "synctool-v1/manifest-cache:"
)

// DeviceCard represents a trusted paired device persisted in KeyStore (ENVELOPE_AND_SDK.md §5.1).
// MailboxID, OutboundDepositToken, and InboundTokenID are conditionally optional (empty when paired under --spool=off).
type DeviceCard struct {
	DeviceID             string `json:"device_id"`
	Label                string `json:"label"`
	Platform             string `json:"platform,omitempty"`
	SignPK               string `json:"sign_pk"` // 43-char b64u (32B)
	KEMPK                string `json:"kem_pk"`  // 43-char b64u (32B)
	IssuedAt             int64  `json:"issued_at"`
	CardSig              string `json:"card_sig"` // 86-char b64u (64B)
	RelayOrigin          string `json:"relay_origin,omitempty"`
	RelayID              string `json:"relay_id,omitempty"`
	MailboxID            string `json:"mailbox_id,omitempty"`
	OutboundDepositToken string `json:"outbound_deposit_token,omitempty"`
	InboundTokenID       string `json:"inbound_token_id,omitempty"`
	InboundTokenHash     string `json:"inbound_token_hash,omitempty"` // 64-char SHA-256 hex for self-healing
	PendingTokenDelete   bool   `json:"pending_token_delete,omitempty"`
	PairedAt             int64  `json:"paired_at"`
	Revoked              bool   `json:"revoked"`
}

// SeenMsgEntry tracks a delivered msg_id in the rolling replay window.
type SeenMsgEntry struct {
	MsgID     string `json:"msg_id"`
	CreatedAt int64  `json:"created_at"`
	SeenAt    int64  `json:"seen_at"`
}

// CachedManifestEntry caches decrypted part_id=0 Manifest summaries by item_id
// so repeated ListInbox refreshes do not exhaust the relay's 16-download limit.
type CachedManifestEntry struct {
	ItemID         string   `json:"item_id"`
	CachedAt       int64    `json:"cached_at"`
	ExpiresAt      int64    `json:"expires_at"`
	ManifestSHA256 string   `json:"manifest_sha256,omitempty"` // Verified raw manifest SHA-256 hex
	Manifest       Manifest `json:"manifest"`
}

type diskCachedManifestEntry struct {
	ItemID             string    `json:"item_id"`
	CachedAt           int64     `json:"cached_at"`
	ExpiresAt          int64     `json:"expires_at"`
	ManifestSHA256     string    `json:"manifest_sha256,omitempty"`
	SealedManifestB64U string    `json:"sealed_manifest_b64u,omitempty"`
	Manifest           *Manifest `json:"manifest,omitempty"`
}

type diskRelayProfile struct {
	RelayProfile
	Origin string `json:"origin,omitempty"`
}

// TransferCheckpoint tracks resumable per-part upload/download progress.
type TransferCheckpoint struct {
	Key          string `json:"key"` // "<direction>:<msg_id>:<part_id>"
	Direction    string `json:"direction"`
	MsgID        string `json:"msg_id"`
	ItemID       string `json:"item_id,omitempty"`
	PartID       uint32 `json:"part_id"`
	NextTxIdx    int    `json:"next_tx_idx"`
	NextBlockIdx uint32 `json:"next_block_idx"`
	UploadToken  string `json:"upload_token,omitempty"`
	ExpiresAt    int64  `json:"expires_at"`
}

// KeyStore is the minimal host storage interface (ENVELOPE_AND_SDK.md §5.1).
type KeyStore interface {
	LoadOrCreateMasterSeed() ([32]byte, error)
	GetLocalLabel() (string, error)
	SetLocalLabel(label string) error

	GetRelayProfile(relayIDOrAlias string) (*RelayProfile, error)
	GetDefaultRelayProfile() (*RelayProfile, error)
	ListRelayProfiles() ([]RelayProfile, error)
	SaveRelayProfile(profile RelayProfile) error

	ListDevices() ([]DeviceCard, error)
	GetDevice(deviceID string) (*DeviceCard, error)
	PutDevice(card DeviceCard) error
	DeleteDevice(deviceID string) error

	HasSeenMsgID(msgID string) (bool, error)
	MarkSeenMsgID(msgID string, createdAt, seenAt int64) error

	GetCachedManifest(itemID string) (*CachedManifestEntry, error)
	PutCachedManifest(entry CachedManifestEntry) error
	DeleteCachedManifest(itemID string) error
	PruneCachedManifests(activeItemIDs map[string]struct{}) error

	GetCheckpoint(direction, msgID string, partID uint32) (*TransferCheckpoint, error)
	PutCheckpoint(cp TransferCheckpoint) error
	DeleteCheckpoint(direction, msgID string, partID uint32) error
}

type fileKeyStoreState struct {
	Version             int                            `json:"version"`
	MasterSeedB64U      string                         `json:"master_seed_b64u"`
	LocalLabel          string                         `json:"local_label,omitempty"`
	ReplayWatermarkTS   int64                          `json:"replay_watermark_ts,omitempty"`
	PendingTokenDeletes []string                       `json:"pending_token_deletes,omitempty"`
	Relays              map[string]RelayProfile        `json:"relays"`
	Devices             map[string]DeviceCard          `json:"devices"`
	SeenMsgs            map[string]SeenMsgEntry        `json:"seen_msgs"`
	MinSeenAtCache      int64                          `json:"-"`
	HasMinSeenAt        bool                           `json:"-"`
	ManifestCache       map[string]CachedManifestEntry `json:"-"`
	Checkpoints         map[string]TransferCheckpoint  `json:"checkpoints"`
}

type diskKeyStoreWire struct {
	Version             int                                `json:"version"`
	MasterSeedB64U      string                             `json:"master_seed_b64u"`
	LocalLabel          string                             `json:"local_label,omitempty"`
	ReplayWatermarkTS   int64                              `json:"replay_watermark_ts,omitempty"`
	PendingTokenDeletes []string                           `json:"pending_token_deletes,omitempty"`
	Relays              map[string]diskRelayProfile        `json:"relays"`
	Devices             map[string]DeviceCard              `json:"devices"`
	SeenMsgs            map[string]SeenMsgEntry            `json:"seen_msgs"`
	ManifestCache       map[string]diskCachedManifestEntry `json:"manifest_cache"`
	Checkpoints         map[string]TransferCheckpoint      `json:"checkpoints"`
}
