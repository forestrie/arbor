package univocity

import (
	"bytes"
	"errors"
	"fmt"

	"github.com/forestrie/arbor/services/pkgs/logid"
	"github.com/forestrie/arbor/services/pkgs/publishproof"
	"github.com/forestrie/go-univocity/grant"
	"github.com/fxamacker/cbor/v2"
)

// COSE Sign1 unprotected header labels used by Forestrie transparent statements
// (canopy grant/transparent-statement.ts).
const (
	headerReceipt        = 396
	headerForestrieGrant = -65538
)

// Inner Forestrie-Grant v0 CBOR map labels (canopy grant/codec.ts, keys 1-6).
const (
	grantKeyLogID      = 1
	grantKeyOwnerLogID = 2
	grantKeyFlags      = 3
	grantKeyMaxHeight  = 4
	grantKeyMinGrowth  = 5
	grantKeyGrantData  = 6
)

// grantKeyObsoleteSigner and grantKeyObsoleteKind are the retired grant keys
// 7 (signer) and 8 (kind). The grant wire format is keys 0-6 only; grantData
// is the sole signer binding (owner ruling 2026-09-22, devdocs plan-2609-09
// decision P2; matches go-univocity's ErrGrantObsoleteKey,
// https://github.com/forestrie/go-univocity/pull/2). decodeGrantPayload
// rejects either key on sight instead of ignoring it.
const (
	grantKeyObsoleteSigner = 7
	grantKeyObsoleteKind   = 8
)

var (
	// ErrGrantSignatureInvalid is returned when a grant envelope (or delegation
	// certificate) signature does not verify against the expected key.
	ErrGrantSignatureInvalid = errors.New("signature does not verify against expected key")
	errNotCoseSign1          = errors.New("not a COSE Sign1 (array of 4)")

	// ErrGrantObsoleteKey is returned by decodeGrantPayload when the map
	// carries CBOR key 7 (the retired signer field) or key 8 (the retired
	// kind field). Callers can use errors.Is(err, ErrGrantObsoleteKey).
	ErrGrantObsoleteKey = errors.New("grant carries an obsolete CBOR key (7 signer or 8 kind)")

	// ErrGrantLogIDNotCanonical is returned by decodeGrantPayload when key 1
	// (logId) or key 2 (ownerLogId) has a non-zero byte in the high 16 bytes
	// of its 32-byte wire form. A log id is its UUID in the low half, so a
	// grant's inner-hash pre-image cannot begin d2 84 as a statement's
	// data-hash input does (grant_payload_mismatch, protocol ADR-0076,
	// https://github.com/forestrie/protocol/blob/main/adr/adr-0076-sec-grant-log-ids-have-a-zero-high-half.md).
	ErrGrantLogIDNotCanonical = errors.New("grant log id has a non-zero high 16 bytes")
)

// Grant is a decoded Forestrie-Grant v0 (the inner CBOR payload, keys 1-6).
type Grant struct {
	LogID      logid.UUID
	OwnerLogID logid.UUID
	Flags      []byte
	MaxHeight  uint64
	MinGrowth  uint64
	GrantData  []byte // ES256 public key x||y (64 bytes)
}

// TransparentStatement is a decoded SCITT transparent statement that carries a
// creation grant under the Custodian digest profile.
type TransparentStatement struct {
	Grant Grant
	Raw   []byte
	cose  coseSign1
}

type coseSign1 struct {
	protected []byte
	payload   []byte
	signature []byte
}

// decodeTransparentStatement mirrors canopy's grant decode: the grant fields
// live in unprotected header -65538, and the COSE Sign1 payload is the inner
// hash of those fields, the grant's entry-digest (protocol ADR-0072 D3,
// https://github.com/forestrie/protocol/blob/main/adr/adr-0072-mmr-profile-01-adoption.md).
// It decodes the fields first, refusing a non-canonical log id, and then
// requires the payload to be their inner hash, so the fields it returns are
// the ones the owner signed.
func decodeTransparentStatement(raw []byte) (TransparentStatement, error) {
	if len(raw) == 0 {
		return TransparentStatement{}, errors.New("empty transparent statement")
	}
	cose, unprotected, err := decodeCoseSign1(raw)
	if err != nil {
		return TransparentStatement{}, err
	}
	if len(cose.payload) != 32 {
		return TransparentStatement{}, errors.New(
			"grant Sign1 payload must be a 32-byte digest",
		)
	}
	embedded, ok := unprotected.byteSlice(headerForestrieGrant)
	if !ok || len(embedded) == 0 {
		return TransparentStatement{}, errors.New(
			"grant missing unprotected -65538 (grant v0 cbor)",
		)
	}
	g, err := decodeGrantPayload(embedded)
	if err != nil {
		return TransparentStatement{}, err
	}
	digest, err := g.innerHash()
	if err != nil {
		return TransparentStatement{}, err
	}
	if !bytes.Equal(digest[:], cose.payload) {
		return TransparentStatement{}, errors.New(
			"grant payload digest does not match embedded grant",
		)
	}
	return TransparentStatement{
		Grant: g,
		Raw:   raw,
		cose:  cose,
	}, nil
}

// innerHash is the grant's inner hash, sha256(logId(32) || flags(32) ||
// maxHeight(8) || minGrowth(8) || ownerLogId(32) || grantData), which its
// COSE payload must equal (protocol ADR-0072 D3). go-univocity's InnerHash
// keeps only the last 8 bytes of longer flags, so flags longer than 8 bytes
// are refused rather than hashed as a shorter value.
func (g Grant) innerHash() ([32]byte, error) {
	logWire, ownerWire := g.LogID.ToPaddedWire32(), g.OwnerLogID.ToPaddedWire32()
	if err := grant.CheckSizes(logWire[:], g.Flags, ownerWire[:]); err != nil {
		return [32]byte{}, fmt.Errorf("grant fields: %w", err)
	}
	return grant.InnerHash(logWire[:], g.Flags, g.MaxHeight, g.MinGrowth, ownerWire[:], g.GrantData), nil
}

// decodeGrantPayload decodes the inner grant v0 CBOR map (keys 1-6).
func decodeGrantPayload(b []byte) (Grant, error) {
	var top interface{}
	if err := cbor.Unmarshal(b, &top); err != nil {
		return Grant{}, fmt.Errorf("decode grant payload: %w", err)
	}
	if err := publishproof.CheckDeterministicCBOR(b); err != nil {
		return Grant{}, fmt.Errorf("grant payload: %w", err)
	}
	m := decodeCBORIntKeyMap(top)
	if m == nil {
		return Grant{}, errors.New("grant payload must be an int-keyed CBOR map")
	}
	if m.has(grantKeyObsoleteSigner) {
		return Grant{}, fmt.Errorf("grant payload carries retired key %d (signer): %w", grantKeyObsoleteSigner, ErrGrantObsoleteKey)
	}
	if m.has(grantKeyObsoleteKind) {
		return Grant{}, fmt.Errorf("grant payload carries retired key %d (kind): %w", grantKeyObsoleteKind, ErrGrantObsoleteKey)
	}
	logID, err := m.logidFromWire(grantKeyLogID)
	if err != nil {
		return Grant{}, fmt.Errorf("grant logId (key 1): %w", err)
	}
	ownerLogID, err := m.logidFromWire(grantKeyOwnerLogID)
	if err != nil {
		return Grant{}, fmt.Errorf("grant ownerLogId (key 2): %w", err)
	}
	flags, ok := m.byteSlice(grantKeyFlags)
	if !ok || len(flags) != 8 {
		return Grant{}, errors.New("grant flags (key 3) must be an 8-byte bstr")
	}
	maxHeight, _ := m.uint(grantKeyMaxHeight)
	minGrowth, _ := m.uint(grantKeyMinGrowth)
	grantData, ok := m.byteSlice(grantKeyGrantData)
	if !ok {
		grantData = nil
	}
	return Grant{
		LogID:      logID,
		OwnerLogID: ownerLogID,
		Flags:      flags,
		MaxHeight:  maxHeight,
		MinGrowth:  minGrowth,
		GrantData:  grantData,
	}, nil
}

// decodeCoseSign1 decodes a COSE Sign1 (tagged or untagged) into its protected,
// payload and signature byte strings plus the unprotected int-keyed header map.
func decodeCoseSign1(raw []byte) (coseSign1, genesisIntMap, error) {
	var top interface{}
	if err := cbor.Unmarshal(raw, &top); err != nil {
		return coseSign1{}, nil, fmt.Errorf("decode COSE Sign1: %w", err)
	}
	if tag, ok := top.(cbor.Tag); ok {
		top = tag.Content
	}
	arr, ok := top.([]interface{})
	if !ok || len(arr) != 4 {
		return coseSign1{}, nil, errNotCoseSign1
	}
	protected, ok := asByteSlice(arr[0])
	if !ok {
		return coseSign1{}, nil, errors.New("COSE protected header is not bstr")
	}
	payload, ok := asByteSlice(arr[2])
	if !ok {
		return coseSign1{}, nil, errors.New("COSE payload is not bstr")
	}
	signature, ok := asByteSlice(arr[3])
	if !ok {
		return coseSign1{}, nil, errors.New("COSE signature is not bstr")
	}
	unprotected := decodeCBORIntKeyMap(arr[1])
	if unprotected == nil {
		unprotected = genesisIntMap{}
	}
	return coseSign1{protected: protected, payload: payload, signature: signature}, unprotected, nil
}

func asByteSlice(v interface{}) ([]byte, bool) {
	switch b := v.(type) {
	case []byte:
		return b, true
	case string:
		return []byte(b), true
	case cbor.Tag:
		// cbor-x (canopy) encodes Uint8Array fields as tagged byte strings.
		return asByteSlice(b.Content)
	default:
		return nil, false
	}
}

// logidFromWire decodes a grant log id from its 32-byte wire bstr. The
// UUID is the low 16 bytes of the 32-byte wire form; a wire form whose high
// 16 bytes are not zero is refused with ErrGrantLogIDNotCanonical, not
// truncated to its low half.
func (m genesisIntMap) logidFromWire(label int) (logid.UUID, error) {
	wire, ok := m.padded32(label)
	if !ok {
		return logid.Zero, errors.New("must be a 32-byte bstr")
	}
	if [16]byte(wire[:16]) != [16]byte{} {
		return logid.Zero, ErrGrantLogIDNotCanonical
	}
	return logid.FromPaddedWire32(wire[:]), nil
}

// padded32 returns a bstr of exactly 32 bytes as a wire log id.
func (m genesisIntMap) padded32(label int) ([32]byte, bool) {
	b, ok := m.byteSlice(label)
	if !ok || len(b) != 32 {
		return [32]byte{}, false
	}
	var out [32]byte
	copy(out[:], b)
	return out, true
}
