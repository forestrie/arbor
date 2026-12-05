package publishproof

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"math/big"
	"os"
	"path/filepath"
	"testing"

	"github.com/forestrie/arbor/services/pkgs/logid"
	massifstorage "github.com/forestrie/go-merklelog/massifs/storage"
	"github.com/forestrie/go-univocity/grant"
	"github.com/fxamacker/cbor/v2"
	"github.com/stretchr/testify/require"
)

// Grant transparent-statement wire labels (canopy grant/transparent-statement.ts,
// mirrored by the univocity service grant.go). Redeclared so the tests pin the
// wire contract independently of the implementation.
const (
	tHeaderIdtimestamp    = -65537
	tHeaderForestrieGrant = -65538
	tGrantKeyLogID        = 1
	tGrantKeyOwnerLogID   = 2
	tGrantKeyFlags        = 3
	tGrantKeyMaxHeight    = 4
	tGrantKeyMinGrowth    = 5
	tGrantKeyGrantData    = 6
)

// detCBOR is the core deterministic encoder for grant fields: the package
// default cbor.Marshal leaves map keys unsorted, which a verifier refuses
// (spec section 2.3).
func detCBOR(t *testing.T) cbor.EncMode {
	t.Helper()
	em, err := cbor.CoreDetEncOptions().EncMode()
	require.NoError(t, err)
	return em
}

type storedGrantOpts struct {
	logID       logid.UUID
	ownerLogID  logid.UUID
	flags       []byte
	maxHeight   uint64
	minGrowth   uint64
	grantData   []byte
	idts        []byte
	breakDigest bool
	tag18       bool
}

// encodeStoredGrant builds a stored grant transparent statement: a COSE Sign1
// whose payload is the inner hash of the grant fields embedded at unprotected
// -65538 (protocol ADR-0072 D3), with an idtimestamp in unprotected -65537
// when o.idts is set.
func encodeStoredGrant(t *testing.T, o storedGrantOpts) []byte {
	t.Helper()
	logWire := o.logID.ToPaddedWire32()
	ownerWire := o.ownerLogID.ToPaddedWire32()
	grantV0, err := detCBOR(t).Marshal(map[int64]any{
		tGrantKeyLogID:      logWire[:],
		tGrantKeyOwnerLogID: ownerWire[:],
		tGrantKeyFlags:      o.flags,
		tGrantKeyMaxHeight:  o.maxHeight,
		tGrantKeyMinGrowth:  o.minGrowth,
		tGrantKeyGrantData:  o.grantData,
	})
	require.NoError(t, err)

	digest := grant.InnerHash(logWire[:], o.flags, o.maxHeight, o.minGrowth, ownerWire[:], o.grantData)
	if o.breakDigest {
		digest[0] ^= 0xff
	}
	unprotected := map[int64]any{tHeaderForestrieGrant: grantV0}
	if o.idts != nil {
		unprotected[tHeaderIdtimestamp] = o.idts
	}
	sign1 := []any{[]byte{0xa1, 0x01, 0x26}, unprotected, digest[:], make([]byte, 64)}
	var doc any = sign1
	if o.tag18 {
		doc = cbor.Tag{Number: 18, Content: sign1}
	}
	out, err := cbor.Marshal(doc)
	require.NoError(t, err)
	return out
}

// encodeStoredGrantFromEmbedded wraps a pre-built grant v0 CBOR body
// (embedded) in a COSE Sign1 transparent statement, the way encodeStoredGrant
// does from individual fields. Used to feed the forestrie/protocol grant
// vectors (testdata/grant_vectors*.json) through decodeStoredGrant directly.
func encodeStoredGrantFromEmbedded(t *testing.T, embedded, idts []byte) []byte {
	t.Helper()
	digest := embeddedInnerHash(t, embedded)
	unprotected := map[int64]any{tHeaderForestrieGrant: embedded}
	if idts != nil {
		unprotected[tHeaderIdtimestamp] = idts
	}
	sign1 := []any{[]byte{0xa1, 0x01, 0x26}, unprotected, digest[:], make([]byte, 64)}
	out, err := cbor.Marshal(sign1)
	require.NoError(t, err)
	return out
}

// embeddedInnerHash is the inner hash of the grant fields in embedded, read
// leniently: a body that does not decode, or an absent or mistyped field,
// hashes as empty or zero, so a body the decoder refuses still gets a
// payload to be refused under.
func embeddedInnerHash(t *testing.T, embedded []byte) [32]byte {
	t.Helper()
	var m map[int64]any
	_ = cbor.Unmarshal(embedded, &m)
	b := func(k int64) []byte { v, _ := m[k].([]byte); return v }
	u := func(k int64) uint64 { v, _ := m[k].(uint64); return v }
	return grant.InnerHash(b(tGrantKeyLogID), b(tGrantKeyFlags), u(tGrantKeyMaxHeight),
		u(tGrantKeyMinGrowth), b(tGrantKeyOwnerLogID), b(tGrantKeyGrantData))
}

func grantKeyForTest(r, subject logid.UUID, class string) string {
	return "forests/forest/" + r.String() + "/grants/" + class + "/" + subject.String() + ".cbor"
}

var (
	testFlagsExtendData = []byte{0, 0, 0, 0, 0, 0, 0, 2} // GF_DATA_LOG (low bit 1)
	testIdts            = []byte{0, 0, 0, 0, 0, 0, 0, 7}
)

// A stored data-log grant yields the calldata PublishGrant (flags in the low
// bytes of the uint256 grant, request from the grant class). An idtimestamp
// header, if present, is ignored: the publisher takes the idtimestamp from
// the grant's leaf in the owner log.
func TestReadStoredGrantDataLog(t *testing.T) {
	r := testLogID(t, "10000000-0000-4000-8000-000000000001")
	dataLog := testLogID(t, "20000000-0000-4000-8000-000000000002")
	grantData := make([]byte, 64)
	grantData[0] = 0xab

	store := mapGetter{
		grantKeyForTest(r, dataLog, "data-log"): encodeStoredGrant(t, storedGrantOpts{
			logID: dataLog, ownerLogID: r, flags: testFlagsExtendData,
			maxHeight: 1000, minGrowth: 2, grantData: grantData, idts: testIdts,
			tag18: true,
		}),
	}

	got, err := ReadStoredGrant(t.Context(), store, r, dataLog)
	require.NoError(t, err)

	require.Equal(t, dataLog, got.LogID)
	require.Equal(t, r, got.OwnerLogID)

	wantLog := dataLog.ToPaddedWire32()
	wantOwner := r.ToPaddedWire32()
	require.Equal(t, wantLog, got.Grant.LogId)
	require.Equal(t, wantOwner, got.Grant.OwnerLogId)
	require.Equal(t, big.NewInt(2), got.Grant.Grant)
	require.Equal(t, uint64(1000), got.Grant.MaxHeight)
	require.Equal(t, uint64(2), got.Grant.MinGrowth)
	require.Equal(t, grantData, got.Grant.GrantData)
	// data-log class -> GC_DATA_LOG request (2 << 224).
	require.Equal(t, new(big.Int).Lsh(big.NewInt(2), 224), got.Grant.Request)
}

// When no data-log grant exists the auth-log class is consulted, and the
// request becomes GC_AUTH_LOG.
func TestReadStoredGrantAuthLogFallback(t *testing.T) {
	r := testLogID(t, "10000000-0000-4000-8000-000000000001")

	store := mapGetter{
		grantKeyForTest(r, r, "auth-log"): encodeStoredGrant(t, storedGrantOpts{
			logID: r, ownerLogID: r, flags: []byte{0, 0, 0, 3, 0, 0, 0, 1},
			maxHeight: 0, minGrowth: 0, grantData: make([]byte, 20),
		}),
	}

	got, err := ReadStoredGrant(t.Context(), store, r, r)
	require.NoError(t, err)
	require.Equal(t, new(big.Int).SetBytes([]byte{0, 0, 0, 3, 0, 0, 0, 1}), got.Grant.Grant)
	// auth-log class -> GC_AUTH_LOG request (1 << 224).
	require.Equal(t, new(big.Int).Lsh(big.NewInt(1), 224), got.Grant.Request)
}

func TestReadStoredGrantErrors(t *testing.T) {
	r := testLogID(t, "10000000-0000-4000-8000-000000000001")
	dataLog := testLogID(t, "20000000-0000-4000-8000-000000000002")

	t.Run("absent in both classes", func(t *testing.T) {
		_, err := ReadStoredGrant(t.Context(), mapGetter{}, r, dataLog)
		require.ErrorIs(t, err, massifstorage.ErrDoesNotExist)
	})

	t.Run("payload digest mismatch", func(t *testing.T) {
		store := mapGetter{
			grantKeyForTest(r, dataLog, "data-log"): encodeStoredGrant(t, storedGrantOpts{
				logID: dataLog, ownerLogID: r, flags: testFlagsExtendData,
				grantData: make([]byte, 64), idts: testIdts, breakDigest: true,
			}),
		}
		_, err := ReadStoredGrant(t.Context(), store, r, dataLog)
		require.ErrorContains(t, err, "digest")
	})

	// Before -01 the payload was sha256 of the embedded grant CBOR. A grant
	// signed that way does not carry the inner hash, so it is refused.
	t.Run("payload is sha256 of the grant CBOR (the -00 form)", func(t *testing.T) {
		logWire, ownerWire := dataLog.ToPaddedWire32(), r.ToPaddedWire32()
		embedded, err := detCBOR(t).Marshal(map[int64]any{
			tGrantKeyLogID: logWire[:], tGrantKeyOwnerLogID: ownerWire[:],
			tGrantKeyFlags: testFlagsExtendData, tGrantKeyMaxHeight: uint64(1000),
			tGrantKeyMinGrowth: uint64(0), tGrantKeyGrantData: make([]byte, 64),
		})
		require.NoError(t, err)
		digest := sha256.Sum256(embedded)
		body, err := cbor.Marshal([]any{[]byte{0xa1, 0x01, 0x26},
			map[int64]any{tHeaderForestrieGrant: embedded}, digest[:], make([]byte, 64)})
		require.NoError(t, err)
		store := mapGetter{grantKeyForTest(r, dataLog, "data-log"): body}
		_, err = ReadStoredGrant(t.Context(), store, r, dataLog)
		require.ErrorContains(t, err, "grant payload digest does not match embedded grant")
	})

	t.Run("subject mismatch", func(t *testing.T) {
		other := testLogID(t, "30000000-0000-4000-8000-000000000003")
		store := mapGetter{
			grantKeyForTest(r, dataLog, "data-log"): encodeStoredGrant(t, storedGrantOpts{
				logID: other, ownerLogID: r, flags: testFlagsExtendData,
				grantData: make([]byte, 64), idts: testIdts,
			}),
		}
		_, err := ReadStoredGrant(t.Context(), store, r, dataLog)
		require.ErrorContains(t, err, "subject")
	})
}

type fixtureEntry struct {
	idts        uint64
	contentHash [32]byte
}

// --- protocol grant-vector conformance (FOR-580: retired keys 7/8) ---
//
// grant_vectors.json and grant_vectors_negative.json under testdata/ are
// forestrie/protocol's conformance vectors for the keys 0-6 grant wire
// format (see testdata/SOURCE.grant_vectors for provenance). Their
// expected_cbor_hex / cbor_hex is the go-univocity "response form" (key 0
// idtimestamp present); decodeStoredGrant decodes only the embedded grant
// body (keys 1-6) and ignores an unused key 0, so the same bytes exercise
// both arbor decoders.

type protocolGrantVector struct {
	Description     string `json:"description"`
	LogIDHex        string `json:"log_id_hex"`
	OwnerLogIDHex   string `json:"owner_log_id_hex"`
	GrantFlagsHex   string `json:"grant_flags_hex"`
	MaxHeight       uint64 `json:"max_height"`
	MinGrowth       uint64 `json:"min_growth"`
	GrantDataHex    string `json:"grant_data_hex"`
	ExpectedCBORHex string `json:"expected_cbor_hex"`
}

type protocolGrantNegativeVector struct {
	Description  string `json:"description"`
	CBORHex      string `json:"cbor_hex"`
	MustReject   bool   `json:"must_reject"`
	Reason       string `json:"reason"`
	ObsoleteKeys []int  `json:"obsolete_keys"`
}

func loadProtocolGrantFixture(t *testing.T, name string, v interface{}) {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", name))
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(data, v))
}

func mustHexBytes(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	require.NoError(t, err)
	return b
}

// withoutIdtimestampKey drops key 0 from a grant vector. The vectors carry
// the response format's idtimestamp, which spec section 2.1 keeps out of the
// signed payload, and the strict decoder takes exactly keys 1 to 6.
func withoutIdtimestampKey(t *testing.T, b []byte) []byte {
	t.Helper()
	var m map[uint64]any
	require.NoError(t, cbor.Unmarshal(b, &m))
	delete(m, 0)
	out, err := detCBOR(t).Marshal(m)
	require.NoError(t, err)
	return out
}

// TestDecodeStoredGrant_ProtocolVectors decodes the protocol positive
// vectors (keys 0-6) and checks every field.
func TestDecodeStoredGrant_ProtocolVectors(t *testing.T) {
	var vectors []protocolGrantVector
	loadProtocolGrantFixture(t, "grant_vectors.json", &vectors)
	require.NotEmpty(t, vectors, "fixture has no vectors")

	for _, v := range vectors {
		t.Run(v.Description, func(t *testing.T) {
			stmt := encodeStoredGrantFromEmbedded(t, withoutIdtimestampKey(t, mustHexBytes(t, v.ExpectedCBORHex)), nil)
			got, err := decodeStoredGrant(stmt, requestAuthLog)
			require.NoError(t, err)

			wantLogID := logid.FromPaddedWire32(mustHexBytes(t, v.LogIDHex))
			require.Equal(t, wantLogID, got.LogID)
			wantOwnerLogID := logid.FromPaddedWire32(mustHexBytes(t, v.OwnerLogIDHex))
			require.Equal(t, wantOwnerLogID, got.OwnerLogID)

			wantFlags := new(big.Int).SetBytes(mustHexBytes(t, v.GrantFlagsHex))
			require.Equal(t, wantFlags, got.Grant.Grant)
			require.Equal(t, v.MaxHeight, got.Grant.MaxHeight)
			require.Equal(t, v.MinGrowth, got.Grant.MinGrowth)
			require.Equal(t, mustHexBytes(t, v.GrantDataHex), got.Grant.GrantData)
		})
	}
}

// TestDecodeStoredGrant_StrictFields re-encodes one signed grant the ways
// spec section 2.3 refuses (a tagged field, a text string for a byte string,
// an extra key). Each re-encoding hashes to the same signed payload, so only
// the strict field decoder tells it from the grant the owner signed.
func TestDecodeStoredGrant_StrictFields(t *testing.T) {
	logWire := logid.FromPaddedWire32(append(make([]byte, 16), bytes.Repeat([]byte{7}, 16)...)).ToPaddedWire32()
	flags := []byte{0, 0, 0, 0, 0, 0, 0, 3}
	grantData := bytes.Repeat([]byte{9}, 64)
	digest := grant.InnerHash(logWire[:], flags, 1000, 0, logWire[:], grantData)
	zeroMaxHeight := grant.InnerHash(logWire[:], flags, 0, 0, logWire[:], grantData)
	zeroMinGrowth := digest
	fields := func(edit func(m map[uint64]any)) []byte {
		m := map[uint64]any{
			1: logWire[:], 2: logWire[:], 3: flags,
			4: uint64(1000), 5: uint64(0), 6: grantData,
		}
		edit(m)
		out, err := detCBOR(t).Marshal(m)
		require.NoError(t, err)
		return out
	}
	cases := []struct {
		name string
		edit func(m map[uint64]any)
		ok   bool
		// signed, when set, is the digest the grant is signed over
		signed *[32]byte
		// wantErr, when set, is a substring the refusal must carry
		wantErr string
	}{
		{"the signed encoding", func(m map[uint64]any) {}, true, nil, ""},
		{"key 1 tagged", func(m map[uint64]any) { m[1] = cbor.Tag{Number: 64, Content: logWire[:]} }, false, nil, ""},
		{"key 6 a text string", func(m map[uint64]any) { m[6] = string(grantData) }, false, nil, ""},
		{"extra key 9", func(m map[uint64]any) { m[9] = uint64(1) }, false, nil, ""},
		// A mistyped key 4 or 5 read as 0 would verify against an inner
		// hash computed with 0, so sign over that hash: only the type
		// check can refuse these.
		{"key 4 negative", func(m map[uint64]any) { m[4] = int64(-1) }, false, &zeroMaxHeight, "max-height"},
		{"key 4 a text string", func(m map[uint64]any) { m[4] = "1000" }, false, &zeroMaxHeight, "max-height"},
		{"key 5 negative", func(m map[uint64]any) { m[5] = int64(-1) }, false, &zeroMinGrowth, "min-growth"},
		{"key 5 a text string", func(m map[uint64]any) { m[5] = "0" }, false, &zeroMinGrowth, "min-growth"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			signed := digest
			if c.signed != nil {
				signed = *c.signed
			}
			sign1, err := cbor.Marshal([]any{[]byte{0xa1, 0x01, 0x26},
				map[int64]any{tHeaderForestrieGrant: fields(c.edit)}, signed[:], make([]byte, 64)})
			require.NoError(t, err)
			_, err = decodeStoredGrant(sign1, requestAuthLog)
			if c.ok {
				require.NoError(t, err)
			} else {
				require.Error(t, err)
				require.ErrorContains(t, err, c.wantErr)
			}
		})
	}
}

// TestDecodeStoredGrant_RejectsObsoleteKeys decodes the protocol negative
// vectors and checks every one is rejected; entries whose reason is
// obsolete_key must fail with ErrGrantObsoleteKey.
func TestDecodeStoredGrant_RejectsObsoleteKeys(t *testing.T) {
	var vectors []protocolGrantNegativeVector
	loadProtocolGrantFixture(t, "grant_vectors_negative.json", &vectors)
	require.NotEmpty(t, vectors, "fixture has no vectors")

	for _, v := range vectors {
		t.Run(v.Description, func(t *testing.T) {
			require.True(t, v.MustReject, "vector must_reject flag")
			stmt := encodeStoredGrantFromEmbedded(t, mustHexBytes(t, v.CBORHex), nil)
			_, err := decodeStoredGrant(stmt, requestAuthLog)
			require.Error(t, err)
			if v.Reason == "obsolete_key" {
				require.ErrorIs(t, err, ErrGrantObsoleteKey)
			}
		})
	}
}

// TestDecodeStoredGrant_LogIDHighHalf checks the grant log-id rule of
// protocol ADR-0076: keys 1 and 2 carry the UUID in the low 16 bytes of
// their 32-byte wire form, and a non-zero byte in the high 16 is refused
// (grant_payload_mismatch). Key 1 beginning d2 84 is the case the rule
// exists for: its inner-hash pre-image would begin as a statement's
// data-hash input does.
func TestDecodeStoredGrant_LogIDHighHalf(t *testing.T) {
	uuidWire := func(first byte) []byte {
		w := make([]byte, 32)
		for i := 16; i < 32; i++ {
			w[i] = byte(i)
		}
		w[16] = first
		return w
	}
	withByte := func(w []byte, i int, b byte) []byte {
		out := append([]byte{}, w...)
		out[i] = b
		return out
	}
	d284 := withByte(withByte(uuidWire(0x10), 0, 0xd2), 1, 0x84)
	uuid := uuidWire(0x10)

	cases := []struct {
		name   string
		key1   []byte
		key2   []byte
		refuse bool
	}{
		{"key 1 high byte 01", withByte(uuid, 0, 0x01), uuid, true},
		{"key 2 high byte 01", uuid, withByte(uuid, 0, 0x01), true},
		{"key 1 beginning d2 84", d284, uuid, true},
		{"key 1 byte 15 set", withByte(uuid, 15, 0x01), uuid, true},
		{"key 2 byte 15 set", uuid, withByte(uuid, 15, 0x01), true},
		{"a UUID", uuid, uuid, false},
		{"a UUID beginning ff", uuidWire(0xff), uuidWire(0xff), false},
		{"all zero", make([]byte, 32), make([]byte, 32), false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			embedded, err := detCBOR(t).Marshal(map[int64]any{
				tGrantKeyLogID:      c.key1,
				tGrantKeyOwnerLogID: c.key2,
				tGrantKeyFlags:      testFlagsExtendData,
				tGrantKeyMaxHeight:  uint64(1000),
				tGrantKeyMinGrowth:  uint64(0),
				tGrantKeyGrantData:  make([]byte, 64),
			})
			require.NoError(t, err)
			got, err := decodeStoredGrant(
				encodeStoredGrantFromEmbedded(t, embedded, nil), requestDataLog)
			if c.refuse {
				require.ErrorIs(t, err, ErrGrantLogIDNotCanonical)
				return
			}
			require.NoError(t, err)
			require.Equal(t, c.key1, got.Grant.LogId[:])
			require.Equal(t, c.key2, got.Grant.OwnerLogId[:])
			require.Equal(t, logid.FromPaddedWire32(c.key1), got.LogID)
			require.Equal(t, logid.FromPaddedWire32(c.key2), got.OwnerLogID)
		})
	}
}

// --- protocol -01 grant rows (ADR-0072 D3, ADR-0076) ---
//
// testdata/mmr-profile-01.json is forestrie/protocol's -01 vector file (see
// testdata/SOURCE.mmr-profile-01). Its grant rows are signed by canopy's
// reference generator: each grant's COSE payload is the inner hash of its
// -65538 fields, which is also its entry-digest.

// mmrProfile01GrantRow is one transparent_statements row of the -01 vectors.
type mmrProfile01GrantRow struct {
	Name   string `json:"name"`
	Kind   string `json:"kind"`
	Hex    string `json:"transparent_statement_hex"`
	Expect struct {
		Result      string `json:"result"`
		EntryDigest string `json:"entry_digest_hex"`
		Reason      string `json:"reason"`
	} `json:"expect"`
}

// loadMMRProfile01GrantRows returns the grant rows of the -01 vectors at
// path.
func loadMMRProfile01GrantRows(t *testing.T, path string) []mmrProfile01GrantRow {
	t.Helper()
	data, err := os.ReadFile(path)
	require.NoError(t, err)
	var doc struct {
		Rows []mmrProfile01GrantRow `json:"transparent_statements"`
	}
	require.NoError(t, json.Unmarshal(data, &doc))
	var grants []mmrProfile01GrantRow
	for _, r := range doc.Rows {
		if r.Kind == "grant" {
			grants = append(grants, r)
		}
	}
	require.NotEmpty(t, grants, "no grant rows in %s", path)
	return grants
}

// The verdict decodeStoredGrant gives each -01 grant row. A row the decoder
// does not judge says why, and is skipped so it stays visible.
var mmrProfile01GrantVerdicts = map[string]struct {
	accept bool
	logID  bool   // refused as ErrGrantLogIDNotCanonical
	skip   string // not this decoder's verdict
}{
	"accept/grant-one-receipt":                    {accept: true},
	"accept/grant-owner-signature-high-s":         {accept: true},
	"accept/grant-log-id-uuid-first-byte-ff":      {accept: true},
	"reject/grant-fields-substituted":             {},
	"reject/grant-payload-not-inner-hash":         {},
	"reject/grant-flags-9-bytes":                  {},
	"reject/grant-65538-absent":                   {},
	"reject/grant-65538-not-a-byte-string":        {},
	"reject/grant-65538-array-of-integers":        {},
	"reject/grant-65538-deeply-nested":            {},
	"reject/grant-log-id-high-byte-01":            {logID: true},
	"reject/grant-owner-log-id-high-byte-01":      {logID: true},
	"reject/grant-log-id-last-high-byte-01":       {logID: true},
	"reject/grant-owner-log-id-last-high-byte-01": {logID: true},
	"reject/grant-colliding-with-a-statement":     {logID: true},
	"reject/grant-two-receipts":                   {skip: "receipts at 394 are not read when decoding"},
	"reject/grant-receipt-high-s":                 {skip: "receipts at 394 are not read when decoding"},
	"reject/grant-owner-signature":                {skip: "the owner's signature is not checked when decoding"},
	"reject/grant-owner-log-id-31-bytes":          {},
	"reject/grant-flags-7-bytes":                  {},
	"reject/grant-65538-keys-out-of-order":        {},
}

// TestDecodeStoredGrant_MMRProfile01Vectors decodes the protocol's -01
// grant rows: a grant decodes only when its signed payload is the inner
// hash of its fields, and that hash is the row's entry-digest.
func TestDecodeStoredGrant_MMRProfile01Vectors(t *testing.T) {
	for _, row := range loadMMRProfile01GrantRows(t, filepath.Join("testdata", "mmr-profile-01.json")) {
		t.Run(row.Name, func(t *testing.T) {
			verdict, ok := mmrProfile01GrantVerdicts[row.Name]
			require.True(t, ok, "grant row %q has no verdict here", row.Name)
			if verdict.skip != "" {
				t.Skip(verdict.skip)
			}
			got, err := decodeStoredGrant(mustHexBytes(t, row.Hex), requestAuthLog)
			if !verdict.accept {
				require.Error(t, err)
				if verdict.logID {
					require.ErrorIs(t, err, ErrGrantLogIDNotCanonical)
				}
				return
			}
			require.NoError(t, err)
			content, err := got.ContentHash()
			require.NoError(t, err)
			require.Equal(t, row.Expect.EntryDigest, hex.EncodeToString(content[:]))
		})
	}
}
