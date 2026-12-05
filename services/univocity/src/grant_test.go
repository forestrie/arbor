package univocity

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/forestrie/arbor/services/pkgs/logid"
	"github.com/forestrie/arbor/services/pkgs/publishproof"
	massifstorage "github.com/forestrie/go-merklelog/massifs/storage"
	"github.com/fxamacker/cbor/v2"
)

// --- test crypto/CBOR helpers ---

func mustKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	return k
}

func pubXY(priv *ecdsa.PrivateKey) (x, y [32]byte) {
	priv.PublicKey.X.FillBytes(x[:])
	priv.PublicKey.Y.FillBytes(y[:])
	return x, y
}

func xyConcat(priv *ecdsa.PrivateKey) []byte {
	x, y := pubXY(priv)
	out := make([]byte, 64)
	copy(out[:32], x[:])
	copy(out[32:], y[:])
	return out
}

func protectedES256(t *testing.T) []byte {
	t.Helper()
	b, err := cbor.Marshal(map[int]interface{}{1: -7})
	if err != nil {
		t.Fatalf("encode protected: %v", err)
	}
	return b
}

func protectedKS256(t *testing.T) []byte {
	t.Helper()
	b, err := cbor.Marshal(map[int]interface{}{1: coseAlgKS256})
	if err != nil {
		t.Fatalf("encode protected: %v", err)
	}
	return b
}

func mustKS256Key(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	k, err := crypto.GenerateKey()
	if err != nil {
		t.Fatalf("generate secp256k1 key: %v", err)
	}
	return k
}

func ks256AddressFromKey(t *testing.T, priv *ecdsa.PrivateKey) []byte {
	t.Helper()
	return crypto.PubkeyToAddress(priv.PublicKey).Bytes()
}

func signSign1(t *testing.T, priv *ecdsa.PrivateKey, protected, payload []byte) []byte {
	t.Helper()
	sig := []interface{}{"Signature1", protected, []byte{}, payload}
	sb, err := cbor.Marshal(sig)
	if err != nil {
		t.Fatalf("encode sig structure: %v", err)
	}
	d := sha256.Sum256(sb)
	r, s, err := ecdsa.Sign(rand.Reader, priv, d[:])
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	out := make([]byte, 64)
	r.FillBytes(out[:32])
	s.FillBytes(out[32:])
	return out
}

func signSign1KS256(t *testing.T, priv *ecdsa.PrivateKey, protected, payloadDigest []byte) []byte {
	t.Helper()
	sig := []interface{}{"Signature1", protected, []byte{}, payloadDigest}
	sb, err := cbor.Marshal(sig)
	if err != nil {
		t.Fatalf("encode sig structure: %v", err)
	}
	hash := crypto.Keccak256(sb)
	out, err := crypto.Sign(hash, priv)
	if err != nil {
		t.Fatalf("sign KS256: %v", err)
	}
	return out
}

func buildGrantStatement(t *testing.T, ownerPriv *ecdsa.PrivateKey, g Grant) []byte {
	t.Helper()
	logWire := g.LogID.ToPaddedWire32()
	ownerWire := g.OwnerLogID.ToPaddedWire32()
	inner := map[int]interface{}{
		grantKeyLogID:      logWire[:],
		grantKeyOwnerLogID: ownerWire[:],
		grantKeyFlags:      g.Flags,
		grantKeyMaxHeight:  g.MaxHeight,
		grantKeyMinGrowth:  g.MinGrowth,
		grantKeyGrantData:  g.GrantData,
	}
	embedded, err := canonicalCBOR.Marshal(inner)
	if err != nil {
		t.Fatalf("encode grant: %v", err)
	}
	protected := protectedES256(t)
	digest, err := g.innerHash()
	if err != nil {
		t.Fatalf("grant inner hash: %v", err)
	}
	sig := signSign1(t, ownerPriv, protected, digest[:])
	unprot := map[interface{}]interface{}{
		headerForestrieGrant: embedded,
	}
	cose := []interface{}{protected, unprot, digest[:], sig}
	out, err := cbor.Marshal(cose)
	if err != nil {
		t.Fatalf("encode cose: %v", err)
	}
	return out
}

func buildGrantStatementKS256(t *testing.T, ownerPriv *ecdsa.PrivateKey, g Grant) []byte {
	t.Helper()
	logWire := g.LogID.ToPaddedWire32()
	ownerWire := g.OwnerLogID.ToPaddedWire32()
	inner := map[int]interface{}{
		grantKeyLogID:      logWire[:],
		grantKeyOwnerLogID: ownerWire[:],
		grantKeyFlags:      g.Flags,
		grantKeyMaxHeight:  g.MaxHeight,
		grantKeyMinGrowth:  g.MinGrowth,
		grantKeyGrantData:  g.GrantData,
	}
	embedded, err := canonicalCBOR.Marshal(inner)
	if err != nil {
		t.Fatalf("encode grant: %v", err)
	}
	protected := protectedKS256(t)
	digest, err := g.innerHash()
	if err != nil {
		t.Fatalf("grant inner hash: %v", err)
	}
	sig := signSign1KS256(t, ownerPriv, protected, digest[:])
	unprot := map[interface{}]interface{}{
		headerForestrieGrant: embedded,
	}
	cose := []interface{}{protected, unprot, digest[:], sig}
	out, err := cbor.Marshal(cose)
	if err != nil {
		t.Fatalf("encode cose: %v", err)
	}
	return out
}

func buildGenesisDoc(t *testing.T, r logid.UUID, boot *ecdsa.PrivateKey, chainID uint64, addr common.Address) []byte {
	t.Helper()
	x, y := pubXY(boot)
	m := map[int]interface{}{
		coseKeyKty:          coseKtyEc2,
		coseKeyAlg:          coseAlgES256,
		coseEc2Crv:          coseCrvP256,
		coseEc2X:            x[:],
		coseEc2Y:            y[:],
		labelGenesisVersion: genesisSchemaV1,
		labelBootstrapLogID: func() []byte { w := r.ToPaddedWire32(); return w[:] }(),
		labelUnivocityAddr:  addr.Bytes(),
		labelChainID:        strconv.FormatUint(chainID, 10),
	}
	b, err := cbor.Marshal(m)
	if err != nil {
		t.Fatalf("encode genesis: %v", err)
	}
	return b
}

// --- fake store ---

type fakeStore struct {
	genesis map[string][]byte
	grants  map[string][]byte
	index   map[string]logid.UUID
	// reservations maps subject -> record; versions counts its writes.
	reservations map[string][]byte
	versions     map[string]int
	// listCalls pins the plan-2607-10 contract: resolution never enumerates.
	listCalls int
	// afterGenesisMiss, when set, runs once just after a genesis lookup
	// misses: a write landing while a read is in flight.
	afterGenesisMiss func(r logid.UUID)
}

func newFakeStore() *fakeStore {
	return &fakeStore{
		genesis:      map[string][]byte{},
		grants:       map[string][]byte{},
		index:        map[string]logid.UUID{},
		reservations: map[string][]byte{},
		versions:     map[string]int{},
	}
}

func (s *fakeStore) GetReservation(_ context.Context, subject logid.UUID) ([]byte, string, error) {
	b, ok := s.reservations[subject.String()]
	if !ok {
		return nil, "", errStoreMiss
	}
	return b, strconv.Itoa(s.versions[subject.String()]), nil
}

func (s *fakeStore) PutReservation(_ context.Context, subject logid.UUID, body []byte, version string) error {
	k := subject.String()
	_, exists := s.reservations[k]
	if (version == "" && exists) || (version != "" && (!exists || version != strconv.Itoa(s.versions[k]))) {
		return ErrReservationChanged
	}
	s.reservations[k] = body
	s.versions[k]++
	return nil
}

func (s *fakeStore) DeleteReservation(_ context.Context, subject logid.UUID) error {
	delete(s.reservations, subject.String())
	return nil
}

func (s *fakeStore) ListReservations(_ context.Context) ([]logid.UUID, error) {
	var out []logid.UUID
	for k := range s.reservations {
		id, err := logid.ParseUUIDString(k)
		if err == nil {
			out = append(out, id)
		}
	}
	return out, nil
}

func (s *fakeStore) grantStoreKey(r, subject logid.UUID, class GrantClass) string {
	return r.String() + "/" + grantClassDir(class) + "/" + subject.String()
}

func (s *fakeStore) GetGenesis(_ context.Context, r logid.UUID) ([]byte, error) {
	b, ok := s.genesis[r.String()]
	if !ok {
		if f := s.afterGenesisMiss; f != nil {
			s.afterGenesisMiss = nil
			f(r)
		}
		return nil, errStoreMiss
	}
	return b, nil
}

func (s *fakeStore) PutGenesisIfAbsent(_ context.Context, r logid.UUID, body []byte) (bool, error) {
	k := r.String()
	if _, ok := s.genesis[k]; ok {
		return false, nil
	}
	s.genesis[k] = body
	return true, nil
}

func (s *fakeStore) GetGrant(_ context.Context, r, subject logid.UUID) ([]byte, error) {
	for _, class := range []GrantClass{GrantClassAuthLog, GrantClassDataLog} {
		if b, ok := s.grants[s.grantStoreKey(r, subject, class)]; ok {
			return b, nil
		}
	}
	return nil, errStoreMiss
}

// PutGrantIfAbsent is conditional on its own class's key only, as the S3
// store's If-None-Match put is.
func (s *fakeStore) PutGrantIfAbsent(_ context.Context, r, subject logid.UUID, class GrantClass, body []byte) (bool, error) {
	key := s.grantStoreKey(r, subject, class)
	if _, exists := s.grants[key]; exists {
		return false, nil
	}
	s.grants[key] = body
	return true, nil
}

func (s *fakeStore) IndexGet(_ context.Context, subject logid.UUID) (logid.UUID, bool, error) {
	r, ok := s.index[subject.String()]
	return r, ok, nil
}

func (s *fakeStore) IndexCreate(_ context.Context, subject, r logid.UUID) (bool, logid.UUID, error) {
	if existing, ok := s.index[subject.String()]; ok {
		return false, existing, nil
	}
	s.index[subject.String()] = r
	return true, r, nil
}

func (s *fakeStore) DeleteGenesis(_ context.Context, r logid.UUID) error {
	delete(s.genesis, r.String())
	return nil
}

func (s *fakeStore) DeleteGrant(_ context.Context, r, subject logid.UUID) error {
	for _, class := range []GrantClass{GrantClassAuthLog, GrantClassDataLog} {
		delete(s.grants, s.grantStoreKey(r, subject, class))
	}
	return nil
}

func (s *fakeStore) DeleteIndex(_ context.Context, subject logid.UUID) error {
	delete(s.index, subject.String())
	return nil
}

func (s *fakeStore) ListForests(_ context.Context) ([]logid.UUID, error) {
	s.listCalls++
	out := make([]logid.UUID, 0, len(s.genesis))
	for k := range s.genesis {
		id, err := logid.ParseUUIDString(k)
		if err != nil {
			continue
		}
		out = append(out, id)
	}
	return out, nil
}

// errStoreMiss is the real store sentinel so isStoreMiss (resolve.go)
// classifies fake-store misses exactly like production misses.
var errStoreMiss = massifstorage.ErrDoesNotExist

// --- tests ---

func newChainColdAnchored(boot *ecdsa.PrivateKey) *mockChain {
	return &mockChain{
		bootstrapAlg:   coseAlgES256,
		bootstrapKey:   xyConcat(boot),
		logInitialized: false,
	}
}

func newChainColdAnchoredKS256(boot *ecdsa.PrivateKey) *mockChain {
	return &mockChain{
		bootstrapAlg:   coseAlgKS256,
		bootstrapKey:   crypto.PubkeyToAddress(boot.PublicKey).Bytes(),
		logInitialized: false,
	}
}

func TestVerifyGrantChain_RootAndChild(t *testing.T) {
	logger, _ := NewLogger(0)
	boot := mustKey(t)
	child := mustKey(t)

	R := testLogID(1)
	A := testLogID(2)

	chain := newChainColdAnchored(boot)
	store := newFakeStore()
	api := API{Logger: logger, Pool: &mockPool{chain: chain}, Store: store, Bootstrap: NewBootstrapCache()}
	forest := ForestEntry{R: R, ChainID: 84532, Contract: common.HexToAddress("0x1")}

	rootGrant := Grant{LogID: R, OwnerLogID: R, Flags: authLogFlags(), GrantData: xyConcat(boot)}
	rootTS, err := decodeTransparentStatement(buildGrantStatement(t, boot, rootGrant))
	if err != nil {
		t.Fatalf("decode root: %v", err)
	}
	if err := api.verifyGrantChain(context.Background(), forest, chain, rootTS); err != nil {
		t.Fatalf("root chain invalid: %v", err)
	}

	childGrant := Grant{LogID: A, OwnerLogID: R, Flags: authLogFlags(), GrantData: xyConcat(child)}
	childTS, err := decodeTransparentStatement(buildGrantStatement(t, boot, childGrant))
	if err != nil {
		t.Fatalf("decode child: %v", err)
	}
	if err := api.verifyGrantChain(context.Background(), forest, chain, childTS); err != nil {
		t.Fatalf("child chain invalid: %v", err)
	}

	bad := buildGrantStatement(t, child, childGrant)
	badTS, err := decodeTransparentStatement(bad)
	if err != nil {
		t.Fatalf("decode bad: %v", err)
	}
	if err := api.verifyGrantChain(context.Background(), forest, chain, badTS); err == nil {
		t.Fatal("expected self-signed child grant to be rejected")
	}

	wrongRoot := Grant{LogID: R, OwnerLogID: R, Flags: authLogFlags(), GrantData: xyConcat(child)}
	wrongTS, err := decodeTransparentStatement(buildGrantStatement(t, boot, wrongRoot))
	if err != nil {
		t.Fatalf("decode wrong root: %v", err)
	}
	if err := api.verifyGrantChain(context.Background(), forest, chain, wrongTS); err == nil {
		t.Fatal("expected root grantData mismatch to be rejected")
	}
}

func TestVerifyGrantChain_KS256Root(t *testing.T) {
	logger, _ := NewLogger(0)
	boot := mustKS256Key(t)
	child := mustKey(t)

	R := testLogID(10)
	A := testLogID(11)
	bootAddr := ks256AddressFromKey(t, boot)

	chain := newChainColdAnchoredKS256(boot)
	store := newFakeStore()
	api := API{Logger: logger, Pool: &mockPool{chain: chain}, Store: store, Bootstrap: NewBootstrapCache()}
	forest := ForestEntry{R: R, ChainID: 84532, Contract: common.HexToAddress("0x1")}

	rootGrant := Grant{LogID: R, OwnerLogID: R, Flags: authLogFlags(), GrantData: bootAddr}
	rootTS, err := decodeTransparentStatement(buildGrantStatementKS256(t, boot, rootGrant))
	if err != nil {
		t.Fatalf("decode KS256 root: %v", err)
	}
	if err := api.verifyGrantChain(context.Background(), forest, chain, rootTS); err != nil {
		t.Fatalf("KS256 root chain invalid: %v", err)
	}

	childGrant := Grant{LogID: A, OwnerLogID: R, Flags: authLogFlags(), GrantData: xyConcat(child)}
	childTS, err := decodeTransparentStatement(buildGrantStatementKS256(t, boot, childGrant))
	if err != nil {
		t.Fatalf("decode KS256 child: %v", err)
	}
	if err := api.verifyGrantChain(context.Background(), forest, chain, childTS); err != nil {
		t.Fatalf("KS256 child chain invalid: %v", err)
	}

	bad := buildGrantStatementKS256(t, child, childGrant)
	badTS, err := decodeTransparentStatement(bad)
	if err != nil {
		t.Fatalf("decode bad KS256 child: %v", err)
	}
	if err := api.verifyGrantChain(context.Background(), forest, chain, badTS); err == nil {
		t.Fatal("expected self-signed KS256 child grant to be rejected")
	}
}

func buildGenesisDocKS256(
	t *testing.T,
	r logid.UUID,
	boot *ecdsa.PrivateKey,
	chainID uint64,
	addr common.Address,
) []byte {
	t.Helper()
	bootAddr := ks256AddressFromKey(t, boot)
	m := map[int]interface{}{
		labelGenesisVersion: genesisSchemaV2,
		labelBootstrapAlg:   coseAlgKS256,
		labelBootstrapKey:   bootAddr,
		labelBootstrapLogID: func() []byte { w := r.ToPaddedWire32(); return w[:] }(),
		labelUnivocityAddr:  addr.Bytes(),
		labelChainID:        strconv.FormatUint(chainID, 10),
	}
	b, err := cbor.Marshal(m)
	if err != nil {
		t.Fatalf("encode KS256 genesis: %v", err)
	}
	return b
}

// A genesis document cannot substitute for the contract's bootstrap key: a
// root grant naming the genesis key is refused, and one naming the contract
// key is accepted, even when stored genesis says otherwise.
func TestVerifyGrantChain_RootKeyComesFromContract(t *testing.T) {
	logger, _ := NewLogger(0)
	deployer := mustKS256Key(t)
	user := mustKS256Key(t)

	R := testLogID(12)
	addr := common.HexToAddress("0xabc")

	chain := newChainColdAnchoredKS256(deployer)
	store := newFakeStore()
	store.genesis[R.String()] = buildGenesisDocKS256(t, R, user, 84532, addr)

	api := API{
		Logger:    logger,
		Pool:      &mockPool{chain: chain},
		Store:     store,
		Bootstrap: NewBootstrapCache(),
	}
	forest := ForestEntry{R: R, ChainID: 84532, Contract: addr}

	userAddr := ks256AddressFromKey(t, user)
	genesisRoot := Grant{LogID: R, OwnerLogID: R, Flags: authLogFlags(), GrantData: userAddr}
	genesisTS, err := decodeTransparentStatement(buildGrantStatementKS256(t, user, genesisRoot))
	if err != nil {
		t.Fatalf("decode genesis-key root: %v", err)
	}
	if err := api.verifyGrantChain(context.Background(), forest, chain, genesisTS); err == nil {
		t.Fatal("expected a root grant naming the genesis key to be rejected")
	}

	deployerAddr := ks256AddressFromKey(t, deployer)
	contractRoot := Grant{LogID: R, OwnerLogID: R, Flags: authLogFlags(), GrantData: deployerAddr}
	contractTS, err := decodeTransparentStatement(buildGrantStatementKS256(t, deployer, contractRoot))
	if err != nil {
		t.Fatalf("decode contract-key root: %v", err)
	}
	if err := api.verifyGrantChain(context.Background(), forest, chain, contractTS); err != nil {
		t.Fatalf("contract-key root grant rejected: %v", err)
	}
}

func TestResolveAuthority_ColdChild(t *testing.T) {
	logger, _ := NewLogger(0)
	boot := mustKey(t)
	child := mustKey(t)

	R := testLogID(1)
	A := testLogID(2)
	addr := common.HexToAddress("0xabc")

	chain := newChainColdAnchored(boot)
	store := newFakeStore()
	store.genesis[R.String()] = buildGenesisDoc(t, R, boot, 84532, addr)
	store.index[A.String()] = R
	childGrant := Grant{LogID: A, OwnerLogID: R, Flags: authLogFlags(), GrantData: xyConcat(child)}
	store.grants[store.grantStoreKey(R, A, GrantClassAuthLog)] = buildGrantStatement(t, boot, childGrant)

	api := API{Logger: logger, Pool: &mockPool{chain: chain}, Store: store, Bootstrap: NewBootstrapCache(),
		Massifs: newMemLogs(t).readers(), Leaves: publishproof.NewGrantLeafIndex()}

	res, err := api.resolveAuthority(context.Background(), A, logid.UUID{})
	if err != nil {
		t.Fatalf("resolve authority failed: %v", err)
	}
	if res.LogID != A || res.RootLogID != R || res.Source != "grant" {
		t.Fatalf("unexpected result %+v", res)
	}
	if !bytes.Equal(res.Key, xyConcat(child)) {
		t.Fatal("returned key does not match child grantData")
	}

	unknown := testLogID(99)
	if _, err := api.resolveAuthority(context.Background(), unknown, logid.UUID{}); err == nil {
		t.Fatal("expected unknown log to fail authority resolution")
	}
}

// mockChainEmptyResponse simulates eth_call to an undeployed contract address.
type mockChainEmptyResponse struct{}

func (mockChainEmptyResponse) RootLogId(context.Context) (logid.UUID, error) {
	return logid.Zero, errors.New("empty contract response")
}

func (mockChainEmptyResponse) BootstrapConfig(context.Context) (int64, []byte, error) {
	return 0, nil, errors.New("abi: attempting to unmarshal an empty string while arguments are expected")
}

func (mockChainEmptyResponse) IsLogInitialized(context.Context, logid.UUID) (bool, error) {
	return false, errors.New("abi: attempting to unmarshal an empty string while arguments are expected")
}

func (mockChainEmptyResponse) LogConfig(context.Context, logid.UUID) (LogConfig, error) {
	return LogConfig{}, errors.New("empty contract response")
}

func (mockChainEmptyResponse) LogRootKey(context.Context, logid.UUID) ([32]byte, [32]byte, error) {
	return [32]byte{}, [32]byte{}, errors.New("empty contract response")
}

func (mockChainEmptyResponse) LatestBlock(context.Context) (uint64, error) {
	return 0, errors.New("empty contract response")
}

func (mockChainEmptyResponse) LogRegistrations(context.Context, uint64, uint64) ([]LogRegistration, error) {
	return nil, errors.New("empty contract response")
}

func (mockChainEmptyResponse) LogState(context.Context, logid.UUID) (publishproof.LogState, error) {
	return publishproof.LogState{}, errors.New("empty contract response")
}

func (mockChainEmptyResponse) HasCode(context.Context, common.Address) (bool, error) {
	return false, nil
}

func (mockChainEmptyResponse) IsValidSignature(ctx context.Context, addr common.Address, hash, sig []byte) error {
	_ = ctx
	_ = addr
	_ = hash
	_ = sig
	return errERC1271Failed
}

// No request path writes position metadata onto a stored grant: readers
// find a grant's leaf by scanning its owner's leaf table instead.
func TestPatchGrantIdtimestampRouteRemoved(t *testing.T) {
	logger, _ := NewLogger(0)
	boot := mustKey(t)
	R := testLogID(21)
	store := newFakeStore()
	store.genesis[R.String()] = buildGenesisDoc(t, R, boot, 84532, common.HexToAddress("0xabc"))

	api := API{
		Logger:    logger,
		Pool:      &mockPool{chain: newChainColdAnchored(boot)},
		Store:     store,
		APIToken:  "secret",
		Bootstrap: NewBootstrapCache(),
	}
	mux := http.NewServeMux()
	api.RegisterRoutes(mux)

	// A stored grant the removed handler would have patched.
	rootGrant := Grant{LogID: R, OwnerLogID: R, Flags: authLogFlags(), GrantData: xyConcat(boot)}
	stmt := buildGrantStatement(t, boot, rootGrant)
	store.grants[store.grantStoreKey(R, R, GrantClassAuthLog)] = stmt

	body, _ := cbor.Marshal(map[string][]byte{"idtimestamp": {1, 2, 3, 4, 5, 6, 7, 8}})
	req := httptest.NewRequest(
		http.MethodPatch,
		"/api/forest/"+R.String()+"/grants/"+R.String()+"/idtimestamp",
		bytes.NewReader(body),
	)
	req.Header.Set("Authorization", "Bearer secret")
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusNotFound && rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("PATCH idtimestamp want 404 or 405, got %d", rec.Code)
	}
	if got := store.grants[store.grantStoreKey(R, R, GrantClassAuthLog)]; !bytes.Equal(got, stmt) {
		t.Fatal("stored grant changed")
	}
}

func TestHandlePostGrantAndAuthorize_HTTP(t *testing.T) {
	logger, _ := NewLogger(0)
	boot := mustKey(t)
	child := mustKey(t)

	R := testLogID(1)
	A := testLogID(2)
	addr := common.HexToAddress("0xabc")

	chain := newChainColdAnchored(boot)
	store := newFakeStore()
	store.genesis[R.String()] = buildGenesisDoc(t, R, boot, 84532, addr)

	api := API{
		Logger:    logger,
		Pool:      &mockPool{chain: chain},
		Store:     store,
		APIToken:  "secret",
		Bootstrap: NewBootstrapCache(),
		Massifs:   newMemLogs(t).readers(),
		Leaves:    publishproof.NewGrantLeafIndex(),
	}
	mux := http.NewServeMux()
	api.RegisterRoutes(mux)

	childGrant := Grant{LogID: A, OwnerLogID: R, Flags: authLogFlags(), GrantData: xyConcat(child)}
	stmt := buildGrantStatement(t, boot, childGrant)
	reqBody, _ := cbor.Marshal(postGrantRequest{RootLogID: R[:], Statement: stmt, Intent: intentCommit})

	post := func(body []byte) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/api/grants", bytes.NewReader(body))
		req.Header.Set("Authorization", "Bearer secret")
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		return rec
	}

	if rec := post(reqBody); rec.Code != http.StatusCreated {
		t.Fatalf("first post want 201 got %d: %s", rec.Code, rec.Body.String())
	}
	if rec := post(reqBody); rec.Code != http.StatusOK {
		t.Fatalf("idempotent post want 200 got %d: %s", rec.Code, rec.Body.String())
	}

	noTok := httptest.NewRequest(http.MethodPost, "/api/grants", bytes.NewReader(reqBody))
	noTokRec := httptest.NewRecorder()
	mux.ServeHTTP(noTokRec, noTok)
	if noTokRec.Code != http.StatusUnauthorized {
		t.Fatalf("missing token want 401 got %d", noTokRec.Code)
	}

	R2 := testLogID(9)
	store.genesis[R2.String()] = buildGenesisDoc(t, R2, boot, 84532, addr)
	childGrant2 := Grant{LogID: A, OwnerLogID: R2, Flags: authLogFlags(), GrantData: xyConcat(child)}
	stmt2 := buildGrantStatement(t, boot, childGrant2)
	reqBody2, _ := cbor.Marshal(postGrantRequest{RootLogID: R2[:], Statement: stmt2, Intent: intentCommit})
	if rec := post(reqBody2); rec.Code != http.StatusConflict {
		t.Fatalf("cross-forest reuse want 409 got %d: %s", rec.Code, rec.Body.String())
	}

	authReq := httptest.NewRequest(http.MethodGet, "/api/logs/"+A.String()+"/authority", nil)
	authRec := httptest.NewRecorder()
	mux.ServeHTTP(authRec, authReq)
	if authRec.Code != http.StatusOK {
		t.Fatalf("authority want 200 got %d: %s", authRec.Code, authRec.Body.String())
	}
	var resp authorityResponse
	if err := cbor.Unmarshal(authRec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode authority resp: %v", err)
	}
	if !bytes.Equal(resp.RootLogID, R[:]) || resp.Source != "grant" {
		t.Fatalf("unexpected authority resp %+v", resp)
	}
	if !bytes.Equal(resp.Key, xyConcat(child)) {
		t.Fatal("authority key does not match child grantData")
	}

	// Unknown = 404 with remediation, never 503 (plan-2607-10 D5): unknown
	// and unavailable must not be conflated.
	unknown := testLogID(77)
	unkReq := httptest.NewRequest(http.MethodGet, "/api/logs/"+unknown.String()+"/authority", nil)
	unkRec := httptest.NewRecorder()
	mux.ServeHTTP(unkRec, unkReq)
	if unkRec.Code != http.StatusNotFound {
		t.Fatalf("unknown authority want 404 got %d", unkRec.Code)
	}
}

// --- protocol grant-vector conformance (FOR-580: retired keys 7/8) ---
//
// grant_vectors.json and grant_vectors_negative.json under testdata/ are
// forestrie/protocol's conformance vectors for the keys 0-6 grant wire
// format (see testdata/SOURCE for provenance). Their expected_cbor_hex /
// cbor_hex is the go-univocity "response form" (key 0 idtimestamp present).
// The strict decoder refuses any map that does not hold exactly keys 1-6, so
// the tests strip key 0 first (withoutIdtimestampKey) and the embedded grant
// body (keys 1-6) is what both decoders read.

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
	if err != nil {
		t.Fatalf("read fixture %s: %v", name, err)
	}
	if err := json.Unmarshal(data, v); err != nil {
		t.Fatalf("parse fixture %s: %v", name, err)
	}
}

func mustHexBytes(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("invalid hex %q: %v", s, err)
	}
	return b
}

func leftPadBytes(b []byte, n int) []byte {
	if len(b) >= n {
		return b
	}
	out := make([]byte, n)
	copy(out[n-len(b):], b)
	return out
}

// withoutIdtimestampKey drops key 0 from a grant vector. The vectors carry
// the response format's idtimestamp, which spec section 2.1 keeps out of the
// signed payload, and the strict decoder takes exactly keys 1 to 6.
func withoutIdtimestampKey(t *testing.T, b []byte) []byte {
	t.Helper()
	var m map[uint64]any
	if err := cbor.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	delete(m, 0)
	out, err := canonicalCBOR.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// TestDecodeGrantPayload_ProtocolVectors decodes the protocol positive
// vectors (keys 0-6) and checks every field.
func TestDecodeGrantPayload_ProtocolVectors(t *testing.T) {
	var vectors []protocolGrantVector
	loadProtocolGrantFixture(t, "grant_vectors.json", &vectors)
	if len(vectors) == 0 {
		t.Fatal("fixture has no vectors")
	}
	for _, v := range vectors {
		t.Run(v.Description, func(t *testing.T) {
			g, err := decodeGrantPayload(withoutIdtimestampKey(t, mustHexBytes(t, v.ExpectedCBORHex)))
			if err != nil {
				t.Fatalf("decodeGrantPayload: %v", err)
			}
			wantLogID := logid.FromPaddedWire32(mustHexBytes(t, v.LogIDHex))
			if g.LogID != wantLogID {
				t.Errorf("LogID = %s, want %s", g.LogID, wantLogID)
			}
			wantOwnerLogID := logid.FromPaddedWire32(mustHexBytes(t, v.OwnerLogIDHex))
			if g.OwnerLogID != wantOwnerLogID {
				t.Errorf("OwnerLogID = %s, want %s", g.OwnerLogID, wantOwnerLogID)
			}
			wantFlags := leftPadBytes(mustHexBytes(t, v.GrantFlagsHex), 8)
			if !bytes.Equal(g.Flags, wantFlags) {
				t.Errorf("Flags = %x, want %x", g.Flags, wantFlags)
			}
			if g.MaxHeight != v.MaxHeight {
				t.Errorf("MaxHeight = %d, want %d", g.MaxHeight, v.MaxHeight)
			}
			if g.MinGrowth != v.MinGrowth {
				t.Errorf("MinGrowth = %d, want %d", g.MinGrowth, v.MinGrowth)
			}
			wantGrantData := mustHexBytes(t, v.GrantDataHex)
			if !bytes.Equal(g.GrantData, wantGrantData) {
				t.Errorf("GrantData = %x, want %x", g.GrantData, wantGrantData)
			}
		})
	}
}

// TestDecodeGrantPayload_RejectsObsoleteKeys decodes the protocol negative
// vectors and checks every one is rejected; entries whose reason is
// obsolete_key must fail with ErrGrantObsoleteKey.
func TestDecodeGrantPayload_RejectsObsoleteKeys(t *testing.T) {
	var vectors []protocolGrantNegativeVector
	loadProtocolGrantFixture(t, "grant_vectors_negative.json", &vectors)
	if len(vectors) == 0 {
		t.Fatal("fixture has no vectors")
	}
	for _, v := range vectors {
		t.Run(v.Description, func(t *testing.T) {
			if !v.MustReject {
				t.Fatalf("vector %q: must_reject is not true", v.Description)
			}
			_, err := decodeGrantPayload(mustHexBytes(t, v.CBORHex))
			if err == nil {
				t.Fatal("decodeGrantPayload: want error, got nil")
			}
			if v.Reason == "obsolete_key" && !errors.Is(err, ErrGrantObsoleteKey) {
				t.Errorf("want errors.Is(err, ErrGrantObsoleteKey), got %v", err)
			}
		})
	}
}

// TestDecodeGrantPayload_LogIDHighHalf checks the grant log-id rule of
// protocol ADR-0076: keys 1 and 2 carry the UUID in the low 16 bytes of
// their 32-byte wire form, and a non-zero byte in the high 16 is refused
// (grant_payload_mismatch) rather than dropped. Key 1 beginning d2 84 is
// the case the rule exists for: its inner-hash pre-image would begin as a
// statement's data-hash input does.
func TestDecodeGrantPayload_LogIDHighHalf(t *testing.T) {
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
			payload, err := canonicalCBOR.Marshal(map[int64]any{
				grantKeyLogID:      c.key1,
				grantKeyOwnerLogID: c.key2,
				grantKeyFlags:      make([]byte, 8),
				grantKeyMaxHeight:  uint64(1000),
				grantKeyMinGrowth:  uint64(0),
				grantKeyGrantData:  make([]byte, 64),
			})
			if err != nil {
				t.Fatal(err)
			}
			g, err := decodeGrantPayload(payload)
			if c.refuse {
				if !errors.Is(err, ErrGrantLogIDNotCanonical) {
					t.Fatalf("want errors.Is(err, ErrGrantLogIDNotCanonical), got %v", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("decodeGrantPayload: %v", err)
			}
			if want := logid.FromPaddedWire32(c.key1); g.LogID != want {
				t.Errorf("LogID = %s, want %s", g.LogID, want)
			}
			if want := logid.FromPaddedWire32(c.key2); g.OwnerLogID != want {
				t.Errorf("OwnerLogID = %s, want %s", g.OwnerLogID, want)
			}
		})
	}
}

// --- protocol -01 grant rows (ADR-0072 D3, ADR-0076) ---
//
// The -01 vector file is forestrie/protocol's vectors/fixtures/
// mmr-profile-01.json, shared with publishproof's tests (see
// services/pkgs/publishproof/testdata/SOURCE.mmr-profile-01). Its grant rows
// are signed by canopy's reference generator: each grant's COSE payload is
// the inner hash of its -65538 fields, which is also its entry-digest.

type mmrProfile01GrantRow struct {
	Name   string `json:"name"`
	Kind   string `json:"kind"`
	Hex    string `json:"transparent_statement_hex"`
	Expect struct {
		EntryDigest string `json:"entry_digest_hex"`
	} `json:"expect"`
}

// The verdict decodeTransparentStatement gives each -01 grant row. A row the
// decoder does not judge says why, and is skipped so it stays visible.
var mmrProfile01GrantVerdicts = map[string]struct {
	accept bool
	logID  bool // refused as ErrGrantLogIDNotCanonical
	// decodes, but the owner's signature does not verify
	sigInvalid bool
	skip       string // not this decoder's verdict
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
	"reject/grant-owner-signature":                {sigInvalid: true},
	"reject/grant-owner-log-id-31-bytes":          {},
	"reject/grant-flags-7-bytes":                  {},
	"reject/grant-65538-keys-out-of-order":        {},
}

// TestDecodeTransparentStatement_MMRProfile01Vectors decodes the protocol's
// -01 grant rows: a grant decodes only when its signed payload is the inner
// hash of its fields, and that payload is the row's entry-digest.
func TestDecodeTransparentStatement_MMRProfile01Vectors(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "pkgs", "publishproof", "testdata", "mmr-profile-01.json"))
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Keys struct {
			GrantOwner struct {
				X string `json:"public_x_hex"`
				Y string `json:"public_y_hex"`
			} `json:"grant_owner"`
		} `json:"keys"`
		Rows []mmrProfile01GrantRow `json:"transparent_statements"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	ownerKey := append(mustHexBytes(t, doc.Keys.GrantOwner.X), mustHexBytes(t, doc.Keys.GrantOwner.Y)...)
	n := 0
	for _, row := range doc.Rows {
		if row.Kind != "grant" {
			continue
		}
		n++
		t.Run(row.Name, func(t *testing.T) {
			verdict, ok := mmrProfile01GrantVerdicts[row.Name]
			if !ok {
				t.Fatalf("grant row %q has no verdict here", row.Name)
			}
			if verdict.skip != "" {
				t.Skip(verdict.skip)
			}
			ts, err := decodeTransparentStatement(mustHexBytes(t, row.Hex))
			if verdict.sigInvalid {
				if err != nil {
					t.Fatalf("decodeTransparentStatement: %v", err)
				}
				err = verifyGrantEnvelope(context.Background(), ts.cose, coseAlgES256, ownerKey, nil)
				if !errors.Is(err, ErrGrantSignatureInvalid) {
					t.Fatalf("want errors.Is(err, ErrGrantSignatureInvalid), got %v", err)
				}
				return
			}
			if !verdict.accept {
				if err == nil {
					t.Fatal("decodeTransparentStatement: want error, got nil")
				}
				if verdict.logID && !errors.Is(err, ErrGrantLogIDNotCanonical) {
					t.Fatalf("want errors.Is(err, ErrGrantLogIDNotCanonical), got %v", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("decodeTransparentStatement: %v", err)
			}
			if got := hex.EncodeToString(ts.cose.payload); got != row.Expect.EntryDigest {
				t.Fatalf("payload %s, want the entry-digest %s", got, row.Expect.EntryDigest)
			}
			if err := verifyGrantEnvelope(context.Background(), ts.cose, coseAlgES256, ownerKey, nil); err != nil {
				t.Fatalf("verifyGrantEnvelope: %v", err)
			}
		})
	}
	if n == 0 {
		t.Fatal("no grant rows in the -01 vectors")
	}
}
