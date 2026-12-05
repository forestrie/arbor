package publishproof

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum"
	"github.com/ethereum/go-ethereum/accounts/abi"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/ethclient"
	"github.com/forestrie/arbor/services/pkgs/delegationcert"
	"github.com/forestrie/arbor/services/pkgs/logid"
	"github.com/forestrie/arbor/services/pkgs/s3storage/merklelog"
	"github.com/forestrie/go-merklelog/massifs"
	mlcose "github.com/forestrie/go-merklelog/massifs/cose"
	massifstorage "github.com/forestrie/go-merklelog/massifs/storage"
	"github.com/forestrie/go-merklelog/mmr"
	"github.com/forestrie/go-univocity/grant"
	"github.com/fxamacker/cbor/v2"
	"github.com/stretchr/testify/require"
)

// --- in-memory R2-shaped object client -------------------------------------

type memObjectClient struct {
	objects map[string][]byte
}

func newMemObjectClient() *memObjectClient {
	return &memObjectClient{objects: map[string][]byte{}}
}

func (m *memObjectClient) ListObjects(_ context.Context, prefix, _ string, _ int) (merklelog.ListPage, error) {
	var keys []string
	for k := range m.objects {
		if strings.HasPrefix(k, prefix) {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	page := merklelog.ListPage{}
	for _, k := range keys {
		page.Objects = append(page.Objects, merklelog.ListObject{Key: k, Size: int64(len(m.objects[k]))})
	}
	return page, nil
}

func (m *memObjectClient) GetObject(_ context.Context, key string, opts merklelog.GetOptions) (merklelog.GetResult, error) {
	data, ok := m.objects[key]
	if !ok {
		return merklelog.GetResult{}, fmt.Errorf("%s: %w", key, massifstorage.ErrDoesNotExist)
	}
	start := opts.RangeStart
	if start > int64(len(data)) {
		start = int64(len(data))
	}
	end := int64(len(data))
	if opts.RangeLength > 0 && start+opts.RangeLength < end {
		end = start + opts.RangeLength
	}
	out := make([]byte, end-start)
	copy(out, data[start:end])
	return merklelog.GetResult{Data: out, ETag: fmt.Sprintf("%d", len(data))}, nil
}

func (m *memObjectClient) PutObject(_ context.Context, key string, data []byte, opts merklelog.PutOptions) (merklelog.PutResult, error) {
	if opts.FailIfExists {
		if _, ok := m.objects[key]; ok {
			return merklelog.PutResult{}, fmt.Errorf("%s: %w", key, massifstorage.ErrExistsOC)
		}
	}
	m.objects[key] = append([]byte{}, data...)
	return merklelog.PutResult{ETag: fmt.Sprintf("%d", len(data))}, nil
}

func (m *memObjectClient) DeleteObject(_ context.Context, key string) error {
	delete(m.objects, key)
	return nil
}

// --- fixture log: real massif + checkpoint objects in the R2 layout --------

const fixtureMassifHeight = uint8(8)

type fixtureLog struct {
	t      *testing.T
	client *memObjectClient
	logID  massifstorage.LogID
	store  *merklelog.Store
	mc     massifs.MassifContext
	signer *fixtureSealer
	// sealedSize is the mmr size committed by the last checkpoint written for
	// this log; each seal chains its consistency proof from here (one seal ->
	// one proof).
	sealedSize uint64
	// nextIDTS is the last idtimestamp the fixture issued; addDigests rises
	// from it.
	nextIDTS uint64
	// onchainProof, when set, is embedded in each checkpoint's unprotected
	// header exactly as the production sealer embeds the lease's on-chain
	// delegation material (plan-0003).
	onchainProof *delegationcert.OnchainDelegationProof
}

type fixtureSealer struct {
	coseSigner *mlcose.TestCoseSigner
	key        ecdsa.PrivateKey
}

func newFixtureSealer(t *testing.T) *fixtureSealer {
	p256, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	key := *p256
	return &fixtureSealer{
		coseSigner: mlcose.NewTestCoseSigner(t, key),
		key:        key,
	}
}

func newFixtureLog(t *testing.T, client *memObjectClient, logID []byte, sealer *fixtureSealer) *fixtureLog {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	factory, err := merklelog.NewFactory(client, fixtureMassifHeight, logger)
	require.NoError(t, err)
	store, err := factory.NewStore(massifstorage.LogID(logID))
	require.NoError(t, err)
	require.NoError(t, store.SelectLog(t.Context(), massifstorage.LogID(logID)))
	mc, err := massifs.CreateFirstMassifContext(t.Context(), 0, fixtureMassifHeight)
	require.NoError(t, err)
	return &fixtureLog{t: t, client: client, logID: logID, store: store, mc: mc, signer: sealer}
}

// addDigests appends entries with the given entry-digests, under idtimestamps
// that rise with each call, and returns the resulting mmr size. Each leaf is
// built by go-merklelog from the idtimestamp and digest at the index it lands
// at (draft -01 section 4.3), and the leaf table keeps the idtimestamp.
func (f *fixtureLog) addDigests(digests ...[32]byte) uint64 {
	var size uint64
	var err error
	for _, digest := range digests {
		f.nextIDTS++
		size, err = f.mc.AddEntry(
			massifs.NewTsLeafData(f.nextIDTS), f.nextIDTS, nil, nil, nil, digest[:])
		require.NoError(f.t, err)
	}
	return size
}

// addGrant appends the grant as the authority log holds it: an entry whose
// entry-digest is the grant's inner hash (ADR-0072 D3), sequenced under idts.
// It returns the resulting mmr size, and requires the stored leaf to be the
// grant's LeafCommitment at the node index it landed at, as univocity
// recomputes it.
func (f *fixtureLog) addGrant(g PublishGrant, idts [8]byte) uint64 {
	var flags [8]byte
	g.Grant.FillBytes(flags[:])
	inner := grant.InnerHash(g.LogId[:], flags[:], g.MaxHeight, g.MinGrowth, g.OwnerLogId[:], g.GrantData)
	index := f.mc.RangeCount()
	id := binary.BigEndian.Uint64(idts[:])
	size, err := f.mc.AddEntry(massifs.NewTsLeafData(id), id, nil, nil, nil, inner[:])
	require.NoError(f.t, err)
	want, err := g.LeafCommitment(index, idts)
	require.NoError(f.t, err)
	got, err := f.mc.Get(index)
	require.NoError(f.t, err)
	require.Equal(f.t, want[:], got, "stored grant leaf is its commitment at node %d", index)
	f.nextIDTS = max(f.nextIDTS, id)
	return size
}

// addEntry appends and indexes one entry exactly as the ranger committer
// does: the mmr leaf commits ts-leaf-data 0x01 || idtimestamp, the content
// hash as the entry-digest and the index it lands at, and the v2 index
// records the (idtimestamp, contentHash) pair at the leaf ordinal.
func (f *fixtureLog) addEntry(idts uint64, contentHash [32]byte) uint64 {
	size, err := f.mc.AddIndexedEntry(massifs.NewTsLeafData(idts), contentHash[:])
	require.NoError(f.t, err)
	require.NoError(f.t, f.mc.IndexLeaf(idts, contentHash[:]))
	f.nextIDTS = max(f.nextIDTS, idts)
	return size
}

// commitAndSeal writes the massif object and a format-v3 checkpoint receipt
// for the current mmr size, mirroring the production write path: the
// consistency proof chains from the previously sealed size (one seal -> one
// proof).
func (f *fixtureLog) commitAndSeal() {
	ctx := f.t.Context()
	require.NoError(f.t, massifs.CommitContext(ctx, f.store, &f.mc))

	size := f.mc.RangeCount()
	peaks, err := mmr.PeakHashes(&f.mc, size-1)
	require.NoError(f.t, err)
	proof, err := massifs.BuildConsistencyProof(&f.mc, f.sealedSize, size)
	require.NoError(f.t, err)
	opts := []massifs.CheckpointSignOption{
		massifs.WithPeakReceipts(testPeakReceipts(f.t, f.signer.coseSigner, &f.mc, size, peaks)),
	}
	if f.onchainProof != nil {
		raw, err := cbor.Marshal(f.onchainProof)
		require.NoError(f.t, err)
		opts = append(opts, massifs.WithUnprotectedExtras(
			map[int64]cbor.RawMessage{massifs.SealDelegationProofLabel: raw}))
	}
	data, err := massifs.SignCheckpointReceipt(f.signer.coseSigner, proof, peaks, opts...)
	require.NoError(f.t, err)
	require.NoError(f.t, f.store.Put(ctx, f.mc.Start.MassifIndex, massifstorage.ObjectCheckpoint, data, false))
	f.sealedSize = size
}

// reader returns a fresh store over the same objects, so publisher reads are
// not served from the fixture writer's cache.
func (f *fixtureLog) reader() *merklelog.Store {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	factory, err := merklelog.NewFactory(f.client, fixtureMassifHeight, logger)
	require.NoError(f.t, err)
	store, err := factory.NewStore(f.logID)
	require.NoError(f.t, err)
	require.NoError(f.t, store.SelectLog(f.t.Context(), f.logID))
	return store
}

// --- anvil harness ----------------------------------------------------------

// Anvil's first funded dev account; also used as the KS256 log signer.
const anvilKey0Hex = "ac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80"

func anvilBinary() (string, bool) {
	if p, err := exec.LookPath("anvil"); err == nil {
		return p, true
	}
	p := filepath.Join(os.Getenv("HOME"), ".foundry", "bin", "anvil")
	if _, err := os.Stat(p); err == nil {
		return p, true
	}
	return "", false
}

func startAnvil(t *testing.T) *ethclient.Client {
	bin, ok := anvilBinary()
	if !ok {
		t.Skip("anvil not installed; skipping on-chain tracer bullet")
	}

	lis, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	port := lis.Addr().(*net.TCPAddr).Port
	require.NoError(t, lis.Close())

	cmd := exec.Command(bin, "--port", fmt.Sprintf("%d", port), "--silent")
	require.NoError(t, cmd.Start())
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_, _ = cmd.Process.Wait()
	})

	url := fmt.Sprintf("http://127.0.0.1:%d", port)
	deadline := time.Now().Add(15 * time.Second)
	for {
		client, err := ethclient.Dial(url)
		if err == nil {
			if _, err = client.ChainID(t.Context()); err == nil {
				return client
			}
			client.Close()
		}
		if time.Now().After(deadline) {
			t.Fatalf("anvil did not become ready on %s: %v", url, err)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

type deployManifest struct {
	Contracts map[string]struct {
		CreationBytecode string          `json:"creationBytecode"`
		ABI              json.RawMessage `json:"abi"`
	} `json:"contracts"`
}

type chainHarness struct {
	t        *testing.T
	client   *ethclient.Client
	key      *ecdsa.PrivateKey
	from     common.Address
	chainID  *big.Int
	contract common.Address
	abi      abi.ABI
}

const (
	algKS256 = int64(-65799)
	algES256 = int64(-7)
)

func deployUnivocity(t *testing.T, client *ethclient.Client, signer common.Address) *chainHarness {
	// KS256 bootstrap: the key is the 20-byte signer address.
	return deployUnivocityKey(t, client, algKS256, signer.Bytes())
}

// univocityRelease is the univocity release every anvil harness in this
// package deploys: v0.6.0, the first that verifies MMR profile -01 leaves
// (protocol ADR-0072, FOR-754). The fixtures write -01 leaves, as ranger and
// go-merklelog now do, and no -00 release (v0.5.0 or earlier) verifies them.
// No harness here tests -00 behaviour on purpose, so none keeps a -00
// release.
const univocityRelease = "v0.6.0"

func deployUnivocityKey(t *testing.T, client *ethclient.Client, bootstrapAlg int64, bootstrapKey []byte) *chainHarness {
	return deployUnivocityRelease(t, client, univocityRelease, bootstrapAlg, bootstrapKey)
}

// rootLogID is the instance's -01 root log id (plan-2611-13 decision V47):
// the mnemonic UUID of its address, the address's first 16 bytes, as
// univocity's scripts/es256_common.py mnemonic_uuid_from_address derives
// it. Its 32-byte wire form is those bytes left-padded with zeros, so the
// high half is zero (protocol ADR-0076).
func (h *chainHarness) rootLogID() logid.UUID {
	var id logid.UUID
	copy(id[:], h.contract[:logid.Size])
	return id
}

// deployUnivocityRelease deploys ImutableUnivocity from the release's deploy
// manifest, testdata/deploy-manifest-<release>.json, copied unmodified from
// the forestrie/univocity GitHub release of that tag.
func deployUnivocityRelease(t *testing.T, client *ethclient.Client, release string, bootstrapAlg int64, bootstrapKey []byte) *chainHarness {
	ctx := t.Context()
	raw, err := os.ReadFile(filepath.Join("testdata", "deploy-manifest-"+release+".json"))
	require.NoError(t, err)
	var manifest deployManifest
	require.NoError(t, json.Unmarshal(raw, &manifest))
	entry, ok := manifest.Contracts["ImutableUnivocity"]
	require.True(t, ok, "manifest must carry ImutableUnivocity")

	parsedABI, err := abi.JSON(strings.NewReader(string(entry.ABI)))
	require.NoError(t, err)
	bytecode, err := hex.DecodeString(strings.TrimPrefix(entry.CreationBytecode, "0x"))
	require.NoError(t, err)

	key, err := crypto.HexToECDSA(anvilKey0Hex)
	require.NoError(t, err)
	from := crypto.PubkeyToAddress(key.PublicKey)
	chainID, err := client.ChainID(ctx)
	require.NoError(t, err)

	// constructor(int64 bootstrapAlg, bytes bootstrapKey)
	args, err := parsedABI.Pack("", bootstrapAlg, bootstrapKey)
	require.NoError(t, err)

	h := &chainHarness{t: t, client: client, key: key, from: from, chainID: chainID, abi: parsedABI}
	nonce := h.nonce()
	tx := types.NewContractCreation(nonce, big.NewInt(0), 8_000_000, h.gasPrice(), append(bytecode, args...))
	h.sendAndRequireSuccess(tx, "deploy ImutableUnivocity")
	h.contract = crypto.CreateAddress(from, nonce)
	return h
}

func (h *chainHarness) nonce() uint64 {
	nonce, err := h.client.PendingNonceAt(h.t.Context(), h.from)
	require.NoError(h.t, err)
	return nonce
}

func (h *chainHarness) gasPrice() *big.Int {
	price, err := h.client.SuggestGasPrice(h.t.Context())
	require.NoError(h.t, err)
	return price
}

func (h *chainHarness) sendAndRequireSuccess(tx *types.Transaction, what string) *types.Receipt {
	ctx := h.t.Context()
	signed, err := types.SignTx(tx, types.LatestSignerForChainID(h.chainID), h.key)
	require.NoError(h.t, err)
	require.NoError(h.t, h.client.SendTransaction(ctx, signed))

	deadline := time.Now().Add(15 * time.Second)
	for {
		receipt, err := h.client.TransactionReceipt(ctx, signed.Hash())
		if err == nil {
			if receipt.Status != types.ReceiptStatusSuccessful {
				h.t.Fatalf("%s reverted: %s", what, h.revertReason(signed, receipt.BlockNumber))
			}
			return receipt
		}
		if time.Now().After(deadline) {
			h.t.Fatalf("%s: transaction not mined: %v", what, err)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func (h *chainHarness) revertReason(tx *types.Transaction, block *big.Int) string {
	msg := ethereum.CallMsg{From: h.from, To: tx.To(), Data: tx.Data(), Gas: tx.Gas()}
	_, err := h.client.CallContract(h.t.Context(), msg, block)
	if err == nil {
		return "no revert reason recovered"
	}
	return err.Error()
}

// publishCheckpoint submits the calldata and asserts CheckpointPublished,
// returning the receipt so callers can bound gas consumption.
func (h *chainHarness) publishCheckpoint(calldata []byte, what string) *types.Receipt {
	tx := types.NewTransaction(h.nonce(), h.contract, big.NewInt(0), 4_000_000, h.gasPrice(), calldata)
	receipt := h.sendAndRequireSuccess(tx, what)

	topic := h.abi.Events["CheckpointPublished"].ID
	for _, lg := range receipt.Logs {
		if len(lg.Topics) > 0 && lg.Topics[0] == topic {
			return receipt
		}
	}
	h.t.Fatalf("%s: CheckpointPublished not emitted", what)
	return nil
}

// signReceiptKS256 signs the contract's Sig_structure over the raw-concat
// detached payload (format v3) for the final accumulator, as the log signer.
func signReceiptKS256(t *testing.T, key *ecdsa.PrivateKey, protected []byte, finalAccumulator [][32]byte) []byte {
	digest := crypto.Keccak256(SigStructure(protected, DetachedPayload(finalAccumulator)))
	sig, err := crypto.Sign(digest, key)
	require.NoError(t, err)
	sig[64] += 27
	return sig
}

// receiptHeaderKS256 is a KS256 checkpoint receipt's protected header as the
// -01 contract reads it: alg, vds 3 (the MMR profile, protocol ADR-0072 D7)
// and the signed tree-size-2 (ADR-0066), its labels in bytewise order.
func receiptHeaderKS256(t *testing.T, size2 uint64) []byte {
	t.Helper()
	em, err := cbor.CoreDetEncOptions().EncMode()
	require.NoError(t, err)
	raw, err := em.Marshal(map[int64]any{
		1:                                algKS256,
		395:                              massifs.VDSMMRProfile,
		massifs.CheckpointLabelTreeSize2: size2,
	})
	require.NoError(t, err)
	return raw
}

// ks256Receipt is the consistency receipt the KS256 log signer signs
// directly, with no delegation, over sealed's accumulator.
func ks256Receipt(
	t *testing.T, key *ecdsa.PrivateKey, sealed SealedState, proof ConsistencyProof,
) ConsistencyReceipt {
	t.Helper()
	header := receiptHeaderKS256(t, sealed.MMRSize)
	return ConsistencyReceipt{
		ProtectedHeader:   header,
		Signature:         signReceiptKS256(t, key, header, sealed.Accumulator),
		ConsistencyProofs: []ConsistencyProof{proof},
		DelegationProof:   emptyDelegation(),
	}
}

// --- the tracer bullet -------------------------------------------------------

const (
	gfCreate  = uint64(1) << 32
	gfExtend  = uint64(1) << 33
	gfAuthLog = uint64(1)
	gfDataLog = uint64(2)
	// GF_REQUIRES_USER_VERIFICATION: alg-flag band (ADR-0008), consumed only
	// by ALG_ES256_WEBAUTHN delegations.
	gfRequiresUV = uint64(1) << 40
)

var (
	gcAuthLog = new(big.Int).Lsh(big.NewInt(1), 224)
	gcDataLog = new(big.Int).Lsh(big.NewInt(2), 224)
)

// protectedKS256 is the protected header {1: -65799} of a KS256 on-chain
// delegation proof (delegationVerifier.sol).
var protectedKS256 = []byte{0xa1, 0x01, 0x3a, 0x00, 0x01, 0x01, 0x06}

func idTimestamp(n uint64) [8]byte {
	var out [8]byte
	for i := 7; i >= 0 && n > 0; i-- {
		out[i] = byte(n)
		n >>= 8
	}
	return out
}

func emptyDelegation() DelegationProof {
	return DelegationProof{ProtectedHeader: []byte{}, DelegationKey: []byte{}, Signature: []byte{}, AlgData: [][]byte{}}
}

// TestTracerBulletPublishFromR2Fixtures is the FOR-315 vertical slice: R2
// object fixtures written with the production massif and checkpoint formats
// are read back by publishproof, turned into publishCheckpoint calldata, and
// published against the release-pinned contract on anvil. The on-chain
// logState must advance to each sealed size (extend and first child-log
// checkpoint; root bootstrap is exercised as deploy-time setup).
func TestTracerBulletPublishFromR2Fixtures(t *testing.T) {
	ctx := t.Context()
	client := startAnvil(t)

	signerKey, err := crypto.HexToECDSA(anvilKey0Hex)
	require.NoError(t, err)
	signerAddr := crypto.PubkeyToAddress(signerKey.PublicKey)

	harness := deployUnivocity(t, client, signerAddr)

	rootUUID := harness.rootLogID()
	rootLogID := rootUUID[:]
	targetLogID := mustHex(t, "101112131415161718191a1b1c1d1e1f")
	rootLogId32 := bytes32FromLow(t, hex.EncodeToString(rootLogID))
	targetLogId32 := bytes32FromLow(t, hex.EncodeToString(targetLogID))

	g0 := PublishGrant{
		LogId:      rootLogId32,
		Grant:      new(big.Int).SetUint64(gfCreate | gfExtend | gfAuthLog),
		Request:    gcAuthLog,
		MaxHeight:  1000,
		MinGrowth:  0,
		OwnerLogId: [32]byte{},
		GrantData:  signerAddr.Bytes(),
	}
	idt0 := idTimestamp(1)

	gTarget := PublishGrant{
		LogId:      targetLogId32,
		Grant:      new(big.Int).SetUint64(gfCreate | gfExtend | gfDataLog),
		Request:    gcDataLog,
		MaxHeight:  1000,
		MinGrowth:  0,
		OwnerLogId: rootLogId32,
		GrantData:  signerAddr.Bytes(),
	}
	idt1 := idTimestamp(2)

	sealer := newFixtureSealer(t)
	objects := newMemObjectClient()

	// Authority log: the root grant, sealed, then extended with the target
	// grant and sealed again.
	authority := newFixtureLog(t, objects, rootLogID, sealer)
	require.Equal(t, uint64(1), authority.addGrant(g0, idt0))
	authority.commitAndSeal()

	// Bootstrap the root log on-chain (deploy-time setup per plan D3).
	proof, sealed, err := BuildCheckpointProof(ctx, authority.reader(), 0, 0)
	require.NoError(t, err)
	require.Equal(t, uint64(1), sealed.MMRSize)
	calldata, err := EncodePublishCheckpoint(
		ks256Receipt(t, signerKey, sealed, proof),
		InclusionProof{Index: 0, Path: [][32]byte{}},
		idt0,
		g0,
	)
	require.NoError(t, err)
	harness.publishCheckpoint(calldata, "bootstrap root log")

	state, err := ReadLogState(ctx, client, harness.contract, rootLogId32)
	require.NoError(t, err)
	require.Equal(t, uint64(1), state.Size)

	// Extend the authority log with the target grant leaf.
	authoritySize := authority.addGrant(gTarget, idt1)
	require.Equal(t, uint64(3), authoritySize)
	authority.commitAndSeal()

	proof, sealed, err = BuildCheckpointProof(ctx, authority.reader(), 1, 0)
	require.NoError(t, err)
	require.Equal(t, uint64(3), sealed.MMRSize)
	calldata, err = EncodePublishCheckpoint(
		ks256Receipt(t, signerKey, sealed, proof),
		InclusionProof{Index: 0, Path: [][32]byte{}},
		idt0,
		g0,
	)
	require.NoError(t, err)
	harness.publishCheckpoint(calldata, "extend authority with target grant")

	state, err = ReadLogState(ctx, client, harness.contract, rootLogId32)
	require.NoError(t, err)
	require.Equal(t, uint64(3), state.Size)

	// Grant inclusion proof for the target grant in the authority log.
	authorityMC, err := massifs.GetMassifContext(ctx, authority.reader(), 0)
	require.NoError(t, err)
	grantInclusion, err := BuildInclusionProof(&authorityMC, authoritySize, 1)
	require.NoError(t, err)

	// Target log: three data entries, sealed — the first child-log checkpoint.
	target := newFixtureLog(t, objects, targetLogID, sealer)
	var dataLeaves []([32]byte)
	for i := range 5 {
		leaf := bytes32FromLow(t, fmt.Sprintf("%02x", 0xd0+i))
		dataLeaves = append(dataLeaves, leaf)
	}
	firstSize := target.addDigests(dataLeaves[:3]...)
	require.Equal(t, uint64(4), firstSize)
	target.commitAndSeal()

	proof, sealed, err = BuildCheckpointProof(ctx, target.reader(), 0, 0)
	require.NoError(t, err)
	require.Equal(t, firstSize, sealed.MMRSize)
	calldata, err = EncodePublishCheckpoint(
		ks256Receipt(t, signerKey, sealed, proof),
		grantInclusion,
		idt1,
		gTarget,
	)
	require.NoError(t, err)
	harness.publishCheckpoint(calldata, "first target checkpoint")

	state, err = ReadLogState(ctx, client, harness.contract, targetLogId32)
	require.NoError(t, err)
	require.Equal(t, firstSize, state.Size)
	require.Equal(t, sealed.Accumulator, state.Accumulator)

	// Extend the target log: two more entries, sealed, published.
	extendSize := target.addDigests(dataLeaves[3:]...)
	require.Greater(t, extendSize, firstSize)
	target.commitAndSeal()

	proof, sealed, err = BuildCheckpointProof(ctx, target.reader(), firstSize, 0)
	require.NoError(t, err)
	require.Equal(t, extendSize, sealed.MMRSize)
	calldata, err = EncodePublishCheckpoint(
		ks256Receipt(t, signerKey, sealed, proof),
		grantInclusion,
		idt1,
		gTarget,
	)
	require.NoError(t, err)
	harness.publishCheckpoint(calldata, "extend target checkpoint")

	state, err = ReadLogState(ctx, client, harness.contract, targetLogId32)
	require.NoError(t, err)
	require.Equal(t, extendSize, state.Size)
	require.Equal(t, sealed.Accumulator, state.Accumulator)
}

// signDelegationKS256 produces the univocity on-chain delegation proof for a
// delegated ES256 checkpoint signing key: the KS256 root signs the contract's
// delegation Sig_structure binding (domain, logId, mmrStart, mmrEnd,
// delegatedKey), per delegationVerifier.sol. In production the delegation
// issuer (custodian/root-key holder) produces this; here the anvil dev key
// stands in for the root.
func signDelegationKS256(
	t *testing.T, rootKey *ecdsa.PrivateKey, logID [32]byte,
	mmrStart, mmrEnd uint64, delegated *ecdsa.PublicKey,
) *delegationcert.OnchainDelegationProof {
	x := make([]byte, 32)
	y := make([]byte, 32)
	delegated.X.FillBytes(x)
	delegated.Y.FillBytes(y)

	payload := []byte("forestrie.univocity.delegation.v1")
	payload = append(payload, logID[:]...)
	payload = binary.BigEndian.AppendUint64(payload, mmrStart)
	payload = binary.BigEndian.AppendUint64(payload, mmrEnd)
	payload = append(payload, x...)
	payload = append(payload, y...)

	digest := crypto.Keccak256(SigStructure(protectedKS256, payload))
	sig, err := crypto.Sign(digest, rootKey)
	require.NoError(t, err)
	sig[64] += 27

	return &delegationcert.OnchainDelegationProof{
		ProtectedHeader: protectedKS256,
		DelegationKey:   append(x, y...),
		MMRStart:        mmrStart,
		MMREnd:          mmrEnd,
		Signature:       sig,
	}
}

// TestDelegatedPublishFromSealedCheckpoint is the FOR-316 Cutover C e2e: the
// sealer's format-v3 checkpoint object is itself the publishable artifact.
// The target log is sealed by a delegated ES256 key with the on-chain
// delegation proof embedded in the checkpoint's unprotected header; the
// publisher decodes the stored object into calldata - receipt signature,
// consistency proof chain and delegation proof all from the seal - and the
// release-pinned contract accepts it on the delegated path.
func TestDelegatedPublishFromSealedCheckpoint(t *testing.T) {
	ctx := t.Context()
	client := startAnvil(t)

	signerKey, err := crypto.HexToECDSA(anvilKey0Hex)
	require.NoError(t, err)
	signerAddr := crypto.PubkeyToAddress(signerKey.PublicKey)

	harness := deployUnivocity(t, client, signerAddr)

	rootUUID := harness.rootLogID()
	rootLogID := rootUUID[:]
	targetLogID := mustHex(t, "303132333435363738393a3b3c3d3e3f")
	rootLogId32 := bytes32FromLow(t, hex.EncodeToString(rootLogID))
	targetLogId32 := bytes32FromLow(t, hex.EncodeToString(targetLogID))

	g0 := PublishGrant{
		LogId:      rootLogId32,
		Grant:      new(big.Int).SetUint64(gfCreate | gfExtend | gfAuthLog),
		Request:    gcAuthLog,
		MaxHeight:  1000,
		MinGrowth:  0,
		OwnerLogId: [32]byte{},
		GrantData:  signerAddr.Bytes(),
	}
	idt0 := idTimestamp(1)

	gTarget := PublishGrant{
		LogId:      targetLogId32,
		Grant:      new(big.Int).SetUint64(gfCreate | gfExtend | gfDataLog),
		Request:    gcDataLog,
		MaxHeight:  1000,
		MinGrowth:  0,
		OwnerLogId: rootLogId32,
		GrantData:  signerAddr.Bytes(),
	}
	idt1 := idTimestamp(2)

	sealer := newFixtureSealer(t)
	objects := newMemObjectClient()

	// Authority log: root grant + target grant, published KS256-direct (the
	// root signs those receipts; delegation is exercised on the target log).
	authority := newFixtureLog(t, objects, rootLogID, sealer)
	authority.addGrant(g0, idt0)
	authority.commitAndSeal()

	proof, sealed, err := BuildCheckpointProof(ctx, authority.reader(), 0, 0)
	require.NoError(t, err)
	calldata, err := EncodePublishCheckpoint(
		ks256Receipt(t, signerKey, sealed, proof),
		InclusionProof{Index: 0, Path: [][32]byte{}},
		idt0,
		g0,
	)
	require.NoError(t, err)
	harness.publishCheckpoint(calldata, "bootstrap root log")

	authoritySize := authority.addGrant(gTarget, idt1)
	authority.commitAndSeal()

	proof, sealed, err = BuildCheckpointProof(ctx, authority.reader(), 1, 0)
	require.NoError(t, err)
	calldata, err = EncodePublishCheckpoint(
		ks256Receipt(t, signerKey, sealed, proof),
		InclusionProof{Index: 0, Path: [][32]byte{}},
		idt0,
		g0,
	)
	require.NoError(t, err)
	harness.publishCheckpoint(calldata, "extend authority with target grant")

	authorityMC, err := massifs.GetMassifContext(ctx, authority.reader(), 0)
	require.NoError(t, err)
	grantInclusion, err := BuildInclusionProof(&authorityMC, authoritySize, 1)
	require.NoError(t, err)

	// Target log: sealed by the delegated ES256 key; the KS256 root signs the
	// on-chain delegation binding that key for the log's full range.
	target := newFixtureLog(t, objects, targetLogID, sealer)
	target.onchainProof = signDelegationKS256(
		t, signerKey, targetLogId32, 0, uint64(1)<<40, &sealer.key.PublicKey)

	var dataLeaves [][32]byte
	for i := range 5 {
		dataLeaves = append(dataLeaves, bytes32FromLow(t, fmt.Sprintf("%02x", 0xe0+i)))
	}

	publishSealedCheckpoint := func(what string) SealedState {
		cp, err := massifs.GetCheckpoint(ctx, target.reader(), 0)
		require.NoError(t, err)
		receipt, err := DecodeCheckpointReceipt(cp.Raw)
		require.NoError(t, err)
		require.NotEmpty(t, receipt.DelegationProof.Signature,
			"the sealed checkpoint must carry the delegation proof")
		calldata, err := EncodePublishCheckpoint(receipt, grantInclusion, idt1, gTarget)
		require.NoError(t, err)
		harness.publishCheckpoint(calldata, what)

		state, err := ReadSealedState(ctx, target.reader(), 0)
		require.NoError(t, err)
		return state
	}

	firstSize := target.addDigests(dataLeaves[:3]...)
	target.commitAndSeal()
	sealedState := publishSealedCheckpoint("delegated first target checkpoint")
	require.Equal(t, firstSize, sealedState.MMRSize)

	state, err := ReadLogState(ctx, client, harness.contract, targetLogId32)
	require.NoError(t, err)
	require.Equal(t, firstSize, state.Size)
	require.Equal(t, sealedState.Accumulator, state.Accumulator)

	// Extend and publish the next seal: the checkpoint's own proof chains
	// from the previous sealed size, matching the on-chain state.
	extendSize := target.addDigests(dataLeaves[3:]...)
	target.commitAndSeal()
	sealedState = publishSealedCheckpoint("delegated extend target checkpoint")
	require.Equal(t, extendSize, sealedState.MMRSize)

	state, err = ReadLogState(ctx, client, harness.contract, targetLogId32)
	require.NoError(t, err)
	require.Equal(t, extendSize, state.Size)
	require.Equal(t, sealedState.Accumulator, state.Accumulator)
}

// TestES256RootDelegatedPublishFromSealedCheckpoints exercises the full
// ES256-root delegated flow with no fabricated signatures anywhere: every
// published artifact is a sealed checkpoint object. The ES256 root seals the
// authority log directly (grantData = 64-byte x||y root key) and signs the
// on-chain delegation - built with the delegationcert material the custodian
// issuer produces - authorizing a delegated ES256 key that seals the target
// log. This proves the custodian's OnchainDelegationProof bytes verify
// on-chain (delegationVerifier.sol ES256 path, P256 sha256).
func TestES256RootDelegatedPublishFromSealedCheckpoints(t *testing.T) {
	ctx := t.Context()
	client := startAnvil(t)

	// The ES256 root: bootstrap identity, authority log sealer, and
	// delegation signer. A separate delegate key seals the target log.
	root := newFixtureSealer(t)
	delegate := newFixtureSealer(t)

	rootPub := make([]byte, 64)
	root.key.PublicKey.X.FillBytes(rootPub[:32])
	root.key.PublicKey.Y.FillBytes(rootPub[32:])

	harness := deployUnivocityKey(t, client, algES256, rootPub)

	rootUUID := harness.rootLogID()
	rootLogID := rootUUID[:]
	targetLogID := mustHex(t, "505152535455565758595a5b5c5d5e5f")
	rootLogId32 := bytes32FromLow(t, hex.EncodeToString(rootLogID))
	targetLogId32 := bytes32FromLow(t, hex.EncodeToString(targetLogID))

	g0 := PublishGrant{
		LogId:      rootLogId32,
		Grant:      new(big.Int).SetUint64(gfCreate | gfExtend | gfAuthLog),
		Request:    gcAuthLog,
		MaxHeight:  1000,
		MinGrowth:  0,
		OwnerLogId: [32]byte{},
		GrantData:  rootPub,
	}
	idt0 := idTimestamp(1)

	gTarget := PublishGrant{
		LogId:      targetLogId32,
		Grant:      new(big.Int).SetUint64(gfCreate | gfExtend | gfDataLog),
		Request:    gcDataLog,
		MaxHeight:  1000,
		MinGrowth:  0,
		OwnerLogId: rootLogId32,
		GrantData:  rootPub,
	}
	idt1 := idTimestamp(2)

	objects := newMemObjectClient()

	publishSealed := func(f *fixtureLog, inclusion InclusionProof, idt [8]byte, grant PublishGrant, what string) SealedState {
		cp, err := massifs.GetCheckpoint(ctx, f.reader(), 0)
		require.NoError(t, err)
		receipt, err := DecodeCheckpointReceipt(cp.Raw)
		require.NoError(t, err)
		calldata, err := EncodePublishCheckpoint(receipt, inclusion, idt, grant)
		require.NoError(t, err)
		harness.publishCheckpoint(calldata, what)

		state, err := ReadSealedState(ctx, f.reader(), 0)
		require.NoError(t, err)
		return state
	}
	noInclusion := InclusionProof{Index: 0, Path: [][32]byte{}}

	// Authority log: root-signed seals published directly (no delegation).
	authority := newFixtureLog(t, objects, rootLogID, root)
	authority.addGrant(g0, idt0)
	authority.commitAndSeal()
	publishSealed(authority, noInclusion, idt0, g0, "bootstrap root log (ES256 direct)")

	authoritySize := authority.addGrant(gTarget, idt1)
	authority.commitAndSeal()
	publishSealed(authority, noInclusion, idt0, g0, "extend authority with target grant")

	authorityMC, err := massifs.GetMassifContext(ctx, authority.reader(), 0)
	require.NoError(t, err)
	grantInclusion, err := BuildInclusionProof(&authorityMC, authoritySize, 1)
	require.NoError(t, err)

	// The on-chain delegation proof, exactly as the custodian issuer builds
	// it: delegationcert to-be-signed material, root SHA-256 ECDSA signature,
	// low-s assembly.
	dx := make([]byte, 32)
	dy := make([]byte, 32)
	delegate.key.PublicKey.X.FillBytes(dx)
	delegate.key.PublicKey.Y.FillBytes(dy)
	delegatedKey, err := delegationcert.NewDelegatedCoseKey(delegationcert.Secp256r1, dx, dy)
	require.NoError(t, err)
	tbs, err := delegationcert.BuildOnchainDelegationToBeSigned(
		hex.EncodeToString(targetLogID), 0, uint64(1)<<40, delegatedKey)
	require.NoError(t, err)
	digest := sha256.Sum256(tbs.SigStructure)
	sr, ss, err := ecdsa.Sign(rand.Reader, &root.key, digest[:])
	require.NoError(t, err)
	rawSig := make([]byte, 64)
	sr.FillBytes(rawSig[:32])
	ss.FillBytes(rawSig[32:])
	onchain, err := delegationcert.AssembleOnchainDelegationProof(tbs, 0, uint64(1)<<40, rawSig)
	require.NoError(t, err)

	// Target log: sealed by the delegate, delegation proof in every seal.
	target := newFixtureLog(t, objects, targetLogID, delegate)
	target.onchainProof = onchain

	var dataLeaves [][32]byte
	for i := range 5 {
		dataLeaves = append(dataLeaves, bytes32FromLow(t, fmt.Sprintf("%02x", 0xf0+i)))
	}

	firstSize := target.addDigests(dataLeaves[:3]...)
	target.commitAndSeal()
	sealedState := publishSealed(target, grantInclusion, idt1, gTarget, "delegated first target checkpoint (ES256 root)")
	require.Equal(t, firstSize, sealedState.MMRSize)

	state, err := ReadLogState(ctx, client, harness.contract, targetLogId32)
	require.NoError(t, err)
	require.Equal(t, firstSize, state.Size)
	require.Equal(t, sealedState.Accumulator, state.Accumulator)

	extendSize := target.addDigests(dataLeaves[3:]...)
	target.commitAndSeal()
	sealedState = publishSealed(target, grantInclusion, idt1, gTarget, "delegated extend target checkpoint (ES256 root)")
	require.Equal(t, extendSize, sealedState.MMRSize)

	state, err = ReadLogState(ctx, client, harness.contract, targetLogId32)
	require.NoError(t, err)
	require.Equal(t, extendSize, state.Size)
	require.Equal(t, sealedState.Accumulator, state.Accumulator)
}

// protectedES256WebAuthn is the canonical CBOR protected header {1: -65800}
// (ALG_ES256_WEBAUTHN, ADR-0063): a P-256 root whose signature arrives as a
// WebAuthn assertion.
var protectedES256WebAuthn = []byte{0xa1, 0x01, 0x3a, 0x00, 0x01, 0x01, 0x07}

// syntheticWebauthnDelegationProof produces the on-chain delegation proof for
// a passkey root, forge-style: the authenticator signs
// authenticatorData || sha256(clientDataJSON), and the delegation payload is
// bound via clientDataJSON.challenge = base64url(sha256(Sig_structure)) —
// exactly what verifyDelegationProofES256WebAuthn rebuilds and checks. The
// assertion parts travel as the 3-element algData
// [authenticatorData, clientDataJSON, challengeIndex||typeIndex].
func syntheticWebauthnDelegationProof(
	t *testing.T, rootKey *ecdsa.PrivateKey, logID [32]byte,
	mmrStart, mmrEnd uint64, delegated *ecdsa.PublicKey,
) *delegationcert.OnchainDelegationProof {
	x := make([]byte, 32)
	y := make([]byte, 32)
	delegated.X.FillBytes(x)
	delegated.Y.FillBytes(y)

	payload := []byte(delegationcert.OnchainDelegationDomain)
	payload = append(payload, logID[:]...)
	payload = binary.BigEndian.AppendUint64(payload, mmrStart)
	payload = binary.BigEndian.AppendUint64(payload, mmrEnd)
	payload = append(payload, x...)
	payload = append(payload, y...)

	challenge := sha256.Sum256(SigStructure(protectedES256WebAuthn, payload))
	clientDataJSON := fmt.Sprintf(
		`{"type":"webauthn.get","challenge":"%s","origin":"https://publishproof.test","crossOrigin":false}`,
		base64.RawURLEncoding.EncodeToString(challenge[:]))
	typeIndex := strings.Index(clientDataJSON, `"type":"webauthn.get"`)
	challengeIndex := strings.Index(clientDataJSON, `"challenge":"`)
	require.GreaterOrEqual(t, typeIndex, 0)
	require.GreaterOrEqual(t, challengeIndex, 0)
	indices := make([]byte, 16)
	binary.BigEndian.PutUint64(indices[:8], uint64(challengeIndex))
	binary.BigEndian.PutUint64(indices[8:], uint64(typeIndex))

	rpIdHash := sha256.Sum256([]byte("publishproof.test"))
	authenticatorData := make([]byte, 37)
	copy(authenticatorData[:32], rpIdHash[:])
	authenticatorData[32] = 0x05 // UP | UV

	clientDataHash := sha256.Sum256([]byte(clientDataJSON))
	digest := sha256.Sum256(append(append([]byte{}, authenticatorData...), clientDataHash[:]...))
	sr, ss, err := ecdsa.Sign(rand.Reader, rootKey, digest[:])
	require.NoError(t, err)
	rawSig := make([]byte, 64)
	sr.FillBytes(rawSig[:32])
	ss.FillBytes(rawSig[32:])

	return &delegationcert.OnchainDelegationProof{
		ProtectedHeader: protectedES256WebAuthn,
		DelegationKey:   append(x, y...),
		MMRStart:        mmrStart,
		MMREnd:          mmrEnd,
		Signature:       delegationcert.NormalizeES256SignatureLowS(rawSig),
		AlgData: [][]byte{
			authenticatorData,
			[]byte(clientDataJSON),
			indices,
		},
	}
}

// TestWebAuthnRootDelegatedPublishFromSealedCheckpoints is the plan-2608-13
// phase-3 end-to-end: a passkey-rooted (ALG_ES256_WEBAUTHN) user log's
// checkpoint publishes against the univocityRelease bytecode. The
// operator's ES256 authority root bootstraps the contract and seals the
// authority log; the user's P-256 "passkey" signs the on-chain delegation
// as a synthetic WebAuthn assertion authorizing a delegated ES256 sealing
// key; the sealed checkpoint carries the proof — 3-element algData
// included — in its unprotected header, and the publisher's decode of the
// stored object is the exact calldata the contract accepts. The target
// grant sets the UV policy flag, so the contract's user-verification check
// is exercised, not skipped.
func TestWebAuthnRootDelegatedPublishFromSealedCheckpoints(t *testing.T) {
	ctx := t.Context()
	client := startAnvil(t)

	// Operator authority root (plain ES256), user passkey root, and the
	// delegated sealing key — three distinct keys, as in production.
	authorityRoot := newFixtureSealer(t)
	webauthnKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	delegate := newFixtureSealer(t)

	authorityPub := make([]byte, 64)
	authorityRoot.key.PublicKey.X.FillBytes(authorityPub[:32])
	authorityRoot.key.PublicKey.Y.FillBytes(authorityPub[32:])
	webauthnPub := make([]byte, 64)
	webauthnKey.PublicKey.X.FillBytes(webauthnPub[:32])
	webauthnKey.PublicKey.Y.FillBytes(webauthnPub[32:])

	harness := deployUnivocityKey(t, client, algES256, authorityPub)

	rootUUID := harness.rootLogID()
	rootLogID := rootUUID[:]
	targetLogID := mustHex(t, "707172737475767778797a7b7c7d7e7f")
	rootLogId32 := bytes32FromLow(t, hex.EncodeToString(rootLogID))
	targetLogId32 := bytes32FromLow(t, hex.EncodeToString(targetLogID))

	g0 := PublishGrant{
		LogId:      rootLogId32,
		Grant:      new(big.Int).SetUint64(gfCreate | gfExtend | gfAuthLog),
		Request:    gcAuthLog,
		MaxHeight:  1000,
		MinGrowth:  0,
		OwnerLogId: [32]byte{},
		GrantData:  authorityPub,
	}
	idt0 := idTimestamp(1)

	gTarget := PublishGrant{
		LogId:      targetLogId32,
		Grant:      new(big.Int).SetUint64(gfCreate | gfExtend | gfDataLog | gfRequiresUV),
		Request:    gcDataLog,
		MaxHeight:  1000,
		MinGrowth:  0,
		OwnerLogId: rootLogId32,
		GrantData:  webauthnPub,
	}
	idt1 := idTimestamp(2)

	objects := newMemObjectClient()

	publishSealed := func(f *fixtureLog, inclusion InclusionProof, idt [8]byte, grant PublishGrant, what string) (SealedState, uint64) {
		cp, err := massifs.GetCheckpoint(ctx, f.reader(), 0)
		require.NoError(t, err)
		receipt, err := DecodeCheckpointReceipt(cp.Raw)
		require.NoError(t, err)
		calldata, err := EncodePublishCheckpoint(receipt, inclusion, idt, grant)
		require.NoError(t, err)
		rcpt := harness.publishCheckpoint(calldata, what)

		state, err := ReadSealedState(ctx, f.reader(), 0)
		require.NoError(t, err)
		return state, rcpt.GasUsed
	}
	noInclusion := InclusionProof{Index: 0, Path: [][32]byte{}}

	// Authority log: operator-root-signed seals published directly.
	authority := newFixtureLog(t, objects, rootLogID, authorityRoot)
	authority.addGrant(g0, idt0)
	authority.commitAndSeal()
	publishSealed(authority, noInclusion, idt0, g0, "bootstrap root log (ES256 direct)")

	authoritySize := authority.addGrant(gTarget, idt1)
	authority.commitAndSeal()
	publishSealed(authority, noInclusion, idt0, g0, "extend authority with target grant")

	authorityMC, err := massifs.GetMassifContext(ctx, authority.reader(), 0)
	require.NoError(t, err)
	grantInclusion, err := BuildInclusionProof(&authorityMC, authoritySize, 1)
	require.NoError(t, err)

	// The passkey root authorizes the delegate via a WebAuthn assertion.
	target := newFixtureLog(t, objects, targetLogID, delegate)
	target.onchainProof = syntheticWebauthnDelegationProof(
		t, webauthnKey, targetLogId32, 0, uint64(1)<<40, &delegate.key.PublicKey)

	var dataLeaves [][32]byte
	for i := range 5 {
		dataLeaves = append(dataLeaves, bytes32FromLow(t, fmt.Sprintf("%02x", 0xa0+i)))
	}

	// The sealed object must round-trip the assertion material: the lift is
	// what puts algData on the wire.
	firstSize := target.addDigests(dataLeaves[:3]...)
	target.commitAndSeal()
	cp, err := massifs.GetCheckpoint(ctx, target.reader(), 0)
	require.NoError(t, err)
	decoded, err := DecodeCheckpointReceipt(cp.Raw)
	require.NoError(t, err)
	require.Len(t, decoded.DelegationProof.AlgData, 3,
		"the sealed checkpoint must carry the WebAuthn assertion algData")

	sealedState, gasUsed := publishSealed(target, grantInclusion, idt1, gTarget,
		"webauthn-delegated first target checkpoint")
	require.Equal(t, firstSize, sealedState.MMRSize)
	// Anvil has no RIP-7212 P-256 precompile, so this measures the
	// Solidity-fallback worst case (two in-EVM P-256 verifies: receipt +
	// assertion). The publisher submits with a fixed configured limit
	// (WriteConfig.GasLimit, default 3_000_000) and no EstimateGas; that
	// default must keep covering this ceiling.
	require.Less(t, gasUsed, uint64(3_000_000),
		"webauthn-delegated publish must fit the publisher's default fixed gas limit")
	t.Logf("webauthn-delegated publish gas used (solidity-fallback P-256): %d", gasUsed)

	state, err := ReadLogState(ctx, client, harness.contract, targetLogId32)
	require.NoError(t, err)
	require.Equal(t, firstSize, state.Size)
	require.Equal(t, sealedState.Accumulator, state.Accumulator)

	// Extend and publish the next seal under the same standing delegation.
	extendSize := target.addDigests(dataLeaves[3:]...)
	target.commitAndSeal()
	sealedState, _ = publishSealed(target, grantInclusion, idt1, gTarget,
		"webauthn-delegated extend target checkpoint")
	require.Equal(t, extendSize, sealedState.MMRSize)

	state, err = ReadLogState(ctx, client, harness.contract, targetLogId32)
	require.NoError(t, err)
	require.Equal(t, extendSize, state.Size)
	require.Equal(t, sealedState.Accumulator, state.Accumulator)
}
