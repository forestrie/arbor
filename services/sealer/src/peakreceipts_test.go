package sealer

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math/big"
	"os"
	"strconv"
	"testing"

	"github.com/forestrie/go-merklelog/massifs"
	"github.com/forestrie/go-merklelog/massifs/storage"
	"github.com/forestrie/go-merklelog/mmr"
	"github.com/stretchr/testify/require"
	"github.com/veraison/go-cose"
)

// TestComposePeakReceipts: a sealed checkpoint carries one complete -01
// receipt per peak of its accumulator, in accumulator order (ADR-0072 D9,
// V37). Each holds the empty-path proof of its peak, named by the index
// mmr.Peaks gives, and a lone-leaf peak also holds its ts-leaf-data, read from
// the head massif's leaf table. Sizes with one, several and a lone leaf peak
// are covered: 1 leaf is a lone leaf, 2 leaves one interior peak, 3 leaves an
// interior peak then a lone leaf, 7 leaves peaks of heights 2, 1 and 0.
func TestComposePeakReceipts(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	signer, err := cose.NewSigner(cose.AlgorithmES256, key)
	require.NoError(t, err)
	verifier, err := cose.NewVerifier(cose.AlgorithmES256, key.Public())
	require.NoError(t, err)
	kid := []byte("log-key-1")

	for _, leaves := range []int{1, 2, 3, 7} {
		store := newMemSealStore()
		appendLeaves(t, store, leaves)
		head, err := store.HeadIndex(t.Context(), storage.ObjectMassifData)
		require.NoError(t, err)
		mc := mustContext(t, store, head)
		size := mc.RangeCount()
		accumulator, err := mmr.PeakHashes(&mc, size-1)
		require.NoError(t, err)

		receipts, err := composePeakReceipts(signer, kid, &mc, size, accumulator)
		require.NoError(t, err, "%d leaves", leaves)

		peaks := mmr.Peaks(size - 1)
		require.Len(t, receipts, len(peaks), "%d leaves", leaves)
		for i, encoded := range receipts {
			r, err := massifs.DecodeInclusionReceipt(encoded)
			require.NoError(t, err)
			require.Len(t, r.Proofs, 1, "%d leaves, peak %d", leaves, i)
			proof := r.Proofs[0]
			require.Equal(t, peaks[i], proof.Index, "%d leaves, peak %d", leaves, i)
			require.Empty(t, proof.InclusionPath, "%d leaves, peak %d", leaves, i)

			if mmr.IndexHeight(peaks[i]) != 0 {
				require.Empty(t, proof.TsLeafData, "interior peak %d carries no ts-leaf-data", i)
				continue
			}
			idts, err := mc.LeafIDTimestamp(peaks[i])
			require.NoError(t, err)
			require.Equal(t, massifs.NewTsLeafData(idts), proof.TsLeafData)

			// A leaf peak's receipt verifies as it stands: the entry-digest
			// is what AddEntry committed to for that idtimestamp.
			leafBytes := make([]byte, 8)
			for j := range 8 {
				leafBytes[7-j] = byte(idts >> (8 * j))
			}
			digest := sha256.Sum256(leafBytes)
			_, err = massifs.VerifyInclusionReceipt(encoded, verifier, digest[:])
			require.NoError(t, err, "%d leaves: lone-leaf peak receipt", leaves)
		}
	}
}

// profileVectors is the part of protocol's mmr-profile-01.json the sealer
// reads: the log of seven entries, its sealer key and its peak receipts.
type profileVectors struct {
	Keys struct {
		Sealer struct {
			PrivateHex string `json:"private_hex"`
			PublicXHex string `json:"public_x_hex"`
			PublicYHex string `json:"public_y_hex"`
			KidHex     string `json:"kid_hex"`
		} `json:"sealer"`
	} `json:"keys"`
	Log struct {
		Entries []struct {
			IDTimestampHex string `json:"idtimestamp_hex"`
			TsLeafDataHex  string `json:"ts_leaf_data_hex"`
			EntryDigestHex string `json:"entry_digest_hex"`
		} `json:"entries"`
		Size     uint64   `json:"size"`
		NodesHex []string `json:"nodes_hex"`
	} `json:"log"`
	PeakReceipts []struct {
		PeakIndex  uint64 `json:"peak_index"`
		ReceiptHex string `json:"receipt_hex"`
	} `json:"peak_receipts"`
}

// TestComposePeakReceiptsMatchVectors seals the protocol's known-answer log
// (testdata/mmr-profile-01.json, slice 02) and composes its peak receipts:
// the receipts equal the vectors' in every byte the signature does not cover,
// namely the protected header and the proofs, and verify under the sealer key
// the vectors give. The vectors' signatures are RFC 6979 and the signer here
// is hedged, so signature bytes differ.
func TestComposePeakReceiptsMatchVectors(t *testing.T) {
	raw, err := os.ReadFile("testdata/mmr-profile-01.json")
	require.NoError(t, err)
	var v profileVectors
	require.NoError(t, json.Unmarshal(raw, &v))

	// Four leaves to a massif, so the log crosses a rollover.
	const height = 3
	store := newMemSealStore()
	ctx := t.Context()
	mc, err := massifs.GetAppendContext(ctx, store, 0, height)
	require.NoError(t, err)
	for i, e := range v.Log.Entries {
		idts, err := strconv.ParseUint(e.IDTimestampHex, 16, 64)
		require.NoError(t, err)
		digest, err := hex.DecodeString(e.EntryDigestHex)
		require.NoError(t, err)
		tsLeafData, err := hex.DecodeString(e.TsLeafDataHex)
		require.NoError(t, err)

		_, err = mc.AddEntry(tsLeafData, idts, nil, nil, nil, digest)
		if errors.Is(err, massifs.ErrMassifFull) {
			require.NoError(t, massifs.CommitContext(ctx, store, &mc))
			mc, err = massifs.GetAppendContext(ctx, store, 0, height)
			require.NoError(t, err)
			_, err = mc.AddEntry(tsLeafData, idts, nil, nil, nil, digest)
		}
		require.NoError(t, err, "entry %d", i)
	}
	require.NoError(t, massifs.CommitContext(ctx, store, &mc))
	head, err := store.HeadIndex(ctx, storage.ObjectMassifData)
	require.NoError(t, err)
	mc = mustContext(t, store, head)

	size := mc.RangeCount()
	require.Equal(t, v.Log.Size, size)
	accumulator, err := mmr.PeakHashes(&mc, size-1)
	require.NoError(t, err)

	scalar := func(h string) *big.Int {
		n, ok := new(big.Int).SetString(h, 16)
		require.True(t, ok, h)
		return n
	}
	key := &ecdsa.PrivateKey{
		PublicKey: ecdsa.PublicKey{
			Curve: elliptic.P256(),
			X:     scalar(v.Keys.Sealer.PublicXHex),
			Y:     scalar(v.Keys.Sealer.PublicYHex),
		},
		D: scalar(v.Keys.Sealer.PrivateHex),
	}
	signer, err := cose.NewSigner(cose.AlgorithmES256, key)
	require.NoError(t, err)
	verifier, err := cose.NewVerifier(cose.AlgorithmES256, key.Public())
	require.NoError(t, err)
	kid, err := hex.DecodeString(v.Keys.Sealer.KidHex)
	require.NoError(t, err)

	got, err := composePeakReceipts(signer, kid, &mc, size, accumulator)
	require.NoError(t, err)
	require.Len(t, got, len(v.PeakReceipts))

	for i, want := range v.PeakReceipts {
		wantBytes, err := hex.DecodeString(want.ReceiptHex)
		require.NoError(t, err)
		wantReceipt, err := massifs.DecodeInclusionReceipt(wantBytes)
		require.NoError(t, err)
		gotReceipt, err := massifs.DecodeInclusionReceipt(got[i])
		require.NoError(t, err)

		require.Equal(t, want.PeakIndex, gotReceipt.Proofs[0].Index, "peak %d", i)
		require.Equal(t, wantReceipt.ProtectedHeader, gotReceipt.ProtectedHeader, "peak %d", i)
		require.Equal(t, wantReceipt.Proofs, gotReceipt.Proofs, "peak %d", i)

		// The vector's own signature is over its peak; ours is over the
		// accumulator's. Both must verify, so ours signs the vector's peak.
		sigStructure := massifs.SigStructure(gotReceipt.ProtectedHeader, accumulator[i])
		require.NoError(t, verifier.Verify(sigStructure, gotReceipt.Signature), "peak %d", i)
		require.NoError(t, verifier.Verify(sigStructure, wantReceipt.Signature), "vector peak %d", i)
	}
}
