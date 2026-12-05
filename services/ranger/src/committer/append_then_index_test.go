package committer

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"strings"
	"testing"

	"github.com/forestrie/arbor/services/pkgs/s3storage/merklelog/merklelogtest"
	"github.com/forestrie/go-merklelog/massifs"
	"github.com/forestrie/go-merklelog/urkle"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
)

// tsLeafData returns ts-leaf-data, 0x01 || BE8(idtimestamp) (ADR-0072 D1).
func tsLeafData(idTimestamp uint64) []byte {
	return binary.BigEndian.AppendUint64([]byte{0x01}, idTimestamp)
}

func TestAppendThenIndexFlow_UsingAddIndexedEntry(t *testing.T) {
	mc, err := massifs.CreateFirstMassifContext(context.Background(), 1, 3)
	require.NoError(t, err)

	idTimestamp := uint64(0x0102030405060708)
	contentHash := sha256.Sum256([]byte("content-1"))

	// The entry-digest is the ingress content hash; the leaf commits to it,
	// the ts-leaf-data and the index (draft -01 section 4.3).
	_, err = mc.AddIndexedEntry(tsLeafData(idTimestamp), contentHash[:])
	require.NoError(t, err)

	// Update v2 index structures (Urkle + Bloom).
	// IndexLeaf stores contentHash (the entry-digest) directly in the trie
	// valueBytes, not the MMR leaf value. This enables direct verification of
	// (idtimestamp, entry-digest) pair exclusion.
	err = mc.IndexLeaf(idTimestamp, contentHash[:])
	require.NoError(t, err)

	mc.SetLastIDTimestamp(idTimestamp)
	require.Equal(t, idTimestamp, mc.Start.LastID)
	require.Equal(t, idTimestamp, mc.GetLastIDTimestamp())

	leafTable, err := mc.UrkleLeafTableRegion()
	require.NoError(t, err)
	require.Equal(t, idTimestamp, urkle.LeafKey(leafTable, 0))
	// Verify that the trie stores the entry-digest directly, not the MMR leaf value.
	require.Equal(t, contentHash, urkle.LeafValue(leafTable, 0))
}

// TestAppendixALeafValues pins the leaf values of draft -01 Appendix A for
// ts-leaf-data 0x01 || 0x0102030405060708 and the entry-digest SHA-256 of
// "content-1", at its two indices: 0, the first leaf, and 7, the fifth. The
// fifth leaf is in the second massif, so the append crosses a rollover.
// Appendix A's index is the MMR index the leaf is stored at.
func TestAppendixALeafValues(t *testing.T) {
	ctx := context.Background()
	client := merklelogtest.NewMemClient()
	const massifHeight = 3 // 4 leaves, 7 nodes per massif
	logID := uuid.New()
	store := openLogStore(t, client, logID, massifHeight)

	mc, err := massifs.GetAppendContext(ctx, store, 1, massifHeight)
	require.NoError(t, err)

	idTimestamp := uint64(0x0102030405060708)
	contentHash := sha256.Sum256([]byte("content-1"))
	require.Equal(t,
		"1ef0ae7bbe4ce6c99ab744fe8c27582178d69c660538ef6a4b201cf5a944e17a",
		hex.EncodeToString(contentHash[:]))

	for range 4 {
		_, err := mc.AddIndexedEntry(tsLeafData(idTimestamp), contentHash[:])
		require.NoError(t, err)
	}
	first, err := mc.Get(0)
	require.NoError(t, err)
	require.Equal(t,
		"a6e76b79ceb889049edbc78abd0b144c9b414759e7d36a6fca6bce9a0a6d7176",
		hex.EncodeToString(first))

	_, err = mc.AddIndexedEntry(tsLeafData(idTimestamp), contentHash[:])
	require.True(t, errors.Is(err, massifs.ErrMassifFull), "massif 0 holds four leaves")
	require.NoError(t, massifs.CommitContext(ctx, store, &mc))
	require.NoError(t, massifs.InitAppendContext(ctx, store, &mc))

	_, err = mc.AddIndexedEntry(tsLeafData(idTimestamp), contentHash[:])
	require.NoError(t, err)
	fifth, err := mc.Get(7)
	require.NoError(t, err)
	require.Equal(t,
		strings.Join([]string{
			"ce6e7a53b94b5a566fc8c006a352b8a3",
			"afa69b97d56fd25f4486bd99de18714b",
		}, ""),
		hex.EncodeToString(fifth))
}
