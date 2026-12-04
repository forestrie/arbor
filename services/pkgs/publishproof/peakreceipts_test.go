package publishproof

import (
	"testing"

	"github.com/forestrie/go-merklelog/massifs"
	"github.com/forestrie/go-merklelog/mmr"
	"github.com/stretchr/testify/require"
	"github.com/veraison/go-cose"
)

// testPeakReceipts composes the peak receipts a sealed checkpoint carries as
// the sealer does (protocol ADR-0072 D9; arbor sealer composePeakReceipts):
// sign each peak of the accumulator, then give each receipt the empty-path
// proof of its peak, with the ts-leaf-data of a lone leaf peak from mc's leaf
// table. The fixtures stand in for the sealer, so they compose the same way,
// and a publisher relays the result verbatim.
func testPeakReceipts(
	t *testing.T, signer cose.Signer, mc *massifs.MassifContext, size uint64, accumulator [][]byte,
) [][]byte {
	t.Helper()
	receipts, err := massifs.SignPeakReceipts(signer, []byte("publishproof-test-key"), accumulator)
	require.NoError(t, err)
	positions := mmr.Peaks(size - 1)
	require.Len(t, positions, len(receipts))
	for i, encoded := range receipts {
		r, err := massifs.DecodeInclusionReceipt(encoded)
		require.NoError(t, err)
		proof := massifs.MMRiverInclusionProof{Index: positions[i], InclusionPath: [][]byte{}}
		if mmr.IndexHeight(positions[i]) == 0 {
			idtimestamp, err := mc.LeafIDTimestamp(positions[i])
			require.NoError(t, err, "a lone leaf peak needs its leaf table row")
			proof.TsLeafData = massifs.NewTsLeafData(idtimestamp)
		}
		r.Proofs = []massifs.MMRiverInclusionProof{proof}
		receipts[i], err = massifs.EncodeInclusionReceipt(r)
		require.NoError(t, err)
	}
	return receipts
}

// leafAt is the -01 leaf value (draft section 4.3) of an entry stored at the
// node index: ts-leaf-data 0x01 || idtimestamp and the entry-digest.
func leafAt(t *testing.T, index, idts uint64, digest [32]byte) [32]byte {
	t.Helper()
	leaf, err := mmr.LeafValue(index, massifs.NewTsLeafData(idts), digest[:])
	require.NoError(t, err)
	return [32]byte(leaf)
}
