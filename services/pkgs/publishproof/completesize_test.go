package publishproof

import (
	"testing"

	"github.com/forestrie/go-merklelog/mmr"
	"github.com/stretchr/testify/require"
)

// TestProofBuildersRefuseIncompleteSizes: draft -01 section 5.1 proves only
// against complete MMR sizes, and the contract takes the same stance, so a
// size that is not the node count of any MMR is refused before a proof is
// built over it. 6 is the node count of no MMR (the sizes run 1, 3, 4, 7, 8,
// 10, 11, 15), and a naive peak walk would read it as 4 or 7.
func TestProofBuildersRefuseIncompleteSizes(t *testing.T) {
	store, sizes := newFixtureMMR(t, 8)
	require.Contains(t, sizes, uint64(7))
	require.NotContains(t, sizes, uint64(6))

	t.Run("consistency target", func(t *testing.T) {
		_, err := BuildConsistencyProof(store, 0, 6)
		require.ErrorIs(t, err, mmr.ErrIncompleteTreeSize)
	})
	t.Run("consistency origin", func(t *testing.T) {
		_, err := BuildConsistencyProof(store, 6, 7)
		require.ErrorIs(t, err, mmr.ErrIncompleteTreeSize)
	})
	t.Run("complete sizes still build", func(t *testing.T) {
		_, err := BuildConsistencyProof(store, 4, 7)
		require.NoError(t, err)
	})
	t.Run("inclusion", func(t *testing.T) {
		_, err := BuildInclusionProof(store, 6, 0)
		require.ErrorIs(t, err, mmr.ErrIncompleteTreeSize)
		_, err = BuildInclusionProof(store, 7, 0)
		require.NoError(t, err)
	})
	t.Run("proof chain", func(t *testing.T) {
		err := CheckProofChainContiguous([]ConsistencyProof{
			{TreeSize1: 0, TreeSize2: 4},
			{TreeSize1: 4, TreeSize2: 6},
		})
		require.ErrorIs(t, err, mmr.ErrIncompleteTreeSize)
		err = CheckProofChainContiguous([]ConsistencyProof{
			{TreeSize1: 0, TreeSize2: 4},
			{TreeSize1: 4, TreeSize2: 7},
		})
		require.NoError(t, err)
		err = CheckProofChainContiguous([]ConsistencyProof{{TreeSize1: 6, TreeSize2: 7}})
		require.ErrorIs(t, err, mmr.ErrIncompleteTreeSize)
	})
}
