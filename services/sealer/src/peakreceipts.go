package sealer

import (
	"fmt"

	"github.com/forestrie/go-merklelog/massifs"
	"github.com/forestrie/go-merklelog/mmr"
	"github.com/veraison/go-cose"
)

// composePeakReceipts composes the peak receipts a checkpoint carries, one
// per peak of accumulator, the accumulator of the MMR of the given size
// (protocol ADR-0072 D9 and V37, draft -01 section 6).
//
// massifs.SignPeakReceipts signs each peak and returns receipts with no
// proof. Each is then decoded, given the empty-path proof of its peak, and
// encoded again. The proof's index is the peak's node index, which mmr.Peaks
// gives in accumulator order. A peak that is a leaf is a lone leaf, the last
// of the log, so its proof also carries the leaf's ts-leaf-data, rebuilt
// from the idtimestamp in mc's leaf table; mc is the head massif of the
// seal. The proofs ride outside the signature, as they do for any receipt a
// holder mints from these (massifs.NewReceipt replaces them).
//
// The caller signs only an accumulator it has proved consistent and signed
// in the checkpoint's receipt of consistency (-01 section 6).
func composePeakReceipts(
	signer cose.Signer, kid []byte, mc *massifs.MassifContext, size uint64, accumulator [][]byte,
) ([][]byte, error) {
	if size == 0 {
		return nil, fmt.Errorf("compose peak receipts: empty mmr")
	}
	positions := mmr.Peaks(size - 1)
	if len(positions) != len(accumulator) {
		return nil, fmt.Errorf(
			"compose peak receipts: mmr size %d has %d peaks, accumulator has %d",
			size, len(positions), len(accumulator))
	}

	receipts, err := massifs.SignPeakReceipts(signer, kid, accumulator)
	if err != nil {
		return nil, err
	}
	for i, encoded := range receipts {
		receipt, err := massifs.DecodeInclusionReceipt(encoded)
		if err != nil {
			return nil, fmt.Errorf("decode peak receipt %d: %w", i, err)
		}
		proof := massifs.MMRiverInclusionProof{
			Index:         positions[i],
			InclusionPath: [][]byte{},
		}
		if mmr.IndexHeight(positions[i]) == 0 {
			idtimestamp, err := mc.LeafIDTimestamp(positions[i])
			if err != nil {
				return nil, fmt.Errorf("ts-leaf-data of lone leaf peak %d: %w", positions[i], err)
			}
			proof.TsLeafData = massifs.NewTsLeafData(idtimestamp)
		}
		receipt.Proofs = []massifs.MMRiverInclusionProof{proof}
		if receipts[i], err = massifs.EncodeInclusionReceipt(receipt); err != nil {
			return nil, fmt.Errorf("encode peak receipt %d: %w", i, err)
		}
	}
	return receipts, nil
}
