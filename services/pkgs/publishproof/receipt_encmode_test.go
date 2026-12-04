package publishproof

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// TestCanonicalReceiptCBORIsBytewise: the relay encoder orders map keys
// bytewise, RFC 8949 section 4.2.1, as go-merklelog writes receipts
// (protocol ADR-0072 D6, FOR-576). The older length-first order of RFC 7049
// differs when keys differ in length: {24, -1} is 18 18, 20 bytewise and
// 20, 18 18 length-first.
func TestCanonicalReceiptCBORIsBytewise(t *testing.T) {
	got, err := canonicalReceiptCBOR.Marshal(map[int64]int{24: 1, -1: 2})
	require.NoError(t, err)
	require.Equal(t, mustHex(t, "a2"+"1818"+"01"+"20"+"02"), got)
}
