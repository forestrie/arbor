package committer

import (
	"context"
	"encoding/binary"
	"errors"
	"testing"

	"github.com/forestrie/arbor/services/pkgs/s3storage/merklelog"
	"github.com/forestrie/arbor/services/pkgs/s3storage/merklelog/merklelogtest"
	"github.com/forestrie/go-merklelog/massifs"
	massifstorage "github.com/forestrie/go-merklelog/massifs/storage"
	"github.com/google/uuid"
)

// TestCommitLogGroupRefusesToExtendAVersion2Head: a log written before the
// -01 cutover has a version 2 head massif. -01 leaves never join a -00
// massif and there is no migration (ADR-0072 D8), so the batch fails and the
// massif is left as it was; the queue keeps the rows. Nothing is appended
// that a -01 receipt could not reproduce.
func TestCommitLogGroupRefusesToExtendAVersion2Head(t *testing.T) {
	ctx := context.Background()
	client := merklelogtest.NewMemClient()
	c := newTestCommitter(t, client)
	logID := uuid.New()

	_, err := c.CommitLogGroup(ctx, logID[:], testEntries(2))
	if err != nil {
		t.Fatalf("seed CommitLogGroup: %v", err)
	}

	// Rewrite the head massif's start record to version 2, as -00 wrote it.
	key, err := openLogStore(t, client, logID, c.massifHeight).
		ObjectPath(0, massifstorage.ObjectMassifData)
	if err != nil {
		t.Fatalf("ObjectPath: %v", err)
	}
	got, err := client.GetObject(ctx, key, merklelog.GetOptions{})
	if err != nil {
		t.Fatalf("GetObject: %v", err)
	}
	data := got.Data
	binary.BigEndian.PutUint16(data[massifs.MassifStartKeyVersionFirstByte:], massifs.MassifVersionV2)
	if _, err := client.PutObject(ctx, key, data, merklelog.PutOptions{}); err != nil {
		t.Fatalf("PutObject: %v", err)
	}

	result, err := c.CommitLogGroup(ctx, logID[:], testEntries(2))
	if !errors.Is(err, massifs.ErrMassifVersionAppend) {
		t.Fatalf("CommitLogGroup err = %v, want ErrMassifVersionAppend", err)
	}
	if result != nil {
		t.Errorf("result = %+v on failure, want nil", result)
	}
	if after, _ := client.GetObject(ctx, key, merklelog.GetOptions{}); string(after.Data) != string(data) {
		t.Errorf("the version 2 massif was rewritten")
	}
}
