package firecracker

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"runtime"
	"syscall"
	"testing"

	"github.com/stretchr/testify/require"

	"fast-sandbox/internal/artifacts"
	fastletapi "fast-sandbox/internal/protocol/fastlet"
	runtimecontract "fast-sandbox/internal/runtime/contract"
)

func TestCopyFileSparseHashedMatchesContentAndDigest(t *testing.T) {
	dir := t.TempDir()
	payload := bytes.Join([][]byte{
		make([]byte, 5<<20),               // spans the 4 MiB read buffer
		bytes.Repeat([]byte{0xab}, 70000), // straddles a 64 KiB block
		make([]byte, 64<<10+3),            // trailing hole with odd length
	}, nil)
	source := filepath.Join(dir, "memory.dump")
	require.NoError(t, os.WriteFile(source, payload, 0o640))

	target := filepath.Join(dir, "memory.snap")
	sum, err := copyFileSparseHashed(source, target)
	require.NoError(t, err)
	got, err := os.ReadFile(target)
	require.NoError(t, err)
	require.True(t, bytes.Equal(payload, got))
	want, err := artifacts.SHA256File(source)
	require.NoError(t, err)
	require.Equal(t, want, sum)
}

func TestHashStagedFilesUsesKnownDigests(t *testing.T) {
	dir := t.TempDir()
	for name, payload := range map[string]string{"a": "alpha", "b": "beta"} {
		require.NoError(t, os.WriteFile(filepath.Join(dir, name), []byte(payload), 0o640))
	}
	known := map[string]string{filepath.Join(dir, "a"): "precomputed"}
	cache, err := hashStagedFiles(dir, []string{"a", "b"}, known)
	require.NoError(t, err)
	require.Equal(t, "precomputed", cache[filepath.Join(dir, "a")])
	want, err := artifacts.SHA256File(filepath.Join(dir, "b"))
	require.NoError(t, err)
	require.Equal(t, want, cache[filepath.Join(dir, "b")])

	_, err = hashStagedFiles(dir, []string{"missing"}, nil)
	require.Error(t, err)
}

// A known digest listed after files still being hashed is recorded while
// those hashes run: the cache writes must not race (go test -race).
func TestHashStagedFilesKnownAfterHashedDoesNotRace(t *testing.T) {
	dir := t.TempDir()
	names := []string{"a", "b", "c", "known"}
	known := map[string]string{filepath.Join(dir, "known"): "precomputed"}
	for _, name := range names {
		require.NoError(t, os.WriteFile(filepath.Join(dir, name), bytes.Repeat([]byte(name), 1<<20), 0o640))
	}
	cache, err := hashStagedFiles(dir, names, known)
	require.NoError(t, err)
	require.Len(t, cache, len(names))
	require.Equal(t, "precomputed", cache[filepath.Join(dir, "known")])
}

// The parallel assembly must describe the staged set exactly as the
// sequential one does: same entries, same digests, same SHA256SUMS lines.
func TestCollectSnapshotManifestEntriesParallelMatchesSequential(t *testing.T) {
	staging := t.TempDir()
	for name, payload := range map[string][]byte{
		publishedRootfsName: bytes.Repeat([]byte{1}, 3<<20), memorySnapshotName: append(make([]byte, 5<<20), 9),
		vmstateSnapshotName: []byte("vmstate"), vaultBundleName: []byte("vault"), policyBundleName: []byte("policy"),
	} {
		require.NoError(t, os.WriteFile(filepath.Join(staging, name), payload, 0o640))
	}
	sequential, err := collectSnapshotManifestEntries(staging, false, nil, false)
	require.NoError(t, err)
	parallel, err := collectSnapshotManifestEntries(staging, false, nil, true)
	require.NoError(t, err)
	require.Equal(t, sequential, parallel)
	require.Equal(t, sequential.Names, sequential.HashedNames, "a native source hashes every staged file")
}

// withClonedRootfs stands in for a reflink-capable filesystem: the snapshot
// rootfs "clone" succeeds (as a plain copy), enabling the background hash.
func withClonedRootfs(t *testing.T) {
	t.Helper()
	original := cloneRootfs
	cloneRootfs = copyFile
	t.Cleanup(func() { cloneRootfs = original })
}

// observeRootfsHash wraps the background rootfs hash, failing it when fail is
// set, and returns the paths it was called with.
func observeRootfsHash(t *testing.T, fail bool) *[]string {
	t.Helper()
	var calls []string
	original := hashStagedRootfs
	hashStagedRootfs = func(path string) (string, error) {
		calls = append(calls, path)
		if fail {
			return "", os.ErrPermission
		}
		return original(path)
	}
	t.Cleanup(func() { hashStagedRootfs = original })
	return &calls
}

func manifestRootfsDigest(t *testing.T, agent *snapshotAgentFake) string {
	t.Helper()
	files, ok := agent.manifest["files"].(map[string]any)
	require.True(t, ok, "manifest files section")
	entry, ok := files[publishedRootfsName].(map[string]any)
	require.True(t, ok, "manifest rootfs entry")
	return entry["sha256"].(string)
}

func TestCreateSnapshotHashesClonedRootfsInBackground(t *testing.T) {
	fixture, agent := newSnapshotFixture(t)
	withClonedRootfs(t)
	calls := observeRootfsHash(t, false)
	sandboxID := seedRunningSandbox(t, fixture, PhaseRunning)
	want, err := artifacts.SHA256File(filepath.Join(fixture.stateRoot, sandboxStateDir, sandboxID, instanceRootfsName))
	require.NoError(t, err)

	_, err = fixture.driver.CreateSnapshot(context.Background(), &runtimecontract.SnapshotInput{
		SandboxID: sandboxID, SnapshotID: "snap-1", Kind: fastletapi.SnapshotKindTemplate, TemplateName: "app-v2",
	})
	require.NoError(t, err)
	require.Equal(t, []string{filepath.Join(fixture.stateRoot, snapshotStagingDir, "snap-1", publishedRootfsName)}, *calls,
		"the cloned rootfs is hashed once, by the background hash")
	require.Equal(t, want, manifestRootfsDigest(t, agent))
}

func TestCreateSnapshotFallsBackWhenBackgroundRootfsHashFails(t *testing.T) {
	fixture, agent := newSnapshotFixture(t)
	withClonedRootfs(t)
	calls := observeRootfsHash(t, true)
	sandboxID := seedRunningSandbox(t, fixture, PhaseRunning)
	want, err := artifacts.SHA256File(filepath.Join(fixture.stateRoot, sandboxStateDir, sandboxID, instanceRootfsName))
	require.NoError(t, err)

	_, err = fixture.driver.CreateSnapshot(context.Background(), &runtimecontract.SnapshotInput{
		SandboxID: sandboxID, SnapshotID: "snap-1", Kind: fastletapi.SnapshotKindTemplate, TemplateName: "app-v2",
	})
	require.NoError(t, err)
	require.Len(t, *calls, 1)
	require.Equal(t, want, manifestRootfsDigest(t, agent), "the manifest assembly hashes the rootfs itself")
}

// Without a reflink clone the rootfs is copied in the pause window and the
// manifest assembly hashes it, as before.
func TestCreateSnapshotWithoutCloneSkipsBackgroundRootfsHash(t *testing.T) {
	fixture, agent := newSnapshotFixture(t)
	original := cloneRootfs
	cloneRootfs = func(string, string) error { return os.ErrInvalid }
	t.Cleanup(func() { cloneRootfs = original })
	calls := observeRootfsHash(t, false)
	sandboxID := seedRunningSandbox(t, fixture, PhaseRunning)
	want, err := artifacts.SHA256File(filepath.Join(fixture.stateRoot, sandboxStateDir, sandboxID, instanceRootfsName))
	require.NoError(t, err)

	_, err = fixture.driver.CreateSnapshot(context.Background(), &runtimecontract.SnapshotInput{
		SandboxID: sandboxID, SnapshotID: "snap-1", Kind: fastletapi.SnapshotKindTemplate, TemplateName: "app-v2",
	})
	require.NoError(t, err)
	require.Empty(t, *calls, "a copied rootfs is not hashed in the background")
	require.Equal(t, want, manifestRootfsDigest(t, agent))
}

// The spilled dump files are relocated with the hashing copy, and the
// manifest reuses those digests.
func TestCreateSnapshotReusesSpillCopyDigests(t *testing.T) {
	fixture, agent := newSnapshotFixture(t)
	withSnapshotSpill(t)
	var plans []*dumpPlan
	original := relocateSpilled
	relocateSpilled = func(plan *dumpPlan, source, target string) error {
		plans = append(plans, plan)
		return original(plan, source, target)
	}
	t.Cleanup(func() { relocateSpilled = original })
	sandboxID := seedRunningSandbox(t, fixture, PhaseRunning)

	_, err := fixture.driver.CreateSnapshot(context.Background(), &runtimecontract.SnapshotInput{
		SandboxID: sandboxID, SnapshotID: "snap-1", Kind: fastletapi.SnapshotKindTemplate, TemplateName: "app-v2",
	})
	require.NoError(t, err)
	require.NotEmpty(t, plans)
	known := plans[0].knownSums
	files, ok := agent.manifest["files"].(map[string]any)
	require.True(t, ok)
	for _, name := range []string{memorySnapshotName, vmstateSnapshotName} {
		path := filepath.Join(fixture.stateRoot, snapshotStagingDir, "snap-1", name)
		require.Contains(t, known, path, "%s digest comes from the spill copy", name)
		require.Equal(t, known[path], files[name].(map[string]any)["sha256"])
		require.Contains(t, agent.sums, known[path]+"  "+name)
	}
}

// The pipelined copy must produce exactly the content and digest of a serial
// copy for dense, zero-heavy and unaligned files that span many in-flight
// blocks, and leave zero granules as holes.
func TestCopyFileSparseHashedPipelineShapes(t *testing.T) {
	dense := make([]byte, 9*sparseCopyBlockSize+12345)
	for i := range dense {
		dense[i] = byte(i*7 + i>>13)
	}
	zeroHeavy := make([]byte, 6*sparseCopyBlockSize+sparseZeroGranule/2)
	for offset := 0; offset < len(zeroHeavy); offset += 3 * sparseZeroGranule {
		copy(zeroHeavy[offset:], bytes.Repeat([]byte{0x5a}, 100))
	}
	shapes := map[string][]byte{
		"empty":       {},
		"one byte":    {1},
		"dense":       dense,
		"zero heavy":  zeroHeavy,
		"all zero":    make([]byte, 2*sparseCopyBlockSize+1),
		"block exact": bytes.Repeat([]byte{0xff}, sparseCopySlots*sparseCopyBlockSize),
	}
	for name, payload := range shapes {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			source := filepath.Join(dir, "source")
			require.NoError(t, os.WriteFile(source, payload, 0o640))
			target := filepath.Join(dir, "target")
			sum, err := copyFileSparseHashed(source, target)
			require.NoError(t, err)
			want, err := artifacts.SHA256File(source)
			require.NoError(t, err)
			require.Equal(t, want, sum)
			got, err := os.ReadFile(target)
			require.NoError(t, err)
			require.True(t, bytes.Equal(payload, got))
		})
	}

	if runtime.GOOS != "linux" {
		t.Skip("hole layout is checked on linux filesystems")
	}
	dir := t.TempDir()
	source := filepath.Join(dir, "zero-heavy")
	require.NoError(t, os.WriteFile(source, zeroHeavy, 0o640))
	target := filepath.Join(dir, "zero-heavy.copy")
	_, err := copyFileSparseHashed(source, target)
	require.NoError(t, err)
	info, err := os.Stat(target)
	require.NoError(t, err)
	stat, ok := info.Sys().(*syscall.Stat_t)
	require.True(t, ok)
	require.Less(t, stat.Blocks*512, int64(len(zeroHeavy))/2, "zero granules stay holes")
}

// A read failure stops the pipeline and is returned.
func TestCopyFileSparseHashedReportsReadError(t *testing.T) {
	dir := t.TempDir()
	_, err := copyFileSparseHashed(dir, filepath.Join(t.TempDir(), "target"))
	require.Error(t, err)
}

// assembleSnapshotManifest is the sequential manifest assembly the
// assembly tests drive directly.
func assembleSnapshotManifest(stateRoot, ociRoot, staging, sandboxDir string, kind fastletapi.SnapshotKind) (int64, error) {
	return assembleSnapshotManifestWith(stateRoot, ociRoot, staging, sandboxDir, kind, nil, false)
}
