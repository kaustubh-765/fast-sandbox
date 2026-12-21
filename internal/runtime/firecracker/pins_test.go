package firecracker

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func writeTestPins(t *testing.T, root, owner string, updatedAt time.Time, keys ...string) {
	t.Helper()
	require.NoError(t, writeImagePinFile(root, owner, imagePinFile{UpdatedAt: updatedAt, Images: keys}))
}

func cacheEntryExists(root, key string) bool {
	_, err := os.Stat(filepath.Join(root, imageCacheDir, key))
	return err == nil
}

// A template warmed by another Pool's Fastlet on the same node has no Sandbox
// referencing it; its fresh pin file must still keep it out of this
// Fastlet's GC.
func TestGarbageCollectKeepsImagesPinnedByAnotherFastlet(t *testing.T) {
	root := t.TempDir()
	warmedElsewhere := seedCommittedImage(t, root, "tpl-other-pool")
	unpinned := seedCommittedImage(t, root, "tpl-unused")
	writeTestPins(t, root, "pod-other", time.Now(), warmedElsewhere)

	pinned, err := loadNodeImagePins(root, time.Now(), imagePinTTL(10*time.Minute))
	require.NoError(t, err)
	removed, err := garbageCollectImages(root, 0, map[string]int64{}, pinned)
	require.NoError(t, err)
	require.Equal(t, []string{unpinned}, removed)
	require.True(t, cacheEntryExists(root, warmedElsewhere))
}

// The pin file of a Fastlet that stopped refreshing it (gone without Close)
// stops protecting images after the TTL.
func TestStaleImagePinsAreIgnored(t *testing.T) {
	root := t.TempDir()
	image := seedCommittedImage(t, root, "tpl-abandoned")
	writeTestPins(t, root, "pod-gone", time.Now().Add(-2*time.Hour), image)
	require.NoError(t, os.WriteFile(filepath.Join(root, imagePinDir, "garbage.json"), []byte("{"), 0o640))

	pinned, err := loadNodeImagePins(root, time.Now(), imagePinTTL(10*time.Minute))
	require.NoError(t, err)
	require.Empty(t, pinned)
	removed, err := garbageCollectImages(root, 0, map[string]int64{}, pinned)
	require.NoError(t, err)
	require.Equal(t, []string{image}, removed)
}

// A directory without a committed manifest is a pull in progress (the agent
// writes manifest.json last) until it has been idle for the grace window.
func TestGarbageCollectSkipsPullsInProgress(t *testing.T) {
	root := t.TempDir()
	path, err := imageCachePath(root, "tpl-pulling")
	require.NoError(t, err)
	require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o750))
	require.NoError(t, os.WriteFile(path, []byte("partial"), 0o640))
	pulling := imageKey("tpl-pulling")

	removed, err := garbageCollectImages(root, 0, map[string]int64{}, nil)
	require.NoError(t, err)
	require.Empty(t, removed)
	require.True(t, cacheEntryExists(root, pulling))

	stale := time.Now().Add(-2 * imagePullGraceWindow)
	require.NoError(t, os.Chtimes(path, stale, stale))
	removed, err = garbageCollectImages(root, 0, map[string]int64{}, nil)
	require.NoError(t, err)
	require.Equal(t, []string{pulling}, removed, "an abandoned partial pull is collectable")
}

// Sparse rootfs and memory files count the blocks they occupy, not their
// logical size: a 4 GiB sparse file must not push the cache over its limit.
func TestImageDirUsageCountsAllocatedBytes(t *testing.T) {
	root := t.TempDir()
	key := seedCommittedImage(t, root, "tpl-sparse")
	sparse, err := os.OpenFile(filepath.Join(root, imageCacheDir, key, memorySnapshotName), os.O_CREATE|os.O_WRONLY, 0o640)
	require.NoError(t, err)
	require.NoError(t, sparse.Truncate(4<<30))
	require.NoError(t, sparse.Close())

	usage, err := imageDirUsage(filepath.Join(root, imageCacheDir, key))
	require.NoError(t, err)
	require.True(t, usage.committed)
	require.Equal(t, 3, usage.files)
	require.Less(t, usage.allocated, int64(16<<20))
}

// Warm images pinned through PullImage and recently used images are
// published under the Fastlet's owner name; Close removes the file.
func TestBackendPublishesAndRemovesImagePins(t *testing.T) {
	root := t.TempDir()
	services := &firecrackerBackendServices{podUID: "pod-a"}
	services.config.StateRoot = root

	services.pinImage("tpl-warm")
	services.noteImageUse("tpl-recent")
	services.publishImagePins(true)

	payload, err := os.ReadFile(imagePinPath(root, "pod-a"))
	require.NoError(t, err)
	var pins imagePinFile
	require.NoError(t, json.Unmarshal(payload, &pins))
	require.ElementsMatch(t, []string{imageKey("tpl-warm"), imageKey("tpl-recent")}, pins.Images)
	require.WithinDuration(t, time.Now(), pins.UpdatedAt, time.Minute)

	services.mu.Lock()
	services.recentImages[imageKey("tpl-recent")] = time.Now().Add(-2 * imageRecentUseWindow)
	services.mu.Unlock()
	_, _, keys := services.currentImagePins(time.Now())
	require.Equal(t, []string{imageKey("tpl-warm")}, keys, "recent uses expire, warm pins stay")

	services.mu.Lock()
	services.removeImagePinsLocked()
	services.mu.Unlock()
	_, err = os.Stat(imagePinPath(root, "pod-a"))
	require.True(t, os.IsNotExist(err))
	services.pinImage("tpl-after-close")
	_, err = os.Stat(imagePinPath(root, "pod-a"))
	require.True(t, os.IsNotExist(err), "nothing is published after Close")
}
