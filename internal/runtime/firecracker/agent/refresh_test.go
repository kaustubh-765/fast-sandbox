package agent

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"fast-sandbox/internal/artifacts"
	agentprotocol "fast-sandbox/internal/runtime/firecracker/agent/protocol"
)

// testClock is one manual clock shared by the fake store (Date,
// Last-Modified) and the agent (refreshClock), so ages are exact.
type testClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *testClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *testClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

func useTestClock(t *testing.T, store *fakeObjectStore) *testClock {
	t.Helper()
	clock := &testClock{now: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)}
	store.now = clock.Now
	previous := refreshClock
	refreshClock = clock.Now
	t.Cleanup(func() { refreshClock = previous })
	return clock
}

// setChunkKeys returns the store keys of the chunks a published set binds.
func setChunkKeys(t *testing.T, store *fakeObjectStore, result PublishResult) []string {
	t.Helper()
	index, err := artifacts.ParseChunkIndex(store.object(publishedBase(result) + "/" + artifacts.ChunkIndexName))
	require.NoError(t, err)
	seen := map[string]bool{}
	var keys []string
	for _, file := range index.Files {
		for _, chunk := range file.Chunks {
			key := "publish/" + artifacts.ChunkObjectKey(chunk.SHA256, chunk.Encoding)
			if !seen[key] {
				seen[key] = true
				keys = append(keys, key)
			}
		}
	}
	return keys
}

func chunkPutCount(keys []string) int {
	count := 0
	for _, key := range keys {
		if isChunkKey(key) {
			count++
		}
	}
	return count
}

// pullSet restores a published checkpoint and reports whether it worked,
// checking the restored bytes when it did.
func pullSet(t *testing.T, server *httptest.Server, result PublishResult, files map[string][]byte) error {
	t.Helper()
	stateRoot := t.TempDir()
	reference := artifacts.CheckpointReference(result.ArtifactDigest)
	if err := newTestClient(t, server, TransferConfig{}).PullCheckpoint(context.Background(), stateRoot, reference, result.ManifestRef, result.ArtifactDigest); err != nil {
		return err
	}
	for name, payload := range files {
		cacheName := name
		if name == "rootfs.ext4" {
			cacheName = nativeRootfsCacheName
		}
		got, err := os.ReadFile(filepath.Join(imageDir(stateRoot, reference), cacheName))
		require.NoError(t, err)
		require.True(t, bytes.Equal(payload, got), "%s content differs after restore", name)
	}
	return nil
}

func publishCheckpoint(t *testing.T, client *Client, files map[string][]byte, build string) (PublishResult, error) {
	t.Helper()
	return client.PublishImage(context.Background(), agentprotocol.PublishKindCheckpoint, "", stageSet(t, files, map[string]any{"rebuild": build}))
}

// A chunk younger than R in store time is reused as is; an older one is
// rewritten onto itself (same bytes) before the new set binds it.
func TestChunkReuseRefreshesOnlyOldChunks(t *testing.T) {
	store := newFakeObjectStore()
	clock := useTestClock(t, store)
	server := httptest.NewServer(http.HandlerFunc(store.handle))
	defer server.Close()
	files := stagedFiles()

	first, err := publishCheckpoint(t, newTestClient(t, server, chunkedTransfer(TransferCompressionNone)), files, "first")
	require.NoError(t, err)
	chunkKeys := setChunkKeys(t, store, first)
	original := map[string][]byte{}
	for _, key := range chunkKeys {
		original[key] = store.object(key)
	}

	clock.Advance(chunkRefreshAge - time.Hour)
	puts := len(store.putKeys())
	_, err = publishCheckpoint(t, newTestClient(t, server, chunkedTransfer(TransferCompressionNone)), files, "young")
	require.NoError(t, err)
	require.Empty(t, store.copyKeys(), "chunks younger than R are reused without a refresh")
	require.Zero(t, chunkPutCount(store.putKeys()[puts:]))

	clock.Advance(2 * time.Hour)
	puts = len(store.putKeys())
	old, err := publishCheckpoint(t, newTestClient(t, server, chunkedTransfer(TransferCompressionNone)), files, "old")
	require.NoError(t, err)
	require.ElementsMatch(t, chunkKeys, store.copyKeys(), "every chunk older than R is refreshed once")
	require.Zero(t, chunkPutCount(store.putKeys()[puts:]), "a refresh moves no chunk bytes")
	for _, key := range chunkKeys {
		require.Equal(t, original[key], store.object(key), "refresh keeps the stored bytes")
	}
	require.NoError(t, pullSet(t, server, old, files))
}

// A remembered chunk is trusted only until R has passed since its store
// write; then it is checked again and refreshed.
func TestKnownChunksExpireAfterRefreshAge(t *testing.T) {
	store := newFakeObjectStore()
	clock := useTestClock(t, store)
	server := httptest.NewServer(http.HandlerFunc(store.handle))
	defer server.Close()
	files := stagedFiles()
	client := newTestClient(t, server, chunkedTransfer(TransferCompressionNone))

	_, err := publishCheckpoint(t, client, files, "first")
	require.NoError(t, err)
	heads := store.headCount()

	clock.Advance(chunkRefreshAge - time.Minute)
	_, err = publishCheckpoint(t, client, files, "second")
	require.NoError(t, err)
	require.Equal(t, heads, store.headCount(), "fresh known chunks skip the HEAD")
	require.Empty(t, store.copyKeys())

	clock.Advance(2 * time.Minute)
	result, err := publishCheckpoint(t, client, files, "third")
	require.NoError(t, err)
	require.Greater(t, store.headCount(), heads, "expired known chunks are checked again")
	require.ElementsMatch(t, setChunkKeys(t, store, result), store.copyKeys())

	// Refreshed chunks are fresh again: the next publish trusts them.
	heads = store.headCount()
	_, err = publishCheckpoint(t, client, files, "fourth")
	require.NoError(t, err)
	require.Equal(t, heads, store.headCount())
}

// A store that refuses CopyObject gets the same raw bytes uploaded again.
func TestChunkRefreshFallsBackToUploadWhenCopyRefused(t *testing.T) {
	store := newFakeObjectStore()
	clock := useTestClock(t, store)
	server := httptest.NewServer(http.HandlerFunc(store.handle))
	defer server.Close()
	files := stagedFiles()

	first, err := publishCheckpoint(t, newTestClient(t, server, chunkedTransfer(TransferCompressionNone)), files, "first")
	require.NoError(t, err)
	chunkKeys := setChunkKeys(t, store, first)
	versions := map[string]string{}
	for _, key := range chunkKeys {
		versions[key] = store.currentVersion(key)
	}

	clock.Advance(chunkRefreshAge + time.Hour)
	store.refuseCopy = true
	puts := len(store.putKeys())
	result, err := publishCheckpoint(t, newTestClient(t, server, chunkedTransfer(TransferCompressionNone)), files, "second")
	require.NoError(t, err)
	require.Empty(t, store.copyKeys())
	var reput []string
	for _, key := range store.putKeys()[puts:] {
		if isChunkKey(key) {
			reput = append(reput, key)
		}
	}
	require.ElementsMatch(t, chunkKeys, reput, "each old chunk is uploaded again")
	for _, key := range chunkKeys {
		require.NotEqual(t, versions[key], store.currentVersion(key), "the upload is a new, fresh version")
	}
	require.NoError(t, pullSet(t, server, result, files))
}

// A zstd chunk that cannot be refreshed in place and re-encodes to a
// different length (an encoder change) is bound under its raw key instead.
func TestZstdChunkRefreshFallsBackToRawKey(t *testing.T) {
	store := newFakeObjectStore()
	clock := useTestClock(t, store)
	server := httptest.NewServer(http.HandlerFunc(store.handle))
	defer server.Close()
	files := stagedFiles()

	// Seed every data chunk as written by a different zstd encoder: two
	// concatenated frames decode to the same block at a different length.
	differs := 0
	for _, payload := range files {
		for offset := 0; offset < len(payload); offset += testChunkSize {
			block := payload[offset:min(offset+testChunkSize, len(payload))]
			if artifacts.IsZero(block) {
				continue
			}
			sum := sha256Hex(block)
			half := len(block) / 2
			encoded := chunkEncoder().EncodeAll(block[half:], chunkEncoder().EncodeAll(block[:half], nil))
			if len(encoded) != len(chunkEncoder().EncodeAll(block, nil)) {
				differs++
			}
			store.setObject("publish/"+artifacts.ChunkObjectKey(sum, artifacts.ChunkEncodingZstd), encoded)
		}
	}
	require.Positive(t, differs, "the seed must differ in length for at least one chunk")

	clock.Advance(chunkRefreshAge + time.Hour)
	store.refuseCopy = true
	result, err := publishCheckpoint(t, newTestClient(t, server, chunkedTransfer(TransferCompressionZstd)), files, "zstd")
	require.NoError(t, err)

	index, err := artifacts.ParseChunkIndex(store.object(publishedBase(result) + "/" + artifacts.ChunkIndexName))
	require.NoError(t, err)
	raw := 0
	for _, file := range index.Files {
		for _, chunk := range file.Chunks {
			key := "publish/" + artifacts.ChunkObjectKey(chunk.SHA256, chunk.Encoding)
			require.Len(t, store.object(key), int(chunk.StoredSize), "index size matches the stored object %s", key)
			if chunk.Encoding == artifacts.ChunkEncodingRaw {
				raw++
				require.False(t, strings.HasSuffix(key, ".zst"))
			}
		}
	}
	require.Positive(t, raw, "chunks whose re-encoding differs are bound raw")
	require.NoError(t, pullSet(t, server, result, files))
}

// A publish must bind its chunk index within P_max of its first reuse; a
// slower one fails before the chunk index or manifest is written.
func TestChunkPublishWindowExceededFails(t *testing.T) {
	store := newFakeObjectStore()
	clock := useTestClock(t, store)
	files := stagedFiles()
	slow := false
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if slow && r.Method == http.MethodHead {
			clock.Advance(chunkPublishWindow / 2) // each chunk check takes half of P_max
		}
		store.handle(w, r)
	}))
	defer server.Close()

	_, err := publishCheckpoint(t, newTestClient(t, server, chunkedTransfer(TransferCompressionNone)), files, "first")
	require.NoError(t, err)

	// One worker, so chunk checks are sequential: the first reuse happens
	// after the first check, the chunk index after the last.
	slow = true
	puts := len(store.putKeys())
	sequential := chunkedTransfer(TransferCompressionNone)
	sequential.Concurrency = 1
	_, err = publishCheckpoint(t, newTestClient(t, server, sequential), files, "slow")
	require.ErrorContains(t, err, "chunk publish window")
	for _, key := range store.putKeys()[puts:] {
		require.NotEqual(t, artifacts.ChunkIndexName, filepath.Base(key))
		require.NotEqual(t, publishManifestName, filepath.Base(key))
	}
}

// A legacy publish reuses no chunks, so it neither checks nor refreshes any.
func TestLegacyPublishRefreshesNoChunks(t *testing.T) {
	store := newFakeObjectStore()
	clock := useTestClock(t, store)
	server := httptest.NewServer(http.HandlerFunc(store.handle))
	defer server.Close()
	files := stagedFiles()

	_, err := publishCheckpoint(t, newTestClient(t, server, chunkedTransfer(TransferCompressionNone)), files, "chunked")
	require.NoError(t, err)
	clock.Advance(chunkRefreshAge + time.Hour)
	heads := store.headCount()
	_, err = publishCheckpoint(t, newTestClient(t, server, TransferConfig{}), files, "legacy")
	require.NoError(t, err)
	require.Equal(t, heads, store.headCount())
	require.Empty(t, store.copyKeys())
}

// The GC interleaving of FSEP-0004: GC judges an old chunk (version v1), a
// publisher refreshes it (v2) and binds it, then GC deletes v1 by version
// ID. The new set must stay restorable. The negative control deletes the
// current version instead and shows the test detects a lost chunk.
func TestRefreshedChunkSurvivesVersionedSweep(t *testing.T) {
	store := newFakeObjectStore()
	clock := useTestClock(t, store)
	server := httptest.NewServer(http.HandlerFunc(store.handle))
	defer server.Close()
	files := stagedFiles()

	first, err := publishCheckpoint(t, newTestClient(t, server, chunkedTransfer(TransferCompressionNone)), files, "first")
	require.NoError(t, err)
	chunkKeys := setChunkKeys(t, store, first)
	judged := map[string]string{}
	for _, key := range chunkKeys {
		judged[key] = store.currentVersion(key) // GC's final HEAD: v1
	}

	clock.Advance(chunkRefreshAge + time.Hour)
	result, err := publishCheckpoint(t, newTestClient(t, server, chunkedTransfer(TransferCompressionNone)), files, "refreshing")
	require.NoError(t, err)

	deleteVersion := func(key, version string) {
		request, err := http.NewRequest(http.MethodDelete, server.URL+"/bucket/"+key+"?versionId="+version, nil)
		require.NoError(t, err)
		response, err := http.DefaultClient.Do(request)
		require.NoError(t, err)
		require.NoError(t, response.Body.Close())
	}
	for key, version := range judged {
		deleteVersion(key, version)
	}
	require.NoError(t, pullSet(t, server, result, files), "the refreshed versions survive the sweep")

	for _, key := range chunkKeys {
		deleteVersion(key, store.currentVersion(key))
	}
	require.Error(t, pullSet(t, server, result, files), "negative control: deleting the current version loses the chunk")
}
