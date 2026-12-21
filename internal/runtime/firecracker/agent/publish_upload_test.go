package agent

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"fast-sandbox/internal/artifacts"
)

// multipartStore is a fake S3 endpoint with whole-object PUTs and multipart
// uploads. visible records the order in which objects became readable.
type multipartStore struct {
	mu       sync.Mutex
	objects  map[string][]byte
	visible  []string
	uploads  map[string]map[int][]byte
	aborted  []string
	queries  []string
	authed   []string
	failPart map[int]int // part number -> status to answer (once per entry in failOnce)
	failOnce map[int]bool
	nextID   int
}

func newMultipartStore() *multipartStore {
	return &multipartStore{
		objects: map[string][]byte{}, uploads: map[string]map[int][]byte{},
		failPart: map[int]int{}, failOnce: map[int]bool{},
	}
}

func (s *multipartStore) handle(w http.ResponseWriter, r *http.Request) {
	key := strings.Trim(r.URL.Path, "/")
	query := r.URL.Query()
	body, _ := io.ReadAll(r.Body)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.queries = append(s.queries, r.Method+" "+r.URL.RawQuery)
	s.authed = append(s.authed, r.Header.Get("Authorization"))
	switch {
	case r.Method == http.MethodPost && query.Has("uploads"):
		s.nextID++
		id := "upload-" + strconv.Itoa(s.nextID)
		s.uploads[id] = map[int][]byte{}
		_, _ = fmt.Fprintf(w, "<InitiateMultipartUploadResult><Key>%s</Key><UploadId>%s</UploadId></InitiateMultipartUploadResult>", key, id)
	case r.Method == http.MethodPut && query.Has("partNumber"):
		number, _ := strconv.Atoi(query.Get("partNumber"))
		if status, ok := s.failPart[number]; ok {
			if s.failOnce[number] {
				delete(s.failPart, number)
			}
			w.WriteHeader(status)
			return
		}
		parts, ok := s.uploads[query.Get("uploadId")]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		parts[number] = body
		w.Header().Set("ETag", fmt.Sprintf(`"etag-%d"`, number))
	case r.Method == http.MethodPost && query.Has("uploadId"):
		parts := s.uploads[query.Get("uploadId")]
		numbers := make([]int, 0, len(parts))
		for number := range parts {
			numbers = append(numbers, number)
		}
		sort.Ints(numbers)
		var object []byte
		for i, number := range numbers {
			if number != i+1 || !bytes.Contains(body, []byte(fmt.Sprintf(`<PartNumber>%d</PartNumber><ETag>&#34;etag-%d&#34;</ETag>`, number, number))) {
				_, _ = w.Write([]byte("<Error><Code>InvalidPart</Code></Error>"))
				return
			}
			object = append(object, parts[number]...)
		}
		delete(s.uploads, query.Get("uploadId"))
		s.objects[key] = object
		s.visible = append(s.visible, key)
		_, _ = w.Write([]byte("<CompleteMultipartUploadResult/>"))
	case r.Method == http.MethodDelete && query.Has("uploadId"):
		delete(s.uploads, query.Get("uploadId"))
		s.aborted = append(s.aborted, key)
		w.WriteHeader(http.StatusNoContent)
	case r.Method == http.MethodPut:
		s.objects[key] = body
		s.visible = append(s.visible, key)
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

// stageLargeArtifactSet stages a native set whose memory and rootfs are
// several parts long, with a manifest that matches their contents.
func stageLargeArtifactSet(t *testing.T) (string, map[string][]byte) {
	t.Helper()
	dir := t.TempDir()
	contents := map[string][]byte{
		"rootfs.ext4":  randomBytes(t, 11<<20+123),
		"vmstate.snap": []byte("vmstate"),
		"memory.snap":  randomBytes(t, 17<<20+7),
	}
	files := map[string]artifacts.ManifestFile{}
	for name, content := range contents {
		files[name] = artifacts.ManifestFile{SHA256: artifacts.SHA256Of(content), SizeBytes: int64(len(content))}
		require.NoError(t, os.WriteFile(filepath.Join(dir, name), content, 0o644))
	}
	manifest := artifacts.VMManifest{
		SchemaVersion: artifacts.VMManifestVersion,
		Runtime:       "firecracker",
		Machine:       artifacts.VMMachine{VCPUCount: 2, MemoryMiB: 1024, RootfsSizeMiB: 12, RootfsDriveID: "rootfs", RootfsDrivePath: "rootfs.img"},
		Kernel:        artifacts.VMKernel{Version: "6.1.177"},
		Compatibility: artifacts.SnapshotCompatibility{CPUArch: "x86_64", FirecrackerVersion: "1.16.1", CPUTemplate: artifacts.CPUTemplateNone, Vendor: artifacts.VendorGenuineIntel, CPUFamily: 6, CPUModel: 85, CPUStepping: 7},
		Files:         files,
	}
	manifestBytes, err := artifacts.MarshalVMManifest(manifest)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(dir, "manifest.json"), manifestBytes, 0o644))
	contents["manifest.json"] = manifestBytes
	contents["SHA256SUMS"] = []byte("sums\n")
	require.NoError(t, os.WriteFile(filepath.Join(dir, "SHA256SUMS"), contents["SHA256SUMS"], 0o644))
	return dir, contents
}

func randomBytes(t *testing.T, n int) []byte {
	t.Helper()
	payload := make([]byte, n)
	_, err := rand.Read(payload)
	require.NoError(t, err)
	return payload
}

var parallelTransfer = PublishTransfer{
	Concurrency:             4,
	MultipartThresholdBytes: 5 << 20,
	MultipartPartBytes:      5 << 20,
	MultipartConcurrency:    3,
}

func newMultipartClient(t *testing.T, store *multipartStore, transfer PublishTransfer) *Client {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(store.handle))
	t.Cleanup(server.Close)
	client, err := NewClient("s3://bucket/publish", writeCredential(), WithEndpoint(server.URL), WithPublishTransfer(transfer))
	require.NoError(t, err)
	client.s3.retryDelay = time.Millisecond
	return client
}

// Concurrent files and multipart parts store the same objects under the
// same keys as one PUT at a time, and keep the commit order: every set
// file before the manifest, the index last.
func TestParallelPublishStoresIdenticalObjectsInCommitOrder(t *testing.T) {
	store := newMultipartStore()
	store.failPart[2], store.failOnce[2] = http.StatusInternalServerError, true // one transient part failure
	client := newMultipartClient(t, store, parallelTransfer)
	dir, contents := stageLargeArtifactSet(t)

	result, err := client.PublishImage(t.Context(), "", "app-v3", dir)
	require.NoError(t, err)

	base := "bucket/publish/" + artifacts.Digest16(contents["manifest.json"])
	require.Equal(t, "s3://bucket/publish/"+artifacts.Digest16(contents["manifest.json"])+"/manifest.json", result.ManifestRef)
	for name, content := range contents {
		require.True(t, bytes.Equal(content, store.objects[base+"/"+name]), "%s is stored byte for byte", name)
	}
	visible := store.visible
	require.Len(t, visible, 6)
	require.Equal(t, base+"/manifest.json", visible[4], "the manifest lands after every set file")
	require.Equal(t, "bucket/publish/index/"+artifacts.ImageIndexKey("app-v3")+".json", visible[5], "the index lands last")
	require.Empty(t, store.uploads, "every multipart upload completed")
	require.Empty(t, store.aborted)

	// The query goes out in SigV4 canonical form, and writes are signed with
	// the write credential.
	require.Contains(t, store.queries, "POST uploads=")
	require.Contains(t, store.queries, "PUT partNumber=1&uploadId=upload-1")
	for _, authorization := range store.authed {
		require.Contains(t, authorization, "Credential=writer/")
	}
}

// A part that fails for good aborts its upload and fails the publish
// before the manifest: the set never becomes addressable.
func TestParallelPublishPartFailureAbortsAndCommitsNothing(t *testing.T) {
	store := newMultipartStore()
	store.failPart[3] = http.StatusForbidden
	client := newMultipartClient(t, store, parallelTransfer)
	dir, contents := stageLargeArtifactSet(t)

	_, err := client.PublishImage(t.Context(), "", "app-v3", dir)
	require.Error(t, err)
	base := "bucket/publish/" + artifacts.Digest16(contents["manifest.json"])
	require.NotContains(t, store.objects, base+"/manifest.json")
	require.NotEmpty(t, store.aborted, "the failed multipart upload is aborted")
	require.Empty(t, store.uploads, "no upload is left open")
}

// The zero value keeps one whole-file PUT at a time.
func TestZeroPublishTransferUploadsWholeFilesInOrder(t *testing.T) {
	store := newMultipartStore()
	client := newMultipartClient(t, store, PublishTransfer{})
	dir, contents := stageLargeArtifactSet(t)

	_, err := client.PublishImage(t.Context(), "", "app-v3", dir)
	require.NoError(t, err)
	base := "bucket/publish/" + artifacts.Digest16(contents["manifest.json"])
	require.Equal(t, []string{
		base + "/rootfs.ext4", base + "/vmstate.snap", base + "/memory.snap", base + "/SHA256SUMS",
		base + "/manifest.json", "bucket/publish/index/" + artifacts.ImageIndexKey("app-v3") + ".json",
	}, store.visible)
	for _, query := range store.queries {
		require.Equal(t, "PUT ", query, "no multipart request")
	}
}

func TestPublishTransferPartBytes(t *testing.T) {
	require.Equal(t, int64(64<<20), PublishTransfer{}.partBytes(1<<30))
	require.Equal(t, int64(5<<20), PublishTransfer{MultipartPartBytes: 1 << 20}.partBytes(1<<30), "raised to the S3 minimum")
	part := PublishTransfer{MultipartPartBytes: 5 << 20}.partBytes(100 << 30)
	require.LessOrEqual(t, (int64(100<<30)+part-1)/part, int64(maxMultipartParts), "at most 10000 parts")
	require.Zero(t, part%(1<<20))
	require.Equal(t, defaultMultipartConcurrency, PublishTransfer{}.partConcurrency())
}

// runBounded stops starting jobs after the first failure and cancels the
// running ones.
func TestRunBoundedCancelsAfterFirstFailure(t *testing.T) {
	var started, cancelled atomic.Int32
	boom := errors.New("boom")
	err := runBounded(context.Background(), 2, 50, func(ctx context.Context, i int) error {
		started.Add(1)
		if i == 0 {
			return boom
		}
		select {
		case <-ctx.Done():
			cancelled.Add(1)
		case <-time.After(5 * time.Second):
		}
		return ctx.Err()
	})
	require.ErrorIs(t, err, boom)
	require.Less(t, started.Load(), int32(50))

	var order []int
	require.NoError(t, runBounded(context.Background(), 1, 3, func(_ context.Context, i int) error {
		order = append(order, i)
		return nil
	}))
	require.Equal(t, []int{0, 1, 2}, order, "a limit of 1 runs in order")
}
