package firecracker

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"fast-sandbox/internal/artifacts"
	"fast-sandbox/internal/ocitemplate"
	runtimecontract "fast-sandbox/internal/runtime/contract"
	agentpull "fast-sandbox/internal/runtime/firecracker/agent"
)

// imageCachePinMu synchronizes image-cache GC eviction against relinking an
// existing cache entry into a new publishing task's staging directory so GC
// cannot remove an entry between its nlink re-check and os.RemoveAll while a
// concurrent relink is establishing a pin.
var imageCachePinMu sync.RWMutex

// imageCacheDir holds content-addressed rootfs images:
//
//	<StateRoot>/images/<digest>/rootfs.img
//
// Images are produced by the OCI conversion pipeline (out of band); the
// driver never converts an image on the Sandbox create hot path.
const imageCacheDir = "images"

// rootfsImageName is the converted rootfs file inside each image directory.
const rootfsImageName = "rootfs.img"

// ErrImageNotReady reports that a rootfs image has not been converted and
// cached yet; the conversion build job must run before the Sandbox can boot.
// The sentinel lives in the runtime contract so the firecracker runtime-agent
// pull layer can reuse it; this alias keeps the driver's exported identity.
var ErrImageNotReady = runtimecontract.ErrImageNotReady

// imageKey derives the content-addressed cache key of an image reference.
func imageKey(image string) string {
	digest := sha256.Sum256([]byte(image))
	return hex.EncodeToString(digest[:])
}

// imageCachePath returns the rootfs image path for an image reference. The
// cache key is the reference digest, not the reference string, so cache
// entries are stable across naming schemes.
func imageCachePath(stateRoot, image string) (string, error) {
	if strings.TrimSpace(image) == "" {
		return "", fmt.Errorf("%w: image reference is required", ErrInvalidConfig)
	}
	return filepath.Join(stateRoot, imageCacheDir, imageKey(image), rootfsImageName), nil
}

// resolveRootfsImage returns the cached rootfs image path or ErrImageNotReady
// when the conversion pipeline has not produced it yet.
func resolveRootfsImage(stateRoot, image string) (string, error) {
	path, err := imageCachePath(stateRoot, image)
	if err != nil {
		return "", err
	}
	if info, err := os.Stat(path); err != nil || info.IsDir() {
		return "", fmt.Errorf("%w: %q", ErrImageNotReady, image)
	}
	// Local and agent-unreachable restores must not bypass the removal of
	// OverlayBD object-store templates by reusing an old raw-file cache.
	payload, err := os.ReadFile(cachedManifestPath(stateRoot, image))
	if err == nil {
		document, err := artifacts.DecodeVMManifest(payload)
		if err != nil {
			return "", fmt.Errorf("%w: %w", ErrInvalidConfig, err)
		}
		if len(document.Files) == 0 {
			return "", fmt.Errorf("%w: cached native image has no files", ErrInvalidConfig)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	return path, nil
}

// verifyRestorableImage checks the native restore set in the local cache;
// OCI references defer storage preparation to fsb-vm. For native images this is
// the single readiness criterion shared by async delivery and EnsureSandbox,
// so a partially delivered cache (rootfs committed while vmstate/memory are
// still transferring) never reports ready. Without it, a parked boot worker
// polls EnsureSandbox in the delivery window, and every attempt acquires a
// network slot only to release-destroy it on the snapshot check — burning
// the slot pool faster than replenishment and failing the cold create.
func verifyRestorableImage(stateRoot, image string) error {
	if strings.HasPrefix(image, ocitemplate.Prefix) {
		// OCI storage is prepared on demand by fsb-vm, not delivered by the agent.
		return validateOCIReference(image)
	}
	if isProvisionalOCICheckpointRef(image) {
		if _, _, ok := parseProvisionalOCICheckpointRef(image); !ok {
			return fmt.Errorf("%w: invalid provisional OCI checkpoint reference %q", ErrInvalidConfig, image)
		}
		return nil
	}
	if _, err := resolveRootfsImage(stateRoot, image); err != nil {
		return err
	}
	if payload, err := os.ReadFile(cachedManifestPath(stateRoot, image)); err == nil {
		if document, err := artifacts.DecodeVMManifest(payload); err == nil && document.IsRootfsOnly() {
			ready, err := agentpull.ImageReady(stateRoot, image)
			if err != nil {
				return err
			}
			if !ready {
				return ErrImageNotReady
			}
			return nil
		}
	}
	if _, _, err := resolveRestoreSnapshotFiles(stateRoot, image); err != nil {
		return err
	}
	return nil
}

// verifyDeliveredImage is verifyRestorableImage plus, when requireCommit is
// set, the pull's commit point. The runtime-agent renames rootfs, vmstate and
// memory into the cache before it writes manifest.json, so in agent mode the
// artifacts alone can be a pull still inside its commit window; reporting it
// delivered lets the boot worker reach the restore path, which reads the
// manifest, while it is absent. Callers set requireCommit only in agent mode:
// a local-mode cache is hand-seeded and may have no manifest at all.
func verifyDeliveredImage(stateRoot, image string, requireCommit bool) error {
	if err := verifyRestorableImage(stateRoot, image); err != nil {
		return err
	}
	if !requireCommit || isOCICheckpointOrTemplateRef(image) {
		return nil
	}
	if _, err := os.Stat(cachedManifestPath(stateRoot, image)); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("%w: %q has no committed manifest yet", ErrImageNotReady, image)
		}
		return err
	}
	return nil
}

// listCachedImages returns the converted image references stored under the
// StateRoot, keyed by their content-addressed cache directory.
func listCachedImages(stateRoot string) ([]string, error) {
	base := filepath.Join(stateRoot, imageCacheDir)
	entries, err := os.ReadDir(base)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	images := make([]string, 0, len(entries))
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		if _, err := os.Stat(filepath.Join(base, entry.Name(), rootfsImageName)); err == nil {
			images = append(images, entry.Name())
		}
	}
	return images, nil
}

// instanceRootfsName is the per-Sandbox writable copy of the cached rootfs.
// The cached image stays immutable and content-addressed; the instance copy
// is the VM root drive.
const instanceRootfsName = "rootfs.img"

func copyFile(source, target string) error {
	return copyFileContext(context.Background(), source, target, writableDiskFileMode)
}

// defaultImageCacheLimitBytes bounds the converted-image cache, measured in
// allocated bytes (rootfs and memory files are sparse). When the cache exceeds
// it, the GC evicts unreferenced images in least-frequently-used order.
const defaultImageCacheLimitBytes = 20 << 30

// imagePullGraceWindow protects an image directory that has no committed
// manifest yet (the runtime-agent writes manifest.json last): it is a pull in
// progress until it has been idle this long.
const imagePullGraceWindow = 30 * time.Minute

// garbageCollectImages evicts cached images to keep the cache under
// limitBytes. Candidates are images that no Sandbox on the node references
// and that no Fastlet on the node pins (pinned: warm, in-flight and recently
// used images published under pins/, see pins.go); among them the least
// frequently used (recorded in memory by the driver, not derived from
// filesystem timestamps) are removed first, newest/unknown entries counting as
// zero uses. Sizes are allocated bytes, so sparse rootfs and memory files
// count what they occupy. A directory without a committed manifest that was
// written recently is a pull in progress and is never removed.
//
// References are read from the durable per-Sandbox state, so a VM that died
// with its Fastlet still pins its image until its state directory is removed.
// A Sandbox also pins the cache entry it was restored from (the checkpoint of
// a resume): its rootfs is an independent reflink copy, but its later
// snapshots read that entry's manifest as their source image. A Sandbox whose
// state cannot be read aborts the whole collection: it might reference an
// image, and the cost of keeping a few hundred MiB beats breaking a
// recoverable Sandbox.
type gcImageEntry struct {
	digest string
	bytes  int64
	uses   int64
}

func isCachedImagePinned(stateRoot, digest string) bool {
	info, err := os.Stat(filepath.Join(stateRoot, imageCacheDir, digest, rootfsImageName))
	if err != nil {
		return false
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	return ok && stat.Nlink > 1
}

func collectReferencedImageKeys(stateRoot string) (map[string]struct{}, error) {
	referenced := make(map[string]struct{})
	directories, err := listSandboxDirs(stateRoot)
	if err != nil {
		return nil, err
	}
	for _, directory := range directories {
		state, err := loadState(directory)
		if err != nil {
			// A directory without durable state is a deletion in progress;
			// it pins no image. Any other read failure aborts the whole
			// collection: the Sandbox might reference an image, and keeping a
			// few hundred MiB beats breaking a recoverable Sandbox.
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			return nil, fmt.Errorf("read Sandbox state %s for image GC: %w", directory, err)
		}
		referenced[imageKey(state.Config.Desired.Image)] = struct{}{}
		if source, err := restoreReference(state.Config.Desired); err == nil {
			referenced[imageKey(source)] = struct{}{}
		}
	}
	return referenced, nil
}

func collectEvictableImages(stateRoot string, referenced map[string]struct{}, useCount map[string]int64) ([]gcImageEntry, int64, error) {
	cached, err := listCachedImages(stateRoot)
	if err != nil {
		return nil, 0, err
	}
	entries := make([]gcImageEntry, 0, len(cached))
	total := int64(0)
	now := time.Now()
	for _, digest := range cached {
		// Only content-addressed cache directories (64 lowercase hex chars)
		// are eligible; anything else in the cache root is left untouched.
		if !validImageDigest(digest) {
			continue
		}
		info, err := os.Stat(filepath.Join(stateRoot, imageCacheDir, digest, rootfsImageName))
		if err != nil {
			continue
		}
		// Publishing windows link the staged artifact set into the cache
		// entry (st_nlink >= 2) so the upload can still read its staging
		// copy. Such entries are pinned until staging is removed and are
		// never eviction candidates — but their bytes still count toward
		// the limit, so reclaimable entries stay eligible for eviction
		// while the pins hold.
		usage, err := imageDirUsage(filepath.Join(stateRoot, imageCacheDir, digest))
		if err != nil || usage.files == 0 {
			continue
		}
		total += usage.allocated
		if stat, ok := info.Sys().(*syscall.Stat_t); ok && stat.Nlink > 1 {
			continue
		}
		if _, used := referenced[digest]; used {
			continue
		}
		if !usage.committed && now.Sub(usage.newest) < imagePullGraceWindow {
			continue
		}
		entries = append(entries, gcImageEntry{digest: digest, bytes: usage.allocated, uses: useCount[digest]})
	}
	// Least-frequently-used first; ties resolve deterministically by digest.
	sort.Slice(entries, func(i, j int) bool {
		if entries[i].uses != entries[j].uses {
			return entries[i].uses < entries[j].uses
		}
		return entries[i].digest < entries[j].digest
	})
	return entries, total, nil
}

func evictCachedImageIfUnpinned(stateRoot, digest string) (bool, error) {
	imageCachePinMu.Lock()
	defer imageCachePinMu.Unlock()
	if isCachedImagePinned(stateRoot, digest) {
		return false, nil
	}
	if err := os.RemoveAll(filepath.Join(stateRoot, imageCacheDir, digest)); err != nil {
		return false, err
	}
	return true, nil
}

func garbageCollectImages(stateRoot string, limitBytes int64, useCount map[string]int64, pinned map[string]struct{}) ([]string, error) {
	referenced, err := collectReferencedImageKeys(stateRoot)
	if err != nil {
		return nil, err
	}
	for key := range pinned {
		referenced[key] = struct{}{}
	}
	reclaimOrphanedSnapshotCacheStaging(stateRoot)
	entries, total, err := collectEvictableImages(stateRoot, referenced, useCount)
	if err != nil {
		return nil, err
	}
	removed := make([]string, 0, len(entries))
	for _, candidate := range entries {
		if total <= limitBytes {
			break
		}
		// Re-check under imageCachePinMu before removing so eviction never
		// races away an entry a concurrent publishing task just pinned.
		evicted, err := evictCachedImageIfUnpinned(stateRoot, candidate.digest)
		if err != nil {
			return removed, err
		}
		if !evicted {
			continue
		}
		total -= candidate.bytes
		removed = append(removed, candidate.digest)
	}
	return removed, nil
}

// imageUsage summarizes one image cache directory.
type imageUsage struct {
	files     int
	allocated int64
	newest    time.Time
	committed bool
}

// imageDirUsage sums the allocated bytes of the regular files of an image
// directory and reports whether its manifest (the commit point) exists.
func imageDirUsage(directory string) (imageUsage, error) {
	var usage imageUsage
	entries, err := os.ReadDir(directory)
	if err != nil {
		return usage, err
	}
	for _, item := range entries {
		info, err := item.Info()
		if err != nil || !info.Mode().IsRegular() {
			continue
		}
		usage.files++
		usage.allocated += allocatedBytes(info)
		if info.ModTime().After(usage.newest) {
			usage.newest = info.ModTime()
		}
		if item.Name() == "manifest.json" {
			usage.committed = true
		}
	}
	return usage, nil
}

// allocatedBytes is the space a file occupies on disk (sparse-aware), falling
// back to its logical size when the platform does not report blocks.
func allocatedBytes(info os.FileInfo) int64 {
	if stat, ok := info.Sys().(*syscall.Stat_t); ok {
		return int64(stat.Blocks) * 512 //nolint:unconvert // Blocks is int64 on linux, not on every platform
	}
	return info.Size()
}

// validImageDigest reports whether name is a lowercase sha256 hex digest.
func validImageDigest(name string) bool {
	if len(name) != sha256.Size*2 {
		return false
	}
	for _, character := range name {
		if !((character >= '0' && character <= '9') || (character >= 'a' && character <= 'f')) {
			return false
		}
	}
	return true
}
