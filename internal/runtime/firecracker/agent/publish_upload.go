package agent

import (
	"context"
	"sync"
)

// PublishTransfer tunes how PublishImage uploads a staged artifact set. The
// zero value keeps one whole-file PUT at a time. Whatever the settings, the
// stored objects, their keys and the commit order are the same: artifacts
// and SHA256SUMS first, the manifest after all of them, the index last.
type PublishTransfer struct {
	// Concurrency is how many staged files upload at once (<= 1: one at a
	// time).
	Concurrency int
	// MultipartThresholdBytes splits a file of at least this size into a
	// parallel S3 multipart upload (<= 0: never).
	MultipartThresholdBytes int64
	// MultipartPartBytes is the part size (0: 64 MiB). It is raised to the
	// S3 minimum of 5 MiB, and as far as needed to stay within 10000 parts.
	MultipartPartBytes int64
	// MultipartConcurrency is how many parts of one file upload at once
	// (0: 4).
	MultipartConcurrency int
}

const (
	defaultMultipartPartBytes   = 64 << 20
	minMultipartPartBytes       = 5 << 20
	maxMultipartParts           = 10000
	defaultMultipartConcurrency = 4
)

// partBytes is the part size for a file of size bytes.
func (t PublishTransfer) partBytes(size int64) int64 {
	part := t.MultipartPartBytes
	if part <= 0 {
		part = defaultMultipartPartBytes
	}
	part = max(part, minMultipartPartBytes)
	if minimum := (size + maxMultipartParts - 1) / maxMultipartParts; part < minimum {
		part = (minimum + (1 << 20) - 1) &^ ((1 << 20) - 1) // whole MiB
	}
	return part
}

func (t PublishTransfer) partConcurrency() int {
	if t.MultipartConcurrency <= 0 {
		return defaultMultipartConcurrency
	}
	return t.MultipartConcurrency
}

// putFiles uploads the named staged files under base, up to
// publish.Concurrency at a time. The first failure cancels the others; it
// returns that failure and the name of its file.
func (c *Client) putFiles(ctx context.Context, dir, base string, names []string) (string, error) {
	var (
		mu       sync.Mutex
		failed   string
		firstErr error
	)
	err := runBounded(ctx, c.publish.Concurrency, len(names), func(ctx context.Context, i int) error {
		err := c.putFile(ctx, dir, names[i], base+"/"+names[i])
		if err != nil {
			mu.Lock()
			if firstErr == nil {
				failed, firstErr = names[i], err
			}
			mu.Unlock()
		}
		return err
	})
	if err == nil {
		return "", nil
	}
	if firstErr != nil {
		return failed, firstErr
	}
	return "", err
}

// runBounded runs job(0..n-1) with at most limit running at once (<= 1:
// in order, one at a time). The first error cancels the context of the
// rest and is returned once every started job has finished.
func runBounded(ctx context.Context, limit, n int, job func(context.Context, int) error) error {
	if limit <= 1 {
		for i := range n {
			if err := job(ctx, i); err != nil {
				return err
			}
		}
		return nil
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var (
		wg       sync.WaitGroup
		once     sync.Once
		firstErr error
	)
	slots := make(chan struct{}, limit)
	for i := range n {
		select {
		case slots <- struct{}{}:
		case <-ctx.Done():
		}
		if ctx.Err() != nil {
			break
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() { <-slots }()
			if err := job(ctx, i); err != nil {
				once.Do(func() { firstErr = err; cancel() })
			}
		}()
	}
	wg.Wait()
	if firstErr != nil {
		return firstErr
	}
	return ctx.Err()
}
