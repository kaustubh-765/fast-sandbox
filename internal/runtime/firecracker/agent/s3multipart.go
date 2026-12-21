package agent

import (
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	"k8s.io/klog/v2"
)

// multipartPartAttemptTimeout bounds one part upload attempt. A 64 MiB part
// takes about a second on a healthy path; 5 minutes still allows ~1.7
// Mbit/s. A stalled or dead connection is dropped and the retry dials a
// fresh one, instead of holding the whole publish.
var multipartPartAttemptTimeout = 5 * time.Minute

// multipartControlTimeout bounds one initiate, complete or abort attempt.
var multipartControlTimeout = time.Minute

// maxWriteResponseBytes caps the response body kept from a write request
// (initiate and complete answer with a small XML document).
const maxWriteResponseBytes = 1 << 20

// putFileMultipart uploads the file at path as one object under storeKey
// with an S3 multipart upload: the parts (partBytes each, the last one
// shorter) go up concurrently, at most parallel at a time, and the object
// becomes visible only when the upload completes. The stored object is byte
// for byte the file, as with a single PUT. A failed upload is aborted so the
// store drops its parts.
func (c *s3Client) putFileMultipart(ctx context.Context, storeKey, path string, size, partBytes int64, parallel int) error {
	if !c.writable() {
		return ErrNotWritable
	}
	uploadID, err := c.initiateMultipart(ctx, storeKey)
	if err != nil {
		return err
	}
	parts := int((size + partBytes - 1) / partBytes)
	etags := make([]string, parts)
	err = runBounded(ctx, parallel, parts, func(ctx context.Context, i int) error {
		offset := int64(i) * partBytes
		length := min(partBytes, size-offset)
		header, err := c.write(ctx, http.MethodPut, storeKey,
			[][2]string{{"partNumber", strconv.Itoa(i + 1)}, {"uploadId", uploadID}},
			multipartPartAttemptTimeout, length, func() (io.ReadCloser, error) {
				file, err := os.Open(path)
				if err != nil {
					return nil, err
				}
				return struct {
					io.Reader
					io.Closer
				}{io.NewSectionReader(file, offset, length), file}, nil
			}, nil)
		if err != nil {
			return fmt.Errorf("part %d: %w", i+1, err)
		}
		etag := header.Get("ETag")
		if etag == "" {
			return fmt.Errorf("part %d: no ETag in the response", i+1)
		}
		etags[i] = etag
		return nil
	})
	if err == nil {
		err = c.completeMultipart(ctx, storeKey, uploadID, etags)
	}
	if err != nil {
		c.abortMultipart(ctx, storeKey, uploadID)
		return fmt.Errorf("multipart upload of %s: %w", storeKey, err)
	}
	return nil
}

func (c *s3Client) initiateMultipart(ctx context.Context, storeKey string) (string, error) {
	var result struct {
		UploadID string `xml:"UploadId"`
	}
	_, err := c.write(ctx, http.MethodPost, storeKey, [][2]string{{"uploads", ""}}, multipartControlTimeout, 0, nil,
		func(body []byte) error { return xml.Unmarshal(body, &result) })
	if err != nil {
		return "", fmt.Errorf("initiate multipart upload of %s: %w", storeKey, err)
	}
	if result.UploadID == "" {
		return "", fmt.Errorf("initiate multipart upload of %s: no UploadId in the response", storeKey)
	}
	return result.UploadID, nil
}

type completedPart struct {
	PartNumber int    `xml:"PartNumber"`
	ETag       string `xml:"ETag"`
}

func (c *s3Client) completeMultipart(ctx context.Context, storeKey, uploadID string, etags []string) error {
	request := struct {
		XMLName xml.Name        `xml:"CompleteMultipartUpload"`
		Parts   []completedPart `xml:"Part"`
	}{}
	for i, etag := range etags {
		request.Parts = append(request.Parts, completedPart{PartNumber: i + 1, ETag: etag})
	}
	payload, err := xml.Marshal(request)
	if err != nil {
		return err
	}
	_, err = c.write(ctx, http.MethodPost, storeKey, [][2]string{{"uploadId", uploadID}}, multipartControlTimeout,
		int64(len(payload)), func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(payload)), nil },
		func(body []byte) error {
			// S3 can answer 200 and still report a failure in the body.
			if bytes.Contains(body, []byte("<Error>")) {
				return fmt.Errorf("complete multipart upload: %s", strings.TrimSpace(string(body)))
			}
			return nil
		})
	return err
}

// abortMultipart drops the parts of a failed upload. It is best effort and
// runs even when ctx is already cancelled; a store lifecycle rule for
// incomplete multipart uploads catches what it misses.
func (c *s3Client) abortMultipart(ctx context.Context, storeKey, uploadID string) {
	abortCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), multipartControlTimeout)
	defer cancel()
	if _, err := c.write(abortCtx, http.MethodDelete, storeKey, [][2]string{{"uploadId", uploadID}}, multipartControlTimeout, 0, nil, nil); err != nil {
		klog.InfoS("aborting a failed multipart upload failed; the store keeps its parts until a lifecycle rule drops them",
			"key", storeKey, "uploadId", uploadID, "err", err)
	}
}

// write sends one signed write request (POST, PUT or DELETE, with query
// parameters) under storeKey, with put's retry policy: transport errors and
// 5xx responses are retried with exponential backoff, other responses are
// not. Each attempt reopens its body (open may be nil for no body) and is
// bounded by attemptTimeout (0: by ctx only). check, when set, inspects the
// response body of a successful attempt. It returns the response headers.
func (c *s3Client) write(ctx context.Context, method, storeKey string, query [][2]string, attemptTimeout time.Duration, size int64,
	open func() (io.ReadCloser, error), check func([]byte) error,
) (http.Header, error) {
	key := storeKey
	if c.prefix != "" {
		key = c.prefix + "/" + storeKey
	}
	urlString, err := c.objectURL(key)
	if err != nil {
		return nil, err
	}
	// SigV4 signs the query as given: send it in canonical form (sorted by
	// name, AWS-escaped, "name=" for an empty value).
	sorted := append([][2]string(nil), query...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i][0] < sorted[j][0] })
	if len(sorted) > 0 {
		urlString += "?" + canonicalQueryString(sorted)
	}
	backoff := c.retryDelay
	var lastErr error
	for attempt := 0; attempt <= s3RetryAttempts; attempt++ {
		if attempt > 0 {
			select {
			case <-time.After(backoff):
			case <-ctx.Done():
				return nil, ctx.Err()
			}
			backoff *= 2
		}
		header, err := c.writeOnce(ctx, method, urlString, attemptTimeout, size, open, check)
		if err == nil {
			return header, nil
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		var status *httpError
		if errors.As(err, &status) && status.StatusCode < http.StatusInternalServerError {
			return nil, err
		}
		klog.V(2).InfoS("S3 write attempt failed, retrying", "method", method, "key", key, "attempt", attempt+1, "err", err)
		lastErr = err
	}
	return nil, fmt.Errorf("%s %s: %w", method, key, lastErr)
}

func (c *s3Client) writeOnce(ctx context.Context, method, urlString string, attemptTimeout time.Duration, size int64,
	open func() (io.ReadCloser, error), check func([]byte) error,
) (http.Header, error) {
	if attemptTimeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, attemptTimeout)
		defer cancel()
	}
	var body io.ReadCloser
	if open != nil {
		opened, err := open()
		if err != nil {
			return nil, err
		}
		body = opened
		defer body.Close()
	}
	request, err := http.NewRequestWithContext(ctx, method, urlString, body)
	if err != nil {
		return nil, err
	}
	request.ContentLength = size
	c.signWrite(request)
	response, err := c.putHTTP.Do(request)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	payload, err := io.ReadAll(io.LimitReader(response.Body, maxWriteResponseBytes))
	if err != nil {
		return nil, err
	}
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return nil, &httpError{StatusCode: response.StatusCode, Body: string(payload)}
	}
	if check != nil {
		if err := check(payload); err != nil {
			return nil, err
		}
	}
	return response.Header, nil
}
