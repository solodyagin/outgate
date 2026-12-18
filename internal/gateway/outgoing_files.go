package gateway

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	v1 "github.com/solodyagin/outgate-sdk/protocol/v1"
)

type outgoingCheckpoint struct {
	Epoch    string `json:"epoch"`
	Revision v1.U64 `json:"revision"`
	SHA256   string `json:"sha256"`
}

// InitializeOutgoingCheckpoint provisions an empty checkpoint for a new feed.
// Recovery must retain the existing independent checkpoint and epoch.
func InitializeOutgoingCheckpoint(config OutgoingPublication) error {
	if !validOutgoingFiles(config) {
		return ErrOutgoingPublication
	}
	lock, err := lockOutgoingFiles(config.Checkpoint)
	if err != nil {
		return ErrOutgoingPublication
	}
	defer lock.Close()
	if _, err = os.Lstat(config.Checkpoint); !errors.Is(err, os.ErrNotExist) {
		return ErrOutgoingPublication
	}
	seed := outgoingCheckpoint{Epoch: hex.EncodeToString(config.Epoch[:])}
	data, err := json.Marshal(seed)
	if err != nil || installOutgoingFile(config.Checkpoint, data, func() bool { return true }) != nil {
		return ErrOutgoingPublication
	}
	return nil
}

func publishOutgoingFiles(ctx context.Context, c OutgoingPublication, observe func() (outgoingEvidence, func() bool, error)) error {
	if !validOutgoingFiles(c) || ctx.Err() != nil {
		return ErrOutgoingPublication
	}
	lock, err := lockOutgoingFiles(c.Checkpoint)
	if err != nil {
		return ErrOutgoingPublication
	}
	defer lock.Close()
	head, err := readOutgoingCheckpoint(c)
	if err != nil || head.Revision == math.MaxUint64 {
		return ErrOutgoingPublication
	}
	if head.Revision > 1 {
		// The previous revision cannot be selected by the current checkpoint.
		// Pruning before advancing bounds retention across process interruptions.
		if err = os.Remove(outgoingSnapshotName(c.Directory, head.Revision-1)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return ErrOutgoingPublication
		}
	}
	evidence, current, err := observe()
	if err != nil || ctx.Err() != nil {
		return ErrOutgoingPublication
	}
	evidence.Epoch, evidence.Revision = head.Epoch, head.Revision+1
	data, err := json.Marshal(evidence)
	if err != nil || len(data) > v1.MaxControlBytes {
		return ErrOutgoingPublication
	}
	if err = installOutgoingFile(outgoingSnapshotName(c.Directory, evidence.Revision), data, func() bool {
		return ctx.Err() == nil && time.Now().Before(evidence.ValidUntil)
	}); err != nil {
		return ErrOutgoingPublication
	}
	digest := sha256.Sum256(data)
	next, err := json.Marshal(outgoingCheckpoint{Epoch: head.Epoch, Revision: evidence.Revision, SHA256: hex.EncodeToString(digest[:])})
	if err != nil || installOutgoingFile(c.Checkpoint, next, current) != nil {
		return ErrOutgoingPublication
	}
	return nil
}

func validOutgoingFiles(c OutgoingPublication) bool {
	if !filepath.IsAbs(c.Checkpoint) || !filepath.IsAbs(c.Directory) || len(c.Checkpoint) > 4096 || len(c.Directory) > 4096 || c.Epoch == ([32]byte{}) {
		return false
	}
	name := strings.ToLower(filepath.Base(c.Checkpoint))
	if strings.HasSuffix(name, ".lock") || strings.HasSuffix(name, ".pending") {
		return false
	}
	directory, checkpoint, err := resolveOutgoingPaths(c.Directory, c.Checkpoint)
	return err == nil && checkpointOutside(directory, checkpoint) &&
		validOutgoingDirectory(directory) && validOutgoingDirectory(filepath.Dir(checkpoint))
}

func validOutgoingDirectory(path string) bool {
	info, err := os.Stat(path)
	return err == nil && info.IsDir() && (runtime.GOOS != "linux" || info.Mode().Perm()&0022 == 0)
}

func resolveOutgoingPaths(directory, checkpoint string) (string, string, error) {
	actualDirectory, directoryErr := filepath.EvalSymlinks(directory)
	actualParent, parentErr := filepath.EvalSymlinks(filepath.Dir(checkpoint))
	return actualDirectory, filepath.Join(actualParent, filepath.Base(checkpoint)), errors.Join(directoryErr, parentErr)
}

func checkpointOutside(directory, checkpoint string) bool {
	relative, err := filepath.Rel(directory, checkpoint)
	return err != nil || !filepath.IsLocal(relative)
}

func lockOutgoingFiles(checkpoint string) (*os.File, error) {
	file, err := os.OpenFile(checkpoint+".lock", os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, err
	}
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || lockOutgoingFile(file) != nil {
		_ = file.Close()
		return nil, ErrOutgoingPublication
	}
	return file, nil
}

func readOutgoingCheckpoint(c OutgoingPublication) (outgoingCheckpoint, error) {
	info, err := os.Lstat(c.Checkpoint)
	if err != nil || !info.Mode().IsRegular() || info.Size() > 512 {
		return outgoingCheckpoint{}, ErrOutgoingPublication
	}
	file, err := os.Open(c.Checkpoint)
	if err != nil {
		return outgoingCheckpoint{}, ErrOutgoingPublication
	}
	defer file.Close()
	opened, err := file.Stat()
	if err != nil || !os.SameFile(info, opened) {
		return outgoingCheckpoint{}, ErrOutgoingPublication
	}
	data, err := io.ReadAll(io.LimitReader(file, 513))
	if err != nil || len(data) > 512 || v1.ValidateControlJSON(data) != nil {
		return outgoingCheckpoint{}, ErrOutgoingPublication
	}
	var fields map[string]json.RawMessage
	var head outgoingCheckpoint
	if json.Unmarshal(data, &fields) != nil || len(fields) != 3 || len(fields["epoch"]) == 0 || len(fields["revision"]) == 0 || len(fields["sha256"]) == 0 ||
		json.Unmarshal(data, &head) != nil || head.Epoch != hex.EncodeToString(c.Epoch[:]) {
		return outgoingCheckpoint{}, ErrOutgoingPublication
	}
	digest, err := hex.DecodeString(head.SHA256)
	if head.Revision == 0 && string(fields["sha256"]) == `""` || head.Revision > 0 && err == nil && len(digest) == sha256.Size && hex.EncodeToString(digest) == head.SHA256 {
		return head, nil
	}
	return outgoingCheckpoint{}, ErrOutgoingPublication
}

func outgoingSnapshotName(directory string, revision v1.U64) string {
	return filepath.Join(directory, strconv.FormatUint(uint64(revision), 10)+".json")
}

func installOutgoingFile(path string, data []byte, current func() bool) error {
	// A fixed sidecar under the exclusive checkpoint lock bounds debris after a
	// crash. A new publisher may remove only this unpublished temporary entry.
	temp := path + ".pending"
	if err := os.Remove(temp); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	file, err := os.OpenFile(temp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	defer os.Remove(temp)
	_, writeErr := file.Write(data)
	// The provisioned directory group gives the service account read access.
	// Write access stays with the publisher; Windows uses inherited ACLs.
	modeErr := file.Chmod(0640)
	syncErr := file.Sync()
	if err := errors.Join(writeErr, modeErr, syncErr, file.Close()); err != nil {
		return err
	}
	if !current() {
		return ErrOutgoingPublication
	}
	return replaceOutgoingFile(temp, path)
}
