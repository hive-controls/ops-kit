package approvals

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"

	"github.com/hive-controls/ops-kit/internal/atomicfile"
	"github.com/hive-controls/ops-kit/internal/paths"
)

// The one check of a folder and the one writer of a file. Phone approval lists, writes and removes files only in
// the approvals folder (its inbox and requests folders) and the overrides folder; an agent of the same user can put
// a link, a junction or a hard link at any name there. So every folder is checked by checkFolder before it is
// listed, written or pruned; every file is written by writeFile (a fresh temporary file and a rename, so a link at
// the name is replaced and never written through); the audit log, the one file appended to, is never appended to
// while it has a second name (appendAudit); and a removal takes only a name of the exact shape this code writes.

// checkFolder is the one check of a folder phone approval lists, writes or prunes: the folder and every folder
// between root and it is a plain folder, with no symbolic link, junction, mount point or other entry the system
// reports as irregular on the way (paths.RejectSymlinks, the check ListRequests has always made). A folder that
// does not exist yet passes: there is nothing in it. The error names the folder by name only.
func checkFolder(root, dir, name string) error {
	if err := paths.RejectSymlinks(root, dir); err != nil {
		return errLinkOnTheWay(name)
	}
	info, err := os.Lstat(dir)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return nil
	case err != nil:
		return fmt.Errorf("%s cannot be read (%v)", name, osCause(err))
	case !info.IsDir():
		return fmt.Errorf("%s is not a folder", name)
	}
	return nil
}

// Names of the folders, as reasons and errors give them.
const (
	approvalsFolderName = "the approvals folder"
	inboxFolderName     = "approvals/" + InboxDirName
	requestsFolderName  = "approvals/" + RequestsDirName
	overridesFolderName = "the overrides folder"
)

// checkOverrides is checkFolder for the overrides folder, which is not under the data folder: the folder itself
// must be a plain folder (its parent is the person's own choice).
func checkOverrides(overridesDir string) error {
	if overridesDir == "" {
		return errors.New("no overrides folder")
	}
	return checkFolder(filepath.Dir(overridesDir), overridesDir, overridesFolderName)
}

// FolderProblem says why phone approval must not touch its folders now, "" when it may: the approvals folder, its
// inbox and requests folders, and (when overridesDir is not "") the overrides folder, each through checkFolder. The
// daemon checks it once per pass and does nothing while it is not ""; the hook's state reads it too.
func FolderProblem(dataDir, overridesDir string) string {
	for _, f := range []struct{ dir, name string }{
		{Dir(dataDir), approvalsFolderName}, {InboxDir(dataDir), inboxFolderName}, {RequestsDir(dataDir), requestsFolderName},
	} {
		if err := checkFolder(dataDir, f.dir, f.name); err != nil {
			return err.Error()
		}
	}
	if overridesDir != "" {
		if err := checkOverrides(overridesDir); err != nil {
			return err.Error()
		}
	}
	return ""
}

// writeFile is the one writer of every file phone approval keeps (records, inbox files, the daemon's report, the
// limits, the trust file, the remote token): atomicfile's fresh temporary file, created exclusively under a random
// name in the same folder, then a rename over the name. With NoFollow the name itself is replaced: a symbolic link
// or a hard link planted there is never written through. With cas, the file there must still have the digest
// expectedSHA ("" for no file). Errors name the file by name only and still match
// atomicfile.ErrConcurrentModification.
func writeFile(path string, data []byte, cas bool, expectedSHA string) error {
	return writeFileWith(path, data, atomicfile.WriteOptions{CheckCAS: cas, ExpectedSHA256: expectedSHA})
}

// writeFileWith is writeFile with atomicfile's other options (the trust file's backups); NoFollow and 0600 are
// always set.
func writeFileWith(path string, data []byte, opts atomicfile.WriteOptions) error {
	name := filepath.Base(path)
	opts.NoFollow = true
	err := atomicfile.WriteAtomic(path, data, 0o600, opts)
	switch {
	case err == nil:
		return nil
	case errors.Is(err, atomicfile.ErrConcurrentModification):
		return fmt.Errorf("%s changed since it was read: %w", name, atomicfile.ErrConcurrentModification)
	}
	return fmt.Errorf("%s cannot be written (%v)", name, osCause(err))
}

// readFolder lists dir after checkFolder: nothing when it does not exist. Errors name the folder by name only.
func readFolder(root, dir, name string) ([]os.DirEntry, error) {
	if err := checkFolder(root, dir, name); err != nil {
		return nil, err
	}
	entries, err := os.ReadDir(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("%s cannot be read (%v)", name, osCause(err))
	}
	return entries, nil
}

// removeName removes the file name from dir, a folder checked by checkFolder just before, and only when name has
// a shape this code writes (shapeOK). A link at the name is removed as a name; what it points at is not touched.
// It reports whether a file was removed; a name already gone is no error.
func removeName(root, dir, dirName, name string, shapeOK func(string) bool) (bool, error) {
	if !shapeOK(name) || filepath.Base(name) != name {
		return false, fmt.Errorf("%s: not a name this opskit writes", dirName)
	}
	if err := checkFolder(root, dir, dirName); err != nil {
		return false, err
	}
	err := os.Remove(filepath.Join(dir, name))
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return false, nil
	case err != nil:
		return false, fmt.Errorf("a file in %s cannot be removed (%v)", dirName, osCause(err))
	}
	return true, nil
}

// requestFileName reports whether name is <request id>.json, the one shape of a file in the inbox and requests
// folders.
func requestFileName(name string) bool {
	return len(name) == 37 && filepath.Ext(name) == ".json" && ValidRequestID(name[:32])
}

// osCause is err without any path: the cause inside a *fs.PathError, an *os.LinkError or an *os.SyscallError.
func osCause(err error) error {
	var pe *fs.PathError
	if errors.As(err, &pe) {
		return pe.Err
	}
	var le *os.LinkError
	if errors.As(err, &le) {
		return le.Err
	}
	var se *os.SyscallError
	if errors.As(err, &se) {
		return se.Err
	}
	var errno syscall.Errno
	if errors.As(err, &errno) {
		return errno
	}
	return errors.New("an operating-system error")
}

// errMoreNames is returned when the audit log has a second name: it is not appended to.
var errMoreNames = errors.New("the audit log has more than one name (a hard link); nothing was appended")
