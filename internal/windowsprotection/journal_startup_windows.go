//go:build windows

package windowsprotection

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"syscall"

	"router-vpn/internal/mobiletor"
	"router-vpn/internal/windowscontroller"
)

// OpenProtectionJournalForStartup never creates a machine journal merely to
// open an application. It either opens the complete existing owner, or retains
// the authenticated desktop/Data/machine handles for a checked initial-absence
// proof. Any error may still carry a partial owner that its caller must close.
// A missing peer inside an existing journal is never initial absence.
func OpenProtectionJournalForStartup(ctx context.Context, desktop *windowscontroller.Process, data *os.File) (*ProtectionJournal, error) {
	paths, err := windowscontroller.MachineDirectories()
	if err != nil {
		return nil, err
	}
	return openProtectionJournalWithStartup(ctx, paths.ProgramData, desktop, data, mobiletor.ReadDesktopWindowsProtectionExpectation)
}

func journalNamespaceNotFound(err error) bool {
	return errors.Is(err, syscall.ERROR_FILE_NOT_FOUND) || errors.Is(err, syscall.ERROR_PATH_NOT_FOUND)
}

func (store *ProtectionJournal) capturedJournalNamespace() (string, error) {
	if store == nil || store.data == nil || len(store.pins) == 0 {
		return "", errors.New("journal namespace has no retained original Data or machine directory")
	}
	if err := store.data.verify(); err != nil {
		return "", err
	}
	volume, err := journalVolume(store.api, store.data)
	if err != nil {
		return "", err
	}
	return journalDataDirectoryName(store.desktopCapture.SID, volume, journalIdentity(store.data))
}

// Keep the existing global v1 recovery path when present. Its immutable
// header must still match this exact Data/user capture; another owner's
// ledger is neither ignored nor adopted, even when its record looks empty.
func (store *ProtectionJournal) selectJournalNamespace() error {
	name, err := store.capturedJournalNamespace()
	if err != nil {
		return err
	}
	if store.namespace != "" || store.root != nil || store.namespaceConflict != nil {
		return errors.New("journal namespace already has a captured selection")
	}
	store.namespace = name
	machine := store.pins[len(store.pins)-1]
	if err := machine.verify(); err != nil {
		return err
	}
	legacy, err := openProtectionObject(filepath.Join(machine.path, journalDirectoryName), true,
		syscall.FILE_LIST_DIRECTORY|protectionReadAttributes|protectionReadControl, syscall.FILE_SHARE_READ|syscall.FILE_SHARE_WRITE)
	if legacy != nil {
		store.root, store.namespace = legacy, journalDirectoryName
		if err != nil {
			return err
		}
		return store.verifyJournalNamespace()
	}
	if !journalNamespaceNotFound(err) {
		return errors.Join(err, errors.New("journal could not prove the legacy recovery namespace absent"))
	}
	return machine.verify()
}

// A newer owner-specific name cannot hide a legacy ledger which appears
// during capture, and legacy recovery cannot hide this owner's newer ledger.
// Retain any conflicting opened object until checked Close. These checks
// change no global BFE lock, baseline expectation or native CAS operation.
func (store *ProtectionJournal) verifyJournalNamespace() error {
	name, err := store.capturedJournalNamespace()
	if err != nil {
		return err
	}
	other := journalDirectoryName
	if store.namespace == journalDirectoryName {
		other = name
	} else if store.namespace != name {
		return errors.New("journal namespace changed its original Data/user capture")
	}
	if store.namespaceConflict != nil {
		return errors.New("journal retains conflicting legacy and owner-specific recovery namespaces")
	}
	machine := store.pins[len(store.pins)-1]
	if err := machine.verify(); err != nil {
		return err
	}
	conflict, err := openProtectionObject(filepath.Join(machine.path, other), true,
		syscall.FILE_LIST_DIRECTORY|protectionReadAttributes|protectionReadControl, syscall.FILE_SHARE_READ|syscall.FILE_SHARE_WRITE)
	if conflict != nil {
		store.namespaceConflict = conflict
	}
	if conflict != nil || !journalNamespaceNotFound(err) {
		return errors.Join(err, errors.New("journal found an existing or inaccessible alternate recovery namespace"))
	}
	return machine.verify()
}

// InitialAbsence is a fresh native observation, not a saved record or a
// lifetime permission to create a later tunnel. The retained owner must close
// successfully before the app acknowledges empty startup. A later connection
// must create/recheck its real journal before capturing any predecessor.
func (store *ProtectionJournal) InitialAbsence(ctx context.Context) (bool, error) {
	return store.initialAbsence(ctx, mobiletor.ReadDesktopWindowsProtectionExpectation)
}

// The read callback is only the same private native-fixture boundary used by
// journal creation. Production always uses the exact Windows BFE reader.
func (store *ProtectionJournal) initialAbsence(ctx context.Context,
	read func(context.Context, *mobiletor.DesktopWindowsProtectionTarget) error) (bool, error) {
	if store == nil {
		return false, errors.New("startup absence has no retained native owner")
	}
	store.mu.Lock()
	defer store.mu.Unlock()
	if err := store.verifyController(ctx); err != nil {
		return false, err
	}
	if !store.initialAbsent {
		return false, nil // an existing journal must take normal snapshot/recovery
	}
	if store.initialized || store.root != nil || store.file != nil || store.lock != nil ||
		store.slots[0] != nil || store.slots[1] != nil || read == nil {
		return false, errors.New("startup absence cannot adopt existing or partial journal files")
	}
	if err := store.verifyInitialAbsenceCapture(ctx); err != nil {
		return false, err
	}
	if err := store.verifyInitialNamespaceAbsent(); err != nil {
		return false, err
	}
	if err := read(ctx, nil); err != nil {
		return false, err
	}
	// Native readback must not turn a journal that appeared during observation
	// into an absent store. Retain an unexpected opened root for checked Close.
	if err := store.verifyInitialNamespaceAbsent(); err != nil {
		return false, err
	}
	if err := store.verifyInitialAbsenceCapture(ctx); err != nil {
		return false, err
	}
	return true, nil
}

func (store *ProtectionJournal) verifyInitialAbsenceCapture(ctx context.Context) error {
	if err := store.verifyController(ctx); err != nil {
		return err
	}
	if store.data == nil || len(store.pins) == 0 || len(store.dataPins) == 0 {
		return errors.New("startup absence lost its original Data or machine ancestry")
	}
	if err := store.verifyJournalNamespace(); err != nil {
		return err
	}
	desktop, identity, err := journalProcessCapture(store.desktop)
	if err != nil || desktop != store.desktopCapture || identity != store.desktopIdentity {
		return errors.Join(err, errors.New("startup absence changed its authenticated original desktop"))
	}
	for _, pins := range [][]*protectionObject{store.pins, store.dataPins} {
		for _, file := range pins {
			if err := file.verify(); err != nil {
				return err
			}
		}
	}
	if !sameProtectionObject(store.data.identity, store.dataPins[len(store.dataPins)-1].identity) {
		return errors.New("startup absence changed its captured private directory")
	}
	if err := store.verifyObject(store.data, false); err != nil {
		return err
	}
	return store.verifyController(ctx)
}

func (store *ProtectionJournal) verifyInitialNamespaceAbsent() error {
	if len(store.pins) == 0 || store.root != nil || store.namespace == "" || store.namespace == journalDirectoryName {
		return errors.New("startup absence has an existing or unowned journal namespace")
	}
	machine := store.pins[len(store.pins)-1]
	if err := machine.verify(); err != nil {
		return err
	}
	for _, name := range []string{store.namespace, journalDirectoryName} {
		root, err := openProtectionObject(filepath.Join(machine.path, name), true,
			syscall.FILE_LIST_DIRECTORY|protectionReadAttributes|protectionReadControl, syscall.FILE_SHARE_READ|syscall.FILE_SHARE_WRITE)
		if root != nil {
			store.root = root // even an invalid/partial opened object remains owned
		}
		if root != nil || !journalNamespaceNotFound(err) {
			return errors.Join(err, errors.New("startup absence found an existing or inaccessible journal namespace"))
		}
	}
	return machine.verify()
}
