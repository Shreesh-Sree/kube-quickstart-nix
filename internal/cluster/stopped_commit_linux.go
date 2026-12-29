//go:build linux

package cluster

import (
	"encoding/json"
	"errors"
	"os"
	"reflect"
)

func persistStoppedState(l *location, prior, stopped *State) error {
	return persistStoppedStateWith(l, prior, stopped, privateWriteAt, (*os.File).Sync)
}

// Commit by the retained lifecycle root, not a fresh path resolution. File
// fsync alone is not sufficient to make an atomic rename durable. On a
// directory fsync error the rename may have happened: callers must report
// uncertainty and leave credential and data cleanup unattempted.
func persistStoppedStateWith(l *location, prior, stopped *State, write func(*os.File, string, []byte) error, syncDir func(*os.File) error) error {
	if l.rootDir == nil || l.lock == nil || prior == nil || stopped == nil || prior.Name != l.name || stopped.Name != l.name || stopped.ServerInvocation != "" || stopped.ServerCGroup != "" {
		return errors.New("invalid stopped-state commit identity")
	}
	expected := *prior
	expected.ServerInvocation = ""
	expected.ServerCGroup = ""
	if !reflect.DeepEqual(&expected, stopped) {
		return errors.New("stopped-state change includes non-stop metadata")
	}
	root, err := openPrivateDirectory(l.root)
	if err != nil {
		return err
	}
	defer root.Close()
	if err = samePrivateDirectory(l.rootDir, root); err != nil {
		return err
	}
	cluster, err := openPrivateChild(l.rootDir, l.name, false)
	if err != nil {
		return err
	}
	defer cluster.Close()
	current, err := openPrivateDirectory(l.dir)
	if err != nil {
		return err
	}
	defer current.Close()
	if err = samePrivateDirectory(cluster, current); err != nil {
		return err
	}
	// An existing valid private state file is required; never create or
	// adopt a replacement directory with missing ownership metadata.
	raw, err := privateReadAt(cluster, "state.json", 16384)
	if err != nil {
		return err
	}
	var recorded State
	if err = json.Unmarshal(raw, &recorded); err != nil || !reflect.DeepEqual(&recorded, prior) {
		return errors.New("recorded state changed after stop; refusing metadata replacement")
	}
	body, err := json.MarshalIndent(stopped, "", "  ")
	if err != nil {
		return err
	}
	if err = write(cluster, "state.json", append(body, '\n')); err != nil {
		return err
	}
	return syncDir(cluster)
}
