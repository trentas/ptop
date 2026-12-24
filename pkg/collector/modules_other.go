//go:build !linux

package collector

import (
	"errors"
	"time"
)

// Stub: the inventory is read from /proc/<pid>/maps (#290).

type ModulesCollector struct{}

func NewModulesCollector() *ModulesCollector { return &ModulesCollector{} }

func (*ModulesCollector) Start(int) error {
	return errors.New("loaded modules are read from /proc/<pid>/maps, which is Linux-only")
}

func (*ModulesCollector) Stop() {}

func (*ModulesCollector) Subscribe() <-chan interface{} { return nil }

func (*ModulesCollector) NoteFileExec(time.Time, uint64) {}

func (*ModulesCollector) Loaded() (LoadedModules, bool) { return LoadedModules{}, false }
