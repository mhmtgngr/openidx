//go:build !linux && !windows

package doctor

import "context"

// Link knows only whether an interface is up; the internet verdict is left to
// the systems that publish one.
func (realProbes) Link(context.Context) LinkState { return linkFromInterfaces() }
