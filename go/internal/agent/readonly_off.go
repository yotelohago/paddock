//go:build !readonly

package agent

// ReadOnly is true in agents built with -tags readonly (SPEC C1): they
// contain no command runner at all and refuse every command.
const ReadOnly = false
