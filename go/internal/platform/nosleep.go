package platform

import (
	"bufio"
	"strconv"
	"strings"
)

// No Sleep (SPEC §31): each OS's own "stay awake" request, held by the
// agent. AwakeHold is what HoldAwake returns; Release gives it back.
type AwakeHold interface {
	Release()
}

// ParsePmsetSleep reads `pmset -g`: the "sleep" timer in minutes (0: never)
// and whether "SleepDisabled" (pmset disablesleep) is on.
func ParsePmsetSleep(out string) (sleepMin *int, sleepDisabled bool) {
	sc := bufio.NewScanner(strings.NewReader(out))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 2 {
			continue
		}
		switch f[0] {
		case "sleep":
			if n, err := strconv.Atoi(f[1]); err == nil && n >= 0 {
				sleepMin = &n
			}
		case "SleepDisabled":
			sleepDisabled = f[1] == "1"
		}
	}
	return sleepMin, sleepDisabled
}
