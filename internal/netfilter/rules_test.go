package netfilter

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestUplinks(t *testing.T) {
	v4, v6 := filepath.Join(t.TempDir(), "v4"), filepath.Join(t.TempDir(), "v6")
	os.WriteFile(v4, []byte(`Iface	Destination	Gateway 	Flags	RefCnt	Use	Metric	Mask		MTU	Window	IRTT
ens3	00000000	0202000A	0003	0	0	100	00000000	0	0	0
ens3	0002000A	00000000	0001	0	0	100	00FFFFFF	0	0	0
docker0	000011AC	00000000	0001	0	0	0	0000FFFF	0	0	0
`), 0o600)
	os.WriteFile(v6, []byte(`fe800000000000000000000000000000 40 00000000000000000000000000000000 00 00000000000000000000000000000000 00000100 00000001 00000000 00000001     ens4
00000000000000000000000000000000 00 00000000000000000000000000000000 00 fe800000000000000000000000000002 00000064 00000001 00000000 00450003     ens5
00000000000000000000000000000000 00 00000000000000000000000000000000 00 00000000000000000000000000000000 ffffffff 00000001 00000000 00200200       lo
`), 0o600)
	if got := uplinks(v4, v6); !slices.Equal(got, []string{"ens3", "ens5"}) {
		t.Errorf("got %v", got)
	}
	if got := uplinks("missing", "missing"); got != nil {
		t.Errorf("without routes: %v", got)
	}
}
