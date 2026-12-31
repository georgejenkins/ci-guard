package sample

import "testing"

func TestID(t *testing.T) {
	if len(ID()) != 38 {
		t.Fail()
	}
}
