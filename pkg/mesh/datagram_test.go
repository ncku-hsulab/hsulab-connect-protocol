package mesh

import (
	"bytes"
	"testing"
	"testing/iotest"
)

func TestDatagrams(t *testing.T) {
	var stream bytes.Buffer
	for _, v := range []string{"first", "second"} {
		if err := WriteDatagram(&stream, []byte(v)); err != nil {
			t.Fatal(err)
		}
	}
	buf := make([]byte, 8)
	for _, v := range []string{"first", "second"} {
		got, err := ReadDatagram(iotest.OneByteReader(&stream), buf)
		if err != nil || string(got) != v {
			t.Fatalf("got %q %v", got, err)
		}
	}
	for _, v := range [][]byte{{0}, {0, 0}, {0, 9}, {0, 3, 1}} {
		if _, err := ReadDatagram(bytes.NewReader(v), buf); err == nil {
			t.Fatal("invalid frame")
		}
	}
}
