//go:build darwin

package command

import (
	"fmt"
	"os"
	"testing"
	"time"
	"unsafe"

	"github.com/ebitengine/purego/objc"
)

func readNSStringUTF8(ns objc.ID) string {
	if ns == 0 {
		return ""
	}
	n := objc.Send[uintptr](ns, selLengthOfBytesUsingEnc, nsUTF8StringEncoding)
	if n == 0 {
		return ""
	}
	cstr := objc.Send[*byte](ns, selUTF8String)
	if cstr == nil {
		return ""
	}
	return unsafe.String(cstr, n)
}

func TestNativePasteboardConcealed(t *testing.T) {
	if err := initAppKit(); err != nil {
		t.Fatalf("initAppKit: %v", err)
	}
	nameNS := makeNSString(fmt.Sprintf("org.kaidstor.sec.test.%d.%d", os.Getpid(), time.Now().UnixNano()))
	defer nameNS.Send(selRelease)
	pb := objc.ID(clsNSPasteboard).Send(selPasteboardWithName, nameNS)
	if pb == 0 {
		t.Fatal("pasteboardWithName returned nil")
	}
	defer pb.Send(objc.RegisterName("releaseGlobally"))

	typeTextNS := makeNSString(pbTypeUTF8Text)
	defer typeTextNS.Send(selRelease)
	typeConcealedNS := makeNSString(pbTypeConcealed)
	defer typeConcealedNS.Send(selRelease)

	for _, want := range []string{"secret-token-123", "привет\nмир 🔐", "line1\r\nline2"} {
		if err := writePasteboardConcealedNative(pb, want); err != nil {
			t.Fatalf("write %q: %v", want, err)
		}
		got := readNSStringUTF8(pb.Send(selStringForType, typeTextNS))
		if got != want {
			t.Fatalf("text: got %q want %q", got, want)
		}
		hasConcealed := false
		types := pb.Send(selTypes)
		count := objc.Send[uintptr](types, selCount)
		for i := uintptr(0); i < count; i++ {
			tName := readNSStringUTF8(types.Send(selObjectAtIndex, i))
			if tName == pbTypeConcealed {
				hasConcealed = true
				break
			}
		}
		if !hasConcealed {
			t.Fatalf("missing %s type on pasteboard for %q", pbTypeConcealed, want)
		}
	}

	// Очистка пустой строкой
	if err := writePasteboardConcealedNative(pb, ""); err != nil {
		t.Fatalf("clear: %v", err)
	}
	if got := pb.Send(selStringForType, typeTextNS); got != 0 {
		t.Fatalf("expected cleared pasteboard, got %q", readNSStringUTF8(got))
	}
}
