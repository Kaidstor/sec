//go:build darwin

package command

import (
	"errors"
	"os/exec"
	"runtime"
	"strings"
	"sync"
	"unsafe"

	"github.com/ebitengine/purego"
	"github.com/ebitengine/purego/objc"
)

const (
	nsUTF8StringEncoding = uintptr(4)
	pbTypeUTF8Text       = "public.utf8-plain-text"
	pbTypeConcealed      = "org.nspasteboard.ConcealedType"
)

var (
	appKitOnce sync.Once
	appKitErr  error

	clsAutoreleasePool objc.Class
	clsNSString        objc.Class
	clsNSArray         objc.Class
	clsNSPasteboard    objc.Class
	clsNSPasteboardItm objc.Class

	selAlloc                 objc.SEL
	selInit                  objc.SEL
	selDrain                 objc.SEL
	selRelease               objc.SEL
	selInitWithBytesLenEnc   objc.SEL
	selArrayWithObject       objc.SEL
	selGeneralPasteboard     objc.SEL
	selPasteboardWithName    objc.SEL
	selClearContents         objc.SEL
	selSetStringForType      objc.SEL
	selWriteObjects          objc.SEL
	selStringForType         objc.SEL
	selTypes                 objc.SEL
	selUTF8String            objc.SEL
	selLengthOfBytesUsingEnc objc.SEL
	selGetBytesMaxLenUsedEnc objc.SEL
	selCount                 objc.SEL
	selObjectAtIndex         objc.SEL
)

func initAppKit() error {
	appKitOnce.Do(func() {
		if _, err := purego.Dlopen("/System/Library/Frameworks/AppKit.framework/AppKit", purego.RTLD_LAZY|purego.RTLD_GLOBAL); err != nil {
			appKitErr = err
			return
		}
		clsAutoreleasePool = objc.GetClass("NSAutoreleasePool")
		clsNSString = objc.GetClass("NSString")
		clsNSArray = objc.GetClass("NSArray")
		clsNSPasteboard = objc.GetClass("NSPasteboard")
		clsNSPasteboardItm = objc.GetClass("NSPasteboardItem")
		if clsAutoreleasePool == 0 || clsNSString == 0 || clsNSArray == 0 || clsNSPasteboard == 0 || clsNSPasteboardItm == 0 {
			appKitErr = errors.New("AppKit classes unavailable")
			return
		}
		selAlloc = objc.RegisterName("alloc")
		selInit = objc.RegisterName("init")
		selDrain = objc.RegisterName("drain")
		selRelease = objc.RegisterName("release")
		selInitWithBytesLenEnc = objc.RegisterName("initWithBytes:length:encoding:")
		selArrayWithObject = objc.RegisterName("arrayWithObject:")
		selGeneralPasteboard = objc.RegisterName("generalPasteboard")
		selPasteboardWithName = objc.RegisterName("pasteboardWithName:")
		selClearContents = objc.RegisterName("clearContents")
		selSetStringForType = objc.RegisterName("setString:forType:")
		selWriteObjects = objc.RegisterName("writeObjects:")
		selStringForType = objc.RegisterName("stringForType:")
		selTypes = objc.RegisterName("types")
		selUTF8String = objc.RegisterName("UTF8String")
		selLengthOfBytesUsingEnc = objc.RegisterName("lengthOfBytesUsingEncoding:")
		selGetBytesMaxLenUsedEnc = objc.RegisterName("getBytes:maxLength:usedLength:encoding:options:range:remainingRange:")
		selCount = objc.RegisterName("count")
		selObjectAtIndex = objc.RegisterName("objectAtIndex:")
	})
	return appKitErr
}

// makeNSString создаёт NSString из произвольной Go-строки (включая Unicode и NUL).
// Возвращает owned-объект (вызывающий обязан вызвать release).
func makeNSString(s string) objc.ID {
	alloc := objc.ID(clsNSString).Send(selAlloc)
	if len(s) == 0 {
		return alloc.Send(selInit)
	}
	b := []byte(s)
	id := alloc.Send(selInitWithBytesLenEnc, unsafe.Pointer(&b[0]), uintptr(len(b)), nsUTF8StringEncoding)
	runtime.KeepAlive(b)
	return id
}

func writePasteboardConcealedNative(pb objc.ID, s string) error {
	pool := objc.ID(clsAutoreleasePool).Send(selAlloc).Send(selInit)
	defer pool.Send(selDrain)

	if pb == 0 {
		return errors.New("pasteboard is nil")
	}
	if s == "" {
		pb.Send(selClearContents)
		return nil
	}

	item := objc.ID(clsNSPasteboardItm).Send(selAlloc).Send(selInit)
	if item == 0 {
		return errors.New("NSPasteboardItem alloc failed")
	}
	defer item.Send(selRelease)

	valNS := makeNSString(s)
	if valNS == 0 {
		return errors.New("NSString alloc failed")
	}
	defer valNS.Send(selRelease)

	typeTextNS := makeNSString(pbTypeUTF8Text)
	defer typeTextNS.Send(selRelease)

	typeConcealedNS := makeNSString(pbTypeConcealed)
	defer typeConcealedNS.Send(selRelease)

	emptyNS := makeNSString("")
	defer emptyNS.Send(selRelease)

	if !objc.Send[bool](item, selSetStringForType, valNS, typeTextNS) {
		return errors.New("setString:forType: text failed")
	}
	if !objc.Send[bool](item, selSetStringForType, emptyNS, typeConcealedNS) {
		return errors.New("setString:forType: concealed failed")
	}

	arr := objc.ID(clsNSArray).Send(selArrayWithObject, item)
	pb.Send(selClearContents)
	if !objc.Send[bool](pb, selWriteObjects, arr) {
		return errors.New("writeObjects: failed")
	}
	return nil
}

// pasteboardWriteConcealed пишет строку в NSPasteboard двумя типами в одном
// NSPasteboardItem: обычным текстом и org.nspasteboard.ConcealedType.
// Работает напрямую через AppKit без запуска osascript (~0,4 мс вместо ~74 мс);
// при недоступности AppKit откатывается на osascript.
func pasteboardWriteConcealed(s string) error {
	if err := initAppKit(); err == nil {
		pb := objc.ID(clsNSPasteboard).Send(selGeneralPasteboard)
		if werr := writePasteboardConcealedNative(pb, s); werr == nil {
			return nil
		}
	}
	return pasteboardWriteConcealedOSAScript(s)
}

func pasteboardWriteConcealedOSAScript(s string) error {
	const js = `ObjC.import("AppKit");
var d = $.NSFileHandle.fileHandleWithStandardInput.readDataToEndOfFile;
var v = $.NSString.alloc.initWithDataEncoding(d, $.NSUTF8StringEncoding);
var pb = $.NSPasteboard.generalPasteboard;
pb.clearContents;
if (v && v.length > 0) {
  if (!pb.setStringForType(v, $.NSPasteboardTypeString)) throw new Error("write failed");
  pb.setStringForType(v, "org.nspasteboard.ConcealedType");
}`
	cmd := exec.Command("/usr/bin/osascript", "-l", "JavaScript", "-e", js)
	cmd.Stdin = strings.NewReader(s)
	cmd.Stdout = nil
	cmd.Stderr = nil
	return cmd.Run()
}
