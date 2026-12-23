package streampb

import (
	"testing"

	"google.golang.org/protobuf/reflect/protoreflect"
)

// What --tls-classify puts on the wire can hold no text (#216): its messages,
// and every message they reach, have no bytes field and no string but the
// two that hold a peer's name, which ptop builds from the kernel's socket
// (remote) or, with #215, from the handshake (server_name). A field added
// here that could carry plaintext fails this until it is argued for.
func TestTLSClassificationCarriesNoText(t *testing.T) {
	allowed := map[protoreflect.FullName]bool{
		"ptop.v1.TlsDestination.remote":      true,
		"ptop.v1.TlsDestination.server_name": true,
	}
	seen := map[protoreflect.FullName]bool{}
	var walk func(md protoreflect.MessageDescriptor)
	walk = func(md protoreflect.MessageDescriptor) {
		if seen[md.FullName()] {
			return
		}
		seen[md.FullName()] = true
		fields := md.Fields()
		for i := range fields.Len() {
			fd := fields.Get(i)
			switch fd.Kind() {
			case protoreflect.BytesKind:
				t.Errorf("%s is bytes", fd.FullName())
			case protoreflect.StringKind:
				if !allowed[fd.FullName()] {
					t.Errorf("%s is a string", fd.FullName())
				}
			case protoreflect.MessageKind, protoreflect.GroupKind:
				walk(fd.Message())
			}
		}
	}
	walk((&TlsClassification{}).ProtoReflect().Descriptor())
	walk((&TlsClassifyReport{}).ProtoReflect().Descriptor())
	for name := range allowed {
		if !seen[name.Parent()] {
			t.Errorf("%s is allowed but its message was not reached", name)
		}
	}
}
