package collector

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	pb "github.com/trentas/ptop/pkg/streampb"
)

// The classify path cannot reach the payload path (#216): no file of it
// names the type that carries plaintext, the code that builds one, or the
// collector that publishes one. A refactor that shared them would make the
// plaintext one call away from the stream.
func TestTLSClassifyNeverNamesThePayloadPath(t *testing.T) {
	files, err := filepath.Glob("tlsclassify*.go")
	if err != nil || len(files) == 0 {
		t.Fatalf("no tlsclassify files: %v", err)
	}
	forbidden := map[string]bool{
		"TLSPayload": true, "decodeTLS": true, "TLSEBPFCollector": true,
		"NewTLSEBPFCollector": true, "TLSEventRecord": true,
	}
	fset := token.NewFileSet()
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(fset, f, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(file, func(n ast.Node) bool {
			if id, ok := n.(*ast.Ident); ok && forbidden[id.Name] {
				t.Errorf("%s names %s", fset.Position(id.Pos()), id.Name)
			}
			if sel, ok := n.(*ast.SelectorExpr); ok && sel.Sel.Name == "Next" {
				t.Errorf("%s calls a Next, which decodes a record into a payload", fset.Position(sel.Pos()))
			}
			return true
		})
	}
}

// The Go value a reading is published as holds no text either: no byte
// slice or array, and no string but the remote address and the direction,
// which the collector writes from the kernel's socket and a constant.
func TestTLSClassificationTypeCarriesNoText(t *testing.T) {
	allowed := map[string]bool{"TLSDestination.Remote": true, "TLSDestination.Dir": true}
	seen := map[reflect.Type]bool{}
	var walk func(rt reflect.Type)
	walk = func(rt reflect.Type) {
		if seen[rt] {
			return
		}
		seen[rt] = true
		switch rt.Kind() {
		case reflect.Struct:
			for i := range rt.NumField() {
				f := rt.Field(i)
				name := rt.Name() + "." + f.Name
				switch {
				case f.Type.Kind() == reflect.String && !allowed[name]:
					t.Errorf("%s is a string", name)
				case (f.Type.Kind() == reflect.Slice || f.Type.Kind() == reflect.Array) && f.Type.Elem().Kind() == reflect.Uint8:
					t.Errorf("%s holds bytes", name)
				case f.Type == reflect.TypeOf(time.Time{}):
				default:
					walk(f.Type)
				}
			}
		case reflect.Slice, reflect.Array, reflect.Pointer:
			walk(rt.Elem())
		}
	}
	walk(reflect.TypeOf(TLSClassification{}))
}

// The collector's classes and the wire's are numbered alike, name for name.
func TestDataClassesMatchTheWire(t *testing.T) {
	for c := DataClass(0); c < numDataClasses; c++ {
		want := "DATA_CLASS_" + strings.ToUpper(c.String())
		if got := pb.DataClass_name[int32(c)]; got != want {
			t.Errorf("class %d: %q here, %q on the wire", c, want, got)
		}
	}
	if len(pb.DataClass_name) != int(numDataClasses) {
		t.Errorf("%d classes on the wire, %d here", len(pb.DataClass_name), numDataClasses)
	}
	for k := TLSDestUnspecified; k <= TLSDestOverflow; k++ {
		want := "TLS_DESTINATION_KIND_" + strings.ToUpper(k.String())
		if got := pb.TlsDestinationKind_name[int32(k)]; got != want {
			t.Errorf("kind %d: %q here, %q on the wire", k, want, got)
		}
	}
}
