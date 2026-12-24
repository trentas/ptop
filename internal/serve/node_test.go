package serve

import (
	"context"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/trentas/ptop/internal/node"
	pb "github.com/trentas/ptop/pkg/streampb"
)

// A request that would be answered with something else is refused before the
// recorder is asked.
func TestNodeDumpRefusesABadRequest(t *testing.T) {
	err := (&nodeRecorderService{}).Dump(&pb.DumpRequest{ContainerIds: []string{"01"}}, nil)
	if status.Code(err) != codes.InvalidArgument {
		t.Errorf("%v", err)
	}
	_, err = (&nodeRecorderService{}).Summarize(context.Background(), &pb.SummarizeRequest{CgroupIds: []uint64{0}})
	if status.Code(err) != codes.InvalidArgument {
		t.Errorf("a summary: %v", err)
	}
}

// What every process on the machine did does not go over cleartext TCP unless
// that is asked for, as with the stream.
func TestRunNodeKeepsTheTransportPolicy(t *testing.T) {
	for _, addr := range []string{"tcp://127.0.0.1:0", "tcp://0.0.0.0:0", "bogus"} {
		if err := RunNode(context.Background(), addr, node.Options{}, Options{}); err == nil {
			t.Errorf("%s was served", addr)
		}
	}
}
