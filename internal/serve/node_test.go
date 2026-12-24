package serve

import (
	"context"
	"errors"
	"testing"

	"google.golang.org/genproto/googleapis/rpc/errdetails"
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

// A client tells one refusal from another by its reason, not by its words.
func TestARefusalCarriesItsReason(t *testing.T) {
	for reason, code := range map[string]codes.Code{
		"UNKNOWN_FIELD": codes.InvalidArgument, "MISSING_TTL": codes.InvalidArgument,
		"TOO_MANY_TRIGGERS": codes.ResourceExhausted, "COLLECTOR_OFF": codes.FailedPrecondition,
		"UNSUPPORTED": codes.FailedPrecondition, "NOT_READY": codes.FailedPrecondition, "NOT_FOUND": codes.NotFound,
	} {
		st := status.Convert(refusal(&node.Refusal{Reason: reason, Detail: "why"}))
		if st.Code() != code || len(st.Details()) != 1 {
			t.Fatalf("%s: %v", reason, st)
		}
		if info, ok := st.Details()[0].(*errdetails.ErrorInfo); !ok || info.Reason != reason || info.Domain != "ptop" {
			t.Errorf("%s: %v", reason, st.Details())
		}
	}
	if err := errors.New("other"); refusal(err) != err || refusal(nil) != nil {
		t.Error("an error that is no refusal was changed")
	}
}
