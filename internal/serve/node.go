package serve

import (
	"context"
	"fmt"
	"os"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/trentas/ptop/internal/node"
	pb "github.com/trentas/ptop/pkg/streampb"
)

// RunNode records the node and serves its dumps until ctx ends (#214). The
// probe attaches once the endpoint is known to be good.
func RunNode(ctx context.Context, addr string, ring node.Options, opts Options) error {
	creds, mode, err := serverCredentials(addr, opts.TLS)
	if err != nil {
		return err
	}
	lis, cleanup, err := listen(addr)
	if err != nil {
		return err
	}
	defer cleanup()
	ring.Build = opts.Build.wire()
	rec, err := node.Start(ring)
	if err != nil {
		return fmt.Errorf("node mode: %w", err)
	}
	defer rec.Close()

	register := func(srv *grpc.Server) {
		pb.RegisterNodeRecorderServiceServer(srv, &nodeRecorderService{rec: rec})
	}
	return serveGRPC(ctx, lis, creds, mode, "recording this node, and serving dumps", register, func() {
		p := rec.Probe()
		if p.Detail != "" {
			fmt.Fprintf(os.Stderr, "[ptop] probe %s: %s: %s\n", p.Name, probeStateLabel(p.State), p.Detail)
		}
	}, opts.Ready)
}

func probeStateLabel(s pb.ProbeState) string {
	if s == pb.ProbeState_PROBE_STATE_PARTIAL {
		return "partial"
	}
	return "active"
}

type nodeRecorderService struct {
	pb.UnimplementedNodeRecorderServiceServer
	rec *node.Recorder
}

func (s *nodeRecorderService) Dump(req *pb.DumpRequest, stream pb.NodeRecorderService_DumpServer) error {
	if err := node.CheckRequest(req); err != nil {
		return status.Error(codes.InvalidArgument, err.Error())
	}
	return s.rec.Dump(stream.Context(), req, stream.Send)
}

func (s *nodeRecorderService) Summarize(ctx context.Context, req *pb.SummarizeRequest) (*pb.SummarizeResponse, error) {
	if err := node.CheckSummary(req); err != nil {
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}
	return s.rec.Summarize(ctx, req)
}
