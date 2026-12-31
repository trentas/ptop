package serve

import (
	"context"
	"errors"
	"fmt"
	"os"

	"google.golang.org/genproto/googleapis/rpc/errdetails"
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
	return refusal(s.rec.Dump(stream.Context(), req, stream.Send))
}

// refusal puts a node.Refusal on gRPC's terms: its reason in an ErrorInfo, for
// a program to read.
func refusal(err error) error {
	var no *node.Refusal
	if !errors.As(err, &no) {
		return err
	}
	code := codes.InvalidArgument
	switch no.Reason {
	case "TOO_MANY_TRIGGERS", "BUDGET":
		code = codes.ResourceExhausted
	case "COLLECTOR_OFF", "UNSUPPORTED", "UNSUPPORTED_KERNEL", "NOT_READY":
		code = codes.FailedPrecondition
	case "NOT_FOUND":
		code = codes.NotFound
	}
	st, err := status.New(code, no.Error()).WithDetails(&errdetails.ErrorInfo{Reason: no.Reason, Domain: "ptop"})
	if err != nil {
		return status.Error(code, no.Error())
	}
	return st.Err()
}

func (s *nodeRecorderService) Arm(_ context.Context, req *pb.ArmRequest) (*pb.ArmResponse, error) {
	id, err := s.rec.Arm(req)
	if err != nil {
		return nil, refusal(err)
	}
	return &pb.ArmResponse{TriggerId: id}, nil
}

func (s *nodeRecorderService) Disarm(_ context.Context, req *pb.DisarmRequest) (*pb.DisarmResponse, error) {
	return &pb.DisarmResponse{Found: s.rec.Disarm(req.TriggerId)}, nil
}

func (s *nodeRecorderService) ListTriggers(context.Context, *pb.ListTriggersRequest) (*pb.ListTriggersResponse, error) {
	return s.rec.ListTriggers(), nil
}

func (s *nodeRecorderService) WatchFires(req *pb.WatchFiresRequest, stream pb.NodeRecorderService_WatchFiresServer) error {
	return s.rec.WatchFires(stream.Context(), req.AfterFireId, func(f *pb.NodeTriggerFire) error {
		return stream.Send(&pb.WatchFiresResponse{Fire: f})
	})
}

func (s *nodeRecorderService) Summarize(ctx context.Context, req *pb.SummarizeRequest) (*pb.SummarizeResponse, error) {
	if err := node.CheckSummary(req); err != nil {
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}
	return s.rec.Summarize(ctx, req)
}

func (s *nodeRecorderService) ReadLimits(ctx context.Context, req *pb.ReadLimitsRequest) (*pb.ReadLimitsResponse, error) {
	if err := node.CheckLimits(req); err != nil {
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}
	out, err := s.rec.ReadLimits(ctx, req)
	return out, refusal(err)
}

func (s *nodeRecorderService) ReadStartups(_ context.Context, req *pb.ReadStartupsRequest) (*pb.ReadStartupsResponse, error) {
	if err := node.CheckStartups(req); err != nil {
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}
	out, docs := s.rec.ReadStartups(req)
	for i, d := range docs {
		out.Starts[i].Startup = StartupPB(d)
	}
	return out, nil
}

func (s *nodeRecorderService) ReadInterference(_ context.Context, req *pb.ReadInterferenceRequest) (*pb.ReadInterferenceResponse, error) {
	if err := node.CheckInterference(req); err != nil {
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}
	return s.rec.ReadInterference(req), nil
}

func (s *nodeRecorderService) ReadCredentialAccess(_ context.Context, req *pb.ReadCredentialAccessRequest) (*pb.ReadCredentialAccessResponse, error) {
	if err := node.CheckCredentialAccess(req); err != nil {
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}
	return s.rec.ReadCredentialAccess(req), nil
}

func (s *nodeRecorderService) ReadDisks(ctx context.Context, req *pb.ReadDisksRequest) (*pb.ReadDisksResponse, error) {
	if err := node.CheckDisks(req); err != nil {
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}
	return s.rec.ReadDisks(ctx, req)
}
