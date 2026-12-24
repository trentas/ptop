// trigcli arms triggers on a node-mode ptop, or watches what fires (#235):
//
//	trigcli <address> arm <copies> <NodeTrigger as JSON>
//	trigcli <address> watch <duration>
//	trigcli <address> list
package main

import (
	"context"
	"fmt"
	"os"
	"strconv"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/protobuf/encoding/protojson"

	pb "github.com/trentas/ptop/pkg/streampb"
)

func main() {
	c, err := grpc.NewClient(os.Args[1], grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		panic(err)
	}
	s := pb.NewNodeRecorderServiceClient(c)
	switch os.Args[2] {
	case "arm": // <n> <json>
		n, _ := strconv.Atoi(os.Args[3])
		t := &pb.NodeTrigger{}
		if err := protojson.Unmarshal([]byte(os.Args[4]), t); err != nil {
			panic(err)
		}
		for range n {
			r, err := s.Arm(context.Background(), &pb.ArmRequest{Trigger: t})
			fmt.Println(r, err)
		}
	case "list":
		r, err := s.ListTriggers(context.Background(), &pb.ListTriggersRequest{})
		fmt.Println(protojson.Format(r), err)
	case "watch": // <duration>
		d, _ := time.ParseDuration(os.Args[3])
		ctx, cancel := context.WithTimeout(context.Background(), d)
		defer cancel()
		st, err := s.WatchFires(ctx, &pb.WatchFiresRequest{})
		if err != nil {
			panic(err)
		}
		for {
			r, err := st.Recv()
			if err != nil {
				return
			}
			f := r.Fire
			fmt.Printf("%s fire %d ready=%v event=%v pid=%d capture=%v %s window_events=%d complete=%v omitted=%d report: target=%d cpu=%.1f probes=%d end=%v budget: programs=%.2f ptop=%.2f mem=%dMiB\n",
				time.Now().Format("15:04:05.000"), f.FireId, f.Ready, f.Event.Kind, f.Event.GetProcess().GetPid(), f.Capture, f.CaptureDetail, f.Window.GetEvents(), f.Window.GetComplete(), f.WindowOmitted,
				f.Report.GetTarget().GetPid(), f.Report.GetCpu().GetUsagePct().GetMean(), len(f.Report.GetTarget().GetProbes()), f.Report.GetWindow().GetEnd(),
				f.Window.GetBudget().GetProgramsCpuPct(), f.Window.GetBudget().GetPtopCpuPct(), f.Window.GetBudget().GetMemoryBytes()>>20)
		}
	}
}
