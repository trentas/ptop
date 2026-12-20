# DepSurf excerpt

Records from the [DepSurf dataset](https://github.com/ShawnZhong/DepSurf-dataset),
at the commit `manifest.json` names. The dataset accompanies Zhong, Liu,
Arpaci-Dusseau and Arpaci-Dusseau, "Revealing the Unstable Foundations of
eBPF-Based Kernel Extensions", EuroSys '25 ([paper](https://depsurf.github.io/assets/paper.pdf)).

Each `<image>.json` holds, for one kernel build, the dataset's records of
what ptop's programs hook, verbatim: the tracepoints, the kprobe targets'
prototypes (`types_func`) and their inlining and symbols (`func_groups`),
and the integer types. `make depsurf` writes them (`gen.go`).

`TestAttachPointsAcrossDepSurfKernels` (`internal/bpf/depsurf_test.go`)
runs ptop's attach-point and tracepoint-layout checks over each image and
compares the result with `verdicts.txt`.
