// unwind_cxx.cc is the unwind case's C++ fixture (#221), built like
// unwind.c: -O2 -fomit-frame-pointer, no frame pointer anywhere.
//
// Two things a C fixture does not plant:
//   - A thread std::thread started runs from libstdc++'s own start routine,
//     so its stack crosses libstdc++.so, by that library's .eh_frame.
//   - Every function on the chain keeps a std::string alive across its call,
//     so it has a cleanup to run when an exception passes: its FDE belongs to
//     a CIE with a personality routine and an LSDA ("zPLR"). The unwinder
//     misread every such FDE until #221, and C++ is where they are common.
//
// The functions the case names are extern "C": ptop does not demangle.
//
// Same protocol as unwind.c: "ready", a byte on stdin, the threads, "done",
// then EOF.
#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <string>
#include <thread>
#include <unistd.h>

static std::atomic<bool> stop_burn{false};
static std::atomic<unsigned long> sink{0};

extern "C" {

__attribute__((noinline)) void cxx_burn(void)
{
    unsigned long x = 1;
    while (!stop_burn.load(std::memory_order_relaxed)) {
        for (int i = 0; i < 20000; i++)
            x = x * 6364136223846793005UL + 1442695040888963407UL;
        sink.fetch_add(x, std::memory_order_relaxed);
    }
}

__attribute__((noinline)) void cxx_level_b(const char *tag)
{
    std::string keep(tag);
    keep.append(48, 'b');
    cxx_burn();
    sink.fetch_add(keep.size(), std::memory_order_relaxed);
}

__attribute__((noinline)) void cxx_level_a(const char *tag)
{
    std::string keep(tag);
    keep.append(72, 'a');
    cxx_level_b(keep.c_str());
    sink.fetch_add(keep.size(), std::memory_order_relaxed);
}

__attribute__((noinline)) void cxx_thread_main(void)
{
    std::string keep("thread");
    cxx_level_a(keep.c_str());
    sink.fetch_add(keep.size(), std::memory_order_relaxed);
}

} // extern "C"

int main(int argc, char **argv)
{
    if (argc != 3) {
        std::fprintf(stderr, "usage: unwind_cxx cxx <ms>\n");
        return 2;
    }
    std::printf("ready\n");
    std::fflush(stdout);
    char c;
    if (read(0, &c, 1) != 1)
        return 1;
    std::thread th(cxx_thread_main);
    usleep(static_cast<useconds_t>(std::atol(argv[2])) * 1000);
    stop_burn = true;
    th.join();
    std::printf("done\n");
    std::fflush(stdout);
    while (read(0, &c, 1) > 0) {
    }
    return 0;
}
